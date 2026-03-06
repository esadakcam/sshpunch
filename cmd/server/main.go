package main

import (
	"bufio"
	"flag"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/esad/proxtel/internal/proto"
	"github.com/esad/proxtel/internal/relay"
)

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

type clientSession struct {
	mu     sync.Mutex
	conn   net.Conn
	writer *bufio.Writer

	sshData   chan []byte // data flowing from server toward client's local sshd
	sshActive atomic.Bool
}

func (cs *clientSession) sendFrame(f *proto.Frame) error {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if err := f.Encode(cs.writer); err != nil {
		return err
	}
	return cs.writer.Flush()
}

type server struct {
	keepaliveTimeout time.Duration

	active  atomic.Pointer[clientSession]
	frameTx chan proto.Frame
}

func newServer(keepaliveTimeout time.Duration) *server {
	return &server{
		keepaliveTimeout: keepaliveTimeout,
		frameTx:          make(chan proto.Frame, 256),
	}
}

func (s *server) clientWriter() {
	for f := range s.frameTx {
		sess := s.active.Load()
		if sess == nil {
			log.Printf("[server] dropping frame %s (no active client)", f.Type)
			continue
		}
		if err := sess.sendFrame(&f); err != nil {
			log.Printf("[server] write to client failed: %v", err)
		}
	}
}

func (s *server) handleClient(conn net.Conn) {
	defer conn.Close()
	remote := conn.RemoteAddr().String()
	log.Printf("[server] client connected from %s", remote)

	reader := bufio.NewReader(conn)

	f, err := proto.ReadFrame(reader)
	if err != nil {
		log.Printf("[server] handshake read error from %s: %v", remote, err)
		return
	}
	if f.Type != proto.FrameHello {
		log.Printf("[server] expected HELLO from %s, got %s", remote, f.Type)
		return
	}

	sess := &clientSession{
		conn:   conn,
		writer: bufio.NewWriter(conn),
	}

	ack := proto.Frame{Type: proto.FrameHelloACK}
	if err := sess.sendFrame(&ack); err != nil {
		log.Printf("[server] failed to send HELLO_ACK to %s: %v", remote, err)
		return
	}

	old := s.active.Swap(sess)
	if old != nil {
		log.Printf("[server] replaced previous client session")
		old.conn.Close()
	}

	log.Printf("[server] client %s active", remote)

	for {
		conn.SetReadDeadline(time.Now().Add(s.keepaliveTimeout))
		f, err := proto.ReadFrame(reader)
		if err != nil {
			log.Printf("[server] client %s read error: %v", remote, err)
			break
		}

		switch f.Type {
		case proto.FrameKeepalive:
		case proto.FrameSSHData:
			if sess.sshData != nil {
				sess.sshData <- f.Data
			}
		case proto.FrameSSHClose:
			if sess.sshData != nil {
				close(sess.sshData)
				sess.sshData = nil
				sess.sshActive.Store(false)
			}
		default:
			log.Printf("[server] unexpected frame type %s from client", f.Type)
		}
	}

	s.active.CompareAndSwap(sess, nil)
	if sess.sshData != nil {
		close(sess.sshData)
		sess.sshData = nil
		sess.sshActive.Store(false)
	}
	log.Printf("[server] client %s disconnected", remote)
}

func (s *server) handleSSH(conn net.Conn) {
	defer conn.Close()
	remote := conn.RemoteAddr().String()

	sess := s.active.Load()
	if sess == nil {
		log.Printf("[server] SSH from %s rejected: no active client", remote)
		return
	}

	if !sess.sshActive.CompareAndSwap(false, true) {
		log.Printf("[server] SSH from %s rejected: another SSH session active", remote)
		return
	}

	log.Printf("[server] SSH conn from %s", remote)

	dataCh := make(chan []byte, 64)
	sess.sshData = dataCh

	s.frameTx <- proto.Frame{Type: proto.FrameOpenSSH}

	relay.Shuttle(conn, s.frameTx, dataCh)

	if sess.sshData == dataCh {
		close(dataCh)
		sess.sshData = nil
		sess.sshActive.Store(false)
	}

	log.Printf("[server] SSH conn from %s closed", remote)
}

func main() {
	clientAddr := flag.String("client-addr", envOrDefault("PROXTEL_CLIENT_ADDR", ":9000"), "address for client connections")
	sshAddr := flag.String("ssh-addr", envOrDefault("PROXTEL_SSH_ADDR", ":2222"), "address for SSH connections")
	keepaliveTimeout := flag.Duration("keepalive-timeout", 30*time.Second, "client keepalive timeout")
	flag.Parse()

	srv := newServer(*keepaliveTimeout)
	go srv.clientWriter()

	clientLn, err := net.Listen("tcp", *clientAddr)
	if err != nil {
		log.Fatalf("listen client %s: %v", *clientAddr, err)
	}
	sshLn, err := net.Listen("tcp", *sshAddr)
	if err != nil {
		log.Fatalf("listen ssh %s: %v", *sshAddr, err)
	}

	log.Printf("[server] client-listen on %s", clientLn.Addr())
	log.Printf("[server] ssh-listen on %s", sshLn.Addr())

	go func() {
		for {
			conn, err := clientLn.Accept()
			if err != nil {
				log.Printf("[server] client accept: %v", err)
				continue
			}
			go srv.handleClient(conn)
		}
	}()

	for {
		conn, err := sshLn.Accept()
		if err != nil {
			log.Printf("[server] ssh accept: %v", err)
			continue
		}
		go srv.handleSSH(conn)
	}
}
