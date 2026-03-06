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

	"github.com/esad/sshpunch/internal/proto"
	"github.com/esad/sshpunch/internal/relay"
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

	streamsMu  sync.RWMutex
	sshStreams map[uint32]chan []byte // stream id -> data flowing from server toward client's local sshd
}

func (cs *clientSession) sendFrame(f *proto.Frame) error {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if err := f.Encode(cs.writer); err != nil {
		return err
	}
	return cs.writer.Flush()
}

func (cs *clientSession) addSSHStream(streamID uint32, ch chan []byte) {
	cs.streamsMu.Lock()
	cs.sshStreams[streamID] = ch
	cs.streamsMu.Unlock()
}

func (cs *clientSession) deliverSSHData(streamID uint32, data []byte) bool {
	cs.streamsMu.RLock()
	ch := cs.sshStreams[streamID]
	if ch == nil {
		cs.streamsMu.RUnlock()
		return false
	}
	ch <- data
	cs.streamsMu.RUnlock()
	return true
}

func (cs *clientSession) closeSSHStream(streamID uint32) bool {
	cs.streamsMu.Lock()
	ch := cs.sshStreams[streamID]
	if ch != nil {
		delete(cs.sshStreams, streamID)
		close(ch)
	}
	cs.streamsMu.Unlock()
	return ch != nil
}

func (cs *clientSession) closeAllSSHStreams() {
	cs.streamsMu.Lock()
	for streamID, ch := range cs.sshStreams {
		close(ch)
		delete(cs.sshStreams, streamID)
	}
	cs.streamsMu.Unlock()
}

type server struct {
	keepaliveTimeout time.Duration
	psk              string

	active       atomic.Pointer[clientSession]
	nextStreamID atomic.Uint32
}

func newServer(keepaliveTimeout time.Duration, psk string) *server {
	return &server{keepaliveTimeout: keepaliveTimeout, psk: psk}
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
		conn:       conn,
		writer:     bufio.NewWriter(conn),
		sshStreams: make(map[uint32]chan []byte),
	}

	nonce, err := proto.GenerateAuthNonce()
	if err != nil {
		log.Printf("[server] failed to generate auth nonce for %s: %v", remote, err)
		return
	}
	if err := sess.sendFrame(&proto.Frame{Type: proto.FrameAuthChallenge, Data: nonce}); err != nil {
		log.Printf("[server] failed to send AUTH_CHALLENGE to %s: %v", remote, err)
		return
	}

	resp, err := proto.ReadFrame(reader)
	if err != nil {
		log.Printf("[server] auth response read error from %s: %v", remote, err)
		return
	}
	if resp.Type != proto.FrameAuthResponse {
		log.Printf("[server] expected AUTH_RESPONSE from %s, got %s", remote, resp.Type)
		_ = sess.sendFrame(&proto.Frame{Type: proto.FrameError, Data: []byte("expected AUTH_RESPONSE")})
		return
	}
	if !proto.VerifyAuthProof(s.psk, nonce, resp.Data) {
		log.Printf("[server] auth failed for %s", remote)
		_ = sess.sendFrame(&proto.Frame{Type: proto.FrameError, Data: []byte("authentication failed")})
		return
	}

	ack := proto.Frame{Type: proto.FrameHelloACK}
	if err := sess.sendFrame(&ack); err != nil {
		log.Printf("[server] failed to send HELLO_ACK to %s: %v", remote, err)
		return
	}

	old := s.active.Swap(sess)
	if old != nil {
		log.Printf("[server] replaced previous client session")
		old.closeAllSSHStreams()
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
			if !sess.deliverSSHData(f.StreamID, f.Data) {
				log.Printf("[server] drop SSH_DATA for unknown stream %d", f.StreamID)
			}
		case proto.FrameSSHClose:
			if !sess.closeSSHStream(f.StreamID) {
				log.Printf("[server] SSH_CLOSE for unknown stream %d", f.StreamID)
			}
		default:
			log.Printf("[server] unexpected frame type %s from client", f.Type)
		}
	}

	s.active.CompareAndSwap(sess, nil)
	sess.closeAllSSHStreams()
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

	streamID := s.nextStreamID.Add(1)
	dataCh := make(chan []byte, 64)
	sess.addSSHStream(streamID, dataCh)

	log.Printf("[server] SSH conn from %s stream=%d", remote, streamID)

	if err := sess.sendFrame(&proto.Frame{Type: proto.FrameOpenSSH, StreamID: streamID}); err != nil {
		log.Printf("[server] failed to open stream %d for %s: %v", streamID, remote, err)
		sess.closeSSHStream(streamID)
		return
	}

	relay.Shuttle(conn, func(f proto.Frame) error {
		return sess.sendFrame(&f)
	}, dataCh, streamID)

	sess.closeSSHStream(streamID)
	log.Printf("[server] SSH conn from %s stream=%d closed", remote, streamID)
}

func main() {
	clientAddr := flag.String("client-addr", envOrDefault("SSHPUNCH_CLIENT_ADDR", ":9000"), "address for client connections")
	sshAddr := flag.String("ssh-addr", envOrDefault("SSHPUNCH_SSH_ADDR", ":2222"), "address for SSH connections")
	keepaliveTimeout := flag.Duration("keepalive-timeout", 30*time.Second, "client keepalive timeout")
	psk := flag.String("psk", envOrDefault("SSHPUNCH_PSK", ""), "pre-shared key for client authentication")
	flag.Parse()

	if *psk == "" {
		log.Fatal("error: --psk is required (or set SSHPUNCH_PSK)")
	}

	srv := newServer(*keepaliveTimeout, *psk)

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
