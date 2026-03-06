package sshpunch_test

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/esad/sshpunch/internal/proto"
)

// miniServer is a minimal in-process server for integration tests.
type miniServer struct {
	keepaliveTimeout time.Duration
	clientLn         net.Listener
	sshLn            net.Listener
	psk              string

	mu      sync.Mutex
	sess    *miniSession
	frameTx chan proto.Frame

	nextStreamID atomic.Uint32

	stopOnce sync.Once
	stopped  chan struct{}
}

type miniSession struct {
	conn   net.Conn
	writer *bufio.Writer
	mu     sync.Mutex

	streamsMu  sync.RWMutex
	sshStreams map[uint32]chan []byte
}

func (ms *miniSession) sendFrame(f *proto.Frame) error {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	if err := f.Encode(ms.writer); err != nil {
		return err
	}
	return ms.writer.Flush()
}

func (ms *miniSession) addSSHStream(streamID uint32, ch chan []byte) {
	ms.streamsMu.Lock()
	ms.sshStreams[streamID] = ch
	ms.streamsMu.Unlock()
}

func (ms *miniSession) deliverSSHData(streamID uint32, data []byte) bool {
	ms.streamsMu.RLock()
	ch := ms.sshStreams[streamID]
	if ch == nil {
		ms.streamsMu.RUnlock()
		return false
	}
	ch <- data
	ms.streamsMu.RUnlock()
	return true
}

func (ms *miniSession) closeSSHStream(streamID uint32) bool {
	ms.streamsMu.Lock()
	ch := ms.sshStreams[streamID]
	if ch != nil {
		delete(ms.sshStreams, streamID)
		close(ch)
	}
	ms.streamsMu.Unlock()
	return ch != nil
}

func (ms *miniSession) closeAllSSHStreams() {
	ms.streamsMu.Lock()
	for streamID, ch := range ms.sshStreams {
		close(ch)
		delete(ms.sshStreams, streamID)
	}
	ms.streamsMu.Unlock()
}

func newMiniServer(t *testing.T) *miniServer {
	t.Helper()
	return newMiniServerWithPSK(t, "")
}

func newMiniServerWithPSK(t *testing.T, psk string) *miniServer {
	t.Helper()
	clientLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen client: %v", err)
	}
	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ssh: %v", err)
	}
	s := &miniServer{
		keepaliveTimeout: 5 * time.Second,
		clientLn:         clientLn,
		sshLn:            sshLn,
		psk:              psk,
		frameTx:          make(chan proto.Frame, 256),
		stopped:          make(chan struct{}),
	}
	go s.acceptClients(t)
	go s.acceptSSH(t)
	go s.writerLoop()
	return s
}

func (s *miniServer) stop() {
	s.stopOnce.Do(func() {
		close(s.stopped)
		s.clientLn.Close()
		s.sshLn.Close()
	})
}

func (s *miniServer) writerLoop() {
	for {
		select {
		case <-s.stopped:
			return
		case f := <-s.frameTx:
			s.mu.Lock()
			sess := s.sess
			s.mu.Unlock()
			if sess != nil {
				sess.sendFrame(&f)
			}
		}
	}
}

func (s *miniServer) acceptClients(t *testing.T) {
	t.Helper()
	for {
		conn, err := s.clientLn.Accept()
		if err != nil {
			return
		}
		go s.handleClient(t, conn)
	}
}

func (s *miniServer) handleClient(t *testing.T, conn net.Conn) {
	t.Helper()
	reader := bufio.NewReader(conn)
	f, err := proto.ReadFrame(reader)
	if err != nil {
		conn.Close()
		return
	}
	if f.Type != proto.FrameHello {
		conn.Close()
		return
	}

	sess := &miniSession{
		conn:       conn,
		writer:     bufio.NewWriter(conn),
		sshStreams: make(map[uint32]chan []byte),
	}

	if s.psk != "" {
		nonce, err := proto.GenerateAuthNonce()
		if err != nil {
			conn.Close()
			return
		}
		if err := sess.sendFrame(&proto.Frame{Type: proto.FrameAuthChallenge, Data: nonce}); err != nil {
			conn.Close()
			return
		}

		resp, err := proto.ReadFrame(reader)
		if err != nil {
			conn.Close()
			return
		}
		if resp.Type != proto.FrameAuthResponse {
			sess.sendFrame(&proto.Frame{Type: proto.FrameError, Data: []byte("expected AUTH_RESPONSE")})
			conn.Close()
			return
		}
		if !proto.VerifyAuthProof(s.psk, nonce, resp.Data) {
			sess.sendFrame(&proto.Frame{Type: proto.FrameError, Data: []byte("authentication failed")})
			conn.Close()
			return
		}
	}

	ack := proto.Frame{Type: proto.FrameHelloACK}
	sess.sendFrame(&ack)

	s.mu.Lock()
	old := s.sess
	s.sess = sess
	s.mu.Unlock()
	if old != nil {
		old.closeAllSSHStreams()
		old.conn.Close()
	}

	for {
		conn.SetReadDeadline(time.Now().Add(s.keepaliveTimeout))
		f, err := proto.ReadFrame(reader)
		if err != nil {
			break
		}
		switch f.Type {
		case proto.FrameKeepalive:
		case proto.FrameSSHData:
			sess.deliverSSHData(f.StreamID, f.Data)
		case proto.FrameSSHClose:
			sess.closeSSHStream(f.StreamID)
		}
	}

	s.mu.Lock()
	if s.sess == sess {
		s.sess = nil
	}
	s.mu.Unlock()
	sess.closeAllSSHStreams()
	conn.Close()
}

func (s *miniServer) acceptSSH(t *testing.T) {
	t.Helper()
	for {
		conn, err := s.sshLn.Accept()
		if err != nil {
			return
		}
		go s.handleSSH(conn)
	}
}

func (s *miniServer) handleSSH(conn net.Conn) {
	defer conn.Close()

	s.mu.Lock()
	sess := s.sess
	s.mu.Unlock()
	if sess == nil {
		return
	}

	streamID := s.nextStreamID.Add(1)
	dataCh := make(chan []byte, 64)
	sess.addSSHStream(streamID, dataCh)

	s.frameTx <- proto.Frame{Type: proto.FrameOpenSSH, StreamID: streamID}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				payload := make([]byte, n)
				copy(payload, buf[:n])
				s.frameTx <- proto.Frame{Type: proto.FrameSSHData, StreamID: streamID, Data: payload}
			}
			if err != nil {
				s.frameTx <- proto.Frame{Type: proto.FrameSSHClose, StreamID: streamID}
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		for data := range dataCh {
			if _, err := conn.Write(data); err != nil {
				return
			}
		}
	}()

	wg.Wait()
	sess.closeSSHStream(streamID)
}

// miniClient is a minimal in-process client for integration tests.
type miniClient struct {
	serverAddr string
	targetAddr string
	psk        string

	mu     sync.Mutex
	conn   net.Conn
	writer *bufio.Writer
	reader *bufio.Reader

	localMu    sync.RWMutex
	localConns map[uint32]net.Conn
}

func newMiniClient(serverAddr, targetAddr string) *miniClient {
	return newMiniClientWithPSK(serverAddr, targetAddr, "")
}

func newMiniClientWithPSK(serverAddr, targetAddr, psk string) *miniClient {
	return &miniClient{
		serverAddr: serverAddr,
		targetAddr: targetAddr,
		psk:        psk,
		localConns: make(map[uint32]net.Conn),
	}
}

func (c *miniClient) sendFrame(f *proto.Frame) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := f.Encode(c.writer); err != nil {
		return err
	}
	return c.writer.Flush()
}

func (c *miniClient) connect() error {
	conn, err := net.DialTimeout("tcp", c.serverAddr, 5*time.Second)
	if err != nil {
		return err
	}
	reader := bufio.NewReader(conn)
	c.mu.Lock()
	c.conn = conn
	c.writer = bufio.NewWriter(conn)
	c.reader = reader
	c.mu.Unlock()

	hello := proto.Frame{Type: proto.FrameHello}
	if err := c.sendFrame(&hello); err != nil {
		conn.Close()
		return err
	}
	f, err := proto.ReadFrame(reader)
	if err != nil {
		conn.Close()
		return err
	}
	if f.Type == proto.FrameAuthChallenge {
		proof := proto.ComputeAuthProof(c.psk, f.Data)
		if err := c.sendFrame(&proto.Frame{Type: proto.FrameAuthResponse, Data: proof}); err != nil {
			conn.Close()
			return err
		}

		f, err = proto.ReadFrame(reader)
		if err != nil {
			conn.Close()
			return err
		}
	}
	if f.Type == proto.FrameError {
		conn.Close()
		return fmt.Errorf("server error: %s", string(f.Data))
	}
	if f.Type != proto.FrameHelloACK {
		conn.Close()
		return io.ErrUnexpectedEOF
	}
	return nil
}

func (c *miniClient) getLocal(streamID uint32) net.Conn {
	c.localMu.RLock()
	local := c.localConns[streamID]
	c.localMu.RUnlock()
	return local
}

func (c *miniClient) setLocal(streamID uint32, local net.Conn) {
	c.localMu.Lock()
	old := c.localConns[streamID]
	c.localConns[streamID] = local
	c.localMu.Unlock()
	if old != nil {
		old.Close()
	}
}

func (c *miniClient) clearLocal(streamID uint32, expected net.Conn) {
	c.localMu.Lock()
	local := c.localConns[streamID]
	if local == nil || (expected != nil && local != expected) {
		c.localMu.Unlock()
		return
	}
	delete(c.localConns, streamID)
	c.localMu.Unlock()
	local.Close()
}

func (c *miniClient) closeAllLocals() {
	c.localMu.Lock()
	locals := make([]net.Conn, 0, len(c.localConns))
	for streamID, local := range c.localConns {
		delete(c.localConns, streamID)
		locals = append(locals, local)
	}
	c.localMu.Unlock()
	for _, local := range locals {
		local.Close()
	}
}

func (c *miniClient) readLoop() {
	reader := c.reader
	for {
		f, err := proto.ReadFrame(reader)
		if err != nil {
			return
		}
		switch f.Type {
		case proto.FrameOpenSSH:
			local, err := net.DialTimeout("tcp", c.targetAddr, 2*time.Second)
			if err != nil {
				c.sendFrame(&proto.Frame{Type: proto.FrameSSHClose, StreamID: f.StreamID})
				continue
			}
			c.setLocal(f.StreamID, local)
			go c.pumpLocal(f.StreamID, local)

		case proto.FrameSSHData:
			local := c.getLocal(f.StreamID)
			if local != nil {
				if _, err := local.Write(f.Data); err != nil {
					c.sendFrame(&proto.Frame{Type: proto.FrameSSHClose, StreamID: f.StreamID})
					c.clearLocal(f.StreamID, nil)
				}
			}

		case proto.FrameSSHClose:
			c.clearLocal(f.StreamID, nil)
		}
	}
}

func (c *miniClient) pumpLocal(streamID uint32, local net.Conn) {
	defer c.clearLocal(streamID, local)
	buf := make([]byte, 32*1024)
	for {
		n, err := local.Read(buf)
		if n > 0 {
			payload := make([]byte, n)
			copy(payload, buf[:n])
			c.sendFrame(&proto.Frame{Type: proto.FrameSSHData, StreamID: streamID, Data: payload})
		}
		if err != nil {
			c.sendFrame(&proto.Frame{Type: proto.FrameSSHClose, StreamID: streamID})
			return
		}
	}
}

func (c *miniClient) stop() {
	c.mu.Lock()
	if c.conn != nil {
		c.conn.Close()
	}
	c.mu.Unlock()
	c.closeAllLocals()
}

// echoServer acts as a fake SSH server that echoes back everything it receives.
func echoServer(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(conn)
		}
	}()
	return ln
}

func TestEndToEndEchoRelay(t *testing.T) {
	echo := echoServer(t)
	defer echo.Close()

	srv := newMiniServer(t)
	defer srv.stop()

	cli := newMiniClient(srv.clientLn.Addr().String(), echo.Addr().String())
	if err := cli.connect(); err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer cli.stop()
	go cli.readLoop()

	time.Sleep(50 * time.Millisecond)

	sshConn, err := net.DialTimeout("tcp", srv.sshLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("ssh dial: %v", err)
	}
	defer sshConn.Close()

	msg := []byte("SSH-2.0-test\r\n")
	if _, err := sshConn.Write(msg); err != nil {
		t.Fatalf("ssh write: %v", err)
	}

	sshConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, len(msg))
	n, err := io.ReadFull(sshConn, buf)
	if err != nil {
		t.Fatalf("ssh read: %v (got %d bytes: %q)", err, n, buf[:n])
	}
	if !bytes.Equal(buf, msg) {
		t.Fatalf("echo mismatch: got %q, want %q", buf, msg)
	}
}

func TestConcurrentSSHConnections(t *testing.T) {
	echo := echoServer(t)
	defer echo.Close()

	srv := newMiniServer(t)
	defer srv.stop()

	cli := newMiniClient(srv.clientLn.Addr().String(), echo.Addr().String())
	if err := cli.connect(); err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer cli.stop()
	go cli.readLoop()

	time.Sleep(50 * time.Millisecond)

	sshConn1, err := net.DialTimeout("tcp", srv.sshLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("ssh dial #1: %v", err)
	}
	defer sshConn1.Close()

	sshConn2, err := net.DialTimeout("tcp", srv.sshLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("ssh dial #2: %v", err)
	}
	defer sshConn2.Close()

	type result struct {
		name string
		err  error
	}
	resCh := make(chan result, 2)

	run := func(name string, conn net.Conn, msg []byte) {
		if _, err := conn.Write(msg); err != nil {
			resCh <- result{name: name, err: fmt.Errorf("write: %w", err)}
			return
		}
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, buf); err != nil {
			resCh <- result{name: name, err: fmt.Errorf("read: %w", err)}
			return
		}
		if !bytes.Equal(buf, msg) {
			resCh <- result{name: name, err: fmt.Errorf("mismatch: got %q want %q", buf, msg)}
			return
		}
		resCh <- result{name: name, err: nil}
	}

	go run("conn1", sshConn1, []byte("hello-from-conn-1"))
	go run("conn2", sshConn2, []byte("hello-from-conn-2"))

	for i := 0; i < 2; i++ {
		res := <-resCh
		if res.err != nil {
			t.Fatalf("%s failed: %v", res.name, res.err)
		}
	}
}

func TestNoActiveClientRejectsSSH(t *testing.T) {
	srv := newMiniServer(t)
	defer srv.stop()

	conn, err := net.DialTimeout("tcp", srv.sshLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	_, err = conn.Read(buf)
	if err == nil {
		t.Fatal("expected connection to be closed when no client active")
	}
}

func TestClientReconnectRestoresService(t *testing.T) {
	echo := echoServer(t)
	defer echo.Close()

	srv := newMiniServer(t)
	defer srv.stop()

	cli1 := newMiniClient(srv.clientLn.Addr().String(), echo.Addr().String())
	if err := cli1.connect(); err != nil {
		t.Fatalf("cli1 connect: %v", err)
	}
	go cli1.readLoop()
	time.Sleep(50 * time.Millisecond)

	cli1.stop()
	time.Sleep(100 * time.Millisecond)

	cli2 := newMiniClient(srv.clientLn.Addr().String(), echo.Addr().String())
	if err := cli2.connect(); err != nil {
		t.Fatalf("cli2 connect: %v", err)
	}
	defer cli2.stop()
	go cli2.readLoop()
	time.Sleep(50 * time.Millisecond)

	sshConn, err := net.DialTimeout("tcp", srv.sshLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("ssh dial: %v", err)
	}
	defer sshConn.Close()

	msg := []byte("after-reconnect")
	if _, err := sshConn.Write(msg); err != nil {
		t.Fatalf("write after reconnect: %v", err)
	}

	sshConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(sshConn, buf); err != nil {
		t.Fatalf("read after reconnect: %v", err)
	}
	if !bytes.Equal(buf, msg) {
		t.Fatalf("got %q, want %q", buf, msg)
	}
}

func TestHandshakeAuthSuccess(t *testing.T) {
	const psk = "test-psk"
	srv := newMiniServerWithPSK(t, psk)
	defer srv.stop()

	cli := newMiniClientWithPSK(srv.clientLn.Addr().String(), "127.0.0.1:22", psk)
	if err := cli.connect(); err != nil {
		t.Fatalf("client connect with valid psk: %v", err)
	}
	defer cli.stop()
}

func TestHandshakeAuthRejectsWrongPSK(t *testing.T) {
	srv := newMiniServerWithPSK(t, "server-psk")
	defer srv.stop()

	cli := newMiniClientWithPSK(srv.clientLn.Addr().String(), "127.0.0.1:22", "wrong-psk")
	err := cli.connect()
	if err == nil {
		cli.stop()
		t.Fatal("expected auth failure with wrong psk")
	}
	if !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("unexpected error: %v", err)
	}

	time.Sleep(50 * time.Millisecond)
	srv.mu.Lock()
	sess := srv.sess
	srv.mu.Unlock()
	if sess != nil {
		t.Fatal("server should not keep an active session after failed auth")
	}
}
