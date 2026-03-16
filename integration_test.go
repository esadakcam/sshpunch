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
	sshLn            net.Listener // main SSH listener
	psk              string

	clientsMu    sync.RWMutex
	clients      map[string]*miniSession // client addr -> session

	nextStreamID atomic.Uint32

	portMu sync.Mutex
	sshListeners map[int]net.Listener // port -> listener (per-client)

	stopOnce sync.Once
	stopped  chan struct{}
}

type miniSession struct {
	conn   net.Conn
	writer *bufio.Writer
	mu     sync.Mutex

	streamsMu  sync.RWMutex
	sshStreams map[uint32]chan []byte

	sshListener net.Listener
	sshPort     int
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
		clients:          make(map[string]*miniSession),
		sshListeners:     make(map[int]net.Listener),
		stopped:          make(chan struct{}),
	}
	go s.acceptClients(t)
	go s.acceptSSH(t)
	return s
}

func (s *miniServer) stop() {
	s.stopOnce.Do(func() {
		close(s.stopped)
		s.clientLn.Close()
		s.sshLn.Close()
	})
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

	// Allocate a dedicated SSH port for this client
	_ = s.allocateClientSSHPort(sess)

	// Register this client
	s.clientsMu.Lock()
	s.clients[conn.RemoteAddr().String()] = sess
	s.clientsMu.Unlock()

	// Start accepting SSH connections on this client's dedicated port
	go s.serveClientSSH(sess)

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

	s.clientsMu.Lock()
	delete(s.clients, conn.RemoteAddr().String())
	s.clientsMu.Unlock()

	s.deallocateClientSSHPort(sess)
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
		// Main SSH listener: reject connections when no client is active
		s.clientsMu.RLock()
		hasClient := len(s.clients) > 0
		s.clientsMu.RUnlock()
		if !hasClient {
			conn.Close()
			continue
		}
		// This shouldn't happen in the multi-client design, but for backwards compat
		// we close connections to the main listener
		conn.Close()
	}
}

func (s *miniServer) handleSSH(conn net.Conn) {
	defer conn.Close()

	// Find the client session for this SSH connection
	sess := s.findSessionForSSHPort(conn.LocalAddr().(*net.TCPAddr).Port)
	if sess == nil {
		return
	}

	streamID := s.nextStreamID.Add(1)
	dataCh := make(chan []byte, 64)
	sess.addSSHStream(streamID, dataCh)

	if err := sess.sendFrame(&proto.Frame{Type: proto.FrameOpenSSH, StreamID: streamID}); err != nil {
		sess.closeSSHStream(streamID)
		return
	}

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
				if sendErr := sess.sendFrame(&proto.Frame{Type: proto.FrameSSHData, StreamID: streamID, Data: payload}); sendErr != nil {
					return
				}
			}
			if err != nil {
				sess.sendFrame(&proto.Frame{Type: proto.FrameSSHClose, StreamID: streamID})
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

// allocateClientSSHPort creates a dedicated TCP listener for a client's SSH connections
func (s *miniServer) allocateClientSSHPort(sess *miniSession) int {
	s.portMu.Lock()
	defer s.portMu.Unlock()

	// Find an available port starting from 10000
	for port := 10000; port < 65535; port++ {
		if _, used := s.sshListeners[port]; used {
			continue
		}

		// Try to listen on this port
		listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			continue // Try next port
		}

		s.sshListeners[port] = listener
		sess.sshListener = listener
		sess.sshPort = port

		return port
	}

	return 0
}

// deallocateClientSSHPort closes and removes the client's SSH listener
func (s *miniServer) deallocateClientSSHPort(sess *miniSession) {
	s.portMu.Lock()
	defer s.portMu.Unlock()

	if sess.sshListener != nil {
		sess.sshListener.Close()
	}
	if sess.sshPort != 0 {
		delete(s.sshListeners, sess.sshPort)
	}
}

// findSessionForSSHPort finds the client session associated with a given SSH port
func (s *miniServer) findSessionForSSHPort(port int) *miniSession {
	s.clientsMu.RLock()
	defer s.clientsMu.RUnlock()

	for _, sess := range s.clients {
		if sess.sshPort == port {
			return sess
		}
	}
	return nil
}

// serveClientSSH starts accepting SSH connections on the client's dedicated port
func (s *miniServer) serveClientSSH(sess *miniSession) {
	for {
		conn, err := sess.sshListener.Accept()
		if err != nil {
			return
		}
		go s.handleSSH(conn)
	}
}

// getFirstClientSSHPort returns the SSH port of the first connected client (for tests)
func (s *miniServer) getFirstClientSSHPort() int {
	s.clientsMu.RLock()
	defer s.clientsMu.RUnlock()
	for _, sess := range s.clients {
		return sess.sshPort
	}
	return 0
}

// getClientSSHPort returns the SSH port of a specific client by address
func (s *miniServer) getClientSSHPort(clientAddr string) int {
	s.clientsMu.RLock()
	defer s.clientsMu.RUnlock()
	if sess, ok := s.clients[clientAddr]; ok {
		return sess.sshPort
	}
	return 0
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

	sshPort := srv.getFirstClientSSHPort()
	if sshPort == 0 {
		t.Fatal("no client SSH port available")
	}

	sshConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", sshPort), 2*time.Second)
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

	sshPort := srv.getFirstClientSSHPort()
	if sshPort == 0 {
		t.Fatal("no client SSH port available")
	}

	sshConn1, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", sshPort), 2*time.Second)
	if err != nil {
		t.Fatalf("ssh dial #1: %v", err)
	}
	defer sshConn1.Close()

	sshConn2, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", sshPort), 2*time.Second)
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

func TestMultipleConcurrentClients(t *testing.T) {
	// Create two separate echo servers for two clients
	echo1 := echoServer(t)
	defer echo1.Close()

	echo2 := echoServer(t)
	defer echo2.Close()

	srv := newMiniServer(t)
	defer srv.stop()

	// Connect first client
	cli1 := newMiniClient(srv.clientLn.Addr().String(), echo1.Addr().String())
	if err := cli1.connect(); err != nil {
		t.Fatalf("cli1 connect: %v", err)
	}
	defer cli1.stop()
	go cli1.readLoop()

	time.Sleep(50 * time.Millisecond)

	// Get first client's SSH port and store it
	var cli1Port, cli2Port int
	srv.clientsMu.RLock()
	for _, sess := range srv.clients {
		cli1Port = sess.sshPort
		break
	}
	srv.clientsMu.RUnlock()

	if cli1Port == 0 {
		t.Fatal("no SSH port for client 1")
	}

	// Connect second client - this should get a different port
	cli2 := newMiniClient(srv.clientLn.Addr().String(), echo2.Addr().String())
	if err := cli2.connect(); err != nil {
		t.Fatalf("cli2 connect: %v", err)
	}
	defer cli2.stop()
	go cli2.readLoop()

	time.Sleep(50 * time.Millisecond)

	// Get both clients' ports - they should be different
	srv.clientsMu.RLock()
	clientCount := len(srv.clients)
	for _, sess := range srv.clients {
		if sess.sshPort != cli1Port && cli2Port == 0 {
			cli2Port = sess.sshPort
		}
	}
	srv.clientsMu.RUnlock()

	if clientCount != 2 {
		t.Fatalf("expected 2 concurrent clients, got %d", clientCount)
	}
	if cli2Port == 0 {
		t.Fatal("no SSH port for client 2")
	}
	if cli1Port == cli2Port {
		t.Fatalf("clients should have different ports: both got %d", cli1Port)
	}

	// Both clients should be able to handle SSH connections simultaneously
	// Test client 1
	sshConn1, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", cli1Port), 2*time.Second)
	if err != nil {
		t.Fatalf("dial client 1: %v", err)
	}
	defer sshConn1.Close()

	// Test client 2
	sshConn2, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", cli2Port), 2*time.Second)
	if err != nil {
		t.Fatalf("dial client 2: %v", err)
	}
	defer sshConn2.Close()

	// Both connections should work
	msg1 := []byte("hello-from-client-1")
	msg2 := []byte("hello-from-client-2")

	if _, err := sshConn1.Write(msg1); err != nil {
		t.Fatalf("write to client 1: %v", err)
	}
	if _, err := sshConn2.Write(msg2); err != nil {
		t.Fatalf("write to client 2: %v", err)
	}

	sshConn1.SetReadDeadline(time.Now().Add(3 * time.Second))
	sshConn2.SetReadDeadline(time.Now().Add(3 * time.Second))

	buf1 := make([]byte, len(msg1))
	buf2 := make([]byte, len(msg2))

	n1, err := io.ReadFull(sshConn1, buf1)
	if err != nil {
		t.Fatalf("read from client 1: %v (got %d bytes)", err, n1)
	}
	if !bytes.Equal(buf1, msg1) {
		t.Fatalf("echo mismatch for client 1: got %q, want %q", buf1, msg1)
	}

	n2, err := io.ReadFull(sshConn2, buf2)
	if err != nil {
		t.Fatalf("read from client 2: %v (got %d bytes)", err, n2)
	}
	if !bytes.Equal(buf2, msg2) {
		t.Fatalf("echo mismatch for client 2: got %q, want %q", buf2, msg2)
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

	sshPort := srv.getFirstClientSSHPort()
	if sshPort == 0 {
		t.Fatal("no client SSH port available")
	}

	sshConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", sshPort), 2*time.Second)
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
	srv.clientsMu.Lock()
	count := len(srv.clients)
	srv.clientsMu.Unlock()
	if count != 0 {
		t.Fatal("server should not keep any clients after failed auth")
	}
}
