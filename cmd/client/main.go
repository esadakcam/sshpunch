package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"time"

	"github.com/esad/sshpunch/internal/proto"
)

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

type client struct {
	serverAddr string
	targetAddr string
	keepalive  time.Duration
	psk        string

	mu     sync.Mutex
	conn   net.Conn
	writer *bufio.Writer
	reader *bufio.Reader

	localMu sync.RWMutex
	locals  map[uint32]net.Conn
}

func (c *client) sendFrame(f *proto.Frame) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := f.Encode(c.writer); err != nil {
		return err
	}
	return c.writer.Flush()
}

func (c *client) connect() error {
	conn, err := net.DialTimeout("tcp", c.serverAddr, 10*time.Second)
	if err != nil {
		return fmt.Errorf("dial %s: %w", c.serverAddr, err)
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
		return fmt.Errorf("send HELLO: %w", err)
	}

	f, err := proto.ReadFrame(reader)
	if err != nil {
		conn.Close()
		return fmt.Errorf("read handshake frame: %w", err)
	}
	if f.Type == proto.FrameAuthChallenge {
		proof := proto.ComputeAuthProof(c.psk, f.Data)
		if err := c.sendFrame(&proto.Frame{Type: proto.FrameAuthResponse, Data: proof}); err != nil {
			conn.Close()
			return fmt.Errorf("send AUTH_RESPONSE: %w", err)
		}

		f, err = proto.ReadFrame(reader)
		if err != nil {
			conn.Close()
			return fmt.Errorf("read HELLO_ACK after auth: %w", err)
		}
	}
	if f.Type == proto.FrameError {
		conn.Close()
		return fmt.Errorf("server error: %s", string(f.Data))
	}
	if f.Type != proto.FrameHelloACK {
		conn.Close()
		return fmt.Errorf("unexpected frame %s, want HELLO_ACK", f.Type)
	}

	log.Printf("[client] connected to %s", c.serverAddr)
	return nil
}

func (c *client) keepaliveLoop(done <-chan struct{}) {
	ticker := time.NewTicker(c.keepalive)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			f := proto.Frame{Type: proto.FrameKeepalive}
			if err := c.sendFrame(&f); err != nil {
				log.Printf("[client] keepalive send failed: %v", err)
				return
			}
		}
	}
}

func (c *client) openLocal(streamID uint32) net.Conn {
	local, err := net.DialTimeout("tcp", c.targetAddr, 5*time.Second)
	if err != nil {
		log.Printf("[client] dial %s failed for stream %d: %v", c.targetAddr, streamID, err)
		c.sendFrame(&proto.Frame{Type: proto.FrameSSHClose, StreamID: streamID})
		return nil
	}

	c.localMu.Lock()
	old := c.locals[streamID]
	c.locals[streamID] = local
	c.localMu.Unlock()
	if old != nil {
		old.Close()
	}

	log.Printf("[client] opened local conn to %s (stream=%d)", c.targetAddr, streamID)
	return local
}

func (c *client) getLocal(streamID uint32) net.Conn {
	c.localMu.RLock()
	local := c.locals[streamID]
	c.localMu.RUnlock()
	return local
}

func (c *client) clearLocal(streamID uint32, expected net.Conn) {
	c.localMu.Lock()
	local := c.locals[streamID]
	if local == nil || (expected != nil && local != expected) {
		c.localMu.Unlock()
		return
	}
	delete(c.locals, streamID)
	c.localMu.Unlock()
	local.Close()
}

func (c *client) closeLocal(streamID uint32) {
	c.clearLocal(streamID, nil)
}

func (c *client) closeAllLocals() {
	c.localMu.Lock()
	locals := make([]net.Conn, 0, len(c.locals))
	for streamID, local := range c.locals {
		delete(c.locals, streamID)
		locals = append(locals, local)
	}
	c.localMu.Unlock()

	for _, local := range locals {
		local.Close()
	}
}

func (c *client) pumpLocal(streamID uint32, local net.Conn) {
	defer c.clearLocal(streamID, local)

	buf := make([]byte, proto.MaxPayloadSize)
	for {
		n, err := local.Read(buf)
		if n > 0 {
			payload := make([]byte, n)
			copy(payload, buf[:n])
			if sendErr := c.sendFrame(&proto.Frame{Type: proto.FrameSSHData, StreamID: streamID, Data: payload}); sendErr != nil {
				log.Printf("[client] send SSH_DATA failed for stream %d: %v", streamID, sendErr)
				return
			}
		}
		if err != nil {
			if err != io.EOF {
				log.Printf("[client] local read stream=%d: %v", streamID, err)
			}
			c.sendFrame(&proto.Frame{Type: proto.FrameSSHClose, StreamID: streamID})
			return
		}
	}
}

func (c *client) readLoop() error {
	c.mu.Lock()
	reader := c.reader
	c.mu.Unlock()
	if reader == nil {
		return fmt.Errorf("connection reader not initialized")
	}
	for {
		f, err := proto.ReadFrame(reader)
		if err != nil {
			return fmt.Errorf("read frame: %w", err)
		}

		switch f.Type {
		case proto.FrameOpenSSH:
			local := c.openLocal(f.StreamID)
			if local != nil {
				go c.pumpLocal(f.StreamID, local)
			}

		case proto.FrameSSHData:
			local := c.getLocal(f.StreamID)
			if local != nil {
				if _, err := local.Write(f.Data); err != nil {
					log.Printf("[client] local write stream=%d: %v", f.StreamID, err)
					c.sendFrame(&proto.Frame{Type: proto.FrameSSHClose, StreamID: f.StreamID})
					c.closeLocal(f.StreamID)
				}
			}

		case proto.FrameSSHClose:
			c.closeLocal(f.StreamID)

		case proto.FrameError:
			log.Printf("[client] server error: %s", string(f.Data))

		default:
			log.Printf("[client] unexpected frame type %s", f.Type)
		}
	}
}

func (c *client) run() {
	backoff := time.Second
	maxBackoff := 30 * time.Second

	for {
		if err := c.connect(); err != nil {
			log.Printf("[client] connect failed: %v (retry in %v)", err, backoff)
			time.Sleep(backoff)
			backoff = min(backoff*2, maxBackoff)
			continue
		}
		backoff = time.Second

		done := make(chan struct{})
		go c.keepaliveLoop(done)

		err := c.readLoop()
		close(done)

		c.mu.Lock()
		if c.conn != nil {
			c.conn.Close()
			c.conn = nil
		}
		c.reader = nil
		c.mu.Unlock()

		c.closeAllLocals()

		log.Printf("[client] disconnected: %v (reconnecting...)", err)
	}
}

func main() {
	serverAddr := flag.String("server-addr", envOrDefault("SSHPUNCH_SERVER_ADDR", ""), "server client-listen address")
	targetAddr := flag.String("target-addr", envOrDefault("SSHPUNCH_TARGET_ADDR", "127.0.0.1:22"), "local SSH target address")
	keepalive := flag.Duration("keepalive", 10*time.Second, "keepalive interval")
	psk := flag.String("psk", envOrDefault("SSHPUNCH_PSK", ""), "pre-shared key for server authentication")
	flag.Parse()

	if *serverAddr == "" {
		fmt.Fprintln(os.Stderr, "error: --server-addr is required (or set SSHPUNCH_SERVER_ADDR)")
		os.Exit(1)
	}
	if *psk == "" {
		fmt.Fprintln(os.Stderr, "error: --psk is required (or set SSHPUNCH_PSK)")
		os.Exit(1)
	}

	c := &client{
		serverAddr: *serverAddr,
		targetAddr: *targetAddr,
		keepalive:  *keepalive,
		psk:        *psk,
		locals:     make(map[uint32]net.Conn),
	}

	log.Printf("[client] starting: server=%s target=%s", c.serverAddr, c.targetAddr)
	c.run()
}
