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

	"github.com/esad/proxtel/internal/proto"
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

	mu     sync.Mutex
	conn   net.Conn
	writer *bufio.Writer

	localMu   sync.Mutex
	localConn net.Conn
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

	c.mu.Lock()
	c.conn = conn
	c.writer = bufio.NewWriter(conn)
	c.mu.Unlock()

	hello := proto.Frame{Type: proto.FrameHello}
	if err := c.sendFrame(&hello); err != nil {
		conn.Close()
		return fmt.Errorf("send HELLO: %w", err)
	}

	f, err := proto.ReadFrame(bufio.NewReader(conn))
	if err != nil {
		conn.Close()
		return fmt.Errorf("read HELLO_ACK: %w", err)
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

func (c *client) openLocal() bool {
	local, err := net.DialTimeout("tcp", c.targetAddr, 5*time.Second)
	if err != nil {
		log.Printf("[client] dial %s failed: %v", c.targetAddr, err)
		c.sendFrame(&proto.Frame{Type: proto.FrameSSHClose})
		return false
	}

	c.localMu.Lock()
	c.localConn = local
	c.localMu.Unlock()

	log.Printf("[client] opened local conn to %s", c.targetAddr)
	return true
}

func (c *client) pumpLocal() {
	c.localMu.Lock()
	local := c.localConn
	c.localMu.Unlock()
	if local == nil {
		return
	}

	defer func() {
		local.Close()
		c.localMu.Lock()
		if c.localConn == local {
			c.localConn = nil
		}
		c.localMu.Unlock()
	}()

	buf := make([]byte, proto.MaxPayloadSize)
	for {
		n, err := local.Read(buf)
		if n > 0 {
			payload := make([]byte, n)
			copy(payload, buf[:n])
			if sendErr := c.sendFrame(&proto.Frame{Type: proto.FrameSSHData, Data: payload}); sendErr != nil {
				log.Printf("[client] send SSH_DATA failed: %v", sendErr)
				return
			}
		}
		if err != nil {
			if err != io.EOF {
				log.Printf("[client] local read: %v", err)
			}
			c.sendFrame(&proto.Frame{Type: proto.FrameSSHClose})
			return
		}
	}
}

func (c *client) closeLocal() {
	c.localMu.Lock()
	if c.localConn != nil {
		c.localConn.Close()
		c.localConn = nil
	}
	c.localMu.Unlock()
}

func (c *client) readLoop() error {
	reader := bufio.NewReader(c.conn)
	for {
		f, err := proto.ReadFrame(reader)
		if err != nil {
			return fmt.Errorf("read frame: %w", err)
		}

		switch f.Type {
		case proto.FrameOpenSSH:
			if c.openLocal() {
				go c.pumpLocal()
			}

		case proto.FrameSSHData:
			c.localMu.Lock()
			local := c.localConn
			c.localMu.Unlock()
			if local != nil {
				if _, err := local.Write(f.Data); err != nil {
					log.Printf("[client] local write: %v", err)
				}
			}

		case proto.FrameSSHClose:
			c.closeLocal()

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
		c.conn.Close()
		c.mu.Unlock()

		c.closeLocal()

		log.Printf("[client] disconnected: %v (reconnecting...)", err)
	}
}

func main() {
	serverAddr := flag.String("server-addr", envOrDefault("PROXTEL_SERVER_ADDR", ""), "server client-listen address")
	targetAddr := flag.String("target-addr", envOrDefault("PROXTEL_TARGET_ADDR", "127.0.0.1:22"), "local SSH target address")
	keepalive := flag.Duration("keepalive", 10*time.Second, "keepalive interval")
	flag.Parse()

	if *serverAddr == "" {
		fmt.Fprintln(os.Stderr, "error: --server-addr is required (or set PROXTEL_SERVER_ADDR)")
		os.Exit(1)
	}

	c := &client{
		serverAddr: *serverAddr,
		targetAddr: *targetAddr,
		keepalive:  *keepalive,
	}

	log.Printf("[client] starting: server=%s target=%s", c.serverAddr, c.targetAddr)
	c.run()
}
