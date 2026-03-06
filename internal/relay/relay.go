package relay

import (
	"io"
	"log"
	"net"
	"sync"

	"github.com/esad/proxtel/internal/proto"
)

// Shuttle copies raw bytes bidirectionally between a TCP connection and a
// framed tunnel. It blocks until both directions are done.
func Shuttle(conn net.Conn, frameTx chan<- proto.Frame, frameRx <-chan []byte) {
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		buf := make([]byte, proto.MaxPayloadSize)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				payload := make([]byte, n)
				copy(payload, buf[:n])
				frameTx <- proto.Frame{Type: proto.FrameSSHData, Data: payload}
			}
			if err != nil {
				if err != io.EOF {
					log.Printf("[relay] read from tcp: %v", err)
				}
				frameTx <- proto.Frame{Type: proto.FrameSSHClose}
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		for data := range frameRx {
			if _, err := conn.Write(data); err != nil {
				log.Printf("[relay] write to tcp: %v", err)
				return
			}
		}
	}()

	wg.Wait()
}
