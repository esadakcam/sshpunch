package relay

import (
	"io"
	"log"
	"net"
	"sync"

	"github.com/esad/sshpunch/internal/proto"
)

// Shuttle copies raw bytes bidirectionally between a TCP connection and a
// framed tunnel. It blocks until both directions are done.
func Shuttle(conn net.Conn, sendFrame func(proto.Frame) error, frameRx <-chan []byte, streamID uint32) {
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
				if err := sendFrame(proto.Frame{Type: proto.FrameSSHData, StreamID: streamID, Data: payload}); err != nil {
					log.Printf("[relay] send SSH_DATA frame: %v", err)
					return
				}
			}
			if err != nil {
				if err != io.EOF {
					log.Printf("[relay] read from tcp: %v", err)
				}
				if err := sendFrame(proto.Frame{Type: proto.FrameSSHClose, StreamID: streamID}); err != nil {
					log.Printf("[relay] send SSH_CLOSE frame: %v", err)
				}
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
