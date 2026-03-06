package proto

import (
	"encoding/binary"
	"fmt"
	"io"
)

type FrameType uint8

const (
	FrameHello         FrameType = 0x01
	FrameHelloACK      FrameType = 0x02
	FrameKeepalive     FrameType = 0x03
	FrameOpenSSH       FrameType = 0x04
	FrameSSHData       FrameType = 0x05
	FrameSSHClose      FrameType = 0x06
	FrameError         FrameType = 0x07
	FrameAuthChallenge FrameType = 0x08
	FrameAuthResponse  FrameType = 0x09
)

func (ft FrameType) String() string {
	switch ft {
	case FrameHello:
		return "HELLO"
	case FrameHelloACK:
		return "HELLO_ACK"
	case FrameKeepalive:
		return "KEEPALIVE"
	case FrameOpenSSH:
		return "OPEN_SSH"
	case FrameSSHData:
		return "SSH_DATA"
	case FrameSSHClose:
		return "SSH_CLOSE"
	case FrameError:
		return "ERROR"
	case FrameAuthChallenge:
		return "AUTH_CHALLENGE"
	case FrameAuthResponse:
		return "AUTH_RESPONSE"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", ft)
	}
}

const (
	HeaderSize     = 9 // 1 (type) + 4 (stream id) + 4 (length)
	MaxPayloadSize = 64 * 1024
)

type Frame struct {
	Type     FrameType
	StreamID uint32
	Data     []byte
}

func (f *Frame) Encode(w io.Writer) error {
	hdr := make([]byte, HeaderSize)
	hdr[0] = byte(f.Type)
	binary.BigEndian.PutUint32(hdr[1:5], f.StreamID)
	binary.BigEndian.PutUint32(hdr[5:9], uint32(len(f.Data)))
	if _, err := w.Write(hdr); err != nil {
		return fmt.Errorf("write header: %w", err)
	}
	if len(f.Data) > 0 {
		if _, err := w.Write(f.Data); err != nil {
			return fmt.Errorf("write payload: %w", err)
		}
	}
	return nil
}

func ReadFrame(r io.Reader) (*Frame, error) {
	hdr := make([]byte, HeaderSize)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}

	ft := FrameType(hdr[0])
	if ft < FrameHello || ft > FrameAuthResponse {
		return nil, fmt.Errorf("unknown frame type: 0x%02x", hdr[0])
	}
	streamID := binary.BigEndian.Uint32(hdr[1:5])

	length := binary.BigEndian.Uint32(hdr[5:9])

	if length > MaxPayloadSize {
		return nil, fmt.Errorf("payload too large: %d > %d", length, MaxPayloadSize)
	}

	var data []byte
	if length > 0 {
		data = make([]byte, length)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, fmt.Errorf("read payload: %w", err)
		}
	}

	return &Frame{Type: ft, StreamID: streamID, Data: data}, nil
}
