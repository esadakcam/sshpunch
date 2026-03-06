package proto

import (
	"bytes"
	"io"
	"testing"
)

func TestFrameRoundtrip(t *testing.T) {
	cases := []struct {
		name  string
		frame Frame
	}{
		{"hello", Frame{Type: FrameHello, Data: nil}},
		{"hello_ack", Frame{Type: FrameHelloACK, Data: nil}},
		{"keepalive", Frame{Type: FrameKeepalive, Data: nil}},
		{"open_ssh", Frame{Type: FrameOpenSSH, Data: nil}},
		{"ssh_data", Frame{Type: FrameSSHData, Data: []byte("hello world")}},
		{"ssh_close", Frame{Type: FrameSSHClose, Data: nil}},
		{"error", Frame{Type: FrameError, Data: []byte("something went wrong")}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := tc.frame.Encode(&buf); err != nil {
				t.Fatalf("encode: %v", err)
			}

			got, err := ReadFrame(&buf)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}

			if got.Type != tc.frame.Type {
				t.Errorf("type: got %v, want %v", got.Type, tc.frame.Type)
			}
			if !bytes.Equal(got.Data, tc.frame.Data) {
				t.Errorf("data: got %q, want %q", got.Data, tc.frame.Data)
			}
		})
	}
}

func TestMultipleFrames(t *testing.T) {
	var buf bytes.Buffer

	frames := []Frame{
		{Type: FrameHello},
		{Type: FrameHelloACK},
		{Type: FrameSSHData, Data: []byte("SSH-2.0")},
		{Type: FrameSSHClose},
	}

	for i, f := range frames {
		if err := f.Encode(&buf); err != nil {
			t.Fatalf("encode frame %d: %v", i, err)
		}
	}

	for i, want := range frames {
		got, err := ReadFrame(&buf)
		if err != nil {
			t.Fatalf("decode frame %d: %v", i, err)
		}
		if got.Type != want.Type || !bytes.Equal(got.Data, want.Data) {
			t.Errorf("frame %d mismatch: got {%s %q}, want {%s %q}",
				i, got.Type, got.Data, want.Type, want.Data)
		}
	}
}

func TestMalformedFrameType(t *testing.T) {
	raw := []byte{0xFF, 0, 0, 0, 0}
	_, err := ReadFrame(bytes.NewReader(raw))
	if err == nil {
		t.Fatal("expected error for unknown frame type")
	}
}

func TestMalformedPayloadTooLarge(t *testing.T) {
	raw := []byte{
		byte(FrameHello),
		0xFF, 0xFF, 0xFF, 0xFF,
	}
	_, err := ReadFrame(bytes.NewReader(raw))
	if err == nil {
		t.Fatal("expected error for oversized payload")
	}
}

func TestTruncatedHeader(t *testing.T) {
	raw := []byte{byte(FrameHello), 0, 0}
	_, err := ReadFrame(bytes.NewReader(raw))
	if err == nil {
		t.Fatal("expected error for truncated header")
	}
}

func TestTruncatedPayload(t *testing.T) {
	var buf bytes.Buffer
	f := Frame{Type: FrameSSHData, Data: []byte("hello")}
	f.Encode(&buf)

	truncated := buf.Bytes()[:buf.Len()-1]
	_, err := ReadFrame(bytes.NewReader(truncated))
	if err == nil || err == io.EOF {
		t.Fatalf("expected non-EOF error for truncated payload, got: %v", err)
	}
}

func TestFrameTypeString(t *testing.T) {
	if FrameHello.String() != "HELLO" {
		t.Errorf("got %s, want HELLO", FrameHello.String())
	}
	if FrameType(0xFF).String() != "UNKNOWN(255)" {
		t.Errorf("got %s", FrameType(0xFF).String())
	}
}
