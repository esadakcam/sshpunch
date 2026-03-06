package proto

import (
	"bytes"
	"testing"
)

func TestGenerateAuthNonce(t *testing.T) {
	n1, err := GenerateAuthNonce()
	if err != nil {
		t.Fatalf("GenerateAuthNonce #1: %v", err)
	}
	n2, err := GenerateAuthNonce()
	if err != nil {
		t.Fatalf("GenerateAuthNonce #2: %v", err)
	}
	if len(n1) != AuthNonceSize {
		t.Fatalf("nonce #1 len = %d, want %d", len(n1), AuthNonceSize)
	}
	if len(n2) != AuthNonceSize {
		t.Fatalf("nonce #2 len = %d, want %d", len(n2), AuthNonceSize)
	}
	if bytes.Equal(n1, n2) {
		t.Fatal("expected nonces to be different")
	}
}

func TestVerifyAuthProof(t *testing.T) {
	psk := "test-secret"
	nonce := []byte("random-nonce")

	proof := ComputeAuthProof(psk, nonce)
	if len(proof) != AuthProofSize {
		t.Fatalf("proof len = %d, want %d", len(proof), AuthProofSize)
	}
	if !VerifyAuthProof(psk, nonce, proof) {
		t.Fatal("expected valid proof")
	}
	if VerifyAuthProof(psk+"-wrong", nonce, proof) {
		t.Fatal("proof should fail with wrong psk")
	}

	tampered := append([]byte(nil), proof...)
	tampered[0] ^= 0xFF
	if VerifyAuthProof(psk, nonce, tampered) {
		t.Fatal("proof should fail when tampered")
	}
}
