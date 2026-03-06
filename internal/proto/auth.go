package proto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
)

const (
	AuthNonceSize = 32
	AuthProofSize = sha256.Size
)

func GenerateAuthNonce() ([]byte, error) {
	nonce := make([]byte, AuthNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	return nonce, nil
}

func ComputeAuthProof(psk string, nonce []byte) []byte {
	mac := hmac.New(sha256.New, []byte(psk))
	mac.Write(nonce)
	return mac.Sum(nil)
}

func VerifyAuthProof(psk string, nonce, proof []byte) bool {
	expected := ComputeAuthProof(psk, nonce)
	if len(proof) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare(expected, proof) == 1
}
