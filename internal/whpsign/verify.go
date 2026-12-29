// Package whpsign verifies the binary usign record carried by an engine file.
package whpsign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
)

const Header = "WHP1\n"
const releaseKey = "RWSM9GNUON1PdFlrMdma6hkxCVlqD/OILEaMoHUzAnuKIlmW1ZfOa9l5"

// Verify binds the usign signature to both the configured trust root and the
// exact platform/engine bytes expected by this build. No file supplies its key.
func Verify(file []byte, pin string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(releaseKey)
	if err != nil {
		return nil, err
	}
	return verify(file, pin, key)
}

func verify(file []byte, pin string, key []byte) ([]byte, error) {
	const offset = len(Header) + 10 + ed25519.SignatureSize
	invalid := errors.New("invalid Wirehound engine signature or package version")
	if len(file) <= offset || len(key) != 42 || !bytes.HasPrefix(file, []byte(Header)) || !bytes.Equal(file[len(Header):len(Header)+10], key[:10]) {
		return nil, invalid
	}
	raw := file[offset:]
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != pin || !ed25519.Verify(key[10:], raw, file[len(Header)+10:offset]) {
		return nil, invalid
	}
	return raw, nil
}
