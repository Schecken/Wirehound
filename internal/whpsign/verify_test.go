package whpsign

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestEnvelope(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	prefix := []byte("Ed12345678")
	key := append(prefix[:10:10], pub...)
	raw := []byte("synthetic engine")
	pin := fmt.Sprintf("%x", sha256.Sum256(raw))
	b := append([]byte(Header), prefix...)
	b = append(b, ed25519.Sign(priv, raw)...)
	b = append(b, raw...)
	if p, e := verify(b, pin, key); e != nil || string(p) != string(raw) {
		t.Fatal(e)
	}
	if _, e := Verify(b, pin); e == nil {
		t.Fatal("foreign key accepted")
	}
	if _, e := verify(b, "", key); e == nil {
		t.Fatal("wrong digest accepted")
	}
	for i := range b {
		if _, e := verify(b[:i], pin, key); e == nil {
			t.Fatal("truncation", i)
		}
		b[i] ^= 1
		if _, e := verify(b, pin, key); e == nil {
			t.Fatal("mutation", i)
		}
		b[i] ^= 1
	}
}
