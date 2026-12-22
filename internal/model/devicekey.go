package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// AddressKey is the existing diagram key. Never key a named guest by its bridge.
func AddressKey(dataset, scope, address string) string {
	raw, _ := json.Marshal([3]string{dataset, scope, "ip/" + address})
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
