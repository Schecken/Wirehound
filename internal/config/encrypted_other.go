//go:build !linux && !freebsd

package config

// Fail closed on platforms without a verified device check.
func encryptedVolume(string) bool { return false }
