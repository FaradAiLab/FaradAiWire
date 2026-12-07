package session

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

// MaxSessionIDBytes bounds untrusted client and upstream session identifiers.
const MaxSessionIDBytes = 128

// GenerateSessionID generates a cryptographically random session identifier
// formatted as "<prefix>_<24-hex>" (96 bits of entropy).
func GenerateSessionID(prefix string) string {
	if prefix == "" {
		prefix = "sess"
	}
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure is non-recoverable on modern OSes; surface a deterministic panic
		// rather than falling back to predictable timestamp-based identifiers.
		panic(fmt.Sprintf("session: crypto/rand read failed: %v", err))
	}
	return prefix + "_" + hex.EncodeToString(b[:])
}

// ValidateSessionID enforces non-empty, <= 128-byte session identifiers containing
// only printable safe ASCII characters ([A-Za-z0-9._:-]).
func ValidateSessionID(id string) bool {
	if id == "" || len(id) > MaxSessionIDBytes {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '.' && c != '_' && c != ':' && c != '-' {
			return false
		}
	}
	return true
}
