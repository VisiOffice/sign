// Package apikey issues organization API keys and authenticates public API requests.
package apikey

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"strings"
	"time"

	"github.com/VisiOffice/sign/internal/store"
)

// Service provides session-admin routes and public API authentication.
type Service struct {
	db  *store.DB
	now func() time.Time
}

// New constructs the API key service backed by db.
func New(db *store.DB) *Service {
	return &Service{db: db, now: store.Now}
}

const (
	livePrefix = "vsk_live_"
	testPrefix = "vsk_test_"
)

func generateKey(test bool) string {
	var entropy [32]byte
	rand.Read(entropy[:])
	digits := new(big.Int).SetBytes(entropy[:]).Text(62)
	prefix := livePrefix
	if test {
		prefix = testPrefix
	}
	// 43 base62 digits can represent every 256-bit value, including leading zeros.
	return prefix + strings.Repeat("0", 43-len(digits)) + digits
}

func digest(key string) string {
	// Keys have 256 bits of random entropy, so a fast SHA-256 hash is appropriate.
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}
