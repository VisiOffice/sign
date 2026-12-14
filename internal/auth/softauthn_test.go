package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"
)

// softAuthn is a software passkey authenticator: one ES256 discoverable credential, "none"
// attestation, built from the WebAuthn spec in the test so no fixture is needed.
type softAuthn struct {
	t          *testing.T
	key        *ecdsa.PrivateKey
	credID     []byte
	userHandle []byte
	rpID       string
	origin     string
	count      uint32
}

func newSoftAuthn(t *testing.T, rpID, origin string) *softAuthn {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return &softAuthn{t: t, key: k, credID: id, rpID: rpID, origin: origin}
}

var b64 = base64.RawURLEncoding

// Minimal CBOR (RFC 8949) encoders for the few shapes WebAuthn needs.
func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	default:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
}

func cborInt(v int) []byte {
	if v >= 0 {
		return cborHead(0, uint64(v))
	}
	return cborHead(1, uint64(-1-v))
}
func cborBytes(b []byte) []byte { return append(cborHead(2, uint64(len(b))), b...) }
func cborText(s string) []byte  { return append(cborHead(3, uint64(len(s))), s...) }

func (s *softAuthn) coseKey() []byte {
	x := s.key.PublicKey.X.FillBytes(make([]byte, 32))
	y := s.key.PublicKey.Y.FillBytes(make([]byte, 32))
	out := cborHead(5, 5)
	out = append(out, cborInt(1)...)
	out = append(out, cborInt(2)...) // kty: EC2
	out = append(out, cborInt(3)...)
	out = append(out, cborInt(-7)...) // alg: ES256
	out = append(out, cborInt(-1)...)
	out = append(out, cborInt(1)...) // crv: P-256
	out = append(out, cborInt(-2)...)
	out = append(out, cborBytes(x)...)
	out = append(out, cborInt(-3)...)
	out = append(out, cborBytes(y)...)
	return out
}

func (s *softAuthn) authData(flags byte, attested bool) []byte {
	rp := sha256.Sum256([]byte(s.rpID))
	out := append([]byte{}, rp[:]...)
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, s.count)
	if attested {
		out = append(out, make([]byte, 16)...) // AAGUID: zero
		out = binary.BigEndian.AppendUint16(out, uint16(len(s.credID)))
		out = append(out, s.credID...)
		out = append(out, s.coseKey()...)
	}
	return out
}

func (s *softAuthn) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": s.origin, "crossOrigin": false})
	return b
}

// create answers navigator.credentials.create() for the options the server returned.
func (s *softAuthn) create(options []byte) json.RawMessage {
	s.t.Helper()
	var opt struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
			RP        struct {
				ID string `json:"id"`
			} `json:"rp"`
			User struct {
				ID string `json:"id"`
			} `json:"user"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &opt); err != nil {
		s.t.Fatalf("creation options: %v: %s", err, options)
	}
	if opt.PublicKey.RP.ID != s.rpID {
		s.t.Fatalf("rp id %q, want %q", opt.PublicKey.RP.ID, s.rpID)
	}
	uh, err := b64.DecodeString(opt.PublicKey.User.ID)
	if err != nil {
		s.t.Fatal(err)
	}
	s.userHandle = uh
	const up, uv, at = 0x01, 0x04, 0x40
	ad := s.authData(up|uv|at, true)
	att := cborHead(5, 3)
	att = append(att, cborText("fmt")...)
	att = append(att, cborText("none")...)
	att = append(att, cborText("attStmt")...)
	att = append(att, cborHead(5, 0)...)
	att = append(att, cborText("authData")...)
	att = append(att, cborBytes(ad)...)
	resp, _ := json.Marshal(map[string]any{
		"id":    b64.EncodeToString(s.credID),
		"rawId": b64.EncodeToString(s.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(s.clientData("webauthn.create", opt.PublicKey.Challenge)),
			"attestationObject": b64.EncodeToString(att),
			"transports":        []string{"internal", "hybrid"},
		},
		"clientExtensionResults":  map[string]any{},
		"authenticatorAttachment": "platform",
	})
	return resp
}

// get answers navigator.credentials.get() with the discoverable credential.
func (s *softAuthn) get(options []byte) json.RawMessage {
	s.t.Helper()
	var opt struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
			RPID      string `json:"rpId"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &opt); err != nil {
		s.t.Fatalf("request options: %v: %s", err, options)
	}
	if opt.PublicKey.RPID != s.rpID {
		s.t.Fatalf("rp id %q, want %q", opt.PublicKey.RPID, s.rpID)
	}
	s.count++
	ad := s.authData(0x01|0x04, false)
	cd := s.clientData("webauthn.get", opt.PublicKey.Challenge)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, s.key, digest[:])
	if err != nil {
		s.t.Fatal(err)
	}
	resp, _ := json.Marshal(map[string]any{
		"id":    b64.EncodeToString(s.credID),
		"rawId": b64.EncodeToString(s.credID),
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(cd),
			"authenticatorData": b64.EncodeToString(ad),
			"signature":         b64.EncodeToString(sig),
			"userHandle":        b64.EncodeToString(s.userHandle),
		},
		"clientExtensionResults":  map[string]any{},
		"authenticatorAttachment": "platform",
	})
	return resp
}
