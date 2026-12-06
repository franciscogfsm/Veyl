package api

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Verifier validates Supabase Auth access tokens: HS256 (legacy shared secret) or
// ES256/RS256 (asymmetric signing keys published at /auth/v1/.well-known/jwks.json).
type Verifier struct {
	HSSecret []byte
	JWKSURL  string
	HTTP     *http.Client

	mu      sync.Mutex
	keys    map[string]crypto.PublicKey
	fetched time.Time
}

type Claims struct {
	Sub  string `json:"sub"`
	Exp  int64  `json:"exp"`
	Aud  any    `json:"aud"`
	Role string `json:"role"`
}

var errToken = errors.New("invalid token")

func b64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

func (v *Verifier) Verify(tok string) (*Claims, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, errToken
	}
	hb, err1 := b64(parts[0])
	pb, err2 := b64(parts[1])
	sig, err3 := b64(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, errToken
	}
	var h struct{ Alg, Kid string }
	if json.Unmarshal(hb, &h) != nil {
		return nil, errToken
	}
	signed := []byte(parts[0] + "." + parts[1])
	digest := sha256.Sum256(signed)
	switch h.Alg {
	case "HS256":
		if len(v.HSSecret) == 0 {
			return nil, errToken
		}
		m := hmac.New(sha256.New, v.HSSecret)
		m.Write(signed)
		if !hmac.Equal(m.Sum(nil), sig) {
			return nil, errToken
		}
	case "ES256":
		k, ok := v.key(h.Kid).(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return nil, errToken
		}
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(k, digest[:], r, s) {
			return nil, errToken
		}
	case "RS256":
		k, ok := v.key(h.Kid).(*rsa.PublicKey)
		if !ok || rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], sig) != nil {
			return nil, errToken
		}
	default: // rejects "none" and anything unexpected
		return nil, errToken
	}
	var c Claims
	if json.Unmarshal(pb, &c) != nil || c.Sub == "" || time.Now().Unix() >= c.Exp {
		return nil, errToken
	}
	if c.Role != "" && c.Role != "authenticated" {
		return nil, errToken
	}
	return &c, nil
}

func (v *Verifier) key(kid string) crypto.PublicKey {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k, ok := v.keys[kid]; ok {
		return k
	}
	if v.JWKSURL == "" || time.Since(v.fetched) < time.Minute { // rate-limit refetch on unknown kid
		return nil
	}
	v.fetched = time.Now()
	hc := v.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := hc.Get(v.JWKSURL)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var set struct {
		Keys []struct{ Kty, Kid, Crv, X, Y, N, E string } `json:"keys"`
	}
	if json.NewDecoder(resp.Body).Decode(&set) != nil {
		return nil
	}
	v.keys = map[string]crypto.PublicKey{}
	for _, k := range set.Keys {
		switch {
		case k.Kty == "EC" && k.Crv == "P-256":
			x, e1 := b64(k.X)
			y, e2 := b64(k.Y)
			if e1 == nil && e2 == nil {
				v.keys[k.Kid] = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
			}
		case k.Kty == "RSA":
			n, e1 := b64(k.N)
			e, e2 := b64(k.E)
			if e1 == nil && e2 == nil {
				v.keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
			}
		}
	}
	return v.keys[kid]
}
