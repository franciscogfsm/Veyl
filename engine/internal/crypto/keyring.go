// Package crypto encrypts provider credentials at rest with AES-256-GCM.
//
// Keys come from VEYL_MASTER_KEYS="id2:base64key,id1:base64key". The first key encrypts;
// any listed key decrypts, which allows rotation: add a new key first, restart, and
// call Rotate on stored ciphertexts. The record ID is bound as additional data, so a
// ciphertext copied to another row fails to decrypt.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

type Keyring struct {
	primary string
	keys    map[string]cipher.AEAD
	derive  []byte // primary key material, only for Derive
}

func Parse(spec string) (*Keyring, error) {
	k := &Keyring{keys: map[string]cipher.AEAD{}}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, b64, ok := strings.Cut(part, ":")
		if !ok || id == "" {
			return nil, errors.New("key must be id:base64")
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("key %q must be 32 bytes base64", id)
		}
		block, _ := aes.NewCipher(raw)
		aead, _ := cipher.NewGCM(block)
		k.keys[id] = aead
		if k.primary == "" {
			k.primary, k.derive = id, raw
		}
	}
	if k.primary == "" {
		return nil, errors.New("no keys configured")
	}
	return k, nil
}

// Seal returns "keyID:base64(nonce|ciphertext)".
func (k *Keyring) Seal(plaintext []byte, recordID string) (string, error) {
	a := k.keys[k.primary]
	nonce := make([]byte, a.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := a.Seal(nonce, nonce, plaintext, []byte(recordID))
	return k.primary + ":" + base64.StdEncoding.EncodeToString(ct), nil
}

func (k *Keyring) Open(sealed, recordID string) ([]byte, error) {
	id, b64, ok := strings.Cut(sealed, ":")
	a := k.keys[id]
	if !ok || a == nil {
		return nil, errors.New("unknown key id")
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) < a.NonceSize() {
		return nil, errors.New("malformed ciphertext")
	}
	pt, err := a.Open(nil, raw[:a.NonceSize()], raw[a.NonceSize():], []byte(recordID))
	if err != nil {
		return nil, errors.New("decryption failed") // never echo inputs
	}
	return pt, nil
}

// Derive returns a stable secret for label (e.g. a webhook signing secret), so it never
// needs storing. It changes when the primary key changes.
func (k *Keyring) Derive(label string) string {
	m := hmac.New(sha256.New, k.derive)
	m.Write([]byte("veyl-derive:" + label))
	return hex.EncodeToString(m.Sum(nil))
}

// NeedsRotation reports whether a ciphertext was sealed with a non-primary key.
func (k *Keyring) NeedsRotation(sealed string) bool {
	id, _, _ := strings.Cut(sealed, ":")
	return id != k.primary
}

func (k *Keyring) Rotate(sealed, recordID string) (string, error) {
	pt, err := k.Open(sealed, recordID)
	if err != nil {
		return "", err
	}
	defer clear(pt)
	return k.Seal(pt, recordID)
}

// NewKey returns a fresh base64 32-byte key (used by `veyl keygen`).
func NewKey() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}
