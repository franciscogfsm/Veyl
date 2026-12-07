package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"strings"
	"sync"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/store"
	"golang.org/x/crypto/argon2"
)

// Password hashing: argon2id with the OWASP minimum profile (19 MiB, t=2, p=1), sized
// for a 1 GB host. At most two hashes run at once, bounding memory under a login flood.
const (
	argonTime    = 2
	argonMemory  = 19 * 1024
	argonThreads = 1
	argonKeyLen  = 32
	sessionTTL   = 7 * 24 * time.Hour
	sessionPfx   = "vs_"
	minPassword  = 12
	maxPassword  = 128
)

var (
	hashSlots = make(chan struct{}, 2)
	// dummyHash keeps login timing identical for unknown emails (no account enumeration).
	dummyHash = hashPassword("veyl-timing-equalizer-not-a-password")
)

func hashPassword(pw string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	hashSlots <- struct{}{}
	k := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	<-hashSlots
	enc := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads, enc(salt), enc(k))
}

func checkPassword(encoded, pw string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var m uint32
	var t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil || m > 64*1024 || t > 10 || p == 0 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	hashSlots <- struct{}{}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want)))
	<-hashSlots
	return subtle.ConstantTimeCompare(got, want) == 1
}

func tokenHash(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

// limiter is a fixed-window attempt counter with bounded memory.
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string]*window
}

type window struct {
	n     int
	reset time.Time
}

func newLimiter(max int, w time.Duration) *limiter {
	return &limiter{max: max, window: w, hits: map[string]*window{}}
}

// allow records an attempt and reports whether it is within the limit.
func (l *limiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.hits) > 50_000 { // bounded: under a distributed flood, start over rather than grow
		l.hits = map[string]*window{}
	}
	w := l.hits[key]
	if w == nil || now.After(w.reset) {
		w = &window{reset: now.Add(l.window)}
		l.hits[key] = w
	}
	w.n++
	return w.n <= l.max
}

func (l *limiter) clear(key string) {
	l.mu.Lock()
	delete(l.hits, key)
	l.mu.Unlock()
}

// clientIP is the TCP peer, or, behind a trusted reverse proxy (Caddy), the rightmost
// X-Forwarded-For entry, which the proxy itself appended and the client cannot forge.
func (s *Server) clientIP(r *http.Request) string {
	if s.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[len(parts)-1])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) initAuth() {
	s.authOnce.Do(func() {
		s.ipLimit = newLimiter(30, 15*time.Minute)   // attempts per client IP
		s.userLimit = newLimiter(10, 15*time.Minute) // failed attempts per account
	})
}

type credentials struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func readCredentials(r *http.Request) (credentials, error) {
	var c credentials
	if err := decode(r, &c); err != nil {
		return c, err
	}
	addr, err := mail.ParseAddress(c.Email)
	if err != nil || addr.Address != strings.TrimSpace(c.Email) || len(c.Email) > 254 {
		return c, errors.New("a valid email is required")
	}
	c.Email = strings.ToLower(addr.Address)
	if len(c.Password) < minPassword || len(c.Password) > maxPassword {
		return c, fmt.Errorf("password must be %d to %d characters", minPassword, maxPassword)
	}
	return c, nil
}

func (s *Server) authConfig(w http.ResponseWriter, r *http.Request) {
	o := s.OAuth
	open := s.signupOpen()
	writeJSON(w, 200, map[string]any{"signup": open, "setup": open && s.FirstSignup, // setup: waiting for the owner's account
		"oauth": map[string]bool{"read": o != nil && o.Read.Configured(), "write": o != nil && o.Write.Configured()}})
}

func (s *Server) signupOpen() bool {
	if s.FirstSignup {
		has, err := s.Store.HasUsers()
		return err == nil && !has
	}
	return s.AllowSignup
}

func (s *Server) signup(w http.ResponseWriter, r *http.Request) {
	s.initAuth()
	if s.FirstSignup {
		s.signupMu.Lock() // check-then-create must not race a second visitor
		defer s.signupMu.Unlock()
	}
	if !s.signupOpen() {
		writeErr(w, 403, "sign-up is disabled on this deployment")
		return
	}
	if !s.ipLimit.allow(s.clientIP(r), time.Now()) {
		writeErr(w, 429, "too many attempts; try again later")
		return
	}
	c, err := readCredentials(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	now := time.Now().UTC()
	u := store.User{ID: newID("usr_"), Email: c.Email, PasswordHash: hashPassword(c.Password), CreatedAt: now}
	tenant := newID("ten_")
	if err := s.Store.CreateUser(u, tenant, c.Email); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeErr(w, 409, "an account with this email already exists")
			return
		}
		writeErr(w, 500, "storage error")
		return
	}
	_, _ = s.Eng.Audit.Append(tenant, "", u.ID, "user.signed_up", nil)
	s.issueSession(w, u.ID, 201)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	s.initAuth()
	now := time.Now()
	if !s.ipLimit.allow(s.clientIP(r), now) {
		writeErr(w, 429, "too many attempts; try again later")
		return
	}
	c, err := readCredentials(r)
	if err != nil {
		writeErr(w, 401, "invalid email or password")
		return
	}
	if !s.userLimit.allow(c.Email, now) {
		writeErr(w, 429, "too many attempts; try again later")
		return
	}
	u, err := s.Store.UserByEmail(c.Email)
	hash := u.PasswordHash
	if err != nil {
		hash = dummyHash
	}
	if !checkPassword(hash, c.Password) || err != nil {
		writeErr(w, 401, "invalid email or password")
		return
	}
	s.userLimit.clear(c.Email)
	s.issueSession(w, u.ID, 200)
}

func (s *Server) issueSession(w http.ResponseWriter, userID string, code int) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	tok := sessionPfx + base64.RawURLEncoding.EncodeToString(b)
	now := time.Now().UTC()
	exp := now.Add(sessionTTL)
	if err := s.Store.PutSession(store.Session{TokenHash: tokenHash(tok), UserID: userID, CreatedAt: now, ExpiresAt: exp}); err != nil {
		writeErr(w, 500, "storage error")
		return
	}
	writeJSON(w, code, map[string]any{"token": tok, "expiresAt": exp})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, p principal) {
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && strings.HasPrefix(tok, sessionPfx) {
		_ = s.Store.DeleteSession(tokenHash(tok))
	}
	w.WriteHeader(204)
}
