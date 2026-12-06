// Package oauth implements "Sign in with Vercel" (OAuth 2.0 + PKCE S256) and the
// credential lifecycle: sealed storage, hourly access-token refresh with rotating
// refresh tokens, and revocation on disconnect.
//
// Read-only and read-write access are two separate Vercel apps, because Vercel grants
// permissions per app: "Firewall: Read Only" vs "Firewall: Read and Write".
package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/crypto"
	"github.com/franciscogfsm/Veyl/engine/internal/store"
)

const (
	AuthorizeURL = "https://vercel.com/oauth/authorize"
	TokenURL     = "https://api.vercel.com/login/oauth/token"
	RevokeURL    = "https://api.vercel.com/login/oauth/token/revoke"
)

type App struct {
	ClientID, ClientSecret, RedirectURL string
}

func (a App) Configured() bool {
	return a.ClientID != "" && a.ClientSecret != "" && a.RedirectURL != ""
}

// Secret is the sealed credential payload. Never serialized to clients or logs.
type Secret struct {
	Token        string    `json:"token,omitempty"` // static access token (fallback method)
	AccessToken  string    `json:"access_token,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
}

type pending struct {
	tenant, user, access, verifier string
	exp                            time.Time
}

type Flow struct {
	Read, Write App
	HTTP        *http.Client
	mu          sync.Mutex
	states      map[string]pending
}

func NewFlow(read, write App) *Flow {
	return &Flow{Read: read, Write: write, HTTP: &http.Client{Timeout: 15 * time.Second}, states: map[string]pending{}}
}

func (f *Flow) app(access string) (App, error) {
	a := f.Read
	if access == "write" {
		a = f.Write
	}
	if !a.Configured() {
		return a, fmt.Errorf("oauth app for %s access is not configured", access)
	}
	return a, nil
}

func random(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Start returns the authorization URL. State is single-use and expires in 10 minutes.
func (f *Flow) Start(tenant, user, access string) (string, error) {
	a, err := f.app(access)
	if err != nil {
		return "", err
	}
	state, verifier := random(32), random(48)
	sum := sha256.Sum256([]byte(verifier))
	f.mu.Lock()
	now := time.Now()
	for k, v := range f.states {
		if now.After(v.exp) {
			delete(f.states, k)
		}
	}
	f.states[state] = pending{tenant, user, access, verifier, now.Add(10 * time.Minute)}
	f.mu.Unlock()
	q := url.Values{
		"client_id": {a.ClientID}, "redirect_uri": {a.RedirectURL}, "response_type": {"code"},
		"scope": {"openid offline_access"}, "state": {state}, "nonce": {random(16)},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	return AuthorizeURL + "?" + q.Encode(), nil
}

type tokenResp struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
}

// Finish exchanges the code. The access level comes from the stored state, not the URL.
func (f *Flow) Finish(ctx context.Context, state, code string) (tenant, access string, sec Secret, err error) {
	f.mu.Lock()
	p, ok := f.states[state]
	delete(f.states, state)
	f.mu.Unlock()
	if !ok || time.Now().After(p.exp) {
		return "", "", Secret{}, errors.New("invalid or expired state")
	}
	a, err := f.app(p.access)
	if err != nil {
		return "", "", Secret{}, err
	}
	tr, err := f.token(ctx, url.Values{
		"grant_type": {"authorization_code"}, "client_id": {a.ClientID}, "client_secret": {a.ClientSecret},
		"code": {code}, "code_verifier": {p.verifier}, "redirect_uri": {a.RedirectURL},
	})
	if err != nil {
		return "", "", Secret{}, err
	}
	return p.tenant, p.access, Secret{AccessToken: tr.AccessToken, RefreshToken: tr.RefreshToken,
		ExpiresAt: time.Now().Add(time.Duration(tr.ExpiresIn) * time.Second)}, nil
}

func (f *Flow) token(ctx context.Context, form url.Values) (*tokenResp, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, TokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := f.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("token endpoint returned %d", resp.StatusCode) // body may echo secrets
	}
	var tr tokenResp
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil || tr.AccessToken == "" {
		return nil, errors.New("invalid token response")
	}
	return &tr, nil
}

// Revoke revokes an OAuth grant (access token revocation also revokes the refresh token).
func (f *Flow) Revoke(ctx context.Context, access string, sec Secret) error {
	a, err := f.app(access)
	if err != nil || sec.AccessToken == "" {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, RevokeURL, strings.NewReader(url.Values{"token": {sec.AccessToken}}.Encode()))
	req.SetBasicAuth(a.ClientID, a.ClientSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := f.HTTP.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("revoke returned %d", resp.StatusCode)
	}
	return nil
}

// TokenSource returns a token function for a connection. OAuth tokens are refreshed
// 2 minutes before expiry; the rotated refresh token is re-sealed and persisted
// before the new access token is used, so a crash cannot lose the grant.
func (f *Flow) TokenSource(conn store.Connection, kr *crypto.Keyring, st store.Store) (func(context.Context) (string, error), error) {
	raw, err := kr.Open(conn.Sealed, conn.ID)
	if err != nil {
		return nil, err
	}
	var sec Secret
	if err := json.Unmarshal(raw, &sec); err != nil {
		return nil, err
	}
	clear(raw)
	if sec.Token != "" {
		tok := sec.Token
		return func(context.Context) (string, error) { return tok, nil }, nil
	}
	var mu sync.Mutex
	return func(ctx context.Context) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if time.Until(sec.ExpiresAt) > 2*time.Minute {
			return sec.AccessToken, nil
		}
		a, err := f.app(conn.Access)
		if err != nil {
			return "", err
		}
		tr, err := f.token(ctx, url.Values{"grant_type": {"refresh_token"}, "client_id": {a.ClientID},
			"client_secret": {a.ClientSecret}, "refresh_token": {sec.RefreshToken}})
		if err != nil {
			return "", fmt.Errorf("refresh failed, reconnect required: %w", err)
		}
		next := Secret{AccessToken: tr.AccessToken, RefreshToken: tr.RefreshToken, ExpiresAt: time.Now().Add(time.Duration(tr.ExpiresIn) * time.Second)}
		if next.RefreshToken == "" {
			next.RefreshToken = sec.RefreshToken
		}
		b, _ := json.Marshal(next)
		sealed, err := kr.Seal(b, conn.ID)
		clear(b)
		if err != nil {
			return "", err
		}
		conn.Sealed = sealed
		if err := st.PutConnection(conn); err != nil {
			return "", fmt.Errorf("persist rotated token: %w", err)
		}
		sec = next
		return sec.AccessToken, nil
	}, nil
}

func Seal(kr *crypto.Keyring, id string, s Secret) (string, error) {
	b, _ := json.Marshal(s)
	defer clear(b)
	return kr.Seal(b, id)
}
