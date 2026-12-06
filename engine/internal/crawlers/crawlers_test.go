package crawlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestMatchAndGuardPrefixes(t *testing.T) {
	r := Static(map[string][]string{"Googlebot": {"192.0.2.0/27", "2001:db8:1::/48"}, "GPTBot": {"192.0.2.64/28"}})
	for ip, want := range map[string]string{"192.0.2.5": "Googlebot", "192.0.2.70": "GPTBot", "2001:db8:1::9": "Googlebot", "::ffff:192.0.2.6": "Googlebot"} {
		if got, ok := r.Match(ip); !ok || got != want {
			t.Errorf("%s: got %q", ip, got)
		}
	}
	for _, ip := range []string{"192.0.2.40", "198.51.100.1", "garbage", "2001:db8:2::1"} {
		if got, ok := r.Match(ip); ok {
			t.Errorf("%s wrongly matched %s", ip, got)
		}
	}
	if g := r.GuardPrefixes(); len(g) != 3 {
		t.Fatalf("guard prefixes: %v", g)
	}
	var nilReg *Registry
	if _, ok := nilReg.Match("192.0.2.5"); ok {
		t.Fatal("nil registry must match nothing")
	}
}

func TestRefreshKeepsRangesOnFailure(t *testing.T) {
	ok := true
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ok {
			w.WriteHeader(503)
			return
		}
		w.Write([]byte(`{"creationTime":"x","prefixes":[{"ipv4Prefix":"203.0.113.0/28"},{"ipv6Prefix":"2001:db8::/32"},{"ipv4Prefix":"0.0.0.0/0"}]}`))
	}))
	defer hs.Close()
	ops := []Operator{{Name: "Bot", URL: hs.URL, Guard: true}}
	r := New()
	changed, err := r.Refresh(context.Background(), hs.Client(), ops)
	if err != nil || !changed || r.Len() != 2 { // the /0 entry is refused
		t.Fatalf("refresh: changed=%v err=%v len=%d", changed, err, r.Len())
	}
	ok = false
	if _, err := r.Refresh(context.Background(), hs.Client(), ops); err == nil {
		t.Fatal("failure must be reported")
	}
	if _, m := r.Match("203.0.113.3"); !m {
		t.Fatal("previous ranges must survive a failed refresh")
	}
}

// Live check of the official lists. Network; opt-in: VEYL_LIVE_CRAWLERS=1 go test ./internal/crawlers
func TestLiveRanges(t *testing.T) {
	if os.Getenv("VEYL_LIVE_CRAWLERS") != "1" {
		t.Skip("set VEYL_LIVE_CRAWLERS=1")
	}
	r := New()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, err := r.Refresh(ctx, nil, Operators)
	if err != nil {
		t.Log(err)
	}
	t.Logf("%d prefixes, %d guard prefixes", r.Len(), len(r.GuardPrefixes()))
	if r.Len() < 500 || (err != nil && strings.Count(err.Error(), ",") > 2) {
		t.Fatal("too few ranges loaded")
	}
}
