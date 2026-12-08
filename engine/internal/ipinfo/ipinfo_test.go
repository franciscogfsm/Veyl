package ipinfo

import (
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fixture: 1,000 filler /24s in 10.0.0.0/8 plus the rows under test.
func fixture() string {
	var b strings.Builder
	for i := range 1000 {
		fmt.Fprintf(&b, "10.%d.%d.0\t10.%d.%d.255\t64512\tZZ\tFILLER-AS Filler\n", i/256, i%256, i/256, i%256)
	}
	b.WriteString("1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET - Cloudflare, Inc.\n")
	b.WriteString("3.0.0.0\t3.0.255.255\t16509\tUS\tAMAZON-02 - Amazon.com, Inc.\n")
	b.WriteString("5.0.0.0\t5.0.0.255\t0\tNone\tNot routed\n")
	b.WriteString("62.1.0.0\t62.1.255.255\t15717\tDE\tVERSATEL-VPN 1&1 Versatel GmbH\n")
	b.WriteString("80.0.0.0\t80.0.0.255\t216025\tSE\tMULLVAD-AS Mullvad VPN AB\n")
	b.WriteString("91.0.0.0\t91.0.0.255\t99999\tRO\tATOM-HOSTING Atom Hosting SRL\n")
	b.WriteString("2a01:4f8::\t2a01:4f8:ffff:ffff:ffff:ffff:ffff:ffff\t24940\tDE\tHETZNER-AS Hetzner Online GmbH\n")
	b.WriteString("bad line\n")
	return b.String()
}

func load(t *testing.T) *DB {
	t.Helper()
	tb, err := Parse(strings.NewReader(fixture()))
	if err != nil {
		t.Fatal(err)
	}
	return &DB{t: tb}
}

func TestLookup(t *testing.T) {
	d := load(t)
	cases := []struct {
		ip, org, cc, net string
		asn              uint32
	}{
		{"3.0.12.9", "Amazon.com, Inc.", "US", "datacenter", 16509},
		{"3.0.0.0", "Amazon.com, Inc.", "US", "datacenter", 16509},     // range start
		{"3.0.255.255", "Amazon.com, Inc.", "US", "datacenter", 16509}, // range end
		{"::ffff:3.0.1.1", "Amazon.com, Inc.", "US", "datacenter", 16509},
		{"1.0.0.1", "Cloudflare, Inc.", "US", "vpn", 13335},
		{"62.1.2.3", "1&1 Versatel GmbH", "DE", "", 15717}, // ISP with VPN in its handle only
		{"80.0.0.4", "Mullvad VPN AB", "SE", "vpn", 216025},
		{"91.0.0.4", "Atom Hosting SRL", "RO", "datacenter", 99999},
		{"2a01:4f8:c17:1::1", "Hetzner Online GmbH", "DE", "datacenter", 24940},
		{"10.3.200.7", "Filler", "", "", 64512}, // "ZZ" is not a country code we keep? it is two letters: kept
	}
	for _, c := range cases {
		o := d.Lookup(c.ip)
		if o == nil {
			t.Errorf("%s: nil", c.ip)
			continue
		}
		if c.ip == "10.3.200.7" {
			c.cc = "ZZ"
		}
		if o.ASN != c.asn || o.Org != c.org || o.Country != c.cc || o.Network != c.net {
			t.Errorf("%s: got %+v", c.ip, *o)
		}
	}
	for _, ip := range []string{"5.0.0.1", "2.255.255.255", "3.1.0.0", "200.1.1.1", "2001:db8::1", "not-an-ip", ""} {
		if o := d.Lookup(ip); o != nil {
			t.Errorf("%s: want nil, got %+v", ip, *o)
		}
	}
	if (&DB{}).Lookup("3.0.0.1") != nil {
		t.Error("empty DB must know nothing")
	}
}

func TestTorAndRefuseTinyLists(t *testing.T) {
	d := load(t)
	var exits strings.Builder
	for i := range 60 {
		fmt.Fprintf(&exits, "185.220.101.%d\n", i)
	}
	exits.WriteString("3.0.0.7\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(exits.String()))
	}))
	defer srv.Close()
	hc := srv.Client()
	hc.Transport = rewrite{srv.URL}
	if err := d.RefreshTor(context.Background(), hc); err != nil {
		t.Fatal(err)
	}
	if o := d.Lookup("185.220.101.5"); o == nil || o.Network != "tor" {
		t.Errorf("tor exit: %+v", o)
	}
	if o := d.Lookup("3.0.0.7"); o == nil || o.Network != "tor" || o.Org != "Amazon.com, Inc." {
		t.Errorf("tor exit inside a known network keeps its network: %+v", o)
	}
	exits.Reset()
	exits.WriteString("1.2.3.4\n")
	if err := d.RefreshTor(context.Background(), hc); err == nil {
		t.Error("a tiny exit list must not replace the current one")
	}
	if o := d.Lookup("185.220.101.5"); o == nil || o.Network != "tor" {
		t.Error("previous exit list lost")
	}
	if _, err := Parse(strings.NewReader("1.0.0.0\t1.0.0.255\t13335\tUS\tX\n")); err == nil {
		t.Error("a truncated table must be refused")
	}
}

func TestLoadFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "t.tsv.gz")
	f, _ := os.Create(p)
	zw := gzip.NewWriter(f)
	zw.Write([]byte(fixture()))
	zw.Close()
	f.Close()
	d := New()
	if _, err := d.LoadFile(p); err != nil {
		t.Fatal(err)
	}
	if d.Len() < 1000 || d.Lookup("3.0.0.1") == nil {
		t.Errorf("loaded %d ranges", d.Len())
	}
}

// TestRealTable runs against a downloaded table when VEYL_IPTABLE points at one.
func TestRealTable(t *testing.T) {
	p := os.Getenv("VEYL_IPTABLE")
	if p == "" {
		t.Skip("set VEYL_IPTABLE to an ip2asn-combined.tsv.gz")
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	d := New()
	if _, err := d.LoadFile(p); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	t.Logf("%d ranges, %d networks, heap +%d MB", d.Len(), len(d.t.nets), (after.HeapAlloc-before.HeapAlloc)>>20)
	for ip, want := range map[string]string{"8.8.8.8": "", "52.94.236.248": "datacenter", "104.16.1.1": "vpn", "2a01:4f8::1": "datacenter"} {
		o := d.Lookup(ip)
		t.Logf("%s -> %+v", ip, o)
		if o == nil || (want != "" && o.Network != want) {
			t.Errorf("%s: want network %q", ip, want)
		}
	}
}

type rewrite struct{ base string }

func (r rewrite) RoundTrip(req *http.Request) (*http.Response, error) {
	u := *req.URL
	u.Scheme, u.Host = "http", strings.TrimPrefix(r.base, "http://")
	req = req.Clone(req.Context())
	req.URL = &u
	return http.DefaultTransport.RoundTrip(req)
}
