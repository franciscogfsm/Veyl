// Package ipinfo says where an IP comes from: the network (ASN) that announces it, the country
// that network is registered in, and whether it is a datacenter, a VPN or a Tor exit.
//
// Everything is offline and in memory: one public-domain table from iptoasn.com (about 720k
// ranges, built from BGP data, refreshed daily) and the Tor Project's exit list. No lookup
// leaves the machine, so attacker IPs are never sent to a third party.
package ipinfo

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

const (
	TableURL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
	TorURL   = "https://check.torproject.org/torbulkexitlist"
)

// Hand-checked against the table: names alone mislead ("nord" matches banks, "-VPN" ISPs' handles).
var hostingASN = map[uint32]bool{
	16509: true, 14618: true, // Amazon
	15169: true, 396982: true, // Google, Google Cloud
	8075:  true,               // Microsoft / Azure
	14061: true,               // DigitalOcean
	16276: true,               // OVH
	24940: true, 213230: true, // Hetzner
	63949: true,              // Akamai / Linode
	20473: true,              // Vultr
	31898: true,              // Oracle Cloud
	45102: true, 37963: true, // Alibaba
	132203: true, 45090: true, // Tencent
	135377: true,              // UCloud
	51167:  true, 40021: true, // Contabo
	12876: true,                           // Scaleway
	60781: true, 28753: true, 30633: true, // Leaseweb
	53667:  true,               // FranTech / BuyVM
	46562:  true,               // Performive
	36352:  true,               // ColoCrossing
	19318:  true,               // Interserver
	62240:  true,               // Clouvider
	210644: true,               // Aeza
	202425: true,               // IP Volume
	3223:   true,               // Voxility
	51852:  true,               // Private Layer
	23470:  true,               // ReliableSite
	26496:  true, 398101: true, // GoDaddy
	46606: true, // Unified Layer
	54290: true, // Hostwinds
}

var vpnASN = map[uint32]bool{
	9009:  true,               // M247 (carries most commercial VPN exits)
	60068: true, 212238: true, // Datacamp / CDN77
	207137: true, 136787: true, 141039: true, 147049: true, // PacketHub (NordVPN, Surfshark)
	39351: true, 216025: true, // 31173 Services, Mullvad
	209103: true, 199218: true, 62371: true, // Proton
	208765: true, // Bullet Proof VPN
	397282: true, // Castle VPN
	13335:  true, // Cloudflare: WARP and Workers egress
}

var (
	hostingWords = regexp.MustCompile(`(?i)hosting|data ?cent(er|re)|\bvps\b|colocation|dedicated server`)
	vpnWord      = regexp.MustCompile(`(?i)\bvpn\b`)
)

// orgName strips the registry handle: "AMAZON-02 - Amazon.com, Inc." -> "Amazon.com, Inc.".
func orgName(desc string) string {
	if i := strings.Index(desc, " - "); i >= 0 {
		return strings.TrimSpace(desc[i+3:])
	}
	if i := strings.IndexByte(desc, ' '); i >= 0 && strings.ToUpper(desc[:i]) == desc[:i] {
		return strings.TrimSpace(desc[i+1:])
	}
	return desc
}

// Classify labels a network from its number and registry description.
func Classify(asn uint32, desc string) string {
	switch {
	case vpnASN[asn] || vpnWord.MatchString(orgName(desc)): // the org part only: ISPs put VPN in handles
		return "vpn"
	case hostingASN[asn] || hostingWords.MatchString(desc):
		return "datacenter"
	}
	return ""
}

type r4 struct{ lo, hi, n uint32 }

// IPv6 by the top 64 bits: BGP filters announcements longer than /48, so no range splits a /64.
type r6 struct {
	lo, hi uint64
	n      uint32
}

type table struct {
	v4   []r4
	v6   []r6
	nets []model.Origin
}

// DB answers Lookup from memory. The zero value is usable and knows nothing.
type DB struct {
	mu      sync.RWMutex
	t       *table
	tor     map[netip.Addr]struct{}
	Updated time.Time
}

func New() *DB { return &DB{} }

// Len is the number of ranges loaded.
func (d *DB) Len() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.t == nil {
		return 0
	}
	return len(d.t.v4) + len(d.t.v6)
}

// Lookup returns where ip comes from, or nil when nothing is known.
func (d *DB) Lookup(ip string) *model.Origin {
	p, ok := model.SourcePrefix(ip) // an address or an IPv6 /64 (ranges are matched on the top 64 bits anyway)
	if !ok {
		return nil
	}
	a := p.Addr()
	d.mu.RLock()
	t, tor := d.t, d.tor
	d.mu.RUnlock()
	var o model.Origin
	if t != nil {
		if a.Is4() {
			b := a.As4()
			x := binary.BigEndian.Uint32(b[:])
			i := sort.Search(len(t.v4), func(i int) bool { return t.v4[i].hi >= x })
			if i < len(t.v4) && t.v4[i].lo <= x {
				o = t.nets[t.v4[i].n]
			}
		} else {
			b := a.As16()
			x := binary.BigEndian.Uint64(b[:8])
			i := sort.Search(len(t.v6), func(i int) bool { return t.v6[i].hi >= x })
			if i < len(t.v6) && t.v6[i].lo <= x {
				o = t.nets[t.v6[i].n]
			}
		}
	}
	if _, ok := tor[a]; ok {
		o.Network = "tor"
	}
	if o == (model.Origin{}) {
		return nil
	}
	return &o
}

// Parse reads the iptoasn TSV: start, end, ASN, country, description. Unrouted rows are skipped.
func Parse(r io.Reader) (*table, error) {
	t := &table{}
	idx := map[string]uint32{} // asn|country -> nets index
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.SplitN(sc.Text(), "\t", 5)
		if len(f) < 5 || f[2] == "0" {
			continue
		}
		lo, err1 := netip.ParseAddr(f[0])
		hi, err2 := netip.ParseAddr(f[1])
		asn, err3 := strconv.ParseUint(f[2], 10, 32)
		if err1 != nil || err2 != nil || err3 != nil || lo.Is4() != hi.Is4() {
			continue
		}
		cc := f[3]
		if cc == "None" || len(cc) != 2 {
			cc = ""
		}
		key := f[2] + "|" + cc
		n, ok := idx[key]
		if !ok {
			n = uint32(len(t.nets))
			idx[key] = n
			t.nets = append(t.nets, model.Origin{ASN: uint32(asn), Org: orgName(f[4]), Country: cc, Network: Classify(uint32(asn), f[4])})
		}
		if lo.Is4() {
			a, b := lo.As4(), hi.As4()
			t.v4 = append(t.v4, r4{binary.BigEndian.Uint32(a[:]), binary.BigEndian.Uint32(b[:]), n})
		} else {
			a, b := lo.As16(), hi.As16()
			t.v6 = append(t.v6, r6{binary.BigEndian.Uint64(a[:8]), binary.BigEndian.Uint64(b[:8]), n})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(t.v4) < 1000 {
		return nil, fmt.Errorf("ip table too small (%d IPv4 ranges): refusing to replace", len(t.v4))
	}
	sort.Slice(t.v4, func(i, j int) bool { return t.v4[i].lo < t.v4[j].lo })
	sort.Slice(t.v6, func(i, j int) bool { return t.v6[i].lo < t.v6[j].lo })
	return t, nil
}

// LoadFile loads a cached gzip table. Returns the file's age.
func (d *DB) LoadFile(path string) (time.Duration, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	zr, err := gzip.NewReader(f)
	if err != nil {
		return 0, err
	}
	t, err := Parse(zr)
	if err != nil {
		return 0, err
	}
	d.mu.Lock()
	d.t, d.Updated = t, st.ModTime()
	d.mu.Unlock()
	return time.Since(st.ModTime()), nil
}

// Refresh downloads the table to path (atomically) and loads it.
func (d *DB) Refresh(ctx context.Context, hc *http.Client, path string) error {
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Minute}
	}
	body, err := get(ctx, hc, TableURL)
	if err != nil {
		return err
	}
	defer body.Close()
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, io.LimitReader(body, 128<<20))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		if _, err = (&DB{}).LoadFile(tmp); err == nil { // validate before replacing the cache
			err = os.Rename(tmp, path)
		}
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	_, err = d.LoadFile(path)
	return err
}

// RefreshTor replaces the Tor exit set.
func (d *DB) RefreshTor(ctx context.Context, hc *http.Client) error {
	if hc == nil {
		hc = &http.Client{Timeout: time.Minute}
	}
	body, err := get(ctx, hc, TorURL)
	if err != nil {
		return err
	}
	defer body.Close()
	set := map[netip.Addr]struct{}{}
	sc := bufio.NewScanner(io.LimitReader(body, 4<<20))
	for sc.Scan() {
		if a, err := netip.ParseAddr(strings.TrimSpace(sc.Text())); err == nil {
			set[a.Unmap()] = struct{}{}
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if len(set) < 50 {
		return fmt.Errorf("tor exit list too small (%d): refusing to replace", len(set))
	}
	d.mu.Lock()
	d.tor = set
	d.mu.Unlock()
	return nil
}

func get(ctx context.Context, hc *http.Client, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "veyl-engine (+https://github.com/franciscogfsm/Veyl)")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return resp.Body, nil
}
