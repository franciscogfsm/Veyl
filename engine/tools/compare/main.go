// compare replays the reality suite's Log Drain traffic through other detectors and compares
// them with Veyl's verdicts on the same requests. See README.md.
//
//	go run . <dump dir> <rules dir> > results.md
//
// OWASP CRS runs in the real Coraza engine. CrowdSec runs its real scenario YAMLs and data files:
// the filters are evaluated with expr (the language CrowdSec uses) and the leaky buckets are
// re-implemented here. Fail2ban runs its real regexes with its default jail limits.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/vm"
	"gopkg.in/yaml.v3"
)

type req struct {
	t                          time.Time
	ip, method, host, path, ua string
	status                     int
	guard                      bool // denied by Veyl's secrets guard (a Vercel rule Veyl installs)
}

func load(file string) []req {
	f, err := os.Open(file)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	seen := map[string]bool{}
	var out []req
	for sc.Scan() {
		var l struct {
			RequestID string `json:"requestId"`
			Proxy     *struct {
				Timestamp  int64    `json:"timestamp"`
				Method     string   `json:"method"`
				Host       string   `json:"host"`
				Path       string   `json:"path"`
				UserAgent  []string `json:"userAgent"`
				StatusCode int      `json:"statusCode"`
				ClientIP   string   `json:"clientIp"`
				WafAction  string   `json:"wafAction"`
			} `json:"proxy"`
		}
		if json.Unmarshal(sc.Bytes(), &l) != nil || l.Proxy == nil || seen[l.RequestID] {
			continue
		}
		seen[l.RequestID] = true
		p := l.Proxy
		ua := ""
		if len(p.UserAgent) > 0 {
			ua = p.UserAgent[0]
		}
		out = append(out, req{time.UnixMilli(p.Timestamp), p.ClientIP, p.Method, p.Host, p.Path, ua, p.StatusCode, p.WafAction == "deny"})
	}
	slices.SortStableFunc(out, func(a, b req) int { return a.t.Compare(b.t) })
	return out
}

// detector returns true when it acts on this request (blocks it, or the source is banned).
type detector interface{ act(r req) bool }

// drained holds a log-based detector's ban until the drain batch after the request that tripped it:
// on Vercel it reads the same Log Drain Veyl does (5 s batches, aligned as in the reality suite).
type drained struct {
	detector
	from map[string]time.Time
}

func (d *drained) act(r req) bool {
	if t, ok := d.from[r.ip]; ok {
		d.detector.act(r)
		return !r.t.Before(t)
	}
	if d.detector.act(r) {
		d.from[r.ip] = r.t.Truncate(5 * time.Second).Add(5 * time.Second)
	}
	return false
}

// ---- OWASP CRS v4 in Coraza ----

type crs struct{ waf coraza.WAF }

func newCRS(pl int) *crs {
	cfg := coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(fmt.Sprintf(`
Include @coraza.conf-recommended
Include @crs-setup.conf.example
SecAction "id:900000,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=%d"
Include @owasp_crs/*.conf
SecRuleEngine On
SecRequestBodyAccess Off
SecResponseBodyAccess Off
SecAuditEngine Off`, pl))
	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		panic(err)
	}
	return &crs{waf}
}

func (c *crs) act(r req) bool {
	tx := c.waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection(r.ip, 40000, "10.0.0.1", 443)
	tx.ProcessURI(r.path, r.method, "HTTP/1.1")
	tx.AddRequestHeader("Host", r.host)
	if r.ua != "" {
		tx.AddRequestHeader("User-Agent", r.ua)
	}
	tx.AddRequestHeader("Accept", "*/*") // the drain has no Accept header; don't let CRS score its absence
	var it *types.Interruption
	if it = tx.ProcessRequestHeaders(); it == nil {
		it, _ = tx.ProcessRequestBody()
	}
	return it != nil
}

// ---- CrowdSec: real scenario files, leaky buckets ----

type Evt struct{ Meta, Parsed map[string]string }

func (e *Evt) SetMeta(k, v string) bool { e.Meta[k] = v; return true }

type scenario struct {
	Type, Name, Filter, Groupby, Distinct, Leakspeed string
	Capacity                                         int
	CacheSize                                        int `yaml:"cache_size"`
	filter, group, distinct                          *vm.Program
	leak                                             time.Duration
}

type bucket struct {
	level float64
	last  time.Time
	queue []string
}

type crowdsec struct {
	sc      []*scenario
	buckets map[string]*bucket
	banned  map[string]string
	Why     map[string]int
}

func lines(file string) []string {
	b, err := os.ReadFile(file)
	if err != nil {
		panic(err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimRight(l, "\r"); strings.TrimSpace(l) != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

func newCrowdSec(dir string) *crowdsec {
	data := filepath.Join(dir, "data")
	files := map[string][]string{}
	file := func(n string) []string {
		if _, ok := files[n]; !ok {
			files[n] = lines(filepath.Join(data, n))
		}
		return files[n]
	}
	res := map[string][]*regexp.Regexp{}
	type tech struct{ Tag, Pattern, Type string }
	var techs []tech
	for _, l := range lines(filepath.Join(data, "technology_probing.json")) {
		var t tech
		if json.Unmarshal([]byte(l), &t) == nil {
			techs = append(techs, t)
		}
	}
	opts := []expr.Option{
		expr.Env(map[string]any{"evt": &Evt{}}),
		expr.Function("File", func(p ...any) (any, error) { return file(p[0].(string)), nil }, new(func(string) []string)),
		expr.Function("Lower", func(p ...any) (any, error) { return strings.ToLower(p[0].(string)), nil }, new(func(string) string)),
		expr.Function("Upper", func(p ...any) (any, error) { return strings.ToUpper(p[0].(string)), nil }, new(func(string) string)),
		expr.Function("PathUnescape", func(p ...any) (any, error) {
			s, err := url.PathUnescape(p[0].(string))
			if err != nil {
				return p[0], nil
			}
			return s, nil
		}, new(func(string) string)),
		expr.Function("QueryUnescape", func(p ...any) (any, error) {
			s, err := url.QueryUnescape(p[0].(string))
			if err != nil {
				return p[0], nil
			}
			return s, nil
		}, new(func(string) string)),
		expr.Function("RegexpInFile", func(p ...any) (any, error) {
			n := p[1].(string)
			if _, ok := res[n]; !ok {
				for _, l := range file(n) {
					if re, err := regexp.Compile(l); err == nil {
						res[n] = append(res[n], re)
					}
				}
			}
			for _, re := range res[n] {
				if re.MatchString(p[0].(string)) {
					return true, nil
				}
			}
			return false, nil
		}, new(func(string, string) bool)),
		expr.Function("LookupFile", func(p ...any) (any, error) {
			s := p[0].(string)
			for _, t := range techs {
				switch {
				case t.Type == "equals" && s == t.Pattern, t.Type == "contains" && strings.Contains(s, t.Pattern):
					return t.Tag, nil
				case t.Type == "regex":
					if re, err := regexp.Compile(t.Pattern); err == nil && re.MatchString(s) {
						return t.Tag, nil
					}
				}
			}
			return "", nil
		}, new(func(string, string) string)),
		expr.Function("JsonExtract", func(p ...any) (any, error) {
			var m map[string]any
			json.Unmarshal([]byte(p[0].(string)), &m)
			v, _ := m[p[1].(string)].(string)
			return v, nil
		}, new(func(string, string) string)),
	}
	cs := &crowdsec{buckets: map[string]*bucket{}, banned: map[string]string{}, Why: map[string]int{}}
	paths, _ := filepath.Glob(filepath.Join(dir, "http-*.yaml"))
	more, _ := filepath.Glob(filepath.Join(dir, "cve", "*.yaml"))
	paths = append(paths, more...)
	for _, p := range paths {
		b, _ := os.ReadFile(p)
		dec := yaml.NewDecoder(bytes.NewReader(b))
		for {
			var s scenario
			if dec.Decode(&s) != nil {
				break
			}
			if s.Filter == "" || (s.Type != "leaky" && s.Type != "trigger") || s.Name == "crowdsecurity/http-generic-test" {
				continue
			}
			var err error
			if s.filter, err = expr.Compile(s.Filter, append(opts, expr.AsBool())...); err != nil {
				fmt.Fprintf(os.Stderr, "skip %s: %v\n", s.Name, err)
				continue
			}
			if s.Groupby == "" {
				s.Groupby = "evt.Meta.source_ip"
			}
			s.group = must(expr.Compile(s.Groupby, opts...))
			if s.Distinct != "" {
				s.distinct = must(expr.Compile(s.Distinct, opts...))
			}
			if s.Leakspeed != "" {
				s.leak, _ = time.ParseDuration(s.Leakspeed)
			}
			cs.sc = append(cs.sc, &s)
		}
	}
	fmt.Fprintf(os.Stderr, "crowdsec: %d scenarios loaded\n", len(cs.sc))
	return cs
}

var statics = map[string]bool{}

func init() {
	for _, e := range strings.Split(".JPG .CSS .JS .JPEG .PNG .SVG .MAP .ICO .OTF .GIF .MP3 .MP4 .WOFF .WOFF2 .TTF .EOT .WEBP .WAV .GZ .BROTLI .BVR .TS .BMP .AVIF .MJS .TGZ", " ") {
		statics[e] = true
	}
}

// event builds what CrowdSec's nginx-logs and http-logs parsers produce for one access-log line.
func event(r req) *Evt {
	request, args, _ := strings.Cut(r.path, "?")
	dir, frag, ext := "", "", ""
	if i := strings.LastIndexByte(request, '/'); i >= 0 {
		dir, frag = request[:i+1], request[i+1:]
	}
	if j := strings.LastIndexByte(frag, '.'); j >= 0 {
		frag, ext = frag[:j], frag[j:]
	}
	static := "false"
	if statics[strings.ToUpper(ext)] {
		static = "true"
	}
	st := strconv.Itoa(r.status)
	return &Evt{
		Meta: map[string]string{"service": "http", "log_type": "http_access-log", "http_status": st, "http_path": r.path,
			"source_ip": r.ip, "target_fqdn": r.host, "http_verb": r.method, "http_user_agent": r.ua, "http_args_len": strconv.Itoa(len(args))},
		Parsed: map[string]string{"request": request, "http_args": args, "verb": r.method, "http_user_agent": r.ua, "file_dir": dir,
			"file_frag": frag, "file_ext": ext, "file_name": frag + ext, "static_ressource": static, "target_fqdn": r.host, "status": st, "http_referer": "-"},
	}
}

func (c *crowdsec) act(r req) bool {
	if _, ok := c.banned[r.ip]; ok {
		return true
	}
	e := event(r)
	env := map[string]any{"evt": e}
	for _, s := range c.sc {
		if ok, _ := expr.Run(s.filter, env); ok != true {
			continue
		}
		if s.Type == "trigger" {
			c.ban(r.ip, s.Name)
			return true
		}
		g, _ := expr.Run(s.group, env)
		key := s.Name + "|" + fmt.Sprint(g)
		b := c.buckets[key]
		if b == nil {
			b = &bucket{last: r.t}
			c.buckets[key] = b
		}
		if s.leak > 0 {
			b.level = math.Max(0, b.level-float64(r.t.Sub(b.last))/float64(s.leak))
		}
		b.last = r.t
		for len(b.queue) > int(math.Ceil(b.level)) {
			b.queue = b.queue[1:]
		}
		if s.distinct != nil {
			v, _ := expr.Run(s.distinct, env)
			d := fmt.Sprint(v)
			if slices.Contains(b.queue, d) {
				continue
			}
			b.queue = append(b.queue, d)
			if max := s.CacheSize; max > 0 && len(b.queue) > max {
				b.queue = b.queue[1:]
			}
		}
		b.level++
		if b.level > float64(s.Capacity) {
			delete(c.buckets, key)
			c.ban(r.ip, s.Name)
			return true
		}
	}
	return false
}

func (c *crowdsec) ban(ip, why string) {
	c.banned[ip] = why
	c.Why[why]++
}

// ---- Fail2ban: nginx-botsearch and apache-badbots with jail.conf defaults ----

var botsearch, badbots *regexp.Regexp

type fail2ban struct {
	hits   map[string][]time.Time
	banned map[string]bool
}

// confVars reads "name = value" lines from a fail2ban filter file.
func confVars(file string) map[string]string {
	vals := map[string]string{}
	for _, l := range lines(file) {
		if k, v, ok := strings.Cut(l, " = "); ok {
			vals[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return vals
}

func newFail2ban(dir string) *fail2ban {
	b := confVars(filepath.Join(dir, "apache-badbots.conf"))
	badbots = regexp.MustCompile(`(?:` + b["badbots"] + `|` + b["badbotscustom"] + `)$`)
	// nginx-botsearch: "GET /<block> HTTP/1.1" 404, with <webmail>, <phpmyadmin>, <wordpress> expanded.
	v := confVars(filepath.Join(dir, "botsearch-common.conf"))
	block := v["block"]
	for _, k := range []string{"webmail", "phpmyadmin", "wordpress"} {
		block = strings.ReplaceAll(block, "<"+k+">", v[k])
	}
	botsearch = regexp.MustCompile(`^\/` + block + `$`)
	return &fail2ban{map[string][]time.Time{}, map[string]bool{}}
}

func (f *fail2ban) act(r req) bool {
	if f.banned[r.ip] {
		return true
	}
	if badbots.MatchString(r.ua) { // apache-badbots: maxretry 1
		f.banned[r.ip] = true
		return true
	}
	if r.status == 404 && (r.method == "GET" || r.method == "POST" || r.method == "HEAD") && !strings.Contains(r.path, " ") && botsearch.MatchString(r.path) {
		h := append(f.hits[r.ip], r.t)
		for len(h) > 0 && r.t.Sub(h[0]) > 10*time.Minute { // findtime 10m
			h = h[1:]
		}
		f.hits[r.ip] = h
		if len(h) >= 5 { // maxretry 5
			f.banned[r.ip] = true
			return true
		}
	}
	return false
}

// ---- scoring ----

type truth struct {
	kind       string
	bad, block bool
	conf       string
	toBlock    int
}

// veyl acts on a request its guard denied, and on every request after its block recommendation.
type veyl struct {
	tr map[string]truth
	n  map[string]int
}

func (v *veyl) act(r req) bool {
	v.n[r.ip]++
	t := v.tr[r.ip]
	return r.guard || t.block && v.n[r.ip] > t.toBlock
}

type tally struct {
	units, requests, veylBlock, veylFlag int
	det                                  map[string]int // sources the detector acted on at least once
	acted                                map[string]int // requests acted on
	toDetect                             map[string][]int
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: go run . <dump dir> <rules dir>  (see README.md)")
		os.Exit(2)
	}
	dump, rules := os.Args[1], os.Args[2]
	names := []string{"Veyl", "CRS PL1", "CRS PL2", "CrowdSec", "Fail2ban"}
	by := map[string]*tally{}
	seeds, _ := filepath.Glob(filepath.Join(dump, "*.ndjson"))
	began := time.Now()
	total := 0
	for _, sf := range seeds {
		reqs := load(sf)
		total += len(reqs)
		tr := map[string]truth{}
		for i, l := range lines(strings.TrimSuffix(sf, ".ndjson") + ".truth.tsv") {
			if i == 0 {
				continue
			}
			f := strings.Split(l, "\t")
			n, _ := strconv.Atoi(f[6])
			tr[f[0]] = truth{f[1], f[2] == "true", f[3] == "true", f[4], n}
			if f[2] != "true" {
				normalKinds[f[1]] = true
			}
		}
		cs := newCrowdSec(filepath.Join(rules, "crowdsec"))
		dets := []detector{&veyl{tr, map[string]int{}}, newCRS(1), newCRS(2),
			&drained{cs, map[string]time.Time{}}, &drained{newFail2ban(filepath.Join(rules, "fail2ban")), map[string]time.Time{}}}
		seen := map[string]int{}
		first := map[string]map[string]bool{}
		for _, r := range reqs {
			t := tr[r.ip]
			a := by[t.kind]
			if a == nil {
				a = &tally{det: map[string]int{}, acted: map[string]int{}, toDetect: map[string][]int{}}
				by[t.kind] = a
			}
			if seen[r.ip] == 0 {
				a.units++
				if t.block {
					a.veylBlock++
				}
				if t.conf == "high" || t.conf == "medium" {
					a.veylFlag++
				}
				first[r.ip] = map[string]bool{}
			}
			seen[r.ip]++
			a.requests++
			for i, d := range dets {
				if d.act(r) {
					a.acted[names[i]]++
					if !first[r.ip][names[i]] {
						first[r.ip][names[i]] = true
						a.det[names[i]]++
						a.toDetect[names[i]] = append(a.toDetect[names[i]], seen[r.ip])
					}
				}
			}
		}
		keys := make([]string, 0, len(cs.Why))
		for k := range cs.Why {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fmt.Fprintf(os.Stderr, "%s: %d requests, crowdsec bans by scenario:", filepath.Base(sf), len(reqs))
		for _, k := range keys {
			fmt.Fprintf(os.Stderr, " %s=%d", strings.TrimPrefix(k, "crowdsecurity/"), cs.Why[k])
		}
		fmt.Fprintln(os.Stderr)
	}
	report(by, names, total, time.Since(began))
}

func report(by map[string]*tally, names []string, total int, el time.Duration) {
	bad := map[string]bool{}
	kinds := make([]string, 0, len(by))
	for k := range by {
		kinds = append(kinds, k)
	}
	for k := range by {
		bad[k] = !normalKinds[k]
	}
	sort.Slice(kinds, func(i, j int) bool {
		if bad[kinds[i]] != bad[kinds[j]] {
			return !bad[kinds[i]]
		}
		return kinds[i] < kinds[j]
	})
	fmt.Printf("%d requests replayed in %s\n\n", total, el.Round(time.Second))
	fmt.Printf("| archetype | truth | sources | Veyl flag | Veyl | CRS PL1 | CRS PL2 | CrowdSec | Fail2ban |\n|---|---|---|---|---|---|---|---|---|\n")
	sum := map[bool]map[string]int{true: {}, false: {}}
	for _, k := range kinds {
		a := by[k]
		row := fmt.Sprintf("| %s | %s | %d | %d |", k, map[bool]string{true: "attack", false: "normal"}[bad[k]], a.units, a.veylFlag)
		for _, n := range names {
			row += fmt.Sprintf(" %d |", a.det[n])
			sum[bad[k]][n] += a.det[n]
			sum[bad[k]][n+" req"] += a.acted[n]
		}
		sum[bad[k]]["units"] += a.units
		sum[bad[k]]["requests"] += a.requests
		sum[bad[k]]["veyl"] += a.veylBlock
		sum[bad[k]]["veylflag"] += a.veylFlag
		fmt.Println(row)
	}
	fmt.Println()
	for _, b := range []bool{true, false} {
		s := sum[b]
		fmt.Printf("%s: %d sources, %d requests. Veyl flagged %d sources for review, recommended a block for %d.\n", map[bool]string{true: "ATTACK", false: "NORMAL"}[b], s["units"], s["requests"], s["veylflag"], s["veyl"])
		for _, n := range names {
			fmt.Printf("  %-9s acted on %5d sources (%5.1f%%), %6d requests (%5.1f%%)\n", n, s[n], 100*float64(s[n])/float64(s["units"]), s[n+" req"], 100*float64(s[n+" req"])/float64(s["requests"]))
		}
	}
	fmt.Println("\nmedian requests before first action (attackers)")
	for _, k := range kinds {
		if !bad[k] {
			continue
		}
		row := k + ":"
		for _, n := range names {
			v := by[k].toDetect[n]
			if len(v) == 0 {
				row += " " + n + " —"
				continue
			}
			slices.Sort(v)
			row += fmt.Sprintf(" %s %d", n, v[len(v)/2])
		}
		fmt.Println(row)
	}
}

var normalKinds = map[string]bool{}

func must(p *vm.Program, err error) *vm.Program {
	if err != nil {
		panic(err)
	}
	return p
}
