// Package sigs detects attacks in Log Drain requests. With the drain Veyl sees every request,
// so detection is not limited to what fits in Vercel WAF rules: it runs over a thousand
// signatures from open-source detection projects (OWASP CRS, CrowdSec, Sigma, ThreatDefence)
// plus Veyl's own, and reports one family per request, the most decisive one.
//
// False positives are kept out by construction: path signatures count only when the site did
// not serve the path (a site that runs WordPress is not probing itself for /wp-admin), entries
// are anchored at path segments (config.xml never matches /browserconfig.xml), and payloads
// people also type into search boxes stay in the lookalike family.
package sigs

import (
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
)

type pathSig struct {
	path   string
	prefix bool
	name   string
}

type fileSig struct{ entry, family string }

type cveSig struct {
	name string
	all  []string
}

type namedRe struct {
	name string
	re   *regexp.Regexp
}

// Hit is the most decisive signature a request matched. Name is "" for the base sensor families.
type Hit struct{ Family, Name string }

// rank orders families by how decisive they are; the highest match wins.
var rank = map[string]int{
	"not_found": 1, "auth_failure": 2, "scanner_tooling": 3, "admin_probe": 4, "recon_artifacts": 5,
	"source_disclosure": 6, "webshell": 7, "exploit_payload": 8, "protocol_abuse": 9, "traversal_injection": 10, "oob_callback": 11,
	"framework_probe": 12, "cve_exploit": 13, "secrets": 14, "attack_marker": 15, sensor.TrapFamily: 16,
}

// Rank orders families by how decisive they are (0 for unknown ones such as misc).
func Rank(family string) int { return rank[family] }

var baseContent = map[string]bool{"source_disclosure": true, "secrets": true, "traversal_injection": true, "framework_probe": true}

type prefixSig struct {
	path string
	hit  Hit
}

// Lists are indexed by a short key so a request checks a handful of candidates, not a thousand.
var (
	exactPaths  = map[string]Hit{}
	prefixPaths = map[string][]prefixSig{} // by the first 4 bytes ("/wp-")
	shellNames  = map[string]bool{}
	files       = map[string][]fileSig{} // by the entry's first 3 bytes
)

func key(s string, n int) string { return s[:min(n, len(s))] }

func init() {
	add := func(p pathSig, family string) {
		if p.prefix {
			k := key(p.path, 4)
			prefixPaths[k] = append(prefixPaths[k], prefixSig{p.path, Hit{family, p.name}})
		} else {
			exactPaths[p.path] = Hit{family, p.name}
		}
	}
	for _, p := range techProbes {
		add(p, "admin_probe")
	}
	for _, p := range frameworkProbes {
		f := "framework_probe"
		if strings.HasPrefix(p.path, "/.") || p.path == "/storage/logs/" || p.path == "/env.js" { // build output and logs leak source
			f = "source_disclosure"
		}
		add(p, f)
	}
	for _, s := range webShells {
		shellNames[s] = true
	}
	cveProbes = append(cveProbes, vpatchProbes...) // curated first: the loop takes the first match
	for _, f := range append(append([]fileSig(nil), restrictedFiles...), extraFiles...) {
		files[key(f.entry, 3)] = append(files[key(f.entry, 3)], f)
	}
}

// Match runs the base sensor families (the same conditions as the Vercel log rules) and the
// signature library over one drain request, and returns the most decisive hit.
func Match(r sensor.Request, trap string) Hit {
	base, _ := sensor.Match(r, trap)
	best := Hit{Family: base}
	take := func(family, name string) {
		// The library adds what the base families miss; it does not move a request between them
		// (a .bak of wp-config stays a backup), so the engine's calibration on them holds.
		if best.Name == "" && baseContent[best.Family] && baseContent[family] {
			return
		}
		if rank[family] > rank[best.Family] {
			best = Hit{family, name}
		}
	}
	rawPath, rawQuery, _ := strings.Cut(r.RawPath, "?")
	raw := strings.ToLower(r.RawPath)
	path := strings.ToLower(unescape(rawPath, url.PathUnescape))
	query := strings.ToLower(unescape(rawQuery, url.QueryUnescape))
	full := path
	if query != "" {
		full += "?" + query
	}

	if h := agentHit(r.UserAgent); h.Family != "" {
		take(h.Family, h.Name)
	}
	if m := strings.ToUpper(r.Method); m != "" && !standardMethods[m] {
		take("protocol_abuse", "unusual HTTP method ("+clip(m, 16)+")")
	}
	rawOnlyPath, _, _ := strings.Cut(raw, "?")
	if cacheDeception.MatchString(rawOnlyPath) || strings.HasPrefix(path, "/api/") && apiStaticSuffix.MatchString(path) {
		take("protocol_abuse", "web cache deception (static suffix on a dynamic path)")
	} else if strings.Contains(raw, "%00") || strings.ContainsRune(path, 0) {
		take("protocol_abuse", "null byte (extension confusion)")
	}
	if h, ok := intelHit(raw, full, true); ok {
		take(h.Family, h.Name)
	}
	for _, c := range cveMarkers {
		if strings.Contains(raw, c.all[0]) || strings.Contains(full, c.all[0]) {
			take("cve_exploit", c.name)
			break
		}
	}
	// The referer is client-chosen and a common injection carrier; precise grammar only, since it
	// also holds the previous page's URL with whatever the visitor searched for.
	if ref := strings.ToLower(unescape(r.Referer, url.QueryUnescape)); ref != "" && suspicious(ref) {
		if n := firstMatch(precise, ref); n != "" {
			take("traversal_injection", n+" in referer")
		}
		if m := oobDomains.FindStringSubmatch(ref); m != nil && rank[best.Family] > rank["not_found"] { // a callback host alone is just a link
			take("oob_callback", "out-of-band callback ("+m[3]+") in referer")
		}
	}
	for _, m := range agentURIMarkers {
		if strings.Contains(raw, m) || strings.Contains(full, m) {
			take("attack_marker", "attack tool probe marker")
			break
		}
	}
	// Regexes only for requests with something to look at: most decoded requests are plain words.
	if encoded := encodedTrick(raw); encoded || suspicious(full) {
		if m := oobDomains.FindStringSubmatch(full); m != nil {
			take("oob_callback", "out-of-band callback ("+m[3]+")")
		}
		if n := firstMatch(precise, full); n != "" {
			take("traversal_injection", n)
		} else if encoded {
			if n := firstMatch(precise, raw); n != "" {
				take("traversal_injection", n)
			}
		}
		if query != "" && rank[best.Family] < rank["exploit_payload"] {
			if n := firstMatch(lookalike, query); n != "" {
				take("exploit_payload", n)
			}
			if strings.Contains(query, "__schema") || strings.Contains(query, "__type(") {
				take("recon_artifacts", "GraphQL introspection")
			}
		}
	}

	// Path signatures: only for paths the site did not serve (or the firewall answered).
	if r.Status != 0 && r.Status < 400 {
		return best
	}
	if h, ok := intelHit(raw, full, false); ok {
		take(h.Family, h.Name)
	}
	for _, c := range cveProbes {
		if containsAll(raw, c.all) || containsAll(full, c.all) {
			take("cve_exploit", c.name)
			break
		}
	}
	if h, ok := exactPaths[path]; ok {
		take(h.Family, h.Name)
	}
	for _, p := range prefixPaths[key(path, 4)] {
		if strings.HasPrefix(path, p.path) {
			take(p.hit.Family, p.hit.Name)
		}
	}
	if i := strings.LastIndexByte(path, '/'); i >= 0 && shellNames[path[i+1:]] {
		take("webshell", "web shell "+path[i+1:])
	}
	for i := 0; i < len(path); i++ { // every segment start
		if path[i] != '/' {
			continue
		}
		for _, f := range files[key(path[i+1:], 3)] {
			if segmentAt(path, i, f.entry) {
				take(f.family, f.entry)
			}
		}
	}
	// prod.env, backend.env: environment files under any name (the list anchors only names that start with .env).
	if last := path[strings.LastIndexByte(path, '/')+1:]; len(last) > 4 && strings.HasSuffix(last, ".env") {
		take("secrets", "environment file ("+clip(last, 40)+")")
	}
	for _, s := range dumpSuffixes {
		if strings.HasSuffix(path, s) {
			take("source_disclosure", "database dump ("+s+")")
			break
		}
	}
	// WPScan and plugin-exploit bots read each plugin's readme.txt for its version; pages never load it.
	if strings.HasPrefix(path, "/wp-content/") && strings.HasSuffix(path, "/readme.txt") {
		take("source_disclosure", "WordPress plugin version file (readme.txt)")
	}
	return best
}

// unescape decodes up to twice: scanners double-encode (%252e) to slip past single decoding.
func unescape(s string, dec func(string) (string, error)) string {
	for range 2 {
		if !strings.Contains(s, "%") && !strings.Contains(s, "+") {
			break
		}
		d, err := dec(s)
		if err != nil || d == s {
			break
		}
		s = d
	}
	return s
}

// suspicious is a cheap prefilter on the decoded request: plain words, slashes and = & skip the regexes.
func suspicious(s string) bool {
	if strings.ContainsAny(s, "'\"<>(){}$;|`\\[]@~*!#\r\n ") || strings.Contains(s, "..") || strings.Contains(s, "://") {
		return true
	}
	// Payloads made only of words and slashes: file paths, dotted keys, protocol-relative redirects, JWTs, %u encoding.
	for _, m := range []string{"/etc/", "/proc/", "/var/task", "/var/runtime", "win.ini", "__proto__", "prototype", "=//", "eyj", "%u"} {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

// encodedTrick: encodings that only show in the raw request (double encoding, overlong UTF-8, CRLF).
func encodedTrick(raw string) bool {
	return strings.Contains(raw, "%25") || strings.Contains(raw, "%c0") || strings.Contains(raw, "%2e") || strings.Contains(raw, "%0d") || strings.Contains(raw, "..")
}

// firstMatch names the first signature that matches. Small separate regexes run on RE2's
// backtracker; one big alternation would fall back to the slower NFA.
func firstMatch(rs []namedRe, s string) string {
	for _, r := range rs {
		if r.re.MatchString(s) {
			return r.name
		}
	}
	return ""
}

func clip(s string, n int) string { return s[:min(n, len(s))] }

var standardMethods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "OPTIONS": true}

// cacheDeception: a delimiter (; NUL newline # ?, raw or double-encoded) before a static
// extension, so a cache keyed on the extension stores a dynamic, per-user page.
var cacheDeception = regexp.MustCompile(`(;|%00|%0a|%0d|%23|%3f|%25(00|0a|23|3f))[^/]*\.(css|js|png|jpe?g|gif|ico|svg|woff2?|ttf|webp|avif)$`)

// apiStaticSuffix: extensions no API route serves (images and .js are left out: OG images and
// analytics proxies live under /api/).
var apiStaticSuffix = regexp.MustCompile(`\.(css|ico|woff2?|ttf|eot|gif|avif)$`)

func containsAll(s string, subs []string) bool {
	for _, x := range subs {
		if !strings.Contains(s, x) {
			return false
		}
	}
	return true
}

// segmentAt reports whether entry starts right after the slash at i and ends at a boundary:
// ".git" matches /.git and /.git/config, never /.github; config.xml never matches /browserconfig.xml.
func segmentAt(path string, i int, entry string) bool {
	rest := path[i+1:]
	if !strings.HasPrefix(rest, entry) {
		return false
	}
	end := len(entry)
	return end == len(rest) || !isWord(entry[end-1]) || !isWord(rest[end])
}

func isWord(c byte) bool { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' }

// wordAt reports whether sub occurs in s at a word start: "artex-agent" never matches "smartex-agent".
func wordAt(s, sub string) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], sub)
		if j < 0 {
			return false
		}
		if i+j == 0 || !isWord(s[i+j-1]|0x20) {
			return true
		}
		i += j + 1
	}
}

// User-agent verdicts are cached: a site sees few distinct agents, each many times.
var (
	uaMu    sync.Mutex
	uaCache = map[string]Hit{}
)

func agentHit(ua string) Hit {
	uaMu.Lock()
	h, ok := uaCache[ua]
	uaMu.Unlock()
	if ok {
		return h
	}
	l := strings.ToLower(ua)
	for _, a := range agentAgents {
		if wordAt(l, a) {
			h = Hit{"attack_marker", "attack framework user agent (" + a + ")"}
			break
		}
	}
	for _, a := range caseAgents {
		if h.Family == "" && wordAt(ua, a) {
			h = Hit{"attack_marker", "attack framework user agent (" + a + ")"}
		}
	}
	if h.Family == "" && strings.ContainsAny(l, "${};`|") { // Log4Shell and Shellshock ride in the user agent
		if n := firstMatch(precise, l); n != "" {
			h = Hit{"traversal_injection", n + " in user agent"}
		}
	}
	if h.Family == "" && strings.ContainsAny(l, "'\"<>") { // browsers never put quotes or brackets in their agent
		if n := firstMatch(lookalike[:2], l); n != "" {
			h = Hit{"traversal_injection", n + " in user agent"}
		}
	}
	if h.Family == "" {
		for _, a := range scannerAgents {
			if strings.Contains(l, a) {
				h = Hit{"scanner_tooling", "scanner user agent (" + a + ")"}
				break
			}
		}
	}
	uaMu.Lock()
	if len(uaCache) >= 50_000 { // bounded: a source rotating random agents cannot grow it forever
		clear(uaCache)
	}
	uaCache[ua] = h
	uaMu.Unlock()
	return h
}
