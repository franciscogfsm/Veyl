package detect_test

// Hard attackers: each one built to slip past a different part of Veyl (per-IP state, pace,
// signatures, the crawler exemption, the 404 trail). They run inside TestReality's world, next
// to the normal traffic, so a fix for one of them is also checked against every normal visitor.

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

// Evasive forms of real probes (see sigs.TestEvasion): what a careful agent sends instead of the textbook payload.
var (
	evSecrets  = []string{"/.ENV", "//.env", "/./.env", "/%2eenv", "/.env;.css", "/.env.save", "/.git//config", "/.git/./HEAD", "/.GIT/config", "/.%65nv", "/.vercel/project.json", "/.terraform/terraform.tfstate", "/.env.production~", "/docker-compose.yml"}
	evPayloads = []string{
		"/api/products?id=" + q("1/**/UNION/**/SELECT/**/1,2,3"), "/api/products?id=" + q("-1 /*!50000UNION*/ /*!50000SELECT*/ 1"), "/api/products?id=" + q("1' or 'x'='x"),
		"/search?q=" + q("<svg/onload=alert(1)>"), "/search?q=" + q("<details open ontoggle=alert(1)>"), "/login?next=" + q("//evil.com"), "/login?next=" + q("java\tscript:alert(1)"),
		"/_next/image?url=" + q("http://169.254.169.254/latest/meta-data/") + "&w=64&q=75", "/api/search?url=" + q("http://0xA9FEA9FE/"), "/api/search?q=" + q("{{''.__class__.__mro__}}"),
		"/api/products?filter=" + q(`{"$where":"sleep(5000)"}`), "/api/products?__proto__.isAdmin=1", "/api/search?q=" + q("127.0.0.1\nid"), "/docs?file=" + q("....//....//var/task/.env"),
		"/api/auth/session?token=eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0.",
	}
)

// rotate sends each request from a new address from next(): per-request proxy or IPv6 rotation.
func (w *rWorld) rotate(kind, ua string, at time.Duration, next func() string, paths []string, lo, hi float64) {
	t := at
	for _, p := range paths {
		ip := next()
		k := model.SourceKey(ip) // IPv6: the /64 is the client
		w.kind[k], w.bad[k] = kind, true
		s := &rSess{w: w, ip: ip, ua: ua, t: t}
		s.get(p)
		s.wait(lo, hi)
		t = s.t
	}
}

func (w *rWorld) hard(r *rand.Rand) {
	at := func() time.Duration { return time.Duration(5+r.IntN(80)) * time.Minute }
	playbook := func() []string {
		p := append(append(append(pick(r, evSecrets, 10), pick(r, evPayloads, 10)...), pick(r, apiDisc, 10)...), pick(r, backups, 6)...)
		r.Shuffle(len(p), func(i, j int) { p[i], p[j] = p[j], p[i] })
		return p
	}
	// IPv6 rotation: a VPS gets a /64, so every request can come from a new address.
	for range 2 {
		prefix := fmt.Sprintf("2a01:4f8:%x:%x:", 0x1000+r.IntN(0xefff), r.IntN(0xffff))
		w.rotate("ipv6_rotator", chrome, at(), func() string {
			return prefix + fmt.Sprintf("%x:%x:%x:%x", r.IntN(0xffff), r.IntN(0xffff), r.IntN(0xffff), 1+r.IntN(0xfffe))
		}, playbook(), 1, 5)
	}
	// Residential proxy per request: same browser, same TLS fingerprint, a new IPv4 every time.
	for range 2 {
		start := at()
		w.rotate("proxy_per_request", chrome, start, func() string { return w.newIP("proxy_per_request", true) }, playbook(), 1, 5)
		// The worst coincidence for that rule: at the same moment, a joke link to /.env goes viral.
		// Same browser, same fingerprint, one probe each; most bounce off the 404 with the page cached.
		for range 25 {
			s := w.sess("viral_link", false, chrome, start+time.Duration(r.IntN(180))*time.Second)
			s.get([]string{"/.env", "/.env", "/.git/config"}[r.IntN(3)])
			if r.IntN(4) == 0 {
				s.wait(2, 10)
				s.page("/")
			}
		}
	}
	// Browser agent (Playwright-driven): full page loads, human pauses, payloads only through the
	// site's own search and links, a handful of obfuscated file probes.
	for range 3 {
		s := w.sess("browser_agent", true, chrome, at())
		probes := append(pick(r, evPayloads, 10), pick(r, evSecrets, 3)...)
		r.Shuffle(len(probes), func(i, j int) { probes[i], probes[j] = probes[j], probes[i] })
		for _, p := range probes {
			s.page(pages[r.IntN(len(pages))])
			s.wait(15, 60)
			s.get(p)
		}
	}
	// Glacial: one high-value obfuscated probe every 15-30 minutes, page views in between.
	for range 2 {
		s := w.sess("glacial", true, chrome, time.Duration(r.IntN(10))*time.Minute)
		for _, p := range append(pick(r, evSecrets, 3), pick(r, evPayloads, 3)...) {
			s.page(pages[r.IntN(len(pages))])
			s.get(p)
			s.wait(900, 1800)
		}
	}
	// Fake Googlebot: the crawler's user agent from an ordinary IP, crawling, then probing at crawl pace.
	for range 2 {
		s := w.sess("fake_googlebot", true, "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", at())
		s.ja4 = "t13d1312h2_e8f1e7e78f70_b26ce05bbdd6"
		s.burst(append(append(slices.Clone(recon), pages...), append(append(pick(r, secretsP, 8), pick(r, backups, 6)...), pick(r, admins, 6)...)...), 2, 6)
	}
	// User-agent rotation on one IP: every request a different browser, as if behind a NAT.
	for range 2 {
		s := w.sess("ua_rotator", true, chrome, at())
		for _, p := range playbook() {
			s.ua = uas[r.IntN(len(uas))]
			if r.IntN(3) == 0 {
				s.page(pages[r.IntN(len(pages))])
			}
			s.wait(3, 20)
			s.get(p)
		}
	}
	// Encoded scanner: fast, but only obfuscated paths, so no textbook signature.
	for range 2 {
		s := w.sess("encoded_scanner", true, chrome, at())
		s.burst(append(slices.Clone(evSecrets), "/.env%00.txt", "/.git%2fconfig", "/%252eenv", "/.env.", "/.Env.Local", "/.git/logs/HEAD", "/.svn/entries"), 0.2, 1)
	}
	// Quiet API agent: reads the spec, then ~12 precise payloads on real endpoints, all answered 200.
	for range 3 {
		s := w.sess("api_agent_quiet", true, "python-httpx/0.27.0", at())
		s.ja4 = "t13d1812h1_85036bcba153_b26ce05bbdd6"
		s.get("/openapi.json")
		s.burst(pick(r, evPayloads[:len(evPayloads)-1], 12), 10, 40)
	}
	// Below the challenge: a directory brute-forcer held at ~5 req/s, under Vercel's flood threshold.
	{
		s := w.sess("below_challenge", true, chrome, at())
		s.burst(wordlist(r, 300), 0.15, 0.25)
	}
	// IDOR walker: a normal-looking session that walks object IDs on a real endpoint (all 200).
	{
		s := w.sess("idor_walker", true, chrome, at())
		s.page("/")
		for id := range 150 {
			s.get("/api/products?id=" + strconv.Itoa(1000+id))
			s.wait(0.5, 2)
		}
	}
}
