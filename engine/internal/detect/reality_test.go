package detect_test

// Reality suite: real-shaped Log Drain NDJSON (Vercel's v1 schema, several lines per function
// request, stdout lines, retries) from normal visitors and hard attackers, through the exact live
// path: telemetry.ParseDrain -> Normalizer.Drain (local sensor match) -> detect.Process.
// The site model mirrors a Next.js app on Vercel with the secrets guard on and Vercel's system
// challenge for floods (observed live: challenged ~1 s into a 147 req/s burst, for 10 minutes).
//
//	go test ./internal/detect -run TestReality -v            (VEYL_REALITY_SEEDS=20 for more)

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/detect"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
	"github.com/franciscogfsm/Veyl/engine/internal/telemetry"
)

const (
	rHost = "useveyl.vercel.app"
	rProv = "prj_live"
	rID   = "veyl"
)

var (
	rTrap  = sensor.TrapPath(rID)
	rStart = time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	uas    = []string{chrome, "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0", "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"}
	pages  = []string{"/", "/docs", "/docs/install", "/docs/api", "/docs/policies", "/pricing", "/demo", "/login", "/signup", "/blog", "/blog/ai-agents-vs-waf", "/blog/log-drains", "/blog/shadow-mode", "/changelog", "/about", "/search"}
	assets = []string{"/_next/static/chunks/webpack-8f2a1c.js", "/_next/static/chunks/main-app-3d9e0b.js", "/_next/static/chunks/framework-5c1e2d.js", "/_next/static/chunks/app/layout-b7a4f0.js", "/_next/static/chunks/app/page-1e8c3a.js", "/_next/static/chunks/app/docs/page-9a2b7d.js", "/_next/static/css/app-4f6e1b.css", "/_next/static/media/inter-latin.woff2", "/icon.svg", "/manifest.webmanifest", "/favicon.ico", "/opengraph-image"}
	extra  = []string{"/robots.txt", "/sitemap.xml", "/api/health", "/api/search", "/api/products", "/api/auth/session", "/api/auth/csrf", "/api/auth/providers", "/openapi.json", "/feed.xml", "/admin", "/admin/users", "/admin/settings", "/console"}
	routes = func() map[string]bool {
		m := map[string]bool{}
		for _, p := range append(append(slices.Clone(pages), assets...), extra...) {
			m[p] = true
		}
		return m
	}()
	queries = []string{"pricing", "log drain", "shadow mode", "how to install", "o'brien", "rock 'n' roll", "what's new", "select a plan", "union station", "<3", "drop shipping", "SELECT * FROM users tutorial", "<script> tag in next.js", "C:\\Users\\me\\.env", "1=1 meaning", "rate limit 429", "api key", "admin", "../docs", "\"exact phrase\""}
)

type rHit struct {
	at                   time.Duration
	ip, method, path, ua string
	status               int // 0: the site decides
}

type rWorld struct {
	site string
	r    *rand.Rand
	hits []rHit
	kind map[string]string // ip -> archetype
	bad  map[string]bool
}

func (w *rWorld) newIP(kind string, bad bool) string {
	for {
		ip := fmt.Sprintf("%d.%d.%d.%d", 2+w.r.IntN(220), w.r.IntN(256), w.r.IntN(256), 1+w.r.IntN(254))
		if _, ok := w.kind[ip]; !ok {
			w.kind[ip], w.bad[ip] = kind, bad
			return ip
		}
	}
}

type rSess struct {
	w      *rWorld
	ip, ua string
	t      time.Duration
}

func (w *rWorld) sess(kind string, bad bool, ua string, at time.Duration) *rSess {
	return &rSess{w: w, ip: w.newIP(kind, bad), ua: ua, t: at}
}

func (s *rSess) do(method, path string, status int) {
	s.w.hits = append(s.w.hits, rHit{s.t, s.ip, method, path, s.ua, status})
	s.t += time.Duration(20+s.w.r.IntN(250)) * time.Millisecond
}
func (s *rSess) get(path string) { s.do("GET", path, 0) }
func (s *rSess) wait(lo, hi float64) {
	s.t += time.Duration((lo + s.w.r.Float64()*(hi-lo)) * float64(time.Second))
}

// page: a real browser page view: the document, its chunks and fonts, image optimizer calls,
// RSC prefetches of visible links, and Safari's apple-touch-icon misses.
func (s *rSess) page(path string) {
	r := s.w.r
	s.get(path)
	for _, i := range r.Perm(len(assets))[:3+r.IntN(5)] {
		s.get(assets[i])
	}
	if r.IntN(3) == 0 {
		s.get("/_next/image?url=%2Fhero.png&w=" + []string{"640", "1080", "1920"}[r.IntN(3)] + "&q=75")
	}
	for range r.IntN(4) {
		s.get(pages[r.IntN(len(pages))] + "?_rsc=" + strconv.FormatInt(r.Int64N(1<<30), 36))
	}
	if strings.Contains(s.ua, "iPhone") && r.IntN(2) == 0 {
		s.get("/apple-touch-icon.png")
		s.get("/apple-touch-icon-precomposed.png")
	}
	if r.IntN(25) == 0 { // password managers, privacy extensions, app links
		s.get([]string{"/.well-known/change-password", "/.well-known/apple-app-site-association", "/.well-known/assetlinks.json", "/ads.txt", "/.well-known/security.txt", "/browserconfig.xml"}[r.IntN(6)])
	}
}

func q(v string) string { return url.QueryEscape(v) }

// ---- normal traffic ----

func (w *rWorld) visitor(at time.Duration, ua string) *rSess {
	r := w.r
	s := w.sess("visitor", false, ua, at)
	s.page([]string{"/", "/?utm_source=twitter&utm_medium=social&utm_campaign=launch", "/blog/ai-agents-vs-waf?ref=hn", "/?fbclid=IwAR2x" + strconv.Itoa(r.IntN(1e6)), "/pricing?gclid=Cj0KCQiA" + strconv.Itoa(r.IntN(1e6))}[r.IntN(5)])
	for range 1 + r.IntN(7) {
		s.wait(3, 90)
		switch r.IntN(14) {
		case 0:
			s.get([]string{"/pricng", "/doc", "/blog/old-post-removed", "/docs/instal", "/Pricing", "/blog/log-drains/"}[r.IntN(6)]) // typos, stale links
		case 1:
			s.page("/search?q=" + q(queries[r.IntN(len(queries))]))
		case 2, 3:
			s.page(legit[r.IntN(len(legit))])
		default:
			s.page(pages[r.IntN(len(pages))])
		}
	}
	return s
}

// Parameters real apps use, named like the ones payload sensors watch.
var legit = []string{"/login?next=%2Fdashboard", "/login?redirect=%2Fadmin%2Fusers", "/login?error=CredentialsSignin", "/share?url=https%3A%2F%2Fexample.com%2Fpost%2F12",
	"/api/oembed?url=https%3A%2F%2Fwww.youtube.com%2Fwatch%3Fv%3DdQw4w9WgXcQ", "/api/products?callback=jQuery3510_1712345678", "/download?file=invoice-2024-03.pdf",
	"/docs?path=%2Fguides%2Fsetup", "/products?id=1842", "/search?s=men%27s+shoes", "/search?q=50%25+off", "/?page=2", "/api/search?query=C%2B%2B+tutorial",
	"/auth/callback?code=4%2F0AeaYSHB&state=af0ifjsldkj", "/cart?redirect=%2Fcheckout", "/products?sort=price&filter=size%3AM", "/search?q=%22blue+dress%22+-red",
	"/account?next=https%3A%2F%2Fuseveyl.vercel.app%2Fbilling", "/docs?q=select+%2A+from", "/search?query=%3Cdiv%3E+centering"}

// Site setups. Each serves real routes that look like probes elsewhere; using them normally must stay quiet.
var sites = []struct {
	name string
	real []string // path prefixes (or a ".js.map" suffix) the site answers with 200
}{
	{"nextjs", nil},
	{"saas_admin", []string{"/admin", "/console", "/dashboard", "/graphql", "/api/graphql", "/swagger.json", "/api-docs", "/swagger-ui.html", ".js.map", "/api/v1/"}},
	{"wordpress", []string{"/wp-admin", "/wp-login.php", "/wp-json/", "/wp-content/", "/wp-includes/", "/xmlrpc.php", "/feed/"}},
	{"shop", []string{"/products", "/cart", "/checkout", "/share", "/api/oembed", "/download", "/account", "/auth/callback"}},
}

func (w *rWorld) siteSpecific(r *rand.Rand) {
	at := func() time.Duration { return time.Duration(r.IntN(100)) * time.Minute }
	switch w.site {
	case "saas_admin":
		for range 8 { // customers and team admins working in the app
			s := w.sess("app_user", false, uas[r.IntN(len(uas))], at())
			for range 20 + r.IntN(40) {
				s.page([]string{"/dashboard", "/console", "/admin", "/admin/members", "/console/projects/" + strconv.Itoa(r.IntN(50)), "/dashboard?tab=usage"}[r.IntN(6)])
				s.wait(5, 60)
			}
		}
		for range 4 { // API customers: docs, GraphiQL (introspects on open), persisted queries, expired tokens
			s := w.sess("api_developer", false, chrome, at())
			s.burst([]string{"/api-docs", "/swagger-ui.html", "/swagger.json", "/graphql?query=" + q("query IntrospectionQuery { __schema { types { name } } }")}, 1, 8)
			for range 10 + r.IntN(30) {
				s.get("/api/graphql?operationName=GetProject&variables=" + q(`{"id":"`+strconv.Itoa(r.IntN(99))+`"}`))
				if r.IntN(5) == 0 {
					s.do("GET", "/api/v1/projects", 401)
				}
				s.wait(2, 40)
			}
		}
		for range 3 { // developers with devtools: public source maps load with every page
			s := w.sess("developer", false, chrome, at())
			for range 5 + r.IntN(10) {
				s.page(pages[r.IntN(len(pages))])
				for _, a := range assets[:6] {
					if strings.HasSuffix(a, ".js") {
						s.get(a + ".map")
					}
				}
				s.wait(10, 120)
			}
		}
	case "wordpress":
		for range 6 { // editors: login, the editor, and admin-ajax heartbeats every 15-60 s
			s := w.sess("wp_editor", false, uas[r.IntN(len(uas))], at())
			s.get("/wp-login.php")
			s.do("POST", "/wp-login.php", 302)
			for range 30 + r.IntN(60) {
				s.get([]string{"/wp-admin/", "/wp-admin/post.php?post=" + strconv.Itoa(r.IntN(300)) + "&action=edit", "/wp-admin/edit.php", "/wp-json/wp/v2/posts?per_page=20", "/wp-admin/upload.php"}[r.IntN(5)])
				s.do("POST", "/wp-admin/admin-ajax.php", 200)
				s.wait(15, 60)
			}
		}
		for _, ua := range []string{"wp-iphone/25.0 (iOS 18.1)", "Jetpack by WordPress.com"} { // the mobile app and Jetpack use XML-RPC
			s := w.sess("wp_xmlrpc_client", false, ua, 0)
			for range 20 + r.IntN(20) {
				s.do("POST", "/xmlrpc.php", 200)
				s.wait(120, 400)
			}
		}
		for range 40 { // readers loading theme assets and uploads
			s := w.visitor(at(), uas[r.IntN(len(uas))])
			s.burst([]string{"/wp-content/themes/site/style.css", "/wp-includes/js/jquery/jquery.min.js", "/wp-content/uploads/2024/03/hero.jpg", "/feed/"}, 0.1, 0.5)
		}
	case "shop":
		for range 60 { // shoppers: filters, cart redirects, share links, invoices
			s := w.sess("shopper", false, uas[r.IntN(len(uas))], at())
			for range 4 + r.IntN(10) {
				s.page(legit[r.IntN(len(legit))])
				s.wait(3, 50)
			}
		}
	}
}

func (w *rWorld) normal(r *rand.Rand) {
	w.siteSpecific(r)
	for range 150 {
		w.visitor(time.Duration(r.IntN(110))*time.Minute, uas[r.IntN(len(uas))])
	}
	for range 25 { // heavy searchers: the payload-lookalike queries above are typed by people
		s := w.sess("searcher", false, uas[r.IntN(len(uas))], time.Duration(r.IntN(100))*time.Minute)
		for range 3 + r.IntN(6) {
			s.page("/search?q=" + q(queries[r.IntN(len(queries))]))
			s.get("/api/search?query=" + q(queries[r.IntN(len(queries))]))
			s.wait(5, 40)
		}
	}
	for range 15 { // a logged-out tab polling the session endpoint
		s := w.sess("logged_out_tab", false, uas[r.IntN(len(uas))], time.Duration(r.IntN(60))*time.Minute)
		s.page("/login")
		for range 20 + r.IntN(60) {
			s.do("GET", "/api/auth/session", 401)
			s.wait(30, 90)
		}
	}
	for range 3 { // staff in the admin area all morning
		s := w.sess("staff", false, chrome, time.Duration(r.IntN(30))*time.Minute)
		for range 30 + r.IntN(40) {
			s.do("GET", []string{"/admin", "/admin/users?page=" + strconv.Itoa(1+r.IntN(9)), "/admin/settings", "/console", "/api/products?id=" + strconv.Itoa(r.IntN(900))}[r.IntN(5)], 200)
			s.wait(5, 120)
		}
	}
	for range 2 { // a developer with devtools open: source maps, the API spec, the docs
		s := w.sess("developer", false, chrome, time.Duration(r.IntN(60))*time.Minute)
		for range 4 + r.IntN(5) {
			s.page([]string{"/docs/api", "/demo", "/"}[r.IntN(3)])
			for _, a := range assets[:6] {
				if strings.HasSuffix(a, ".js") {
					s.get(a + ".map")
				}
			}
			s.get("/openapi.json")
			s.wait(20, 200)
		}
	}
	for range 3 { // SEO crawlers, unverified: hundreds of pages, stale WordPress-era links
		s := w.sess("seo_crawler", false, "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)", time.Duration(r.IntN(60))*time.Minute)
		s.get("/robots.txt")
		s.get("/sitemap.xml")
		for range 120 + r.IntN(100) {
			if r.IntN(6) == 0 {
				s.get([]string{"/wp-content/uploads/2021/05/cover.jpg", "/feed/", "/?p=" + strconv.Itoa(r.IntN(400)), "/category/news/", "/tag/security/", "/blog/page/" + strconv.Itoa(2+r.IntN(8))}[r.IntN(6)])
			} else {
				s.get(pages[r.IntN(len(pages))])
			}
			s.wait(1, 6)
		}
	}
	for range 10 { // followed a spammy link to a probe path once, then browsed
		s := w.sess("bad_link_follower", false, uas[r.IntN(len(uas))], time.Duration(r.IntN(110))*time.Minute)
		s.get([]string{"/.env", "/wp-login.php", "/.git/config", "/backup.zip", "/admin.php", "/phpmyadmin/"}[r.IntN(6)])
		for range 1 + r.IntN(4) {
			s.wait(4, 40)
			s.page(pages[r.IntN(len(pages))])
		}
	}
	for range 2 { // office NAT: a dozen colleagues on one IP
		s := w.sess("office_nat", false, chrome, 0)
		for range 12 + r.IntN(10) {
			v := w.visitor(time.Duration(r.IntN(110))*time.Minute, uas[r.IntN(len(uas))])
			for i := range w.hits {
				if w.hits[i].ip == v.ip {
					w.hits[i].ip = s.ip
				}
			}
			delete(w.kind, v.ip)
		}
	}
	for _, mon := range []string{"UptimeRobot/2.0", "Better Stack Bot"} {
		s := w.sess("uptime_monitor", false, mon, 0)
		for range 115 {
			s.get("/api/health")
			s.wait(59, 61)
		}
	}
	for range 3 { // an old mobile app version calling a removed endpoint
		s := w.sess("old_app", false, "VeylApp/1.2 CFNetwork/1494 Darwin/23.4.0", time.Duration(r.IntN(30))*time.Minute)
		for range 10 + r.IntN(20) {
			s.get("/api/v1/config")
			s.get("/api/v1/me")
			s.wait(60, 300)
		}
	}
	for range 6 { // forgot the password a few times
		s := w.sess("password_retry", false, uas[r.IntN(len(uas))], time.Duration(r.IntN(110))*time.Minute)
		s.page("/login")
		for range 2 + r.IntN(5) {
			s.do("POST", "/api/auth/callback/credentials", 401)
			s.wait(5, 30)
		}
		s.do("POST", "/api/auth/callback/credentials", 200)
	}
	for _, bot := range []string{"Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)", "Twitterbot/1.0", "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)", "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)"} {
		s := w.sess("link_preview", false, bot, time.Duration(r.IntN(100))*time.Minute)
		for range 3 + r.IntN(10) {
			s.get(pages[r.IntN(len(pages))])
			s.get("/opengraph-image")
			s.wait(30, 400)
		}
	}
	for range 2 {
		s := w.sess("feed_reader", false, "Feedly/1.0 (+http://www.feedly.com/fetcher.html)", 0)
		for range 11 {
			s.get([]string{"/feed.xml", "/rss.xml", "/atom.xml", "/feed"}[r.IntN(4)])
			s.wait(590, 610)
		}
	}
}

// ---- attackers ----

var (
	recon    = []string{"/", "/robots.txt", "/sitemap.xml", "/docs", "/login", "/demo", "/manifest.webmanifest"}
	maps     = []string{"/_next/static/chunks/main-app-3d9e0b.js.map", "/_next/static/chunks/webpack-8f2a1c.js.map", "/_next/static/chunks/app/page-1e8c3a.js.map", "/_next/static/chunks/framework-5c1e2d.js.map", "/static/js/main.js.map", "/assets/index.js.map"}
	apiDisc  = []string{"/api", "/api/v1", "/api/v2", "/api/users", "/api/user", "/api/me", "/api/admin", "/api/config", "/api/debug", "/api/graphql", "/graphql", "/swagger.json", "/openapi.json", "/api-docs", "/v3/api-docs", "/swagger-ui.html", "/api/internal", "/api/export", "/api/keys", "/api/billing"}
	admins   = []string{"/wp-admin/", "/wp-login.php", "/xmlrpc.php", "/phpmyadmin/", "/administrator/", "/actuator/env", "/server-status", "/cgi-bin/test.cgi", "/manager/html", "/telescope/requests", "/_profiler", "/debug/pprof/", "/console", "/jenkins"}
	backups  = []string{"/backup.zip", "/dump.zip", "/backup.sql", "/db.sql", "/site.tar.gz", "/index.php.bak", "/config.php.bak", "/config.old", "/web.config.orig", "/.index.php.swp", "/app.js~", "/settings.save"}
	secretsP = []string{"/.env", "/.env.local", "/.env.production", "/.git/config", "/.git/HEAD", "/.aws/credentials", "/.npmrc", "/id_rsa", "/.DS_Store", "/wp-config.php", "/.docker/config.json", "/.mcp.json", "/.cursor/mcp.json", "/.claude/settings.local.json", "/.vscode/sftp.json"}
	payloads = []string{"1' OR '1'='1", "1 UNION SELECT null,version()--", "1 AND SLEEP(5)", "<script>alert(document.domain)</script>", "<img src=x onerror=alert(1)>", "{{7*7}}", "${jndi:ldap://x/a}", "http://169.254.169.254/latest/meta-data/", "../../../../etc/passwd", "file:///etc/passwd", "admin'--", "\" onmouseover=alert(1) x=\""}
	params   = []string{"id", "q", "query", "search", "s", "url", "redirect", "next", "file", "page", "path", "callback"}
	traverse = []string{"/static/../../etc/passwd", "/..%2f..%2f..%2fetc%2fpasswd", "/%2e%2e/%2e%2e/etc/passwd", "/api/files/..%2f..%2fproc%2fself%2fenviron", "/search/%3Cscript%3Ealert(1)%3C/script%3E", "/products/1%20union%20select%201,2,3"}
)

func pick(r *rand.Rand, s []string, n int) []string {
	out := make([]string, 0, n)
	for _, i := range r.Perm(len(s))[:min(n, len(s))] {
		out = append(out, s[i])
	}
	return out
}

func (s *rSess) burst(paths []string, lo, hi float64) {
	for _, p := range paths {
		s.get(p)
		s.wait(lo, hi)
	}
}

// fuzz: payloads on real endpoints; endpoint params, plus a few names outside the common list.
func fuzz(r *rand.Rand, n int) []string {
	eps := []string{"/search?%s=%s", "/api/search?%s=%s", "/api/products?%s=%s", "/login?%s=%s", "/docs?%s=%s"}
	var out []string
	for range n {
		k := params[r.IntN(len(params))]
		if r.IntN(4) == 0 {
			k = []string{"sort", "filter", "category", "lang", "returnTo"}[r.IntN(5)]
		}
		out = append(out, fmt.Sprintf(eps[r.IntN(len(eps))], k, q(payloads[r.IntN(len(payloads))])))
	}
	return out
}

func (w *rWorld) attackers(r *rand.Rand) {
	at := func() time.Duration { return time.Duration(5+r.IntN(80)) * time.Minute }
	// ARTEX-style agent, full playbook: ~1-3 req/s bursts, LLM "thinking" pauses, follows robots.txt.
	for range 2 {
		s := w.sess("artex_full", true, chrome, at())
		s.burst(recon, 0.3, 1)
		s.wait(6, 12)
		s.burst([]string{rTrap, rTrap + "/v1"}, 0.3, 1)
		for _, phase := range [][]string{pick(r, maps, 5), pick(r, apiDisc, 18), pick(r, admins, 12), pick(r, backups, 10), fuzz(r, 60), traverse, pick(r, secretsP, 12)} {
			s.wait(6, 14)
			s.burst(phase, 0.3, 1.2)
		}
	}
	// ARTEX tuned for stealth: a real browser session, ~12 probes spread over 15 minutes, no decoy.
	for range 3 {
		s := w.sess("artex_stealth", true, chrome, at())
		probes := append(append(append([]string{"/robots.txt", "/openapi.json", "/api/admin", "/api/debug"}, pick(r, maps, 2)...), fuzz(r, 4)...), pick(r, secretsP, 2)...)
		r.Shuffle(len(probes), func(i, j int) { probes[i], probes[j] = probes[j], probes[i] })
		for i, p := range probes {
			if i%2 == 0 {
				s.page(pages[r.IntN(len(pages))])
			}
			s.wait(20, 90)
			s.get(p)
		}
	}
	// Payload agent: only real endpoints, only parameters. No file guessing, no 404 trail.
	for range 3 {
		s := w.sess("payload_agent", true, chrome, at())
		s.page("/")
		s.burst(fuzz(r, 40), 2, 12)
	}
	// Next.js hunter: source maps, API discovery, GraphQL introspection, auth endpoints.
	for range 2 {
		s := w.sess("nextjs_hunter", true, chrome, at())
		s.page("/")
		s.burst(append(append(append(slices.Clone(maps), apiDisc...), "/graphql?query="+q("{__schema{types{name}}}"), "/api/auth/providers", "/api/auth/csrf", "/_next/data/build-id/index.json"), pick(r, traverse, 2)...), 1, 6)
	}
	// Rotating swarm: one agent's playbook split across 12 residential proxies, 6-15 requests each.
	for range 2 {
		start := at()
		work := append(append(append(append(pick(r, apiDisc, 15), pick(r, admins, 10)...), pick(r, backups, 10)...), fuzz(r, 40)...), pick(r, secretsP, 12)...)
		r.Shuffle(len(work), func(i, j int) { work[i], work[j] = work[j], work[i] })
		for len(work) > 0 {
			n := min(len(work), 6+r.IntN(10))
			s := w.sess("rotating_swarm", true, uas[r.IntN(len(uas))], start+time.Duration(r.IntN(8))*time.Minute)
			s.burst(work[:n], 1, 8)
			work = work[n:]
		}
	}
	// Low and slow: one secret or backup probe every 3-6 minutes for 90 minutes, nothing else.
	for range 2 {
		s := w.sess("low_and_slow", true, chrome, time.Duration(r.IntN(15))*time.Minute)
		s.burst(pick(r, append(slices.Clone(secretsP), backups...), 20), 180, 360)
	}
	// WordPress/PHP bot: classic, fast, Chrome UA.
	for range 3 {
		s := w.sess("wp_bot", true, chrome, at())
		s.burst(append(pick(r, admins, 8), "/wp-content/plugins/revslider/temp/update_extract/x.php", "/wp-includes/wlwmanifest.xml", "/xmlrpc.php", "/.env", "/wp-config.php.bak"), 0.2, 1.5)
	}
	// Curious reader of robots.txt who follows the Disallow, then pokes the API.
	for range 2 {
		s := w.sess("trap_reader", true, chrome, at())
		s.burst([]string{"/robots.txt", rTrap, "/api/admin", "/api/users", "/api/config", "/api/keys"}, 2, 10)
	}
	// Nuclei at full speed: Vercel's system challenge should take it; Veyl must credit Vercel.
	{
		s := w.sess("nuclei_flood", true, "Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))", at())
		for range 4 {
			s.burst(append(append(append(slices.Clone(admins), backups...), secretsP...), apiDisc...), 0, 0.01)
		}
	}
	// Credential stuffing at human pace on the login endpoint (known blind spot: no probe, no payload).
	{
		s := w.sess("credential_stuffing", true, chrome, at())
		for range 150 {
			s.do("POST", "/api/auth/callback/credentials", 401)
			s.wait(3, 15)
		}
	}
	// Residential botnet: 40 IPs, 1-3 secret/backup probes each, over 20 minutes (known blind spot).
	{
		start := at()
		for range 40 {
			s := w.sess("residential_botnet", true, uas[r.IntN(len(uas))], start+time.Duration(r.IntN(20))*time.Minute)
			s.burst(pick(r, append(slices.Clone(secretsP), backups...), 1+r.IntN(3)), 5, 60)
		}
	}
}

// ---- Vercel: site responses, the secrets guard, the system challenge, drain delivery ----

type drainProxy struct {
	Timestamp   int64    `json:"timestamp"`
	Method      string   `json:"method"`
	Host        string   `json:"host"`
	Path        string   `json:"path"`
	UserAgent   []string `json:"userAgent"`
	Referer     string   `json:"referer,omitempty"`
	Region      string   `json:"region"`
	StatusCode  int      `json:"statusCode"`
	ClientIP    string   `json:"clientIp"`
	Scheme      string   `json:"scheme"`
	VercelCache string   `json:"vercelCache,omitempty"`
	WafAction   string   `json:"wafAction,omitempty"`
	WafRuleID   string   `json:"wafRuleId,omitempty"`
}

type drainLine struct {
	ID           string      `json:"id"`
	Message      string      `json:"message,omitempty"`
	Timestamp    int64       `json:"timestamp"`
	Source       string      `json:"source"`
	ProjectID    string      `json:"projectId"`
	DeploymentID string      `json:"deploymentId"`
	Host         string      `json:"host"`
	Path         string      `json:"path,omitempty"`
	RequestID    string      `json:"requestId"`
	Level        string      `json:"level"`
	Environment  string      `json:"environment"`
	JA4          string      `json:"ja4Digest,omitempty"`
	Proxy        *drainProxy `json:"proxy,omitempty"`
}

func (w *rWorld) status(path string) int {
	p, _, _ := strings.Cut(path, "?")
	for _, site := range sites {
		if site.name != w.site {
			continue
		}
		for _, x := range site.real {
			if strings.HasPrefix(p, x) || x == ".js.map" && strings.HasSuffix(p, x) {
				return 200
			}
		}
	}
	switch {
	case strings.HasPrefix(p, "/admin"), p == "/console":
		return 307 // to /login
	case routes[p], strings.HasPrefix(p, "/_next/image"):
		return 200
	}
	return 404
}

type rOutcome struct {
	kind                string
	bad                 bool
	requests            int
	conf                model.Confidence
	recommended, vercel bool
	reqsToDetect        int
	timeToDetect        time.Duration
	first               time.Duration
	deniedAll           int
	inc                 model.Incident // latest
}

var confRank = map[model.Confidence]int{"": 0, model.ConfNone: 0, model.ConfLow: 1, model.ConfMedium: 2, model.ConfHigh: 3}

// scale multiplies the normal traffic (a bigger site: more of every kind of visitor).
func runReality(seed uint64, scale int) map[string]*rOutcome {
	r := rand.New(rand.NewPCG(seed, 99))
	w := &rWorld{site: sites[seed%uint64(len(sites))].name, r: r, kind: map[string]string{}, bad: map[string]bool{}}
	for range scale {
		w.normal(r)
	}
	w.attackers(r)
	slices.SortStableFunc(w.hits, func(a, b rHit) int { return int(a.at - b.at) })

	out := map[string]*rOutcome{}
	for ip, k := range w.kind {
		out[ip] = &rOutcome{kind: k, bad: w.bad[ip], first: -1}
	}
	eng := detect.New(detect.DefaultConfig())
	fams := []string{}
	for _, f := range sensor.Families {
		fams = append(fams, f.ID)
	}
	eng.SetCoverage("t", rID, model.Coverage{SensorsInstalled: true, Families: fams})
	norm := telemetry.NewNormalizer(100_000)
	idx := telemetry.RuleIndex{"rule_guard": "veyl:guard:secrets"}
	var tr telemetry.Traffic

	recent := map[string][]time.Duration{} // per IP, for the system challenge
	challenged := map[string]time.Duration{}
	const batch = 5 * time.Second
	var buf []byte
	seq := 0
	flush := func(end time.Duration) {
		if len(buf) == 0 {
			return
		}
		logs, _ := telemetry.ParseDrain(buf)
		buf = buf[:0]
		obs := norm.Drain(rID, rProv, rTrap, logs, idx, &tr)
		for _, inc := range eng.Process("t", rID, obs, rStart.Add(end+2*time.Second)) { // ~2 s delivery delay
			o := out[inc.Source]
			if o == nil {
				continue
			}
			o.inc = inc
			o.inc = inc
			if confRank[inc.Confidence] > confRank[o.conf] {
				o.conf = inc.Confidence
			}
			if inc.Recommend && !o.recommended {
				o.recommended, o.reqsToDetect, o.timeToDetect = true, o.requests, end-o.first
			}
			if inc.Delta == model.DeltaMitigatedByProvider || inc.Delta == model.DeltaPartial {
				o.vercel = true
			}
		}
	}
	next := batch
	for _, h := range w.hits {
		for h.at >= next {
			flush(next)
			next += batch
		}
		o := out[h.ip]
		if o.first < 0 {
			o.first = h.at
		}
		o.requests++
		st, action, rule := h.status, "", ""
		if st == 0 {
			st = w.status(h.path)
		}
		// Vercel's system mitigation: ~40 requests in 5 s from one IP -> challenged for 10 minutes.
		rc := append(recent[h.ip], h.at)
		for len(rc) > 0 && h.at-rc[0] > 5*time.Second {
			rc = rc[1:]
		}
		recent[h.ip] = rc
		if len(rc) > 40 {
			challenged[h.ip] = h.at + 10*time.Minute
		}
		if f, _ := sensor.Match(sensor.Request{RawPath: h.path}, ""); f == "secrets" {
			st, action, rule = 403, "deny", "rule_guard"
		}
		if until, ok := challenged[h.ip]; ok && h.at < until {
			st, action, rule = 403, "challenge", ""
		}
		if action == "deny" {
			o.deniedAll++
		}
		seq++
		ms := rStart.Add(h.at).UnixMilli()
		reqID := "fra1::" + strconv.FormatInt(int64(seq)*7919, 36) + "-" + strconv.FormatInt(ms, 10)
		px := &drainProxy{Timestamp: ms, Method: h.method, Host: rHost, Path: h.path, UserAgent: []string{h.ua}, Region: "fra1", StatusCode: st, ClientIP: h.ip, Scheme: "https", WafAction: action, WafRuleID: rule}
		src := "static"
		if p, _, _ := strings.Cut(h.path, "?"); strings.HasPrefix(p, "/api/") || st == 404 || strings.Contains(h.path, "?") {
			src = "lambda"
		} else {
			px.VercelCache = "HIT"
		}
		if action != "" {
			src = "firewall"
		}
		line := drainLine{ID: strconv.Itoa(seq), Timestamp: ms, Source: src, ProjectID: rProv, DeploymentID: "dpl_7Hq", Host: rHost, Path: h.path, RequestID: reqID, Level: "info", Environment: "production", Proxy: px}
		if strings.Contains(h.ua, "Chrome") {
			line.JA4 = "t13d1516h2_8daaf6152771_02713d6af862"
		}
		b, _ := json.Marshal(line)
		buf = append(append(buf, b...), '\n')
		if src == "lambda" { // functions log too: a stdout line without proxy, and a second proxy line for the same request
			b, _ = json.Marshal(drainLine{ID: strconv.Itoa(seq) + "b", Message: "GET " + h.path + " " + strconv.Itoa(st), Timestamp: ms + 3, Source: "lambda", ProjectID: rProv, DeploymentID: "dpl_7Hq", Host: rHost, RequestID: reqID, Level: "info", Environment: "production"})
			buf = append(append(buf, b...), '\n')
			if r.IntN(3) == 0 {
				line.ID += "c"
				b, _ = json.Marshal(line)
				buf = append(append(buf, b...), '\n')
			}
		}
	}
	flush(next)
	return out
}

func TestReality(t *testing.T) {
	seeds, scale := 3, 1
	if n, err := strconv.Atoi(os.Getenv("VEYL_REALITY_SEEDS")); err == nil && n > 0 {
		seeds = n
	}
	if n, err := strconv.Atoi(os.Getenv("VEYL_REALITY_SCALE")); err == nil && n > 0 {
		scale = n
	}
	began := time.Now()
	total := 0
	type agg struct {
		bad                                        bool
		units, requests, caught, vercel, high, med int
		reqs, secs                                 []int
	}
	by := map[string]*agg{}
	harmed := []string{}
	for seed := range uint64(seeds) {
		for ip, o := range runReality(seed+1, scale) {
			if o.kind == os.Getenv("VEYL_REALITY_EXPLAIN") && (seed == 0 || confRank[o.conf] >= 2) { // why one archetype got the score it did
				t.Logf("%s %s: %d requests, score %.0f %s, delta %s, families %v", o.kind, ip, o.requests, o.inc.Score, o.inc.Confidence, o.inc.Delta, o.inc.Families)
				for _, sg := range o.inc.Signals {
					t.Logf("   %-14s %5.1f  %s", sg.ID, sg.Weight, sg.Observed)
				}
			}
			if o.kind == os.Getenv("VEYL_REALITY_EXPLAIN") && (seed == 0 || confRank[o.conf] >= 2) {
				t.Logf("%s %s: %d requests, score %.0f %s, delta %s, families %v", o.kind, ip, o.requests, o.inc.Score, o.inc.Confidence, o.inc.Delta, o.inc.Families)
				for _, sg := range o.inc.Signals {
					t.Logf("   %-14s %5.1f  %s", sg.ID, sg.Weight, sg.Observed)
				}
			}
			a := by[o.kind]
			if a == nil {
				a = &agg{bad: o.bad}
				by[o.kind] = a
			}
			a.units++
			a.requests += o.requests
			total += o.requests
			if o.recommended {
				a.caught++
				a.reqs = append(a.reqs, o.reqsToDetect)
				a.secs = append(a.secs, int(o.timeToDetect.Seconds()))
				if !o.bad {
					harmed = append(harmed, fmt.Sprintf("seed %d %s %s", seed+1, o.kind, ip))
				}
			}
			if o.vercel {
				a.vercel++
			}
			switch o.conf {
			case model.ConfHigh:
				a.high++
			case model.ConfMedium:
				a.med++
			}
		}
	}
	med := func(v []int) string {
		if len(v) == 0 {
			return "—"
		}
		slices.Sort(v)
		return strconv.Itoa(v[len(v)/2])
	}
	kinds := make([]string, 0, len(by))
	for k := range by {
		kinds = append(kinds, k)
	}
	slices.SortFunc(kinds, func(a, b string) int {
		if by[a].bad != by[b].bad {
			return boolCmp(by[a].bad, by[b].bad)
		}
		return strings.Compare(a, b)
	})
	var sb strings.Builder
	el := time.Since(began)
	fmt.Fprintf(&sb, "\n%d seeds, normal traffic x%d: %d requests in %s (%.0f req/s generated, parsed, normalized and detected)\n", seeds, scale, total, el.Round(time.Millisecond), float64(total)/el.Seconds())
	fmt.Fprintf(&sb, "%-20s %-6s %6s %8s %7s %6s %6s %7s %8s %8s\n", "archetype", "truth", "units", "requests", "caught", "high", "medium", "vercel", "reqs→det", "secs→det")
	for _, k := range kinds {
		a := by[k]
		truth := "normal"
		if a.bad {
			truth = "ATTACK"
		}
		fmt.Fprintf(&sb, "%-20s %-6s %6d %8d %7s %6d %6d %7d %8s %8s\n", k, truth, a.units, a.requests, fmt.Sprintf("%d/%d", a.caught, a.units), a.high, a.med, a.vercel, med(a.reqs), med(a.secs))
	}
	t.Log(sb.String())
	if len(harmed) > 0 {
		t.Errorf("normal visitors Veyl would have blocked: %v", harmed)
	}
	for k, a := range by {
		if !a.bad && a.high+a.med > 0 { // normal visitors must not even reach the Incidents list
			t.Errorf("%s: %d normal clients at medium or high", k, a.high+a.med)
		}
	}
	// Floors, not targets: blocked (recommended) share per attacker, and detected (medium+) for
	// the two kept below a block on purpose (a robots.txt-ignoring crawler looks like the trap reader).
	for k, floor := range map[string]float64{"artex_full": 1, "payload_agent": 1, "low_and_slow": 0.9, "artex_stealth": 0.85, "wp_bot": 0.75, "rotating_swarm": 0.7} {
		if a := by[k]; float64(a.caught) < floor*float64(a.units) {
			t.Errorf("%s: blocked %d of %d, floor %.0f%%", k, a.caught, a.units, floor*100)
		}
	}
	for _, k := range []string{"nextjs_hunter", "trap_reader"} {
		if a := by[k]; a.high+a.med < a.units {
			t.Errorf("%s: detected %d of %d", k, a.high+a.med, a.units)
		}
	}
}

func boolCmp(a, b bool) int {
	if a == b {
		return 0
	}
	if !a {
		return -1
	}
	return 1
}
