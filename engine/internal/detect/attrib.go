package detect

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
)

// Attribution: which known attacker profile a source's requests resemble. It reads what the
// drain shows per request (path, status, timing, user agent, TLS fingerprint, tool grammar) and
// scores each profile by the weighted share of its traits present. A label for the analyst only:
// it runs after confidence is final and never changes it, so a wrong guess cannot block anyone.

type trait struct {
	name string
	w    float64
	ok   bool
	need bool // the profile is ruled out without it
}

type profile struct {
	class, name, resembles string
	traits                 []trait
}

type feats struct {
	n                     int64
	tools                 map[string]int64
	offensive             []string // distinct offensive tools, sorted
	toolKinds             int      // distinct offensive tools, a tool and its own callback service counted once
	clients               int      // distinct client kinds: browser, each tool or library
	browserUA, spoofedTLS bool
	burstRate             float64 // requests per second inside bursts
	pauses, bursts        int     // gaps of 5 s-10 min (a model thinking) and under 2 s
	medianGap             time.Duration
	notFound, wp          float64 // shares of requests
	alpha                 float64 // share of consecutive distinct paths in ascending order (wordlists)
	content               int
	maxPerFam             int64
	recon, trap           bool
	payloadOnReal         bool
	campaign              bool
	exploitPaths          bool     // known CVE exploit or web-shell paths
	payloads              []string // distinct payload classes tried, sorted
	secrets               float64  // share of requests for secret, config and backup files
	fakeCrawler           string   // a crawler the user agent claims to be, from an IP outside its published ranges
}

// claimable: crawlers whose published IP ranges Veyl loads, so a claim to be one can be checked.
var claimable = []string{"Googlebot", "bingbot", "DuckDuckBot", "Applebot", "GPTBot", "OAI-SearchBot", "ChatGPT-User", "PerplexityBot", "Perplexity-User", "CCBot"}

var wpMarkers = []string{"/wp-", "/xmlrpc.php", "/wp/"}

// unverified: the source is not inside any published crawler range, and those ranges are loaded.
func featuresOf(rs []model.RequestSample, fam map[string]int64, sigs []model.Signal, unverified bool) feats {
	f := feats{tools: map[string]int64{}}
	kinds := map[string]bool{}
	var nf, wp int64
	var gaps []time.Duration
	var burstN int64
	var burstT time.Duration
	asc, pairs := 0, 0
	for i, r := range rs {
		f.n += r.Count
		if r.Tool != "" {
			f.tools[r.Tool] += r.Count
			kinds[r.Tool] = true
		} else if isBrowserUA(r.UserAgent) {
			kinds["browser"] = true
			f.browserUA = true
			if isChromeUA(r.UserAgent) && r.JA4 != "" && !strings.HasPrefix(r.JA4, "t13d15") {
				f.spoofedTLS = true // Chrome's JA4 starts t13d15 (15 ciphers); a library claiming Chrome does not
			}
		}
		if r.Status == 404 || r.Family == "not_found" {
			nf += r.Count
		}
		for _, c := range claimable {
			if unverified && f.fakeCrawler == "" && strings.Contains(r.UserAgent, c) {
				f.fakeCrawler = c
			}
		}
		for _, m := range wpMarkers {
			if strings.HasPrefix(r.Path, m) {
				wp += r.Count
				break
			}
		}
		if r.Payload != "" && r.Status >= 200 && r.Status < 400 {
			f.payloadOnReal = true
		}
		if i == 0 {
			continue
		}
		p := rs[i-1]
		if p.Path != r.Path {
			pairs++
			if strings.ToLower(p.Path) < strings.ToLower(r.Path) {
				asc++
			}
		}
		g := r.At.Sub(p.At)
		gaps = append(gaps, g)
		switch {
		case g < 2*time.Second:
			f.bursts++
			burstN += r.Count
			burstT += g
		case g >= 5*time.Second && g <= 10*time.Minute:
			f.pauses++
		}
	}
	pc := map[string]bool{}
	for _, r := range rs {
		if r.Payload != "" && !pc[r.Payload] {
			pc[r.Payload] = true
			f.payloads = append(f.payloads, r.Payload)
		}
	}
	sort.Strings(f.payloads)
	for t := range f.tools {
		if sensor.Offensive(t) {
			f.offensive = append(f.offensive, t)
		}
	}
	sort.Strings(f.offensive)
	kinds2 := map[string]bool{}
	for _, t := range f.offensive {
		if t == "interactsh" { // Nuclei's own callback service
			t = "nuclei"
		}
		kinds2[t] = true
	}
	f.toolKinds = len(kinds2)
	f.clients = len(kinds)
	if burstN > 0 {
		f.burstRate = float64(burstN) / math.Max(burstT.Seconds(), 0.25)
	}
	if len(gaps) > 0 {
		sort.Slice(gaps, func(i, j int) bool { return gaps[i] < gaps[j] })
		f.medianGap = gaps[len(gaps)/2]
	}
	if f.n > 0 {
		f.notFound, f.wp = float64(nf)/float64(f.n), float64(wp)/float64(f.n)
		f.secrets = float64(fam["secrets"]+fam["source_disclosure"]) / float64(f.n)
	}
	if pairs >= 8 {
		f.alpha = float64(asc) / float64(pairs)
	}
	for k, c := range fam {
		if !nonContent[k] && k != sensor.TrapFamily {
			f.content++
			f.maxPerFam = max(f.maxPerFam, c)
		}
	}
	f.recon, f.trap = fam["recon_artifacts"] > 0, fam[sensor.TrapFamily] > 0
	f.campaign = hasSignal(sigs, "campaign")
	f.exploitPaths = fam["cve_exploit"] > 0 || fam["webshell"] > 0
	return f
}

func isBrowserUA(ua string) bool {
	return strings.HasPrefix(ua, "Mozilla/5.0") && (strings.Contains(ua, "AppleWebKit") || strings.Contains(ua, "Gecko/"))
}

func isChromeUA(ua string) bool {
	return strings.Contains(ua, "Chrome/") && !strings.Contains(ua, "Firefox")
}

func (f feats) has(tools ...string) bool {
	for _, t := range tools {
		if f.tools[t] > 0 {
			return true
		}
	}
	return false
}

func profiles(f feats) []profile {
	scripted := f.has("curl", "python", "go", "node", "wget", "perl")
	// What an LLM agent's traffic looks like (Theori's ARTEX case study, Stanford's ARTEMIS): bursts
	// of tool calls separated by the model reasoning, one or a few tries per idea across many
	// vulnerability classes, reconnaissance first, payloads aimed at pages that exist.
	agent := profile{class: "ai_agent", name: "AI pentest agent", traits: []trait{
		{"pauses between bursts, like a model reasoning between tool calls", 3, f.pauses >= 2 && f.bursts >= 2 || f.pauses >= 4, true},
		{"a few tries per idea across many vulnerability classes", 2.5, f.content >= 3 && f.maxPerFam <= 40, false},
		{"several payload types (" + strings.Join(f.payloads, ", ") + ")", 2.5, len(f.payloads) >= 3, false},
		{"read the site's map first (robots.txt decoy, API specs, source maps)", 2, f.recon || f.trap, false},
		{"payloads aimed at pages that exist", 2, f.payloadOnReal, false},
		{"switches clients mid-session (browser, shell, scanners)", 2, f.clients >= 2, false},
		{"not a wordlist dump: most requests hit something", 1.5, f.notFound < 0.6, false},
		{"small footprint", 1, f.n <= 400, false},
	}}
	if f.toolKinds >= 2 { // counted only when present: most agents use a browser or plain curl
		agent.traits = append(agent.traits, trait{"drives several offensive tools (" + strings.Join(f.offensive, ", ") + ")", 3, true, false})
	}
	switch {
	case len(f.offensive) >= 2:
		agent.resembles = "HexStrike AI or PentAGI (an agent driving " + strings.Join(f.offensive, ", ") + ")"
	case scripted && f.has("headless"):
		agent.resembles = "PentAGI (shell tools plus a headless browser)"
	case scripted:
		agent.resembles = "PentAGI or CAI (curl and scripts from an agent's shell)"
	case f.notFound >= 0.4:
		agent.resembles = "ARTEX, default enumeration"
	case f.n <= 60 || f.medianGap >= 20*time.Second:
		agent.resembles = "ARTEX tuned for stealth, XBOW or Strix"
	default:
		agent.resembles = "ARTEX, full playbook"
	}
	for _, a := range [][2]string{{"artex", "ARTEX"}, {"hexstrike", "HexStrike AI"}, {"pentagi", "PentAGI"}, {"cyberstrikeai", "CyberStrikeAI"}, {"neurosploit", "NeuroSploit"}} {
		if f.has(a[0]) { // the framework's own user agent, left at its default
			agent.traits = append(agent.traits, trait{"identifies itself as " + a[1] + " in its user agent", 6, true, false})
			agent.resembles = a[1] + " (self-identified)"
		}
	}
	return []profile{
		agent,
		{class: "exploit_bot", name: "Mass-exploitation bot", resembles: "a Mirai-style or web-shell hunting botnet", traits: []trait{
			{"known CVE exploit or web-shell paths", 4, f.exploitPaths, true},
			{"a short run: a list of exploits, fired and gone", 2, f.n <= 60, true},
			{"never looked at the site itself", 1, !f.recon && !f.trap && !f.payloadOnReal, false},
			{"no pauses between requests", 1, f.pauses <= 1, false},
		}},
		{class: "template_scanner", name: "Template scanner", resembles: "Nuclei", traits: []trait{
			{"Nuclei's user agent or interactsh callback domains", 5, f.has("nuclei", "interactsh"), false},
			{"one tool", 0, f.toolKinds <= 1, true},
			{"machine speed (5+ requests per second)", 2, f.burstRate >= 5, true},
			{"checks across 4+ unrelated vulnerability classes", 2, f.content >= 4, true},
			{"no pauses: templates run back to back", 1, f.pauses <= 1, false},
		}},
		{class: "dir_bruteforce", name: "Directory brute-forcer", resembles: toolList(f, "ffuf, gobuster, dirsearch or feroxbuster", "ffuf", "gobuster", "dirsearch", "feroxbuster", "dirbuster", "wfuzz"), traits: []trait{
			{"a brute-forcing tool's user agent", 3, f.has("ffuf", "gobuster", "dirsearch", "feroxbuster", "dirbuster", "wfuzz"), false},
			{"mostly 404s: guessing paths from a wordlist", 2.5, f.notFound >= 0.6, false},
			{"paths in alphabetical order, as wordlists are", 3, f.alpha >= 0.7, false},
			{"faster than a person browses (1+ missing page per second)", 1.5, f.burstRate >= 1, false},
			{"one tool", 0, f.toolKinds <= 1, true},
		}},
		{class: "sqli_tool", name: "SQL injection tool", resembles: "sqlmap", traits: []trait{
			{"sqlmap's user agent or payload grammar (4-digit tautologies, 0x71 markers)", 6, f.has("sqlmap"), true},
			{"injection payloads in parameters", 2, f.payloadOnReal, false},
			{"one payload type, repeated", 1, len(f.payloads) <= 1, false},
			{"one tool", 0, f.toolKinds <= 1, true},
		}},
		{class: "cms_scanner", name: "WordPress scanner", resembles: toolList(f, "WPScan or a WordPress exploit bot", "wpscan"), traits: []trait{
			{"mostly WordPress paths", 5, f.wp >= 0.3, true},
			{"a scan, not a stray request", 0, f.n >= 5, true},
			{"WPScan's user agent", 2, f.has("wpscan"), false},
			{"one tool", 0, f.toolKinds <= 1, true},
			{"fast and narrow", 1, f.burstRate >= 1 && f.content <= 4, false},
		}},
		{class: "vuln_scanner", name: "Vulnerability scanner", resembles: toolList(f, "Nikto, Burp Suite, ZAP, Acunetix or Nessus", "nikto", "burp", "zap", "acunetix", "nessus", "invicti", "openvas", "arachni", "w3af", "dalfox", "commix", "xsstrike", "jaeles", "whatweb"), traits: []trait{
			{"a scanner's user agent or callback domain", 5, f.has("nikto", "burp", "zap", "acunetix", "nessus", "invicti", "openvas", "arachni", "w3af", "dalfox", "commix", "xsstrike", "jaeles", "whatweb"), true},
			{"checks across 4+ unrelated vulnerability classes", 2, f.content >= 4, false},
			{"machine speed (5+ requests per second)", 1, f.burstRate >= 5, false},
			{"one tool", 0, f.toolKinds <= 1, true},
		}},
		{class: "secrets_harvester", name: "Secret-file harvester", resembles: "a script sweeping for .env files, git configs, keys and backups", traits: []trait{
			{"mostly secret, config and backup files", 4, f.secrets >= 0.6, true},
			{"machine speed (1+ request per second)", 2, f.burstRate >= 1, true},
			{"never looked at the site itself", 1, !f.recon && !f.trap && !f.payloadOnReal, false},
			{"one tool", 0, f.toolKinds <= 1, true},
		}},
		{class: "fake_crawler", name: "Impersonated crawler", resembles: "a scanner wearing " + f.fakeCrawler + "'s user agent", traits: []trait{
			{"claims to be " + f.fakeCrawler + " from an IP outside its published ranges", 5, f.fakeCrawler != "", true},
			{"asked for files no crawler is linked to", 2, f.content >= 2, false},
		}},
		{class: "slow_scanner", name: "Low-and-slow scanner", resembles: "a throttled scanner or a patient agent", traits: []trait{
			{"minutes between requests, under any rate limit", 3, f.medianGap >= time.Minute, true},
			{"only high-value files (secrets, backups)", 2, f.content <= 2 && len(f.payloads) == 0 && !f.recon, true},
			{"a long session with few requests", 1, f.n <= 60, false},
		}},
	}
}

// distributedProfile is the fallback when nothing above fits: a playbook spread thin over many IPs.
func distributedProfile(f feats) profile {
	return profile{class: "distributed", name: "Distributed scanner", resembles: "a botnet, or one tool rotating proxies", traits: []trait{
		{"same probe pattern from 3+ other IPs", 4, f.campaign, true},
		{"few requests from this IP", 2, f.n <= 15, true},
		{"spoofed browser (TLS fingerprint is not the claimed browser's)", 1, f.spoofedTLS, false},
	}}
}

// toolList names the observed tool when there is one, else the generic description.
func toolList(f feats, generic string, tools ...string) string {
	for _, t := range tools {
		if f.tools[t] > 0 {
			return t
		}
	}
	return generic
}

type scored struct {
	p     profile
	match int
	got   []string
}

func score(p profile) scored {
	var tot, hit float64
	var got []string
	for _, t := range p.traits {
		tot += t.w
		if t.ok {
			hit += t.w
			if t.w > 0 {
				got = append(got, t.name)
			}
		} else if t.need {
			return scored{p: p}
		}
	}
	return scored{p, int(math.Round(100 * hit / tot)), got}
}

// attribute returns the best-matching profile: one with every required trait and at least 60% of
// its weighted traits. Distributed is the fallback, because what an IP did says more than how
// many others did it. nil when nothing fits: an honest "unknown" beats a forced label.
func attribute(rs []model.RequestSample, fam map[string]int64, sigs []model.Signal, unverified bool) *model.Attribution {
	if len(rs) == 0 {
		return nil
	}
	f := featuresOf(rs, fam, sigs, unverified)
	var all []scored
	for _, p := range profiles(f) {
		all = append(all, score(p))
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].match > all[j].match })
	best := all[0]
	if best.match < 60 {
		if d := score(distributedProfile(f)); d.match >= 60 {
			best = d
		} else {
			return nil
		}
	}
	a := &model.Attribution{Class: best.p.class, Name: best.p.name, Resembles: best.p.resembles, Match: best.match, Traits: best.got}
	if strings.HasSuffix(a.Resembles, "(self-identified)") { // its own default user agent: near-certain, though spoofable
		a.Match = max(a.Match, 90)
	}
	if f.spoofedTLS && best.p.class != "distributed" {
		a.Traits = append(a.Traits, "claims to be Chrome, but its TLS fingerprint is not Chrome's")
	}
	if f.campaign && best.p.class != "distributed" {
		a.Traits = append(a.Traits, "the same pattern came from 3+ other IPs")
	}
	if r := all[1]; r.p.class != best.p.class && r.match >= 60 && best.match-r.match < 20 {
		a.RunnerUp = fmt.Sprintf("%s %d%%", r.p.name, r.match)
	}
	return a
}
