// Package sensor compiles Veyl "sensor rules": log-only Vercel WAF custom rules whose
// matches surface in the free firewall events API as per-source aggregates.
//
// Why this exists: GET /v1/security/firewall/events only reports traffic that matched a
// policy. Allowed traffic that matched nothing is invisible. A log rule never changes
// how a request is handled (rule execution continues after log), but makes a narrowly
// defined slice of traffic observable per source IP, at no cost, with no proxy.
package sensor

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/franciscogfsm/Veyl/engine/internal/vercel"
)

const (
	GuardPrefix = "veyl:guard:"
	Prefix      = "veyl:sensor:"
	EnforceName = "veyl:enforce"
	MiscFamily  = "misc"
)

type Family struct {
	ID           string
	Title        string
	Description  string
	Weight       float64 // contribution to risk when observed
	Value        int     // keep-priority when rule capacity is scarce (higher = keep separate)
	Experimental bool    // relies on condition semantics validated only against the OpenAPI schema
	Promotable   bool    // precise enough to become a native guard rule (deny + persistent action)
	Lookalike    bool    // ordinary users occasionally produce it (search terms quoting payloads): never merged, never links sources alone
	DrainOnly    bool    // matched only from Log Drain requests (package sigs); never compiled into a Vercel rule
	Groups       []vercel.ConditionGroup
}

func anyOf(typ, op string, values ...string) []vercel.ConditionGroup {
	gs := make([]vercel.ConditionGroup, 0, len(values))
	for _, v := range values {
		gs = append(gs, vercel.ConditionGroup{Conditions: []vercel.Condition{{Type: typ, Op: op, Value: v}}})
	}
	return gs
}

// PayloadPattern matches exploit payloads in a decoded parameter value. Written in the
// PCRE/RE2 common subset so the same expression is unit-tested in Go and runs in Vercel's WAF.
// No inline flags: Vercel rejects "(?i)" as an invalid rule (verified 2026-12-07); its operators are case-insensitive.
const PayloadPattern = `(\bunion\b[\s\S]{0,40}\bselect\b|'\s*(or|and)\s*'?\d*'?\s*=|\b(or|and)\s+\d+\s*=\s*\d+|\b(sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay|<\s*/\s*script|<\s*script[^>]*\ssrc|<[^>]*\son[a-z]+\s*=|javascript\s*:|\{\{[^}]*\}\}|\$\{[^}]*\}|<%=|169\.254\.169\.254|metadata\.google\.internal|\b(file|php|gopher|dict|expect)://|\.\./\.\./|/etc/passwd|/proc/self/)`

// HeaderPayloadPattern matches injection syntax in headers whose legitimate values are tokens
// ("en-US,en;q=0.9", "example.com:443"): any quote, bracket, shell or template character is an attack.
const HeaderPayloadPattern = "['\"<>$(){}`|\\\\]|\\.\\./"

// AlgNonePattern matches the base64 of an unsigned JWT header ({"alg":"none"} and {"typ":"JWT","alg":"none"});
// Vercel operators are case-insensitive, so "None" and "NONE" match too.
const AlgNonePattern = `eyJhbGciOiJub25l|eyJ0eXAiOiJKV1QiLCJhbGciOiJub25l`

// headerExists names the header in key; Vercel rejects an "ex" header condition without one.
func headerExists(keys ...string) []vercel.ConditionGroup {
	gs := make([]vercel.ConditionGroup, 0, len(keys))
	for _, k := range keys {
		gs = append(gs, vercel.ConditionGroup{Conditions: []vercel.Condition{{Type: "header", Key: k, Op: "ex"}}})
	}
	return gs
}

func headerRe(pattern string, keys ...string) []vercel.ConditionGroup {
	gs := make([]vercel.ConditionGroup, 0, len(keys))
	for _, k := range keys {
		gs = append(gs, vercel.ConditionGroup{Conditions: []vercel.Condition{{Type: "header", Key: k, Op: "re", Value: pattern}}})
	}
	return gs
}

func queryPayload(keys ...string) []vercel.ConditionGroup {
	gs := make([]vercel.ConditionGroup, 0, len(keys))
	for _, k := range keys {
		gs = append(gs, vercel.ConditionGroup{Conditions: []vercel.Condition{{Type: "query", Key: k, Op: "re", Value: PayloadPattern}}})
	}
	return gs
}

func join(gs ...[]vercel.ConditionGroup) []vercel.ConditionGroup {
	var out []vercel.ConditionGroup
	for _, g := range gs {
		out = append(out, g...)
	}
	return out
}

// Families are ordered generic -> specific. Vercel reports only the LAST matched log
// rule for a request, so the most specific (highest-signal) family must run last.
var Families = []Family{
	{
		ID: "not_found", Title: "Enumeration (404 responses)", Weight: 6, Value: 3, DrainOnly: true, // Vercel refuses response_code in rules: the WAF runs before the response
		Description: "Requests answered with 404. Wide 404 bursts from one source indicate path enumeration.",
		Groups:      []vercel.ConditionGroup{{Conditions: []vercel.Condition{{Type: "response_code", Op: "eq", Value: "404"}}}},
	},
	{
		ID: "auth_failure", Title: "Authorization failures (401/403)", Weight: 8, Value: 4, DrainOnly: true,
		Description: "Requests answered with 401 or 403. Repeated failures indicate credential or access probing.",
		Groups:      []vercel.ConditionGroup{{Conditions: []vercel.Condition{{Type: "response_code", Op: "inc", Value: []string{"401", "403"}}}}},
	},
	{
		ID: "scanner_tooling", Title: "Offensive tooling user agents", Weight: 5, Value: 2,
		Description: "User agents of common open-source scanners. Weak on its own: trivially spoofed or removed.",
		Groups: anyOf("user_agent", "sub", "sqlmap", "nikto", "nuclei", "masscan", "zgrab", "gobuster", "ffuf",
			"dirbuster", "wpscan", "feroxbuster", "dirsearch", "whatweb", "nmap", "acunetix", "openvas",
			"commix", "wfuzz", "hydra", "nessus", "netsparker", "xsstrike", "arachni", "jaeles"), // 25 groups: the rule maximum
	},
	{
		ID: "admin_probe", Title: "Admin & framework probing", Weight: 14, Value: 6,
		Description: "Requests for admin panels and framework endpoints rarely present on Vercel deployments.",
		Groups: anyOf("path", "pre", "/wp-admin", "/wp-login.php", "/xmlrpc.php", "/phpmyadmin", "/pma/",
			"/administrator", "/actuator", "/server-status", "/cgi-bin/", "/manager/html", "/solr/", "/jenkins",
			"/console", "/HNAP1", "/boaform", "/vendor/phpunit", "/telescope", "/_profiler", "/debug/pprof"),
	},
	{
		// LLM pentest agents start from API descriptions and JavaScript: specs, GraphQL schema
		// introspection and production source maps. Developers fetch these too, so context only.
		ID: "recon_artifacts", Title: "API specs, schema introspection & source maps", Weight: 12, Value: 5,
		Description: "Requests for OpenAPI/Swagger specs, GraphQL introspection and JavaScript source maps: the map an agent reads before testing an API.",
		Groups: join(
			anyOf("path", "suf", "/swagger.json", "/openapi.json", "/openapi.yaml", "/swagger.yaml", "/api-docs", "/v2/api-docs", "/v3/api-docs", "/swagger-ui.html", ".js.map"),
			[]vercel.ConditionGroup{{Conditions: []vercel.Condition{{Type: "query", Key: "query", Op: "sub", Value: "__schema"}}}},
		),
	},
	{
		ID: "source_disclosure", Title: "Backup & source disclosure", Weight: 16, Value: 7, Promotable: true,
		Description: "Requests for backup, dump and editor-artifact files that leak source or data.",
		Groups:      anyOf("path", "suf", ".bak", ".old", ".orig", ".swp", ".sql", ".sql.gz", ".tar.gz", "~", ".save", "/backup.zip", "/dump.zip"),
	},
	{
		ID: "traversal_injection", Title: "Traversal & injection markers", Weight: 22, Value: 9, Experimental: true, Promotable: true,
		Description: "Path traversal and injection payload markers in the raw request path.",
		// All operators are case-insensitive, so one spelling per marker.
		// Two-level or raw "/../" (browsers normalise dot segments) and closed script tags: a search for
		// "../docs" or "<script> tag" is text, not an attack.
		Groups: anyOf("raw_path", "sub", "/../", "..%2f..%2f", "%2e%2e", "/etc/passwd", "${jndi", "%24%7bjndi", "</script", "%3c/script", "%3c%2fscript", "union%20select"),
	},
	{
		// AI pentest agents (ARTEX tuned, Strix, XBOW) test vulnerabilities on real endpoints through
		// parameters rather than guessing files. Query conditions need a key, so the most common
		// parameter names carry one PCRE each. Unsigned JWTs moved to framework_probe: they are not lookalikes.
		ID: "exploit_payload", Title: "Exploit payloads in parameters", Weight: 22, Value: 8, Experimental: true, Promotable: true, Lookalike: true,
		Description: "SQL injection, XSS, template injection, SSRF and file-wrapper payloads in common query parameters.",
		Groups:      queryPayload("id", "q", "query", "search", "s", "url", "redirect", "next", "file", "page", "path", "callback"),
	},
	{
		// Headers are invisible in Log Drains, so header attacks are only seen here, at the edge.
		// Internal framework headers (Next.js middleware bypass CVE-2025-29927, cache poisoning
		// CVE-2024-46982), path-override headers, payloads in headers that never hold free text, and
		// unsigned (alg none) JWTs. Browsers and API clients never send any of these.
		ID: "framework_probe", Title: "Framework internals & header attacks", Weight: 24, Value: 9, Experimental: true, Promotable: true,
		Description: "Internal Next.js headers from outside (middleware bypass, cache poisoning), path-override headers, injection payloads in headers and unsigned JWTs.",
		Groups: join(
			headerExists("x-middleware-subrequest", "x-now-route-matches", "x-original-url", "x-rewrite-url"),
			headerRe(HeaderPayloadPattern, "accept-language", "x-forwarded-host"),
			headerRe(AlgNonePattern, "authorization", "cookie"),
		),
	},
	{
		ID: "secrets", Title: "Secret & credential file access", Weight: 30, Value: 10, Promotable: true,
		Description: "Requests for files that only exist to hold credentials: .env, .git, cloud keys, AI coding-tool configs.",
		Groups: join(
			anyOf("path", "suf", "/.env", ".env.local", ".env.production", ".env.backup", "/.git/config", "/.git/HEAD",
				"/.aws/credentials", "/.npmrc", "/.htpasswd", "/id_rsa", "/.DS_Store", "/wp-config.php", "/.docker/config.json",
				"/config/secrets.yml", "/.ssh/authorized_keys", ".env.development",
				// AI coding-tool configs: hold API keys and MCP server tokens, never served by a site.
				"/.mcp.json", "/.cursor/mcp.json", "/.claude/settings.local.json", "/.vscode/sftp.json"),
			anyOf("path", "pre", "/.git/", "/.svn/", "/.hg/"),
		),
	},
}

// DrainFamilies are detected from Log Drain requests by package sigs, with signature lists far
// larger than Vercel rules allow. They never become rules or guards.
var DrainFamilies = []Family{
	{ID: "webshell", Title: "Web shell probing", Weight: 22, Promotable: true, DrainOnly: true,
		Description: "Requests for the file names of known web shells and backdoors, looking for a site someone already compromised."},
	{ID: "oob_callback", Title: "Out-of-band callback domains", Weight: 24, Promotable: true, DrainOnly: true,
		Description: "Payloads pointing at interaction-capture services (interactsh, Burp Collaborator, dnslog): blind SSRF, injection and Log4Shell testing."},
	{ID: "protocol_abuse", Title: "Verb, cache & encoding tricks", Weight: 22, Promotable: true, DrainOnly: true,
		Description: "WebDAV and debug HTTP methods (PROPFIND, TRACE), web cache deception (/api/settings/profile.css, /account;.css) and null-byte extension confusion (/admin%00.css)."},
	{ID: "cve_exploit", Title: "Known CVE exploit paths", Weight: 26, Promotable: true, DrainOnly: true,
		Description: "Exact request paths of public exploits for known CVEs (Sigma, CrowdSec and CISA KEV classics), for software the site does not run."},
	{ID: "attack_marker", Title: "Attack tool & AI agent markers", Weight: 30, Promotable: true, DrainOnly: true,
		Description: "User agents and probe markers that AI pentest frameworks and attack tools put in their own requests (ARTEX, HexStrike, PentAGI, CyberStrikeAI and others)."},
}

var byID = func() map[string]Family {
	m := map[string]Family{}
	for _, f := range DrainFamilies {
		m[f.ID] = f
	}
	for _, f := range Families {
		m[f.ID] = f
	}
	return m
}()

func Get(id string) (Family, bool) { f, ok := byID[id]; return f, ok }

// PlanLimits are documented per-project custom rule limits.
// Source: vercel.com/docs/vercel-firewall/vercel-waf/usage-and-pricing
var PlanLimits = map[string]int{"hobby": 3, "pro": 40, "pro_priority": 100, "enterprise": 250, "enterprise_priority": 500}

// HobbyIPBlocks is Hobby's project IP block limit (same source). IP blocks are free on every
// plan and do not count against custom rules.
const HobbyIPBlocks = 10

// EnforceViaIPBlocks: on a 3-rule plan, a veyl:enforce rule would cost a third of detection,
// so enforcement uses project IP blocks instead and every rule slot goes to sensors.
func EnforceViaIPBlocks(ruleLimit int) bool { return ruleLimit > 0 && ruleLimit <= PlanLimits["hobby"] }

// IsVeylIPBlock reports whether a project IP block was written by Veyl (marked in its notes).
func IsVeylIPBlock(b vercel.IPRule) bool { return strings.HasPrefix(b.Notes, EnforceName) }

const maxGroupsPerRule = 25 // OpenAPI: conditionGroup maxItems 25

// CompiledRule is a desired sensor rule plus the families it attributes to.
type CompiledRule struct {
	Rule     vercel.Rule
	Families []string
}

// Plan describes what fits in the customer's remaining rule capacity.
type Plan struct {
	Limit       int            `json:"limit"`
	UsedByOther int            `json:"usedByOther"`
	Reserved    int            `json:"reservedForEnforcement"`
	Rules       []CompiledRule `json:"-"`
	Separate    []string       `json:"separateFamilies"`
	Merged      []string       `json:"mergedFamilies"`
	Dropped     []string       `json:"droppedGroups,omitempty"`
	Warnings    []string       `json:"warnings"`
	Trap        string         `json:"trap,omitempty"` // decoy path, when its rule fits
}

// TrapFamily is the per-project decoy: a secret path published only as a robots.txt Disallow
// line. Honest crawlers obey Disallow and never fetch it; reconnaissance tools and AI agents
// read robots.txt for paths worth trying. Nothing links to it, so a hit is deliberate.
const TrapFamily = "trap"

// TrapPath derives the decoy from the project's private random Veyl ID: unguessable, nothing to store.
func TrapPath(projectID string) string {
	h := sha256.Sum256([]byte("veyl-trap:" + projectID))
	return "/internal-api-" + hex.EncodeToString(h[:5])
}

// AddTrap appends the decoy rule only into a free rule slot, so it never displaces a sensor.
func (p *Plan) AddTrap(projectID string) {
	if p.Limit-p.UsedByOther-p.Reserved <= len(p.Rules) {
		p.Warnings = append(p.Warnings, "no free rule slot for the robots.txt trap")
		return
	}
	p.Trap = TrapPath(projectID)
	p.Rules = append(p.Rules, CompiledRule{Rule: logRule(TrapFamily, "Decoy path listed only in robots.txt Disallow; nothing links to it.", anyOf("path", "pre", p.Trap)), Families: []string{TrapFamily}})
	p.Separate = append(p.Separate, TrapFamily)
}

// Compile plans sensor rules within capacity. It never plans to remove a customer rule.
// usedByOther counts every existing rule that is not Veyl-owned.
func Compile(limit, usedByOther int, reserveEnforce bool, enabled []string) Plan {
	p := Plan{Limit: limit, UsedByOther: usedByOther}
	if reserveEnforce {
		p.Reserved = 1
	}
	avail := limit - usedByOther - p.Reserved
	fams := selectFamilies(enabled)
	if avail <= 0 || len(fams) == 0 {
		p.Warnings = append(p.Warnings, "no custom rule capacity available for sensors; running on provider events only")
		return p
	}
	// Keep the most valuable families separate; merge the rest into one misc rule.
	sep := fams
	var merged []Family
	if len(fams) > avail {
		byValue := append([]Family(nil), fams...)
		sort.SliceStable(byValue, func(i, j int) bool { return byValue[i].Value > byValue[j].Value })
		// The most valuable family first, then families that cannot share a rule (lookalikes), then
		// by value. Mergeable high-precision families go into the shared rule.
		keep := map[string]bool{}
		for i, f := range byValue {
			if len(keep) < avail-1 && (i == 0 || f.Promotable && f.Lookalike) {
				keep[f.ID] = true
			}
		}
		for _, f := range byValue {
			if len(keep) < avail-1 {
				keep[f.ID] = true
			}
		}
		sep = nil
		var dropped []string
		for _, f := range fams { // preserve generic->specific order
			switch {
			case keep[f.ID]:
				sep = append(sep, f)
			case !f.Promotable || f.Lookalike: // merging 404s, 401s, /admin hits or search-term lookalikes with probes would drown the probe signal
				dropped = append(dropped, f.ID)
			default:
				merged = append(merged, f)
			}
		}
		if len(merged) == 1 { // a lone family keeps its own name and attribution
			sep, merged = append(sep, merged[0]), nil
		}
		if len(merged) > 0 {
			p.Warnings = append(p.Warnings, fmt.Sprintf("only %d rule slots available: %d content families share one rule and lose per-family attribution", avail, len(merged)))
		}
		if len(dropped) > 0 {
			p.Warnings = append(p.Warnings, "not installed for lack of capacity: "+strings.Join(dropped, ", "))
		}
	}
	if len(merged) > 0 {
		var groups []vercel.ConditionGroup
		var ids []string
		// Most valuable first, so the 25-group cut falls on what drains also see (paths), not on headers.
		slices.SortStableFunc(merged, func(a, b Family) int { return b.Value - a.Value })
		for _, f := range merged {
			groups = append(groups, f.Groups...)
			ids = append(ids, f.ID)
			p.Merged = append(p.Merged, f.ID)
		}
		if len(groups) > maxGroupsPerRule {
			for _, g := range groups[maxGroupsPerRule:] {
				p.Dropped = append(p.Dropped, describe(g))
			}
			groups = groups[:maxGroupsPerRule]
			p.Warnings = append(p.Warnings, fmt.Sprintf("%d conditions dropped from the merged rule (25 group limit)", len(p.Dropped)))
		}
		p.Rules = append(p.Rules, CompiledRule{Rule: logRule(MiscFamily, "Merged sensor families: "+strings.Join(ids, ", "), groups), Families: ids})
	}
	for _, f := range sep {
		p.Rules = append(p.Rules, CompiledRule{Rule: logRule(f.ID, f.Description, f.Groups), Families: []string{f.ID}})
		p.Separate = append(p.Separate, f.ID)
	}
	return p
}

func selectFamilies(enabled []string) []Family {
	want := map[string]bool{}
	for _, id := range enabled {
		want[id] = true
	}
	var out []Family
	for _, f := range Families {
		if !f.DrainOnly && (len(enabled) == 0 || want[f.ID]) {
			out = append(out, f)
		}
	}
	return out
}

func logRule(id, desc string, groups []vercel.ConditionGroup) vercel.Rule {
	d := "Veyl sensor (log only, never blocks). " + desc
	if len(d) > 256 {
		d = d[:256]
	}
	return vercel.Rule{
		Name:           Prefix + id,
		Description:    d,
		Active:         true,
		ConditionGroup: groups,
		Action:         vercel.RuleAction{Mitigate: &vercel.Mitigate{Action: "log"}},
	}
}

func describe(g vercel.ConditionGroup) string {
	var parts []string
	for _, c := range g.Conditions {
		parts = append(parts, fmt.Sprintf("%s %s %v", c.Type, c.Op, c.Value))
	}
	return strings.Join(parts, " AND ")
}

// FamilyFromRuleName maps a reported rule name back to a sensor family.
func FamilyFromRuleName(name string) (string, bool) {
	if strings.HasPrefix(name, Prefix) {
		return strings.TrimPrefix(name, Prefix), true
	}
	return "", false
}

// IsVeylRule reports whether a rule is owned by Veyl. Veyl never edits anything else.
func IsVeylRule(name string) bool {
	return strings.HasPrefix(name, Prefix) || strings.HasPrefix(name, GuardPrefix) || name == EnforceName
}

// GuardRequestOnly denies matching requests without blocking the source IP. It is the
// SEO-safe default: a crawler that follows one spam link to /.env gets that request
// denied, not a site-wide ban. IP blocking stays with the high-confidence detection path.
const GuardRequestOnly = "request"

// GuardDurations are the options Veyl offers: request-only, or a persistent-action window.
// The API types actionDuration as a free string; the windows mirror the dashboard's options.
var GuardDurations = []string{GuardRequestOnly, "5m", "15m", "1h", "6h", "1d"}

// GuardRule compiles a promotable family into a native deny rule with a persistent
// action: Vercel blocks the triggering IP for the duration and expires it natively,
// so enforcement stays bounded even if Veyl is offline.
// exclude (allowlisted IPs/CIDRs) is ANDed into every group as a negated ip_address
// condition: guards run natively at the edge and never see Veyl's allowlist otherwise.
func GuardRule(f Family, duration string, active bool, exclude []string) vercel.Rule {
	groups := f.Groups
	if len(exclude) > 0 {
		groups = make([]vercel.ConditionGroup, len(f.Groups))
		for i, g := range f.Groups {
			cs := append([]vercel.Condition(nil), g.Conditions...)
			// AND of negated lists = "not in any list". 75 values per condition, 65 conditions per group.
			for rest := exclude; len(rest) > 0 && len(cs) < 65; {
				n := min(75, len(rest))
				cs = append(cs, vercel.Condition{Type: "ip_address", Op: "inc", Neg: true, Value: rest[:n]})
				rest = rest[n:]
			}
			groups[i] = vercel.ConditionGroup{Conditions: cs}
		}
	}
	r := vercel.Rule{
		Name:           GuardPrefix + f.ID,
		Description:    "Veyl guard: denies " + f.Title + " requests only; the source is not blocked. Allowlist excluded.",
		Active:         active,
		ConditionGroup: groups,
		Action:         vercel.RuleAction{Mitigate: &vercel.Mitigate{Action: "deny"}},
	}
	if duration != GuardRequestOnly {
		d := duration
		r.Action.Mitigate.ActionDuration = &d
		r.Description = "Veyl guard: denies " + f.Title + " and blocks the source for " + duration + " (native persistent action, expires without Veyl). Allowlist and verified crawlers excluded."
	}
	return r
}
