// Package sensor compiles Veyl "sensor rules": log-only Vercel WAF custom rules whose
// matches surface in the free firewall events API as per-source aggregates.
//
// Why this exists: GET /v1/security/firewall/events only reports traffic that matched a
// policy. Allowed traffic that matched nothing is invisible. A log rule never changes
// how a request is handled (rule execution continues after log), but makes a narrowly
// defined slice of traffic observable per source IP, at no cost, with no proxy.
package sensor

import (
	"fmt"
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
	Groups       []vercel.ConditionGroup
}

func anyOf(typ, op string, values ...string) []vercel.ConditionGroup {
	gs := make([]vercel.ConditionGroup, 0, len(values))
	for _, v := range values {
		gs = append(gs, vercel.ConditionGroup{Conditions: []vercel.Condition{{Type: typ, Op: op, Value: v}}})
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
		ID: "not_found", Title: "Enumeration (404 responses)", Weight: 6, Value: 3, Experimental: true,
		Description: "Requests answered with 404. Wide 404 bursts from one source indicate path enumeration.",
		Groups:      []vercel.ConditionGroup{{Conditions: []vercel.Condition{{Type: "response_code", Op: "eq", Value: "404"}}}},
	},
	{
		ID: "auth_failure", Title: "Authorization failures (401/403)", Weight: 8, Value: 4, Experimental: true,
		Description: "Requests answered with 401 or 403. Repeated failures indicate credential or access probing.",
		Groups:      []vercel.ConditionGroup{{Conditions: []vercel.Condition{{Type: "response_code", Op: "inc", Value: []string{"401", "403"}}}}},
	},
	{
		ID: "scanner_tooling", Title: "Offensive tooling user agents", Weight: 5, Value: 2,
		Description: "User agents of common open-source scanners. Weak on its own: trivially spoofed or removed.",
		Groups: anyOf("user_agent", "sub", "sqlmap", "nikto", "nuclei", "masscan", "zgrab", "gobuster", "ffuf",
			"dirbuster", "wpscan", "feroxbuster", "dirsearch", "whatweb", "nmap", "acunetix", "openvas"),
	},
	{
		ID: "admin_probe", Title: "Admin & framework probing", Weight: 14, Value: 6,
		Description: "Requests for admin panels and framework endpoints rarely present on Vercel deployments.",
		Groups: anyOf("path", "pre", "/wp-admin", "/wp-login.php", "/xmlrpc.php", "/phpmyadmin", "/pma/",
			"/administrator", "/actuator", "/server-status", "/cgi-bin/", "/manager/html", "/solr/", "/jenkins",
			"/console", "/HNAP1", "/boaform", "/vendor/phpunit", "/telescope", "/_profiler", "/debug/pprof"),
	},
	{
		ID: "source_disclosure", Title: "Backup & source disclosure", Weight: 16, Value: 7, Promotable: true,
		Description: "Requests for backup, dump and editor-artifact files that leak source or data.",
		Groups:      anyOf("path", "suf", ".bak", ".old", ".orig", ".swp", ".sql", ".sql.gz", ".tar.gz", "~", ".save", "/backup.zip", "/dump.zip"),
	},
	{
		ID: "traversal_injection", Title: "Traversal & injection markers", Weight: 22, Value: 9, Experimental: true, Promotable: true,
		Description: "Path traversal and injection payload markers in the raw request path.",
		Groups: anyOf("raw_path", "sub", "../", "..%2f", "..%2F", "%2e%2e", "%2E%2E", "/etc/passwd", "${jndi",
			"%24%7Bjndi", "%24%7bjndi", "<script", "%3Cscript", "%3cscript", "union%20select", "UNION%20SELECT"),
	},
	{
		ID: "secrets", Title: "Secret & credential file access", Weight: 30, Value: 10, Promotable: true,
		Description: "Requests for files that only exist to hold credentials: .env, .git, cloud keys.",
		Groups: join(
			anyOf("path", "suf", "/.env", ".env.local", ".env.production", ".env.backup", "/.git/config", "/.git/HEAD",
				"/.aws/credentials", "/.npmrc", "/.htpasswd", "/id_rsa", "/.DS_Store", "/wp-config.php", "/.docker/config.json",
				"/config/secrets.yml", "/.ssh/authorized_keys"),
			anyOf("path", "pre", "/.git/", "/.svn/", "/.hg/"),
		),
	},
}

var byID = func() map[string]Family {
	m := map[string]Family{}
	for _, f := range Families {
		m[f.ID] = f
	}
	return m
}()

func Get(id string) (Family, bool) { f, ok := byID[id]; return f, ok }

// PlanLimits are documented per-project custom rule limits.
// Source: vercel.com/docs/vercel-firewall/vercel-waf/usage-and-pricing
var PlanLimits = map[string]int{"hobby": 3, "pro": 40, "pro_priority": 100, "enterprise": 250, "enterprise_priority": 500}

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
		keep := map[string]bool{}
		for _, f := range byValue[:avail-1] {
			keep[f.ID] = true
		}
		sep = nil
		for _, f := range fams { // preserve generic->specific order
			if keep[f.ID] {
				sep = append(sep, f)
			} else {
				merged = append(merged, f)
			}
		}
		p.Warnings = append(p.Warnings, fmt.Sprintf("only %d rule slots available: %d families share one rule and lose per-family attribution", avail, len(merged)))
	}
	if len(merged) > 0 {
		var groups []vercel.ConditionGroup
		var ids []string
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
	if len(enabled) == 0 {
		return Families
	}
	want := map[string]bool{}
	for _, id := range enabled {
		want[id] = true
	}
	var out []Family
	for _, f := range Families {
		if want[f.ID] {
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

// GuardDurations are the persistent-action windows Veyl offers. The API types
// actionDuration as a free string; these mirror the dashboard's options.
var GuardDurations = []string{"5m", "15m", "1h", "6h", "1d"}

// GuardRule compiles a promotable family into a native deny rule with a persistent
// action: Vercel blocks the triggering IP for the duration and expires it natively,
// so enforcement stays bounded even if Veyl is offline.
// exclude (allowlisted IPs/CIDRs) is ANDed into every group as a negated ip_address
// condition: guards run natively at the edge and never see Veyl's allowlist otherwise.
func GuardRule(f Family, duration string, active bool, exclude []string) vercel.Rule {
	d := duration
	groups := f.Groups
	if len(exclude) > 0 {
		if len(exclude) > 75 {
			exclude = exclude[:75] // shortcut: one condition holds 75 values; larger allowlists need a shared condition
		}
		groups = make([]vercel.ConditionGroup, len(f.Groups))
		for i, g := range f.Groups {
			cs := append(append([]vercel.Condition(nil), g.Conditions...), vercel.Condition{Type: "ip_address", Op: "inc", Neg: true, Value: exclude})
			groups[i] = vercel.ConditionGroup{Conditions: cs}
		}
	}
	return vercel.Rule{
		Name:           GuardPrefix + f.ID,
		Description:    "Veyl guard: denies " + f.Title + " and blocks the source for " + duration + " (native persistent action, expires without Veyl). Allowlist excluded.",
		Active:         active,
		ConditionGroup: groups,
		Action:         vercel.RuleAction{Mitigate: &vercel.Mitigate{Action: "deny", ActionDuration: &d}},
	}
}
