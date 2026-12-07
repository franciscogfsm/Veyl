package sensor

import (
	"net/url"
	"regexp"
	"strings"
)

// Tool names the client software a request reveals, from its user agent or payload grammar:
// an offensive tool ("sqlmap", "nuclei"), a callback service ("interactsh", "burp"), a generic
// HTTP library ("curl", "python") or a headless browser. "" for browsers and unknown clients.
// It reads the query only to name the tool; the query itself is never kept.
// Attribution only: HTTP libraries and headless browsers are normal for monitors and integrations.
func Tool(r Request) string {
	raw := strings.ToLower(r.RawPath)
	if d, err := url.QueryUnescape(raw); err == nil {
		raw = d
	}
	for _, g := range grammar {
		if g.re.MatchString(raw) {
			return g.tool
		}
	}
	ua := strings.ToLower(r.UserAgent)
	if ua == "" {
		return "no_ua"
	}
	for _, t := range agents {
		if strings.Contains(ua, t[0]) {
			return t[1]
		}
	}
	return ""
}

// Payload grammar specific to one tool, checked before the user agent (tools randomize agents).
var grammar = []struct {
	tool string
	re   *regexp.Regexp
}{
	// sqlmap: random 4-digit tautologies ("AND 5823=5823"), its 0x71...71 boundary markers, NULL-padded UNIONs.
	{"sqlmap", regexp.MustCompile(`\b(and|or)\s+\d{4}=\d{4}\b|0x71[0-9a-f]{6}71|union\s+all\s+select\s+null,null|\(select\s+\(case\s+when\s+\(\d{4}=\d{4}\)`)},
	{"interactsh", regexp.MustCompile(`\.(oast\.(pro|live|site|online|fun|me)|interact\.sh)\b`)}, // ProjectDiscovery callbacks: Nuclei and agents built on it
	{"burp", regexp.MustCompile(`\.(oastify\.com|burpcollaborator\.net)\b`)},
	{"acunetix", regexp.MustCompile(`bxss\.me|wvstest|acunetix-wvs`)},
	{"nessus", regexp.MustCompile(`nessus_is_probing|nessustest`)},
	{"dalfox", regexp.MustCompile(`class=dalfox|dalfox\b`)},
	{"nikto", regexp.MustCompile(`/nikto-test-|nikto`)},
}

// User agent substrings, most specific first. Offensive tools as shipped by default.
var agents = [][2]string{
	// AI pentest frameworks that name themselves (ThreatDefence agentic-attack-detections).
	{"artex", "artex"}, {"scopeweaver", "artex"}, {"spa-api-recon", "artex"}, {"hexstrike", "hexstrike"},
	{"compatible exploit", "hexstrike"}, {"pentagi", "pentagi"}, {"cyberstrikeai", "cyberstrikeai"}, {"neurosploit", "neurosploit"},
	{"sqlmap", "sqlmap"}, {"nuclei", "nuclei"}, {"nikto", "nikto"}, {"wpscan", "wpscan"},
	{"fuzz faster u fool", "ffuf"}, {"ffuf", "ffuf"}, {"gobuster", "gobuster"}, {"feroxbuster", "feroxbuster"},
	{"dirsearch", "dirsearch"}, {"dirbuster", "dirbuster"}, {"wfuzz", "wfuzz"}, {"hydra", "hydra"},
	{"commix", "commix"}, {"xsstrike", "xsstrike"}, {"jaeles", "jaeles"}, {"masscan", "masscan"},
	{"zgrab", "zgrab"}, {"nmap", "nmap"}, {"acunetix", "acunetix"}, {"nessus", "nessus"},
	{"netsparker", "invicti"}, {"invicti", "invicti"}, {"openvas", "openvas"}, {"arachni", "arachni"},
	{"w3af", "w3af"}, {"whatweb", "whatweb"}, {"zaproxy", "zap"}, {"owasp zap", "zap"},
	{"headlesschrome", "headless"}, {"puppeteer", "headless"}, {"playwright", "headless"},
	{"curl/", "curl"}, {"wget/", "wget"}, {"python-requests", "python"}, {"python-urllib", "python"},
	{"python-httpx", "python"}, {"aiohttp", "python"}, {"go-http-client", "go"}, {"axios/", "node"},
	{"node-fetch", "node"}, {"undici", "node"}, {"libwww-perl", "perl"}, {"scrapy", "python"},
}

// Generic clients: the agent's own shell or browser, not an offensive tool.
var genericTools = map[string]bool{"curl": true, "wget": true, "python": true, "go": true, "node": true, "perl": true, "headless": true, "no_ua": true}

// Offensive reports whether a Tool result is offensive software rather than a generic client.
func Offensive(tool string) bool { return tool != "" && !genericTools[tool] }

// Payload names the attack class of an exploit payload in the path or query (sqli, xss, ssti,
// jndi, ssrf, traversal, rce), "" for none. Only the class is kept, never the payload.
func Payload(rawPath string) string {
	raw := strings.ToLower(rawPath)
	if d, err := url.QueryUnescape(raw); err == nil {
		raw = d
	}
	for _, c := range payloadClasses {
		if c.re.MatchString(raw) {
			return c.class
		}
	}
	return ""
}

var payloadClasses = []struct {
	class string
	re    *regexp.Regexp
}{
	{"jndi", regexp.MustCompile(`\$\{jndi`)},
	{"sqli", regexp.MustCompile(`\bunion\b[\s\S]{0,40}\bselect\b|'\s*(or|and)\s*'?\d*'?\s*=|\b(or|and)\s+\d+\s*=\s*\d+|\b(sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay|'\s*--`)},
	{"xss", regexp.MustCompile(`<\s*(script|svg|img|iframe)|<[^>]*\son[a-z]+\s*=|javascript\s*:|"\s*on[a-z]+\s*=`)},
	{"ssti", regexp.MustCompile(`\{\{[^}]*\}\}|<%=|\$\{[^}]*\}`)},
	{"ssrf", regexp.MustCompile(`169\.254\.169\.254|metadata\.google\.internal|\b(gopher|dict)://|\.oast\.|interact\.sh|oastify\.com|burpcollaborator\.net`)},
	{"traversal", regexp.MustCompile(`\.\./|/etc/passwd|/proc/self/|\b(file|php)://`)},
	{"rce", regexp.MustCompile(`[;|]\s*(id|whoami|uname|cat\s+/)\b|\$\((id|whoami)\)`)},
}
