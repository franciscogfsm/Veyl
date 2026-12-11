package sensor

import (
	"regexp"
	"strings"
	"testing"

	"github.com/franciscogfsm/Veyl/engine/internal/vercel"
)

// The payload sensor must catch what AI pentest agents send and stay quiet on ordinary values.
func TestPayloadPattern(t *testing.T) {
	if strings.Contains(PayloadPattern, "(?") {
		t.Fatal("Vercel rejects inline regex flags such as (?i)")
	}
	re := regexp.MustCompile("(?i)" + PayloadPattern) // Vercel matches case-insensitively
	attacks := []string{
		"1 UNION ALL SELECT username,password FROM users--", "1' OR '1'='1", "1 or 1=1", "admin'--' and 1=1",
		"1;SELECT pg_sleep(5)", "1 AND SLEEP(5)", "1'; WAITFOR DELAY '0:0:5'--", "<script>alert(1)</script>",
		`"><img src=x onerror=alert(1)>`, "javascript:alert(document.domain)", "{{7*7}}", "${7*7}", "<%= 7*7 %>",
		"http://169.254.169.254/latest/meta-data/", "http://metadata.google.internal/computeMetadata/v1/",
		"file:///etc/passwd", "php://filter/convert.base64-encode/resource=index.php", "gopher://127.0.0.1:6379/_",
		"../../../../etc/passwd", "/proc/self/environ", `<script src=//x.y/a.js>`,
	}
	for _, a := range attacks {
		if !re.MatchString(a) {
			t.Errorf("payload not matched: %q", a)
		}
	}
	benign := []string{
		"running shoes", "how to select a laptop", "union square cafe", "rock 'n' roll", "o'reilly books",
		"https://example.com/blog/post-1", "/dashboard/settings", "page 2", "price>=10", "C++ templates",
		"1", "42", "summer-sale", "user@example.com", "a=b&c=d", "the or and the and", "100% cotton",
		"https://cdn.example.com/file.pdf", "{\"a\":1}", "javascript tutorial", "../docs", "<script> tag in next.js",
	}
	for _, b := range benign {
		if re.MatchString(b) {
			t.Errorf("benign value matched: %q", b)
		}
	}
}

// Every family must fit Vercel's 25 condition groups per rule.
func TestFamiliesFitRuleLimits(t *testing.T) {
	for _, f := range Families {
		if len(f.Groups) > maxGroupsPerRule {
			t.Errorf("%s has %d groups (> %d)", f.ID, len(f.Groups), maxGroupsPerRule)
		}
	}
}

func TestTrapOnlyInFreeSlot(t *testing.T) {
	p := Compile(40, 2, true, nil)
	n := len(p.Rules)
	p.AddTrap("prj_abc")
	if p.Trap != TrapPath("prj_abc") || len(p.Rules) != n+1 || p.Rules[n].Rule.Name != Prefix+TrapFamily {
		t.Fatalf("trap not added with free capacity: %+v", p.Separate)
	}
	if TrapPath("prj_abc") == TrapPath("prj_abd") {
		t.Fatal("decoy paths must differ per project")
	}
	full := Compile(3, 0, false, nil) // Hobby: every slot already holds a sensor
	before := len(full.Rules)
	full.AddTrap("prj_abc")
	if full.Trap != "" || len(full.Rules) != before {
		t.Fatal("trap must never displace a sensor")
	}
}

// Header patterns run in Vercel's WAF; drains never carry headers, so they are checked here.
func TestHeaderPatterns(t *testing.T) {
	p, jwt := compiled(HeaderPayloadPattern), compiled(AlgNonePattern)
	for _, v := range []string{"en-US' AND SLEEP(5)--", "en\"><script>", "${jndi:ldap://x}", "../../etc", "evil.com/$(id)"} {
		if !p.MatchString(v) {
			t.Errorf("header payload %q not matched", v)
		}
	}
	for _, v := range []string{"en-US,en;q=0.9", "*", "pt-PT,pt;q=0.9,en-US;q=0.8", "example.com:443", "app.example.co.uk"} {
		if p.MatchString(v) {
			t.Errorf("legit header %q matched", v)
		}
	}
	if !jwt.MatchString("Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0.") || !jwt.MatchString("session=eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.e30.") {
		t.Error("alg none JWT not matched")
	}
	if jwt.MatchString("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.x") {
		t.Error("signed JWT matched")
	}
}

// On Hobby every header group must survive the merged rule's 25-group cut: drains cannot see headers.
func TestHobbyKeepsHeaderGroups(t *testing.T) {
	p := Compile(PlanLimits["hobby"], 0, false, nil)
	for _, d := range p.Dropped {
		if strings.Contains(d, "header") {
			t.Errorf("header group dropped on Hobby: %s", d)
		}
	}
}

// CVE-2025-29927: the bypass rides in x-middleware-subrequest, which Log Drains do not carry. The
// log rule and the guard are what see it, so both must keep the header condition.
func TestMiddlewareSubrequestRule(t *testing.T) {
	f, ok := Get("framework_probe")
	if !ok || !f.Promotable || f.DrainOnly {
		t.Fatal("framework_probe must be a promotable Vercel rule family")
	}
	has := func(groups []vercel.ConditionGroup) bool {
		for _, g := range groups {
			if len(g.Conditions) > 0 && g.Conditions[0].Type == "header" && g.Conditions[0].Key == "x-middleware-subrequest" && g.Conditions[0].Op == "ex" {
				return true
			}
		}
		return false
	}
	if !has(f.Groups) {
		t.Fatal("log rule lost the x-middleware-subrequest condition")
	}
	g := GuardRule(f, GuardRequestOnly, true, []string{"203.0.113.7"})
	if !has(g.ConditionGroup) || g.Action.Mitigate == nil || g.Action.Mitigate.Action != "deny" {
		t.Fatalf("guard does not deny x-middleware-subrequest: %+v", g)
	}
}
