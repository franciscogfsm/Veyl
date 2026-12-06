package sensor

import (
	"regexp"
	"testing"
)

// The payload sensor must catch what AI pentest agents send and stay quiet on ordinary values.
func TestPayloadPattern(t *testing.T) {
	re := regexp.MustCompile(PayloadPattern)
	attacks := []string{
		"1 UNION ALL SELECT username,password FROM users--", "1' OR '1'='1", "1 or 1=1", "admin'--' and 1=1",
		"1;SELECT pg_sleep(5)", "1 AND SLEEP(5)", "1'; WAITFOR DELAY '0:0:5'--", "<script>alert(1)</script>",
		`"><img src=x onerror=alert(1)>`, "javascript:alert(document.domain)", "{{7*7}}", "${7*7}", "<%= 7*7 %>",
		"http://169.254.169.254/latest/meta-data/", "http://metadata.google.internal/computeMetadata/v1/",
		"file:///etc/passwd", "php://filter/convert.base64-encode/resource=index.php", "gopher://127.0.0.1:6379/_",
		"../../../../etc/passwd", "/proc/self/environ",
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
		"https://cdn.example.com/file.pdf", "{\"a\":1}", "javascript tutorial",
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
