package sensor

import "testing"

func TestToolAndPayload(t *testing.T) {
	chrome := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	for _, c := range []struct{ path, ua, tool, payload string }{
		{"/products?id=1%20AND%205823%3D5823", chrome, "sqlmap", "sqli"}, // --random-agent: the grammar still tells
		{"/x?id=1%20UNION%20ALL%20SELECT%20NULL,NULL,CONCAT(0x716b787a71,0x4a,0x7170766271)--%20-", chrome, "sqlmap", "sqli"},
		{"/api/oembed?url=http%3A%2F%2Fk3j2x9.oast.fun%2F", "python-requests/2.31.0", "interactsh", "ssrf"},
		{"/?q=%22%3E%3Csvg%20onload%3Dalert(1)%20class%3Ddalfox%3E", chrome, "dalfox", "xss"},
		{"/wp-json/wp/v2/users", "WPScan v3.8.25 (https://wpscan.com/wordpress-security-scanner)", "wpscan", ""},
		{"/admin.bak", "Fuzz Faster U Fool v2.1.0-dev", "ffuf", ""},
		{"/", "Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))", "nuclei", ""},
		{"/robots.txt", "curl/8.5.0", "curl", ""},
		{"/", "", "no_ua", ""},
		{"/?x=%24%7Bjndi%3Aldap%3A%2F%2Fa%2Fb%7D", chrome, "", "jndi"},
		// Normal traffic: no tool, no payload class.
		{"/search?q=SELECT+*+FROM+users+tutorial", chrome, "", ""},
		{"/login?next=%2Fdashboard", chrome, "", ""},
		{"/toast.js", chrome, "", ""},
		{"/search?q=1%3D1+meaning", chrome, "", ""},
	} {
		r := Request{RawPath: c.path, UserAgent: c.ua}
		if got := Tool(r); got != c.tool {
			t.Errorf("Tool(%s, %q) = %q, want %q", c.path, c.ua, got, c.tool)
		}
		if got := Payload(c.path); got != c.payload {
			t.Errorf("Payload(%s) = %q, want %q", c.path, got, c.payload)
		}
	}
}
