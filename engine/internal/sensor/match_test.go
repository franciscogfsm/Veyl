package sensor

import "testing"

func TestMatch(t *testing.T) {
	trap := TrapPath("prj_x")
	cases := []struct {
		path, ua string
		status   int
		want     string
	}{
		{"/", "Mozilla/5.0", 200, ""},
		{"/docs?page=2", "Mozilla/5.0", 200, ""},
		{"/_next/static/chunks/app.js", "Mozilla/5.0", 200, ""},
		{"/?id=1%27%20OR%20%271%27%3D%271", "Mozilla/5.0", 200, "exploit_payload"},
		{"/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E", "Mozilla/5.0", 200, "exploit_payload"},
		{"/?url=http://169.254.169.254/latest/meta-data/", "Mozilla/5.0", 200, "exploit_payload"},
		{"/?search=%7B%7B7*7%7D%7D", "Mozilla/5.0", 200, "exploit_payload"},
		{"/wp-login.php", "Mozilla/5.0", 404, "admin_probe"},
		{"/WP-ADMIN/", "Mozilla/5.0", 308, "admin_probe"},
		{"/db.sql", "Mozilla/5.0", 404, "source_disclosure"},
		{"/openapi.json", "Mozilla/5.0", 404, "recon_artifacts"},
		{"/api/graphql?query=%7B__schema%7Btypes%7Bname%7D%7D%7D", "Mozilla/5.0", 404, "recon_artifacts"},
		{"/static/../../etc/passwd", "Mozilla/5.0", 400, "traversal_injection"},
		{"/.env", "Mozilla/5.0", 0, "secrets"},
		{"/.git/config", "Mozilla/5.0", 0, "secrets"},
		{"/", "sqlmap/1.8#stable", 200, "scanner_tooling"},
		{"/missing-page", "Mozilla/5.0", 404, "not_found"},
		{"/account", "Mozilla/5.0", 401, "auth_failure"},
		{trap, "Mozilla/5.0", 404, "trap"},
	}
	for _, c := range cases {
		got, _ := Match(Request{RawPath: c.path, UserAgent: c.ua, Status: c.status}, trap)
		if got != c.want {
			t.Errorf("%s (%s, %d): got %q, want %q", c.path, c.ua, c.status, got, c.want)
		}
	}
}
