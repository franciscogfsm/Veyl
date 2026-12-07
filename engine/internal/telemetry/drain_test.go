package telemetry

import (
	"testing"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

func TestDrain(t *testing.T) {
	nd := []byte(`{"id":"1","projectId":"p","requestId":"r1","proxy":{"timestamp":1000,"host":"h","clientIp":"1.2.3.4","wafAction":"log","wafRuleId":"rule_s"}}
{"id":"2","projectId":"p","requestId":"r2","proxy":{"timestamp":3000,"host":"h","clientIp":"1.2.3.4","wafAction":"log","wafRuleId":"rule_s"}}
not json
{"id":"3","projectId":"p","requestId":"r2","proxy":{"timestamp":3000,"host":"h","clientIp":"1.2.3.4","wafAction":"log","wafRuleId":"rule_s"}}
{"id":"4","projectId":"p","requestId":"r4","proxy":{"timestamp":2000,"host":"h","clientIp":"5.6.7.8","wafAction":"challenge"}}`)
	nd = append(nd, `
{"id":"5","projectId":"p","requestId":"r5","proxy":{"timestamp":4000,"method":"GET","host":"h","path":"/","statusCode":200,"clientIp":"9.9.9.9"}}
{"id":"6","projectId":"p","requestId":"r6","proxy":{"timestamp":4000,"method":"GET","host":"h","path":"/wp-login.php","statusCode":404,"clientIp":"9.9.9.9","userAgent":["Mozilla/5.0"]}}
{"id":"7","projectId":"p","requestId":"r7","proxy":{"timestamp":4000,"method":"GET","host":"h","path":"/?id=1%27%20OR%20%271%27%3D%271&token=secret","statusCode":200,"clientIp":"9.9.9.9"}}
{"id":"8","projectId":"p","requestId":"r8","proxy":{"timestamp":4000,"method":"GET","host":"h","path":"/.env","statusCode":403,"clientIp":"9.9.9.9","wafAction":"deny","wafRuleId":"rule_g"}}
{"id":"9","projectId":"p","requestId":"r9","message":"stdout line, no request"}
`...)
	logs, lines := ParseDrain(nd)
	if len(logs) != 8 || lines != 10 {
		t.Fatalf("parsed %d request lines of %d", len(logs), lines)
	}
	var tr Traffic
	obs := NewNormalizer(100).Drain("veyl", "p", "", logs, RuleIndex{"rule_s": "veyl:sensor:secrets", "rule_g": "veyl:guard:secrets"}, &tr)
	total, flagged, blocked := int64(0), int64(0), int64(0)
	for _, m := range tr.Minutes(time.Time{}) {
		total, flagged, blocked = total+m.Requests, flagged+m.Flagged, blocked+m.Blocked
	}
	if total != 7 || flagged != 6 || blocked != 2 { // 8 request lines, one a duplicate; "/" is the only clean one
		t.Fatalf("traffic: %d requests, %d flagged, %d blocked", total, flagged, blocked)
	}
	if len(obs) != 5 {
		t.Fatalf("want 5 groups, got %+v", obs)
	}
	admin, sqli, env := obs[2], obs[3], obs[4]
	if admin.Family != "admin_probe" || admin.Outcome != model.OutcomeLogged || admin.Path != "/wp-login.php" || admin.Status != 404 || admin.UserAgent != "Mozilla/5.0" {
		t.Fatalf("untagged admin probe must match locally: %+v", admin)
	}
	if sqli.Family != "exploit_payload" || sqli.Path != "/" {
		t.Fatalf("payload in the query, query string not kept: %+v", sqli)
	}
	if env.Kind != model.KindVeyl || env.Family != "secrets" || env.Outcome != model.OutcomeDenied {
		t.Fatalf("a guard-denied secret stays credited to the guard, with its family for display: %+v", env)
	}
	s, sys := obs[0], obs[1]
	if s.Kind != model.KindSensor || s.Family != "secrets" || s.Count != 2 || s.Outcome != model.OutcomeLogged ||
		s.Start.UnixMilli() != 1000 || s.End.UnixMilli() != 3000 {
		t.Fatalf("sensor group: %+v", s)
	}
	if sys.Kind != model.KindSystem || sys.Outcome != model.OutcomeChallenged {
		t.Fatalf("system challenge: %+v", sys)
	}
	if l, n := ParseDrain([]byte(`[{"id":"a"},{"id":"b"}]`)); len(l) != 2 || n != 2 {
		t.Fatal("json array")
	}
}

// One full 1 MB Vercel batch, 1% firewall-tagged: the realistic worst case per delivery.
func BenchmarkParseDrain(b *testing.B) {
	plain := `{"id":"1","projectId":"p","requestId":"r","timestamp":1,"source":"static","host":"h","level":"info","proxy":{"timestamp":1,"method":"GET","host":"h","path":"/assets/app.js?v=1","userAgent":["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"],"region":"fra1","statusCode":200,"clientIp":"1.2.3.4","scheme":"https","vercelCache":"HIT"}}` + "\n"
	tagged := `{"id":"2","projectId":"p","requestId":"t","timestamp":1,"source":"static","host":"h","proxy":{"timestamp":1,"host":"h","clientIp":"5.6.7.8","wafAction":"log","wafRuleId":"rule_s"}}` + "\n"
	var buf []byte
	for i := 0; len(buf) < 1<<20; i++ {
		if i%100 == 0 {
			buf = append(buf, tagged...)
		} else {
			buf = append(buf, plain...)
		}
	}
	b.SetBytes(int64(len(buf)))
	for b.Loop() {
		ParseDrain(buf)
	}
}

func TestTrafficWindow(t *testing.T) {
	var tr Traffic
	t0 := time.Date(2026, 12, 7, 4, 0, 0, 0, time.UTC)
	for i := range 90 { // 90 minutes, one request each, plus an out-of-order late one
		tr.add(t0.Add(time.Duration(i)*time.Minute), "1.1.1.1", 200, false, false)
	}
	tr.add(t0.Add(89*time.Minute+10*time.Second), "2.2.2.2", 404, true, false)
	tr.add(t0, "3.3.3.3", 200, false, false) // too old: dropped
	m := tr.Minutes(time.Time{})
	if len(m) != 60 || !m[0].Minute.Equal(t0.Add(30*time.Minute)) {
		t.Fatalf("want the last 60 minutes, got %d from %v", len(m), m[0].Minute)
	}
	if l := m[59]; l.Requests != 2 || l.Visitors != 2 || l.Flagged != 1 || l.S4xx != 1 {
		t.Fatalf("last minute: %+v", l)
	}
}

// A flood Vercel challenged must count as mitigated by Vercel, never as sensor traffic that got through.
func TestDrainCreditsTheFirewall(t *testing.T) {
	logs, _ := ParseDrain([]byte(`{"id":"1","projectId":"p","requestId":"a","proxy":{"timestamp":1,"method":"GET","host":"h","path":"/wp-login.php","statusCode":403,"clientIp":"1.1.1.1","wafAction":"challenge"}}`))
	obs := NewNormalizer(10).Drain("veyl", "p", "", logs, RuleIndex{}, nil)
	if len(obs) != 1 || obs[0].Kind != model.KindSystem || obs[0].Outcome != model.OutcomeChallenged || obs[0].Family != "admin_probe" {
		t.Fatalf("got %+v", obs)
	}
}
