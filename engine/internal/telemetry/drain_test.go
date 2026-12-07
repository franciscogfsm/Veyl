package telemetry

import (
	"testing"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

func TestDrain(t *testing.T) {
	nd := []byte(`{"id":"1","projectId":"p","requestId":"r1","proxy":{"timestamp":1000,"host":"h","clientIp":"1.2.3.4","wafAction":"log","wafRuleId":"rule_s"}}
{"id":"2","projectId":"p","requestId":"r2","proxy":{"timestamp":3000,"host":"h","clientIp":"1.2.3.4","wafAction":"log","wafRuleId":"rule_s"}}
not json
{"id":"3","projectId":"p","requestId":"r2","proxy":{"timestamp":3000,"host":"h","clientIp":"1.2.3.4","wafAction":"log","wafRuleId":"rule_s"}}
{"id":"4","projectId":"p","requestId":"r4","proxy":{"timestamp":2000,"host":"h","clientIp":"5.6.7.8","wafAction":"challenge"}}`)
	logs, lines := ParseDrain(append(nd, "\n{\"id\":\"5\",\"projectId\":\"p\",\"proxy\":{\"clientIp\":\"9.9.9.9\"}}\n"...))
	if len(logs) != 4 || lines != 6 {
		t.Fatalf("parsed %d tagged of %d lines", len(logs), lines)
	}
	obs := NewNormalizer(100).Drain("veyl", "p", logs, RuleIndex{"rule_s": "veyl:sensor:secrets"})
	if len(obs) != 2 {
		t.Fatalf("want 2 groups, got %+v", obs)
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
