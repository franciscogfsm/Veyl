package telemetry

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

// DrainLog is one Vercel Log Drain entry. Only request metadata is decoded: the log message,
// headers other than the user agent, and bodies are never read.
type DrainLog struct {
	ID        string `json:"id"`
	ProjectID string `json:"projectId"`
	RequestID string `json:"requestId"`
	Timestamp int64  `json:"timestamp"`
	Proxy     *struct {
		Timestamp int64  `json:"timestamp"`
		Host      string `json:"host"`
		ClientIP  string `json:"clientIp"`
		WafAction string `json:"wafAction"`
		WafRuleID string `json:"wafRuleId"`
	} `json:"proxy"`
}

var wafTag = []byte(`"wafAction"`)

// ParseDrain accepts NDJSON (what Veyl configures) or a JSON array, and returns the
// firewall-tagged entries plus the number of log lines received. NDJSON lines without a
// firewall tag (nearly all traffic) are skipped by a byte scan, never JSON-decoded.
func ParseDrain(body []byte) (logs []DrainLog, lines int) {
	body = bytes.TrimSpace(body)
	if len(body) > 0 && body[0] == '[' {
		_ = json.Unmarshal(body, &logs)
		return logs, len(logs)
	}
	for len(body) > 0 {
		line := body
		if i := bytes.IndexByte(body, '\n'); i >= 0 {
			line, body = body[:i], body[i+1:]
		} else {
			body = nil
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		lines++
		if !bytes.Contains(line, wafTag) {
			continue
		}
		var l DrainLog
		if json.Unmarshal(line, &l) == nil {
			logs = append(logs, l)
		}
	}
	return logs, lines
}

// Drain turns firewall-tagged request logs of one Vercel project into observations, one per
// rule, source, host and action. A request seen in an earlier batch (Vercel retries, or several
// function log lines of the same request) is counted once. Untagged requests are ignored.
func (n *Normalizer) Drain(projectID, providerProjectID string, logs []DrainLog, idx RuleIndex) []model.Observation {
	n.mu.Lock()
	defer n.mu.Unlock()
	byKey := map[string]int{}
	var out []model.Observation
	for _, l := range logs {
		p := l.Proxy
		if p == nil || p.WafAction == "" || p.ClientIP == "" || l.ProjectID != providerProjectID {
			continue
		}
		req := l.RequestID
		if req == "" {
			req = l.ID
		}
		if key := "drain|" + req + "|" + p.WafRuleID; n.seen(key) != 0 {
			continue
		} else {
			n.store(key, 1)
		}
		at := time.UnixMilli(max(p.Timestamp, l.Timestamp)).UTC()
		k := p.WafRuleID + "|" + p.ClientIP + "|" + p.Host + "|" + p.WafAction
		if i, ok := byKey[k]; ok {
			o := &out[i]
			o.Count++
			o.Start, o.End = minTime(o.Start, at), maxTime(o.End, at)
			continue
		}
		name := idx[p.WafRuleID]
		actionType := "system-action" // bot protection, challenge mode and managed rules carry no custom rule ID
		if name != "" || strings.HasPrefix(p.WafRuleID, "rule_") {
			actionType = "customer-action"
		}
		o := model.Observation{ProjectID: projectID, Source: p.ClientIP, Host: p.Host, RuleID: p.WafRuleID, RuleName: name,
			Outcome: outcome(p.WafAction), Count: 1, Start: at, End: at}
		classify(&o, actionType)
		byKey[k] = len(out)
		out = append(out, o)
	}
	return out
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
