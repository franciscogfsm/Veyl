package telemetry

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
	"github.com/franciscogfsm/Veyl/engine/internal/sigs"
)

// DrainLog is one Vercel Log Drain entry. Only request metadata is decoded: the log message,
// headers other than the user agent and referer, and bodies are never read. Query strings and
// the referer are matched, never kept.
type DrainLog struct {
	ID        string `json:"id"`
	ProjectID string `json:"projectId"`
	RequestID string `json:"requestId"`
	Timestamp int64  `json:"timestamp"`
	JA4       string `json:"ja4Digest"`
	Proxy     *struct {
		Timestamp  int64    `json:"timestamp"`
		Method     string   `json:"method"`
		Host       string   `json:"host"`
		Path       string   `json:"path"`
		StatusCode int      `json:"statusCode"`
		UserAgent  []string `json:"userAgent"`
		Referer    string   `json:"referer"`
		ClientIP   string   `json:"clientIp"`
		Bytes      int64    `json:"responseByteSize"`
		WafAction  string   `json:"wafAction"`
		WafRuleID  string   `json:"wafRuleId"`
	} `json:"proxy"`
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

var requestTag = []byte(`"clientIp"`)

// ParseDrain accepts NDJSON (what Veyl configures) or a JSON array, and returns the request
// entries plus the number of log lines received. Lines without a client IP (function output,
// build steps) are skipped by a byte scan, never JSON-decoded.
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
		if !bytes.Contains(line, requestTag) {
			continue
		}
		var l DrainLog
		if json.Unmarshal(line, &l) == nil {
			logs = append(logs, l)
		}
	}
	return logs, lines
}

// Drain turns one Vercel project's request logs into observations. Each request runs through
// Veyl's sensor families locally (Vercel does not tag log-only matches), and requests the
// firewall acted on keep Vercel's verdict. Requests that match nothing are dropped. A request
// seen before (Vercel retries, several function log lines) counts once. trap is the decoy path.
// Every request (matched or not) is also counted in tr when tr is not nil.
func (n *Normalizer) Drain(projectID, providerProjectID, trap string, logs []DrainLog, idx RuleIndex, tr *Traffic) []model.Observation {
	n.mu.Lock()
	defer n.mu.Unlock()
	byKey := map[string]int{}
	var out []model.Observation
	for _, l := range logs {
		p := l.Proxy
		if p == nil || p.ClientIP == "" || l.ProjectID != providerProjectID {
			continue
		}
		acted := p.WafAction != "" && p.WafAction != "log"
		status := max(p.StatusCode, 0)
		ua := ""
		if len(p.UserAgent) > 0 {
			ua = clip(p.UserAgent[0], 300)
		}
		appStatus := status
		if acted { // the firewall answered, not the app: status-based families don't apply
			appStatus = 0
		}
		hit := sigs.Match(sensor.Request{RawPath: p.Path, UserAgent: ua, Status: appStatus, Method: p.Method, Referer: clip(p.Referer, 2000)}, trap)
		// A Veyl log rule saw headers the drain does not carry; it wins when it is the more decisive family.
		if f, ok := sensor.FamilyFromRuleName(idx[p.WafRuleID]); ok && p.WafAction == "log" && hit.Family != "" && sigs.Rank(f) > sigs.Rank(hit.Family) {
			hit = sigs.Hit{Family: f}
		}
		family, local := hit.Family, hit.Family != ""
		req := l.RequestID
		if req == "" {
			req = l.ID
		}
		if key := "drain|" + req; n.seen(key) != 0 {
			continue
		} else {
			n.store(key, 1)
		}
		at := time.UnixMilli(max(p.Timestamp, l.Timestamp)).UTC()
		if tr != nil {
			tr.add(at, p.ClientIP, status, local || p.WafAction != "", acted)
		}
		// Probing sources are remembered for 10 minutes; an ordinary request from one is passed on
		// once per delivery as a visit: people who follow a bad link go on browsing, rotating proxies don't.
		probeKey := "probe|" + projectID + "|" + model.SourceKey(p.ClientIP)
		if !local && p.WafAction == "" {
			if t := n.seen(probeKey); t != 0 && at.UnixMilli()-t <= 10*60*1000 {
				if _, ok := byKey["visit|"+probeKey]; !ok {
					byKey["visit|"+probeKey] = len(out)
					out = append(out, model.Observation{ProjectID: projectID, Source: model.SourceKey(p.ClientIP), Host: p.Host, Kind: model.KindVisit, Outcome: model.OutcomeAllowed, Count: 1, Start: at, End: at})
				}
			}
			continue
		}
		n.store(probeKey, at.UnixMilli())
		path, _, _ := strings.Cut(p.Path, "?") // query strings can carry tokens
		path = clip(path, 300)
		o := model.Observation{ProjectID: projectID, Source: model.SourceKey(p.ClientIP), Host: p.Host, RuleID: p.WafRuleID, RuleName: idx[p.WafRuleID],
			Outcome: outcome(p.WafAction), Count: 1, Start: at, End: at,
			Method: clip(p.Method, 10), Path: path, Status: status, Bytes: max(p.Bytes, 0), UserAgent: ua, JA4: clip(l.JA4, 100),
			Tool: sensor.Tool(sensor.Request{RawPath: p.Path, UserAgent: ua}), Payload: sensor.Payload(p.Path), Sig: hit.Name}
		if local && !acted {
			o.Kind, o.Family, o.Outcome = model.KindSensor, family, model.OutcomeLogged
		} else {
			// A request the firewall acted on stays credited to whoever acted (Vercel's system, the
			// customer's rule or a Veyl guard): sensor-kind means "got through", as with the events API.
			actionType := "system-action" // bot protection, challenge mode and managed rules carry no custom rule ID
			if o.RuleName != "" || strings.HasPrefix(p.WafRuleID, "rule_") {
				actionType = "customer-action"
			}
			classify(&o, actionType)
			if local {
				o.Family = family // shown in the UI; detection counts family evidence from sensor-kind only
			}
		}
		k := string(o.Kind) + "|" + o.Family + "|" + p.WafRuleID + "|" + p.ClientIP + "|" + p.Host + "|" + string(o.Outcome) + "|" + p.Method + "|" + path + "|" + strconv.Itoa(status) + "|" + o.Payload
		if i, ok := byKey[k]; ok {
			x := &out[i]
			x.Count++
			x.Start, x.End = minTime(x.Start, at), maxTime(x.End, at)
			x.UserAgent, x.JA4, x.Bytes = ua, o.JA4, o.Bytes
			if o.Tool != "" {
				x.Tool = o.Tool
			}
			continue
		}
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
