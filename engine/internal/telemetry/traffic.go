package telemetry

import (
	"slices"
	"sync"
	"time"
)

// TrafficMinute counts every request one project served in one minute, from its Log Drain.
type TrafficMinute struct {
	Minute   time.Time `json:"minute"`
	Requests int64     `json:"requests"`
	Flagged  int64     `json:"flagged"` // matched a Veyl sensor or a firewall rule
	Blocked  int64     `json:"blocked"` // denied, challenged or rate limited by the firewall
	S4xx     int64     `json:"s4xx"`
	S5xx     int64     `json:"s5xx"`
	Visitors int       `json:"visitors"` // distinct client IPs
	ips      map[string]struct{}
}

const trafficMinutes = 60
const maxIPsPerMinute = 50_000 // bounds memory under a flood; Visitors then saturates

// Traffic keeps the last hour of per-minute counts. Only counts are kept, never paths or IPs
// beyond the current minute's distinct-visitor set.
type Traffic struct {
	mu   sync.Mutex
	mins []TrafficMinute // oldest first
}

func (t *Traffic) add(at time.Time, ip string, status int, flagged, blocked bool) {
	m := at.UTC().Truncate(time.Minute)
	t.mu.Lock()
	defer t.mu.Unlock()
	i := slices.IndexFunc(t.mins, func(x TrafficMinute) bool { return x.Minute.Equal(m) })
	if i < 0 {
		if n := len(t.mins); n > 0 && m.Before(t.mins[n-1].Minute.Add(-trafficMinutes*time.Minute)) {
			return // older than the window
		}
		t.mins = append(t.mins, TrafficMinute{Minute: m, ips: map[string]struct{}{}})
		slices.SortFunc(t.mins, func(a, b TrafficMinute) int { return a.Minute.Compare(b.Minute) })
		if len(t.mins) > trafficMinutes {
			t.mins = slices.Delete(t.mins, 0, len(t.mins)-trafficMinutes)
		}
		if i = slices.IndexFunc(t.mins, func(x TrafficMinute) bool { return x.Minute.Equal(m) }); i < 0 {
			return
		}
	}
	b := &t.mins[i]
	b.Requests++
	if flagged {
		b.Flagged++
	}
	if blocked {
		b.Blocked++
	}
	switch {
	case status >= 500:
		b.S5xx++
	case status >= 400:
		b.S4xx++
	}
	if _, ok := b.ips[ip]; !ok && len(b.ips) < maxIPsPerMinute {
		b.ips[ip] = struct{}{}
		b.Visitors = len(b.ips)
	}
}

// Minutes returns the per-minute counts that started after since, oldest first.
func (t *Traffic) Minutes(since time.Time) []TrafficMinute {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := []TrafficMinute{}
	for _, m := range t.mins {
		if m.Minute.After(since) {
			m.ips = nil
			out = append(out, m)
		}
	}
	return out
}
