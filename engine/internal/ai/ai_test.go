package ai

import (
	"strings"
	"testing"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

func TestOriginReachesTheModelWithoutIPs(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	mk := func(id, ip, cc, org, netw string) model.Incident {
		return model.Incident{ID: id, Source: ip, Confidence: model.ConfHigh, FirstSeen: now, LastSeen: now, Status: "open",
			Origin: &model.Origin{ASN: 14061, Org: org, Country: cc, Network: netw}}
	}
	incs := []model.Incident{
		mk("inc_1", "198.51.100.7", "US", "DigitalOcean, LLC", "datacenter"),
		mk("inc_2", "198.51.100.8", "US", "DigitalOcean, LLC", "datacenter"),
		mk("inc_3", "198.51.100.9", "DE", "Deutsche Telekom AG", ""),
	}
	f := Facts(incs[0])
	if !strings.Contains(f, "Network: DigitalOcean, LLC (AS14061), registered in US, a datacenter / cloud server.") {
		t.Errorf("facts:\n%s", f)
	}
	d := Digest(incs, 0, now)
	for _, want := range []string{"per connection type: datacenter 2, isp_or_business 1", "Per country the network is registered in: US 2, DE 1", "Per network operator: DigitalOcean, LLC 2, Deutsche Telekom AG 1"} {
		if !strings.Contains(d, want) {
			t.Errorf("digest missing %q:\n%s", want, d)
		}
	}
	for _, ip := range []string{"198.51.100.7", "198.51.100.9"} {
		if strings.Contains(f+d, ip) {
			t.Errorf("source IP %s sent to the model", ip)
		}
	}
}
