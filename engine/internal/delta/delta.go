// Package delta computes Protection Delta: what Veyl identified beyond the native
// firewall, without double-counting anything the provider already mitigated.
package delta

import (
	"strings"

	"github.com/franciscogfsm/Veyl/engine/internal/detect"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

// MinLabelsForRates is the minimum reviewed sample before Veyl shows a precision figure.
const MinLabelsForRates = 20

type Report struct {
	Incidents    int                      `json:"incidents"`
	ByClass      map[model.DeltaClass]int `json:"byClass"`
	ByConfidence map[model.Confidence]int `json:"byConfidence"`

	// Request counts are only those matched by a provider policy or Veyl sensor.
	ProviderMitigatedRequests int64 `json:"providerMitigatedRequests"`
	AllowedMatchedRequests    int64 `json:"allowedMatchedRequests"`
	VeylMitigatedRequests     int64 `json:"veylMitigatedRequests"`

	// The headline: medium+ confidence incidents the existing firewall did not fully stop.
	AdditionalIncidents int `json:"additionalIncidents"`

	ShadowWouldMitigate int   `json:"shadowWouldMitigate"`
	ShadowAllowedAfter  int64 `json:"shadowAllowedAfter"` // lower bound
	ShadowRedundant     int   `json:"shadowRedundant"`    // decisions suppressed because Vercel already mitigated

	// Everything the native firewall handled, including sources that never became incidents.
	Firewall FirewallTotals `json:"firewall"`

	Labels     map[string]int `json:"labels"`
	Precision  *float64       `json:"precision"` // nil until MinLabelsForRates reviewed shadow decisions
	PrecisionN int            `json:"precisionSample"`
	Notes      []string       `json:"notes"`
}

type FirewallTotals struct {
	SystemMitigated   int64 `json:"systemMitigated"`
	CustomerMitigated int64 `json:"customerMitigated"`
	VeylMitigated     int64 `json:"veylMitigated"`
	SensorObserved    int64 `json:"sensorObserved"` // allowed requests made visible by sensors
	MitigatedSources  int   `json:"mitigatedSources"`
	SensorSources     int   `json:"sensorSources"`
}

func totals(st detect.ProjectStats) FirewallTotals {
	var t FirewallTotals
	for k, n := range st.ByKind {
		kind, outcome, _ := strings.Cut(k, ":")
		mit := model.Outcome(outcome).Mitigating()
		switch {
		case kind == string(model.KindSystem) && mit:
			t.SystemMitigated += n
		case kind == string(model.KindCustomer) && mit:
			t.CustomerMitigated += n
		case kind == string(model.KindVeyl) && mit:
			t.VeylMitigated += n
		case kind == string(model.KindSensor):
			t.SensorObserved += n
		}
	}
	t.MitigatedSources, t.SensorSources = st.ProviderMitigated, st.SensorSources
	return t
}

func Compute(incs []model.Incident, st detect.ProjectStats) Report {
	r := Report{ByClass: map[model.DeltaClass]int{}, ByConfidence: map[model.Confidence]int{}, Labels: map[string]int{
		"malicious": 0, "legitimate": 0, "uncertain": 0, "unreviewed": 0}, Firewall: totals(st)}
	var tp, fp int
	for _, i := range incs {
		r.Incidents++
		r.ByClass[i.Delta]++
		r.ByConfidence[i.Confidence]++
		for o, n := range i.Outcomes {
			if o.Mitigating() {
				if i.Delta == model.DeltaVeylEnforced {
					continue // attributed below from Veyl-owned rule rows
				}
				r.ProviderMitigatedRequests += n
			} else {
				r.AllowedMatchedRequests += n
			}
		}
		if i.Delta == model.DeltaVeylEnforced {
			for o, n := range i.Outcomes {
				if o.Mitigating() {
					r.VeylMitigatedRequests += n
				}
			}
		}
		if i.Confidence.Rank() >= model.ConfMedium.Rank() && (i.Delta == model.DeltaAdditional || i.Delta == model.DeltaPartial) {
			r.AdditionalIncidents++
		}
		if i.Shadow != nil {
			if i.Shadow.Additional {
				r.ShadowWouldMitigate++
				r.ShadowAllowedAfter += i.Shadow.AllowedAfter
			} else {
				r.ShadowRedundant++
			}
		}
		switch i.Label {
		case model.LabelMalicious:
			r.Labels["malicious"]++
			if i.Shadow != nil {
				tp++
			}
		case model.LabelLegitimate:
			r.Labels["legitimate"]++
			if i.Shadow != nil {
				fp++
			}
		case model.LabelUncertain:
			r.Labels["uncertain"]++
		default:
			r.Labels["unreviewed"]++
		}
	}
	r.PrecisionN = tp + fp
	if r.PrecisionN >= MinLabelsForRates {
		p := float64(tp) / float64(r.PrecisionN)
		r.Precision = &p
	} else {
		r.Notes = append(r.Notes, "Precision is hidden until at least 20 shadow decisions are reviewed. Small samples are not meaningful.")
	}
	r.Notes = append(r.Notes,
		"Request counts cover only traffic matched by a provider policy or a Veyl sensor rule.",
		"Requests mitigated by Vercel are never counted as prevented by Veyl.",
		"Recall cannot be measured from production telemetry. See the benchmark suite for controlled measurements.")
	return r
}
