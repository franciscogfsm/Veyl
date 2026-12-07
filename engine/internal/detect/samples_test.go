package detect

import (
	"fmt"
	"testing"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

func TestSamplesKeepHeadAndTail(t *testing.T) {
	s := &sourceState{}
	add := func(i int) { addSample(s, model.RequestSample{Method: "GET", Path: fmt.Sprintf("/p%d", i), Count: 1}) }
	for i := range 40 {
		add(i)
	}
	if len(s.samples) != sampleHead || s.samples[0].Path != "/p0" {
		t.Fatalf("without an incident only the head is kept: %d, first %s", len(s.samples), s.samples[0].Path)
	}
	s.incident = &model.Incident{}
	for i := 40; i < 400; i++ {
		add(i)
	}
	if len(s.samples) != maxSamples || s.samples[0].Path != "/p0" || s.samples[sampleHead-1].Path != "/p24" || s.samples[maxSamples-1].Path != "/p399" {
		t.Fatalf("head kept, tail rolls: %d samples, %s %s %s", len(s.samples), s.samples[0].Path, s.samples[sampleHead-1].Path, s.samples[maxSamples-1].Path)
	}
	add(399)
	if l := s.samples[maxSamples-1]; l.Count != 2 || len(s.samples) != maxSamples {
		t.Fatalf("a repeated request counts on the last row: %+v", l)
	}
}
