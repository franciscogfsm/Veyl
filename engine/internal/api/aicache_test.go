package api

import (
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/ai"
	mdl "github.com/franciscogfsm/Veyl/engine/internal/model"
)

func TestVerdictKeyIgnoresCountsNotMeaning(t *testing.T) {
	base := mdl.Incident{ID: "i1", Confidence: mdl.ConfMedium, Score: 41, Families: map[string]int64{"secrets": 3},
		Signals: []mdl.Signal{{ID: "repetition"}, {ID: "breadth"}}, LastSeen: time.Unix(100, 0)}
	k := verdictKey("t", "m", base)

	same := base
	same.Score, same.Families, same.LastSeen = 47, map[string]int64{"secrets": 90}, time.Unix(9999, 0)
	same.Signals = []mdl.Signal{{ID: "breadth"}, {ID: "repetition"}} // order doesn't matter
	if verdictKey("t", "m", same) != k {
		t.Error("more requests of the same kind must not cost a new explanation")
	}
	for name, change := range map[string]func(i *mdl.Incident){
		"confidence": func(i *mdl.Incident) { i.Confidence = mdl.ConfHigh },
		"new signal": func(i *mdl.Incident) { i.Signals = append(i.Signals, mdl.Signal{ID: "adaptation"}) },
		"new kind":   func(i *mdl.Incident) { i.Families = map[string]int64{"secrets": 3, "exploit_payload": 1} },
		"origin":     func(i *mdl.Incident) { i.Origin = &mdl.Origin{ASN: 1, Network: "tor"} },
		"label":      func(i *mdl.Incident) { i.Label = mdl.LabelLegitimate },
	} {
		x := base
		x.Signals = append([]mdl.Signal(nil), base.Signals...)
		change(&x)
		if verdictKey("t", "m", x) == k {
			t.Errorf("%s changes the story and must miss the cache", name)
		}
	}
	if verdictKey("t", "other-model", base) == k || verdictKey("t2", "m", base) == k {
		t.Error("model and tenant are part of the key")
	}
}

func TestCacheOneCallForConcurrentAsks(t *testing.T) {
	c := newAICache(100)
	var calls atomic.Int32
	release := make(chan struct{})
	var wg sync.WaitGroup
	cached := atomic.Int32{}
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e, hit, err := c.do("t", "k", 0, false, time.Now(), func() (explanation, error) {
				calls.Add(1)
				<-release
				return explanation{Text: "answer", Usage: ai.Usage{Cost: 0.001, PromptTokens: 900, CompletionTokens: 50}, At: time.Now()}, nil
			})
			if err != nil || e.Text != "answer" {
				t.Error(err, e)
			}
			if hit {
				cached.Add(1)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if calls.Load() != 1 || cached.Load() != 19 {
		t.Fatalf("calls %d, served from cache %d", calls.Load(), cached.Load())
	}
	s := c.Stats("t")
	if s.Calls != 1 || s.Hits != 19 || s.Saved < 0.0189 || s.Spent != 0.001 {
		t.Errorf("stats %+v", s)
	}
}

func TestCacheTTLFreshAndErrors(t *testing.T) {
	c := newAICache(100)
	now := time.Now()
	n := 0
	fn := func() (explanation, error) { n++; return explanation{Text: "v", At: now}, nil }
	c.do("t", "k", time.Minute, false, now, fn)
	if _, hit, _ := c.do("t", "k", time.Minute, false, now.Add(30*time.Second), fn); !hit || n != 1 {
		t.Error("within ttl: cached")
	}
	if _, hit, _ := c.do("t", "k", time.Minute, false, now.Add(2*time.Minute), fn); hit || n != 2 {
		t.Error("after ttl: asked again")
	}
	if _, hit, _ := c.do("t", "k", 0, true, now, fn); hit || n != 3 {
		t.Error("fresh skips the cache")
	}
	boom := errors.New("502")
	if _, _, err := c.do("t", "bad", 0, false, now, func() (explanation, error) { return explanation{}, boom }); err != boom {
		t.Error(err)
	}
	if _, hit, _ := c.do("t", "bad", 0, false, now, fn); hit {
		t.Error("errors must never be cached")
	}
}

func TestCachePersistPurgeEvict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ai-cache.json")
	c := newAICache(100)
	ok := func(s string) func() (explanation, error) {
		return func() (explanation, error) { return explanation{Text: s, At: time.Now()}, nil }
	}
	c.do("a", "ka", 0, false, time.Now(), ok("A"))
	c.do("b", "kb", 0, false, time.Now(), ok("B"))
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	r := newAICache(100)
	if err := r.Load(path); err != nil {
		t.Fatal(err)
	}
	if e, hit, _ := r.do("a", "ka", 0, false, time.Now(), ok("X")); !hit || e.Text != "A" {
		t.Error("answers must survive a restart")
	}
	r.Purge("a")
	if _, hit, _ := r.do("a", "ka", 0, false, time.Now(), ok("X")); hit {
		t.Error("erasing a tenant erases its answers")
	}
	if _, hit, _ := r.do("b", "kb", 0, false, time.Now(), ok("X")); !hit {
		t.Error("other tenants keep theirs")
	}

	small := newAICache(10)
	base := time.Now()
	for i := range 15 {
		k := string(rune('a' + i))
		small.do("t", k, 0, false, base, func() (explanation, error) { return explanation{At: base.Add(time.Duration(i) * time.Second)}, nil })
	}
	if len(small.entries) > 10 {
		t.Errorf("kept %d entries over a max of 10", len(small.entries))
	}
	if _, ok := small.entries["o"]; !ok {
		t.Error("the newest entry must survive eviction")
	}
	if _, ok := small.entries["a"]; ok {
		t.Error("the oldest entry goes first")
	}
}
