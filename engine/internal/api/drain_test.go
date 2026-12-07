package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/hex"
	"net/http"
	"testing"
)

func TestDrainIngest(t *testing.T) {
	e := setup(t)
	body := []byte(`[{"id":"1","projectId":"prj_a","requestId":"req1","timestamp":1767225600000,"message":"never read",
		"proxy":{"timestamp":1767225600000,"method":"GET","host":"a.vercel.app","path":"/.env","clientIp":"203.0.113.9","wafAction":"challenge"}},
		{"id":"2","projectId":"prj_a","requestId":"req2","timestamp":1767225600000,"proxy":{"timestamp":1767225600000,"host":"a.vercel.app","clientIp":"203.0.113.9"}},
		{"id":"3","projectId":"prj_other","requestId":"req3","timestamp":1767225600000,"proxy":{"timestamp":1767225600000,"host":"x","clientIp":"203.0.113.9","wafAction":"deny"}}]`)
	sign := func(id string) string {
		m := hmac.New(sha1.New, []byte(e.srv.drainSecret(id)))
		m.Write(body)
		return hex.EncodeToString(m.Sum(nil))
	}
	deliver := func(id, sig string) int {
		req, _ := http.NewRequest("POST", e.hs.URL+"/api/v1/drains/vercel/"+id, bytes.NewReader(body))
		req.Header.Set("x-vercel-signature", sig)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := deliver("prj_a", sign("prj_b")); c != 403 {
		t.Fatalf("wrong signature: %d", c)
	}
	if c := deliver("prj_gone", sign("prj_gone")); c != 404 {
		t.Fatalf("unknown project: %d", c)
	}
	for range 2 { // a retried delivery counts once
		if c := deliver("prj_a", sign("prj_a")); c != 200 {
			t.Fatalf("valid delivery: %d", c)
		}
	}
	_, h, _ := e.srv.Eng.Project("prj_a")
	if h.Drain == nil || h.Drain.Requests != 1 || h.Drain.Lines != 6 || h.Drain.Bytes != int64(2*len(body)) || h.Drain.LastDelivery.IsZero() {
		t.Fatalf("want 1 tagged request from this project, got %+v", h.Drain)
	}
}
