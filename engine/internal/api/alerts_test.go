package api

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/franciscogfsm/Veyl/engine/internal/alert"
)

func TestAlertSettings(t *testing.T) {
	e := setup(t)
	hs, a := e.hs.URL, e.a

	_, body := get(t, hs, "/api/v1/alerts", a)
	if !strings.Contains(body, `"available":false`) || !strings.Contains(body, `"emails":[]`) {
		t.Fatalf("no mail server: %s", body)
	}
	if code, _ := post(t, hs, "/api/v1/alerts/test", a, nil); code != 409 {
		t.Fatalf("test without a mail server: %d", code)
	}

	var sent [][]string
	var subjects []string
	fail := false
	e.srv.Alerts = alert.New(func(to []string, s, _, _ string) error {
		if fail {
			return errors.New("535 authentication failed")
		}
		sent, subjects = append(sent, to), append(subjects, s)
		return nil
	})

	for _, bad := range [][]string{{"not-an-email"}, {"Eve <eve@x.io>"}, {"a@x.io\r\nBcc: e@x.io"}, {"1@x.io", "2@x.io", "3@x.io", "4@x.io", "5@x.io", "6@x.io"}} {
		if code, _ := send(t, "PUT", hs, "/api/v1/alerts", a, map[string]any{"emails": bad}); code != 400 {
			t.Errorf("%q must be refused, got %d", bad, code)
		}
	}
	if code, _ := post(t, hs, "/api/v1/alerts/test", a, nil); code != 400 {
		t.Errorf("test with no saved address: %d", code)
	}
	code, out := send(t, "PUT", hs, "/api/v1/alerts", a, map[string]any{"emails": []string{" ops@acme.io ", "OPS@acme.io", "", "sec@acme.io"}})
	if code != 200 || out["available"] != true {
		t.Fatalf("save: %d %v", code, out)
	}
	if got, _ := json.Marshal(out["emails"]); string(got) != `["ops@acme.io","sec@acme.io"]` {
		t.Errorf("trimmed and de-duplicated: %s", got)
	}

	// Stored sealed, hidden from connections, refused as a Vercel credential.
	_, me := get(t, hs, "/api/v1/me", a)
	var who struct{ Tenant string }
	_ = json.Unmarshal([]byte(me), &who)
	c, err := e.srv.Store.GetConnection(who.Tenant, "alert_"+who.Tenant)
	if err != nil || strings.Contains(c.Sealed, "acme.io") || strings.Contains(c.Label, "acme.io") {
		t.Fatalf("recipients must be stored sealed: %+v %v", c, err)
	}
	if _, body := get(t, hs, "/api/v1/connections", a); strings.Contains(body, "alert_") {
		t.Errorf("alert settings listed as a connection: %s", body)
	}
	if code, _ := post(t, hs, "/api/v1/projects", a, map[string]string{"connectionId": "alert_" + who.Tenant, "providerProjectId": "prj_x"}); code != 404 {
		t.Errorf("alert settings used as a Vercel connection: %d", code)
	}
	if got := e.srv.AlertRecipients("someone-else"); got != nil {
		t.Errorf("another tenant sees recipients: %v", got)
	}

	if code, _ := post(t, hs, "/api/v1/alerts/test", a, nil); code != 200 || len(sent) != 1 || len(sent[0]) != 2 || !strings.HasPrefix(subjects[0], "[Test] Veyl caught an attacker") {
		t.Fatalf("test email: %d %v %v", code, sent, subjects)
	}
	fail = true
	if code, out := post(t, hs, "/api/v1/alerts/test", a, nil); code != 502 || !strings.Contains(out["error"].(string), "535") {
		t.Errorf("a refused send must say why: %d %v", code, out)
	}
	fail = false
	for range 5 {
		post(t, hs, "/api/v1/alerts/test", a, nil)
	}
	if code, _ := post(t, hs, "/api/v1/alerts/test", a, nil); code != 429 {
		t.Errorf("test emails must be rate limited: %d", code)
	}

	if code, out := send(t, "DELETE", hs, "/api/v1/alerts", a, nil); code != 200 || len(out["emails"].([]any)) != 0 {
		t.Fatalf("delete: %d %v", code, out)
	}
	if e.srv.AlertRecipients(who.Tenant) != nil {
		t.Error("recipients survive delete")
	}
}
