package alert

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

type mail struct {
	to                  []string
	subject, text, html string
}

func newTest(recips map[string][]string) (*Notifier, *[]mail, *time.Time) {
	var out []mail
	now := time.Date(2026, 12, 8, 14, 0, 0, 0, time.UTC)
	n := New(func(to []string, s, t, h string) error { out = append(out, mail{to, s, t, h}); return nil })
	n.Now = func() time.Time { return now }
	n.Recipients = func(t string) []string { return recips[t] }
	n.ProjectName = func(id string) string { return map[string]string{"p1": "acme-storefront"}[id] }
	n.AppURL = "https://veyl.example/app/"
	return n, &out, &now
}

func inc(id, src string) model.Incident {
	return model.Incident{ID: id, TenantID: "t1", ProjectID: "p1", Source: src, Confidence: model.ConfHigh,
		Summary: "Requested /.env then <script>alert(1)</script>", Signals: []model.Signal{{ID: "repetition"}},
		Origin: &model.Origin{ASN: 14061, Org: "DigitalOcean, LLC", Country: "US", Network: "datacenter"}}
}

func TestBatchingAndUpgrade(t *testing.T) {
	n, out, _ := newTest(map[string][]string{"t1": {"a@x.io"}})
	n.High(inc("i1", "198.51.100.7"))
	n.High(inc("i2", "198.51.100.8"))
	n.Blocked(model.Mitigation{TenantID: "t1", ProjectID: "p1", IncidentID: "i1", Source: "198.51.100.7",
		ExpiresAt: time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)}, model.Incident{})
	n.Flush()
	if len(*out) != 1 {
		t.Fatalf("want one batched email, got %d", len(*out))
	}
	m := (*out)[0]
	if m.subject != "Veyl caught 2 attackers on acme-storefront, blocked 1" {
		t.Errorf("subject: %q", m.subject)
	}
	if strings.Count(m.text, "198.51.100.7") != 1 {
		t.Errorf("a block must upgrade the caught row, not add one:\n%s", m.text)
	}
	for _, want := range []string{"Blocked until 15:00 UTC", "DigitalOcean, LLC · US · datacenter / cloud server", "https://veyl.example/app/incidents/i1", "Requested /.env"} {
		if !strings.Contains(m.text, want) {
			t.Errorf("text missing %q:\n%s", want, m.text)
		}
	}
	if strings.Contains(m.html, "<script>") || !strings.Contains(m.html, "&lt;script&gt;") {
		t.Error("attacker text must be escaped in HTML")
	}
	n.Flush()
	if len(*out) != 1 {
		t.Error("nothing pending must send nothing")
	}
}

func TestRateLimitKeepsEvents(t *testing.T) {
	n, out, now := newTest(map[string][]string{"t1": {"a@x.io"}})
	for i := range MaxPerHour + 3 {
		n.High(inc(fmt.Sprint("i", i), fmt.Sprint("198.51.100.", i)))
		n.Flush()
		*now = now.Add(time.Minute)
	}
	if len(*out) != MaxPerHour {
		t.Fatalf("sent %d, want %d", len(*out), MaxPerHour)
	}
	*now = now.Add(time.Hour)
	n.Flush()
	if len(*out) != MaxPerHour+1 || !strings.HasPrefix((*out)[MaxPerHour].subject, "Veyl caught 3 attackers") {
		t.Errorf("held events must go out together once a slot frees: %d emails, last %q", len(*out), (*out)[len(*out)-1].subject)
	}
}

func TestNoRecipientsDropsWithoutSpendingSlots(t *testing.T) {
	r := map[string][]string{}
	n, out, _ := newTest(r)
	for range MaxPerHour + 2 {
		n.High(inc("i1", "198.51.100.7"))
		n.Flush()
	}
	r["t1"] = []string{"a@x.io"}
	n.High(inc("i2", "198.51.100.9"))
	n.Flush()
	if len(*out) != 1 || !strings.Contains((*out)[0].subject, "198.51.100.9") {
		t.Errorf("events from before alerts were on must not be sent; got %+v", *out)
	}
}

func TestMessageHeadersAreSafe(t *testing.T) {
	m := string(message("alerts@veyl.dev", []string{"a@x.io"}, "Veyl\r\nBcc: evil@x.io blocked", "t", "<b>h</b>", time.Unix(0, 0)))
	if strings.Contains(m, "\r\nBcc:") {
		t.Fatal("header injection through the subject")
	}
	for _, want := range []string{"From: Veyl <alerts@veyl.dev>\r\n", "To: a@x.io\r\n", "multipart/alternative", "Content-Type: text/html; charset=utf-8"} {
		if !strings.Contains(m, want) {
			t.Errorf("missing %q", want)
		}
	}
}

// fakeSMTP accepts one message without TLS (allowed on localhost only) and records it.
func fakeSMTP(t *testing.T) (port int, got func() string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var data strings.Builder
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		fmt.Fprint(c, "220 fake ESMTP\r\n")
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					fmt.Fprint(c, "250 queued\r\n")
					continue
				}
				mu.Lock()
				data.WriteString(line)
				mu.Unlock()
				continue
			}
			switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(cmd, "EHLO"):
				fmt.Fprint(c, "250-fake\r\n250 AUTH PLAIN\r\n")
			case strings.HasPrefix(cmd, "AUTH PLAIN"):
				fmt.Fprint(c, "235 ok\r\n")
			case cmd == "DATA":
				inData = true
				fmt.Fprint(c, "354 go\r\n")
			case cmd == "QUIT":
				fmt.Fprint(c, "221 bye\r\n")
				return
			default:
				fmt.Fprint(c, "250 ok\r\n")
			}
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().(*net.TCPAddr).Port, func() string { <-done; mu.Lock(); defer mu.Unlock(); return data.String() }
}

func TestSendOverSMTP(t *testing.T) {
	port, got := fakeSMTP(t)
	c := SMTP{Host: "localhost", Port: port, User: "u", Pass: "p", From: "alerts@veyl.dev"}
	n, _, _ := newTest(nil)
	subject, text, body := n.Render([]event{{inc: inc("i1", "198.51.100.7")}}, 0)
	if err := c.Send([]string{"a@x.io"}, subject, text, body); err != nil {
		t.Fatal(err)
	}
	m := got()
	if !strings.Contains(m, "Subject: Veyl caught an attacker on acme-storefront: 198.51.100.7") || !strings.Contains(m, "DigitalOcean") {
		t.Errorf("message:\n%s", m)
	}
}

func TestRemoteServerWithoutTLSIsRefused(t *testing.T) {
	port, _ := fakeSMTP(t)
	old := plainOK
	plainOK = func(string) bool { return false } // treat the fake server as remote
	defer func() { plainOK = old }()
	c := SMTP{Host: "127.0.0.1", Port: port, User: "u", Pass: "p", From: "alerts@veyl.dev"}
	if err := c.Send([]string{"a@x.io"}, "s", "t", "h"); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("credentials must never go out in clear text: %v", err)
	}
}
