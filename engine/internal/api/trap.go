package api

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
)

// trapCheck reads the site's public robots.txt and says whether the decoy line is in it.
// The site is user input fetched from the server, so every connection, redirects included,
// must land on a public IP: no loopback, private, link-local or metadata addresses.
func (s *Server) trapCheck(w http.ResponseWriter, r *http.Request, p principal) {
	rec, _, ok := s.project(w, r, p)
	if !ok {
		return
	}
	var body struct {
		Site string `json:"site"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "send {\"site\": \"example.com\"}")
		return
	}
	trap := sensor.TrapPath(rec.ID)
	robots, err := fetchRobots(r.Context(), body.Site)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	// kit: the veyl-decoys package also lists its spec, so that line means the files were added too.
	writeJSON(w, 200, map[string]any{
		"armed": robotsContains(strings.NewReader(robots), trap),
		"kit":   robotsContains(strings.NewReader(robots), trap+"/openapi.json"),
		"trap":  trap,
	})
}

func fetchRobots(ctx context.Context, site string) (string, error) {
	site = strings.TrimSpace(site)
	if !strings.Contains(site, "://") {
		site = "https://" + site
	}
	u, err := url.Parse(site)
	host := ""
	if err == nil {
		host = u.Hostname()
	}
	if host == "" || net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return "", errors.New("enter your site's domain, e.g. example.com")
	}
	c := &http.Client{
		Timeout:   8 * time.Second,
		Transport: &http.Transport{DialContext: (&net.Dialer{Timeout: 5 * time.Second, Control: publicOnly}).DialContext},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+host+"/robots.txt", nil)
	req.Header.Set("User-Agent", "Veyl-trap-check")
	res, err := c.Do(req)
	if err != nil {
		return "", fmt.Errorf("could not fetch https://%s/robots.txt", host)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return "", fmt.Errorf("https://%s/robots.txt answered %d. Create the file with the line in it", host, res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 512<<10))
	return string(b), err
}

// robotsContains reports a Disallow line for the decoy (any group, any case, comments ignored).
func robotsContains(r io.Reader, trap string) bool {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), "disallow") && strings.HasPrefix(strings.TrimSpace(v), trap) {
			return true
		}
	}
	return false
}

func publicOnly(_, address string, _ syscall.RawConn) error {
	host, _, _ := net.SplitHostPort(address)
	ip := net.ParseIP(host)
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return errors.New("refusing non-public address")
	}
	return nil
}
