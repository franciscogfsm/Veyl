package sensor

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/franciscogfsm/Veyl/engine/internal/vercel"
)

// Request is what a Log Drain line says about one request. Headers other than the user agent
// and referer are not in drains, so header conditions never match locally.
type Request struct {
	RawPath   string // path and query exactly as requested
	UserAgent string
	Status    int // 0 when the firewall answered instead of the app
	Method    string
	Referer   string
}

// Match evaluates the sensor families against one request with the same conditions the log
// rules use, so detection does not depend on how Vercel tags log-only matches. Like Vercel, it
// reports one family per request: the most specific (last) match. trap is the project's decoy
// path ("" for none).
func Match(r Request, trap string) (string, bool) {
	path, query, _ := strings.Cut(r.RawPath, "?")
	if p, err := url.PathUnescape(path); err == nil {
		path = p
	}
	q, _ := url.ParseQuery(query)
	in := matchInput{path: strings.ToLower(path), raw: strings.ToLower(r.RawPath), query: q, ua: strings.ToLower(r.UserAgent), status: r.Status}
	if trap != "" && strings.HasPrefix(in.path, strings.ToLower(trap)) {
		return TrapFamily, true
	}
	for i := len(matchFamilies) - 1; i >= 0; i-- {
		for _, g := range matchFamilies[i].Groups {
			if in.group(g) {
				return matchFamilies[i].ID, true
			}
		}
	}
	return "", false
}

// matchFamilies is Families with condition values lowercased once (inputs are lowercased too), so
// matching does not lowercase every value on every request. The rules sent to Vercel keep their case.
var matchFamilies = func() []Family {
	out := make([]Family, len(Families))
	for i, f := range Families {
		f.Groups = make([]vercel.ConditionGroup, len(Families[i].Groups))
		for j, g := range Families[i].Groups {
			cs := make([]vercel.Condition, len(g.Conditions))
			for k, c := range g.Conditions {
				switch v := c.Value.(type) {
				case string:
					if c.Op != "re" {
						c.Value = strings.ToLower(v)
					}
				case []string:
					l := make([]string, len(v))
					for n, x := range v {
						l[n] = strings.ToLower(x)
					}
					c.Value = l
				}
				cs[k] = c
			}
			f.Groups[j] = vercel.ConditionGroup{Conditions: cs}
		}
		out[i] = f
	}
	return out
}()

type matchInput struct {
	path, raw, ua string
	query         url.Values
	status        int
}

func (in matchInput) group(g vercel.ConditionGroup) bool {
	for _, c := range g.Conditions {
		if in.cond(c) == c.Neg {
			return false
		}
	}
	return len(g.Conditions) > 0
}

func (in matchInput) cond(c vercel.Condition) bool {
	switch c.Type {
	case "path":
		return op(c, in.path)
	case "raw_path":
		return op(c, in.raw)
	case "user_agent":
		return in.ua != "" && op(c, in.ua)
	case "response_code":
		return in.status > 0 && op(c, strconv.Itoa(in.status))
	case "query":
		for _, v := range in.query[c.Key] {
			if op(c, strings.ToLower(v)) {
				return true
			}
		}
	}
	return false // header and anything drains don't carry
}

// op applies a Vercel operator. Inputs are lowercased; Vercel's operators are case-insensitive.
func op(c vercel.Condition, s string) bool {
	vals := values(c.Value)
	switch c.Op {
	case "ex":
		return s != ""
	case "re":
		return len(vals) == 1 && compiled(vals[0]).MatchString(s)
	}
	for _, v := range vals {
		switch c.Op {
		case "pre":
			if strings.HasPrefix(s, v) {
				return true
			}
		case "suf":
			if strings.HasSuffix(s, v) {
				return true
			}
		case "sub":
			if strings.Contains(s, v) {
				return true
			}
		case "eq", "inc":
			if s == v {
				return true
			}
		}
	}
	return false
}

func values(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []string:
		return x
	}
	return nil
}

var regexes sync.Map

func compiled(p string) *regexp.Regexp {
	if r, ok := regexes.Load(p); ok {
		return r.(*regexp.Regexp)
	}
	r := regexp.MustCompile("(?i)" + p)
	regexes.Store(p, r)
	return r
}
