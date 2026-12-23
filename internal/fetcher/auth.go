package fetcher

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var headerNameRe = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// ParseHeaders turns "Name: value" lines into headers. Errors name the
// position, never the content, because these lines carry session tokens.
func ParseHeaders(lines []string) (http.Header, error) {
	h := http.Header{}
	for i, line := range lines {
		name, value, ok := strings.Cut(line, ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		switch {
		case !ok || !headerNameRe.MatchString(name) || value == "" || strings.ContainsAny(value, "\r\n\x00"):
			return nil, fmt.Errorf("header %d is not in the form \"Name: value\"", i+1)
		case strings.EqualFold(name, "Host"):
			return nil, fmt.Errorf("header %d: the Host header cannot be overridden", i+1)
		}
		h.Add(name, value)
	}
	// A request may carry only one Cookie header.
	if c := h.Values("Cookie"); len(c) > 1 {
		h.Set("Cookie", strings.Join(c, "; "))
	}
	return h, nil
}

// origin returns scheme, host and explicit port, the boundary inside which
// credentials may be sent.
func origin(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return strings.ToLower(u.Scheme + "://" + u.Hostname() + ":" + port)
}

// authTransport adds the user's headers to requests for one origin only. It
// works per hop, below http.Client, so the headers are never part of a request
// that the client could copy to another host when following a redirect.
type authTransport struct {
	next    http.RoundTripper
	headers http.Header
	origin  func() string
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if len(t.headers) > 0 && origin(req.URL) == t.origin() {
		req = req.Clone(req.Context())
		for name, values := range t.headers {
			req.Header[name] = values
		}
	}
	return t.next.RoundTrip(req)
}
