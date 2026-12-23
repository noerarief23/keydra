package fetcher

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// recorder remembers which paths arrived with the session cookie.
type recorder struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (r *recorder) wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		if r.seen == nil {
			r.seen = map[string]bool{}
		}
		r.seen[req.URL.Path] = req.Header.Get("Cookie") != "" || req.Header.Get("X-Token") != ""
		r.mu.Unlock()
		next(w, req)
	}
}

func TestLoginHeadersStayOnTargetOrigin(t *testing.T) {
	var cdn, app recorder
	// Same host, different port: another origin, although the same "site".
	other := httptest.NewServer(cdn.wrap(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "1") }))
	defer other.Close()
	srv := httptest.NewServer(app.wrap(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprintf(w, `<script src="/own.js"></script><script src="/hop.js"></script><script src="%s/third.js"></script>`, other.URL)
		case "/hop.js":
			http.Redirect(w, r, other.URL+"/redirected.js", http.StatusFound)
		default:
			fmt.Fprint(w, "1")
		}
	}))
	defer srv.Close()

	h, err := ParseHeaders([]string{"Cookie: session=abc", "X-Token: t"})
	if err != nil {
		t.Fatal(err)
	}
	crawl(t, srv.URL, Options{Headers: h, ThirdParty: true})

	for _, p := range []string{"/", "/own.js", "/hop.js"} {
		if !app.seen[p] {
			t.Errorf("%s did not get the login headers", p)
		}
	}
	for _, p := range []string{"/third.js", "/redirected.js"} {
		got, hit := cdn.seen[p]
		if !hit {
			t.Errorf("%s was never requested, so the test proves nothing", p)
		}
		if got {
			t.Errorf("login headers leaked to another origin via %s", p)
		}
	}
}

func TestLoginRedirectWarnings(t *testing.T) {
	var elsewhere string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dashboard":
			http.Redirect(w, r, "/login", http.StatusFound)
		case "/moved":
			http.Redirect(w, r, elsewhere, http.StatusFound)
		}
	}))
	defer srv.Close()
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer other.Close()
	elsewhere = other.URL

	h, _ := ParseHeaders([]string{"Cookie: s=1"})
	for path, want := range map[string]string{"/dashboard": "session you passed is not valid", "/moved": "did not receive your login headers"} {
		if w := strings.Join(crawl(t, srv.URL+path, Options{Headers: h}).Warnings, "|"); !strings.Contains(w, want) {
			t.Errorf("%s: warnings %q", path, w)
		}
	}
	for _, path := range []string{"", "/"} {
		if w := crawl(t, srv.URL+path, Options{Headers: h}).Warnings; len(w) != 0 {
			t.Errorf("no redirect, but warned: %v", w)
		}
	}
}

func TestOriginComparison(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{"https://a.com", "https://A.com:443/x", true},
		{"https://a.com", "http://a.com", false},
		{"https://a.com", "https://www.a.com", false},
		{"https://a.com", "https://a.com:8443", false},
	} {
		x, _ := url.Parse(c.a)
		y, _ := url.Parse(c.b)
		if (origin(x) == origin(y)) != c.same {
			t.Errorf("%s vs %s: same = %v", c.a, c.b, !c.same)
		}
	}
}

func TestParseHeaders(t *testing.T) {
	h, err := ParseHeaders([]string{"cookie: a=1", "Cookie: b=2", "Authorization: Bearer x:y"})
	if err != nil || h.Get("Cookie") != "a=1; b=2" || h.Get("Authorization") != "Bearer x:y" {
		t.Errorf("h=%v err=%v", h, err)
	}
	for _, bad := range []string{"hunter2", "Bad Name: hunter2", "X: hunter2\r\nY: 1", "Host: hunter2", "X:"} {
		if _, err := ParseHeaders([]string{bad}); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%q: err = %v", bad, err)
		}
	}
}

func TestSitemapIndex(t *testing.T) {
	var fetched int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := "http://" + r.Host
		switch {
		case r.URL.Path == "/sitemap.xml":
			fmt.Fprint(w, `<sitemapindex><sitemap><loc>https://other.example/s.xml</loc></sitemap>`)
			for i := 0; i < maxSitemaps+3; i++ {
				fmt.Fprintf(w, `<sitemap><loc>%s/sm-%d.xml</loc></sitemap>`, host, i)
			}
			fmt.Fprint(w, `</sitemapindex>`)
		case strings.HasPrefix(r.URL.Path, "/sm-"):
			fetched++
			fmt.Fprintf(w, `<urlset><url><loc>%s/p?from=%s&amp;x=1</loc></url></urlset>`, host, strings.Trim(r.URL.Path, "/"))
		}
	}))
	defer srv.Close()

	res := crawl(t, srv.URL, Options{Sitemap: true, MaxPages: 5})
	if fetched != maxSitemaps {
		t.Errorf("read %d child sitemaps, want the cap of %d", fetched, maxSitemaps)
	}
	if len(res.Pages) != 5 || !strings.HasSuffix(res.Pages[1], "/p?from=sm-0.xml&x=1") {
		t.Errorf("pages = %v", res.Pages)
	}
}
