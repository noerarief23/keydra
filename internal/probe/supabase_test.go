package probe

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/noerarief23/keydra/internal/extractor"
)

func TestPublicKeyMatchesProject(t *testing.T) {
	anon := func(v, ref string) extractor.SupabaseKey {
		return extractor.SupabaseKey{Value: v, Role: extractor.RoleAnon, Ref: ref}
	}
	pub := extractor.SupabaseKey{Value: "pub", Role: extractor.RolePublishable}
	secret := extractor.SupabaseKey{Value: "svc", Role: extractor.RoleServiceRole, Ref: "aaa"}
	const base = "https://aaa.supabase.co"
	cases := []struct {
		name    string
		keys    []extractor.SupabaseKey
		want    string
		foreign bool
	}{
		{"own key wins regardless of order", []extractor.SupabaseKey{pub, anon("b", "bbb"), anon("a", "aaa")}, "a", false},
		{"publishable key names no project", []extractor.SupabaseKey{anon("b", "bbb"), pub}, "pub", true},
		{"another project's key is not used", []extractor.SupabaseKey{anon("b", "bbb")}, "", true},
		{"secret keys are never used", []extractor.SupabaseKey{secret}, "", false},
	}
	for _, c := range cases {
		if got, foreign := publicKey(c.keys, base); got != c.want || foreign != c.foreign {
			t.Errorf("%s: got %q, %v", c.name, got, foreign)
		}
	}
}

func TestSupabaseProbe(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case "/rest/v1/": // what hosted projects answer since April 2026
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"message":"Access to schema is forbidden"}`))
		case "/rest/v1/orders":
			w.Header().Set("Content-Range", "0-0/7")
			w.Write([]byte(`[{"id":1}]`))
		case "/storage/v1/object/list/open":
			if b, _ := io.ReadAll(r.Body); !strings.Contains(string(b), `"limit":1`) {
				t.Errorf("list body = %s", b)
			}
			w.Write([]byte(`[{"name":"private-file-name.pdf"}]`))
		case "/storage/v1/object/list/empty":
			w.Write([]byte(`[]`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	res := newTestProber().Supabase(context.Background(), extractor.Config{
		SupabaseURLs:    []string{srv.URL},
		SupabaseKeys:    []extractor.SupabaseKey{{Value: "k", Role: extractor.RolePublishable}},
		SupabaseBuckets: []string{"open", "empty", "denied"},
		SupabaseRPCs:    []string{"delete_everything"},
		Tables:          []string{"orders"},
	})

	ids := map[string]int{}
	for _, f := range res.Findings {
		ids[f.ID]++
		if strings.Contains(f.Evidence+f.Detail+f.Title, "private-file-name") {
			t.Errorf("file name leaked into the report: %+v", f)
		}
	}
	if len(res.Findings) != 2 || ids["supabase-storage-listable"] != 1 || ids["supabase-table-exposed"] != 1 {
		t.Errorf("findings = %+v", res.Findings)
	}
	for _, p := range paths {
		if strings.Contains(p, "rpc") || strings.Contains(p, "delete_everything") {
			t.Errorf("a database function was called: %s", p)
		}
	}
	// Only the function note: a refused OpenAPI document is expected.
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "delete_everything") {
		t.Errorf("warnings = %v", res.Warnings)
	}
}
