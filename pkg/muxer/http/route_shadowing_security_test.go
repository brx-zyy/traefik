package http

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/traefik/traefik/v3/pkg/middlewares/requestdecorator"
)

// TestEqualPriorityDuplicateRulesCanSelectEitherBackend reproduces the
// ambiguity created when two Kubernetes Ingress objects compile to identical
// rules with equal priorities and the same provider precedence.
//
// The provider builds routers from maps. If those routers reach AddRoute in
// different iteration orders, the first equal-priority route can win. This
// test is deliberately limited to the muxer layer; it does not by itself
// establish that an untrusted namespace can create the conflicting Ingress.
func TestEqualPriorityDuplicateRulesCanSelectEitherBackend(t *testing.T) {
	parser, err := NewSyntaxParser()
	if err != nil {
		t.Fatal(err)
	}

	const rule = "Host(\"victim.example\") && Path(\"/private\")"
	routes := map[string]string{
		"tenant-a": "VICTIM_BACKEND",
		"tenant-b": "TENANT_BACKEND",
	}
	seen := map[string]int{}

	for i := 0; i < 1000; i++ {
		mux := NewMuxer(parser, nil)
		for name, marker := range routes {
			marker := marker
			handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fmt.Fprint(w, marker)
			})
			if err := mux.AddRoute(rule, "v3", 0, "kubernetesingressnginx", handler); err != nil {
				t.Fatalf("add %s: %v", name, err)
			}
		}

		req := httptest.NewRequest(http.MethodGet, "http://victim.example/private", nil)
		req.Host = "victim.example"
		rec := httptest.NewRecorder()
		requestdecorator.New(nil).ServeHTTP(rec, req, mux.ServeHTTP)
		seen[rec.Body.String()]++
	}

	t.Logf("backend selection across 1000 map-to-mux builds: %v", seen)
	if len(seen) != 2 {
		t.Fatalf("expected both equal-priority backends to win across randomized map iteration; observed %v", seen)
	}
}
