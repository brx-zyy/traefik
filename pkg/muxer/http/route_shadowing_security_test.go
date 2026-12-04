package http

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/traefik/traefik/v3/pkg/middlewares/requestdecorator"
)

// TestEqualPriorityDuplicateRulesFollowRegistrationOrder reproduces the
// ambiguity created when two Kubernetes Ingress objects compile to identical
// rules with equal priorities and the same provider precedence.
//
// The first registered matching route wins. A provider that feeds duplicate
// routers from a map can therefore make the selected backend depend on map
// iteration order. This test deterministically verifies both possible orders.
func TestEqualPriorityDuplicateRulesFollowRegistrationOrder(t *testing.T) {
	parser, err := NewSyntaxParser()
	if err != nil {
		t.Fatal(err)
	}

	const rule = "Host(\"victim.example\") && Path(\"/private\")"
	for _, tc := range []struct {
		name  string
		order []string
		want  string
	}{
		{name: "victim registered first", order: []string{"VICTIM_BACKEND", "TENANT_BACKEND"}, want: "VICTIM_BACKEND"},
		{name: "tenant registered first", order: []string{"TENANT_BACKEND", "VICTIM_BACKEND"}, want: "TENANT_BACKEND"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := NewMuxer(parser, nil)
			for _, marker := range tc.order {
				handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					_, _ = fmt.Fprint(w, marker)
				})
				if err := mux.AddRoute(rule, "v3", 0, "kubernetesingressnginx", handler); err != nil {
					t.Fatalf("add route %q: %v", marker, err)
				}
			}

			req := httptest.NewRequest(http.MethodGet, "http://victim.example/private", nil)
			req.Host = "victim.example"
			rec := httptest.NewRecorder()
			requestdecorator.New(nil).ServeHTTP(rec, req, mux.ServeHTTP)
			if got := rec.Body.String(); got != tc.want {
				t.Fatalf("selected backend %q, want %q", got, tc.want)
			}
		})
	}
}
