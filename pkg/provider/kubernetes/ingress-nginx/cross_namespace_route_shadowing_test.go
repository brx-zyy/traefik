package ingressnginx

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/traefik/traefik/v3/pkg/middlewares/requestdecorator"
	httpmuxer "github.com/traefik/traefik/v3/pkg/muxer/http"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

// TestCrossNamespaceDuplicateIngressRoutesPreserveAuthAtMuxerBoundary builds
// real provider configuration from two namespaces, then sends those generated
// routers through the production HTTP muxer. The tenant route intentionally
// has no auth middleware; the victim route has ForwardAuth. If the muxer picks
// the tenant route for the victim host/path, the simulated unauthenticated
// request reaches the tenant backend.
func TestCrossNamespaceDuplicateIngressRoutesPreserveAuthAtMuxerBoundary(t *testing.T) {
	const (
		host = "victim.example"
		path = "/private"
	)

	pathType := netv1.PathTypePrefix
	className := "nginx"
	makeIngress := func(namespace, name, service string, annotations map[string]string) *netv1.Ingress {
		if annotations == nil {
			annotations = map[string]string{}
		}
		annotations["kubernetes.io/ingress.class"] = className
		return &netv1.Ingress{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name, Annotations: annotations},
			Spec: netv1.IngressSpec{
				IngressClassName: &className,
				Rules: []netv1.IngressRule{{
					Host: host,
					IngressRuleValue: netv1.IngressRuleValue{HTTP: &netv1.HTTPIngressRuleValue{Paths: []netv1.HTTPIngressPath{{
						Path: path, PathType: &pathType,
						Backend: netv1.IngressBackend{Service: &netv1.IngressServiceBackend{
							Name: service, Port: netv1.ServiceBackendPort{Number: 80},
						}},
					}}}},
				}},
			},
		}
	}

	makeService := func(namespace, name string) *corev1.Service {
		return &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
			Spec: corev1.ServiceSpec{
				Type: corev1.ServiceTypeExternalName,
				ExternalName: name + ".example.invalid",
				Ports: []corev1.ServicePort{{Name: "http", Port: 80, TargetPort: intstr.FromInt32(80)}},
			},
		}
	}

	kube := kubefake.NewClientset(
		makeIngress("victim", "victim-app", "victim-backend", map[string]string{
			"nginx.ingress.kubernetes.io/auth-url": "http://auth.victim.svc/check",
		}),
		makeIngress("tenant", "tenant-app", "tenant-backend", nil),
		makeService("victim", "victim-backend"),
		makeService("tenant", "tenant-backend"),
	)
	client := NewClient(kube)
	events, err := client.WatchAll(t.Context(), "", "")
	require.NoError(t, err)
	<-events

	provider := &Provider{
		k8sClient: client,
		IngressClass: className,
		NonTLSEntryPoints: []string{"http"},
		TLSEntryPoints: []string{"https"},
	}
	provider.SetDefaults()

	parser, err := httpmuxer.NewSyntaxParser()
	require.NoError(t, err)

	observed := map[string]int{}
	tenantWins := 0
	victimWins := 0
	const iterations = 250
	for i := 0; i < iterations; i++ {
		conf := provider.BuildConfiguration(t.Context())
		require.NotNil(t, conf.HTTP)

		var victimRouter, tenantRouter string
		for name, router := range conf.HTTP.Routers {
			if len(router.EntryPoints) == 0 || router.EntryPoints[0] != "http" {
				continue
			}
			if strings.HasPrefix(name, makeKey("victim", "victim-app")+"-") {
				victimRouter = name
			}
			if strings.HasPrefix(name, makeKey("tenant", "tenant-app")+"-") {
				tenantRouter = name
			}
		}
		require.NotEmpty(t, victimRouter, "provider output omitted victim route; routers=%v", conf.HTTP.Routers)
		require.NotEmpty(t, tenantRouter, "provider output omitted tenant route; routers=%v", conf.HTTP.Routers)
		require.Equal(t, conf.HTTP.Routers[victimRouter].Rule, conf.HTTP.Routers[tenantRouter].Rule,
			"provider did not generate identical route rules")
		victimHasForwardAuth := false
		for _, middlewareName := range conf.HTTP.Routers[victimRouter].Middlewares {
			if middleware := conf.HTTP.Middlewares[middlewareName]; middleware != nil && ((middleware.ForwardAuth != nil) || (middleware.Snippet != nil && middleware.Snippet.Auth != nil)) {
				victimHasForwardAuth = true
			}
		}
		require.True(t, victimHasForwardAuth, "victim route did not receive auth-url middleware")
		tenantHasForwardAuth := false
		for _, middlewareName := range conf.HTTP.Routers[tenantRouter].Middlewares {
			if middleware := conf.HTTP.Middlewares[middlewareName]; middleware != nil && middleware.ForwardAuth != nil {
				tenantHasForwardAuth = true
			}
		}
		require.False(t, tenantHasForwardAuth, "tenant route unexpectedly has auth-url middleware")
		mux := httpmuxer.NewMuxer(parser, nil)
		for name, router := range conf.HTTP.Routers {
			if len(router.EntryPoints) == 0 || router.EntryPoints[0] != "http" {
				continue
			}
			backend := "UNKNOWN_BACKEND"
			hasAuth := false
			if strings.HasPrefix(name, makeKey("victim", "victim-app")+"-") {
				backend = "VICTIM_BACKEND"
				hasAuth = true
			} else if strings.HasPrefix(name, makeKey("tenant", "tenant-app")+"-") {
				backend = "TENANT_BACKEND"
			} else {
				continue
			}
			handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if hasAuth {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				_, _ = fmt.Fprint(w, backend)
			})
			require.NoError(t, mux.AddRoute(router.Rule, router.RuleSyntax, router.Priority, "kubernetesingressnginx", handler))
		}

		req := httptest.NewRequest(http.MethodGet, "http://"+host+path, nil)
		req.Host = host
		rec := httptest.NewRecorder()
		requestdecorator.New(nil).ServeHTTP(rec, req, mux.ServeHTTP)
		observed[rec.Body.String()]++
		if rec.Body.String() == "TENANT_BACKEND" {
			tenantWins++
		} else if rec.Code == http.StatusUnauthorized {
			victimWins++
		}
	}

	t.Logf("provider-generated route outcomes over %d rebuilds: tenant_backend=%d victim_auth_denied=%d all=%v",
		iterations, tenantWins, victimWins, observed)
	require.Greater(t, tenantWins+victimWins, 0, "no matching route was selected")
	if tenantWins > 0 {
		t.Fatalf("CONFIRMED: unauthenticated request selected tenant route and reached tenant backend %d/%d times; outcomes=%v",
			tenantWins, iterations, observed)
	}
	require.Equal(t, iterations, victimWins, "expected victim ForwardAuth route to deny every unauthenticated request; outcomes=%v", observed)
}
