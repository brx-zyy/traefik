package auth

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"\n\t"strings"
	"testing"

	"github.com/traefik/traefik/v3/pkg/config/dynamic"
	"github.com/traefik/traefik/v3/pkg/testhelpers"
)

// TestDigestAuthConcurrentReplay sends the exact same valid Digest Authorization
// header concurrently through the real middleware. The dependency updates nonce
// state while holding an RWMutex read lock; -race checks whether those updates
// are unsynchronized. The accepted count is logged as separate evidence and is
// not assumed to be greater than one.
func TestDigestAuthConcurrentReplay(t *testing.T) {
	const (
		rounds     = 12
		concurrent = 64
	)

	for round := range rounds {
		var accepted atomic.Int64
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			accepted.Add(1)
			w.WriteHeader(http.StatusNoContent)
		})

		middleware, err := NewDigest(t.Context(), next, dynamic.DigestAuth{
			Users: []string{"test:traefik:a2688e031edb4be6a3797f3882655c05"},
		}, "digest-concurrency-test")
		if err != nil {
			t.Fatal(err)
		}

		server := httptest.NewServer(middleware)
		client := &http.Client{Timeout: server.Client().Timeout}
		req := testhelpers.MustNewRequest(http.MethodGet, server.URL+"/protected", nil)
		digest := newDigestRequest("test", "test", client)
		parts, err := digest.makeParts(req)
		if err != nil {
			server.Close()
			t.Fatal(err)
		}
		header := digest.makeAuthorization(req, parts)

		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make(chan error, concurrent)
		for range concurrent {
			wg.Go(func() {
				<-start
				replay := testhelpers.MustNewRequest(http.MethodGet, server.URL+"/protected", nil)
				replay.Header.Set(authorization, header)
				resp, doErr := client.Do(replay)
				if doErr != nil {
					errs <- doErr
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			})
		}
		close(start)
		wg.Wait()
		close(errs)
		server.Close()

		for requestErr := range errs {
			t.Errorf("round %d: request failed: %v", round, requestErr)
		}
		if got := accepted.Load(); got != 1 {
			t.Errorf("round %d: identical nonce-count=1 replay requests accepted=%d; want exactly 1",
				round+1, got)
		}
		t.Logf("round %d: identical nonce-count=1 replay requests=%d; protected handler accepted=%d",
			round+1, concurrent, accepted.Load())
	}
}


// TestDigestAuthConcurrentOutOfOrder sends distinct nonce-count values at the
// same time. It records which values reach the protected handler so the race
// detector run can reveal whether concurrent state updates admit stale counts.
// The test deliberately reports observations rather than assuming a bypass.
func TestDigestAuthConcurrentOutOfOrder(t *testing.T) {
	const (
		rounds     = 12
		concurrent = 64
	)

	for round := range rounds {
		acceptedNC := make(chan string, concurrent)
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			header := r.Header.Get(authorization)
			for _, field := range strings.Split(header, ",") {
				field = strings.TrimSpace(field)
				if strings.HasPrefix(field, "nc=") {
					acceptedNC <- strings.TrimPrefix(field, "nc=")
					break
				}
			}
			w.WriteHeader(http.StatusNoContent)
		})

		middleware, err := NewDigest(t.Context(), next, dynamic.DigestAuth{
			Users: []string{"test:traefik:a2688e031edb4be6a3797f3882655c05"},
		}, "digest-out-of-order-test")
		if err != nil {
			t.Fatal(err)
		}

		server := httptest.NewServer(middleware)
		client := &http.Client{Timeout: server.Client().Timeout}
		template := testhelpers.MustNewRequest(http.MethodGet, server.URL+"/protected", nil)
		digest := newDigestRequest("test", "test", client)
		parts, err := digest.makeParts(template)
		if err != nil {
			server.Close()
			t.Fatal(err)
		}

		headers := make([]string, concurrent)
		for i := range concurrent {
			digest.nonceCount = nonceCount(i)
			headers[i] = digest.makeAuthorization(template, parts)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make(chan error, concurrent)
		for i := range concurrent {
			header := headers[i]
			wg.Go(func() {
				<-start
				req := testhelpers.MustNewRequest(http.MethodGet, server.URL+"/protected", nil)
				req.Header.Set(authorization, header)
				resp, doErr := client.Do(req)
				if doErr != nil {
					errs <- doErr
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			})
		}
		close(start)
		wg.Wait()
		close(errs)
		server.Close()

		for requestErr := range errs {
			t.Errorf("round %d: request failed: %v", round+1, requestErr)
		}

		close(acceptedNC)
		var accepted []string
		for nc := range acceptedNC {
			accepted = append(accepted, nc)
		}
		t.Logf("out-of-order round %d: distinct nonce-counts offered=%d; accepted=%d; accepted nc values=%v",
			round+1, concurrent, len(accepted), accepted)
	}
}
