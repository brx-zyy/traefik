package auth

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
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
