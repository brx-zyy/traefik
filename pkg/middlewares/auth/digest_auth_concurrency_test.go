package auth

import (
	"io"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
		client := &http.Client{Timeout: 10 * time.Second}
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
			for field := range strings.SplitSeq(header, ",") {
				field = strings.TrimSpace(field)
				if value, ok := strings.CutPrefix(field, "nc="); ok {
					acceptedNC <- value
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

// TestDigestAuthConcurrentRollback checks whether concurrent nonce-count updates
// can leave the server's stored count below a value it already accepted. It
// first establishes nc=1, concurrently submits nc=2..65, then replays the
// highest nonce count observed at the protected handler. If the race lost a
// higher update, that exact previously accepted Authorization header may pass
// again. A replay is recorded as evidence, not assumed.
func TestDigestAuthConcurrentRollback(t *testing.T) {
	const (
		rounds     = 12
		concurrent = 64
	)

	for round := range rounds {
		var accepted atomic.Int64
		acceptedHeaders := make(chan struct {
			nc     string
			header string
		}, concurrent+2)
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			accepted.Add(1)
			header := r.Header.Get(authorization)
			for field := range strings.SplitSeq(header, ",") {
				field = strings.TrimSpace(field)
				if value, ok := strings.CutPrefix(field, "nc="); ok {
					acceptedHeaders <- struct {
						nc     string
						header string
					}{nc: value, header: header}
					break
				}
			}
			w.WriteHeader(http.StatusNoContent)
		})

		middleware, err := NewDigest(t.Context(), next, dynamic.DigestAuth{
			Users: []string{"test:traefik:a2688e031edb4be6a3797f3882655c05"},
		}, "digest-rollback-test")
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

		send := func(header string) (int, error) {
			req := testhelpers.MustNewRequest(http.MethodGet, server.URL+"/protected", nil)
			req.Header.Set(authorization, header)
			resp, doErr := client.Do(req)
			if doErr != nil {
				return 0, doErr
			}
			_, copyErr := io.Copy(io.Discard, resp.Body)
			closeErr := resp.Body.Close()
			if copyErr != nil {
				return resp.StatusCode, copyErr
			}
			return resp.StatusCode, closeErr
		}

		// Establish a known lower bound before racing higher nonce counts.
		digest.nonceCount = nonceCount(0)
		baselineHeader := digest.makeAuthorization(template, parts)
		baselineStatus, sendErr := send(baselineHeader)
		if sendErr != nil {
			server.Close()
			t.Fatalf("round %d: baseline request failed: %v", round+1, sendErr)
		}
		if baselineStatus != http.StatusNoContent {
			server.Close()
			t.Fatalf("round %d: baseline request status=%d; want %d", round+1, baselineStatus, http.StatusNoContent)
		}
		select {
		case <-acceptedHeaders:
		case <-time.After(10 * time.Second):
			server.Close()
			t.Fatalf("round %d: baseline request did not reach the protected handler", round+1)
		}

		headers := make([]string, concurrent)
		for i := range concurrent {
			digest.nonceCount = nonceCount(i + 1)
			headers[i] = digest.makeAuthorization(template, parts)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		errs := make(chan error, concurrent)
		for _, header := range headers {
			wg.Go(func() {
				<-start
				status, sendErr := send(header)
				if sendErr != nil {
					errs <- sendErr
					return
				}
				if status != http.StatusNoContent && status != http.StatusUnauthorized {
					errs <- fmt.Errorf("unexpected concurrent response status %d", status)
				}
			})
		}
		close(start)
		wg.Wait()
		close(errs)

		for requestErr := range errs {
			t.Errorf("round %d: concurrent request failed: %v", round+1, requestErr)
		}

		// All concurrent handlers have returned, so the channel now contains
		// exactly the accepted concurrent requests. Drain it without closing:
		// the replay probe below may itself reach the handler and send one more
		// record. Closing here would turn a successful replay into a handler panic.
		var highestNC string
		var highestHeader string
		for pending := len(acceptedHeaders); pending > 0; pending-- {
			acceptedRequest := <-acceptedHeaders
			if acceptedRequest.nc > highestNC {
				highestNC = acceptedRequest.nc
				highestHeader = acceptedRequest.header
			}
		}

		beforeReplay := accepted.Load()
		if highestHeader == "" {
			server.Close()
			t.Errorf("round %d: no concurrent nonce-count request reached protected handler", round+1)
			continue
		}
		replayStatus, sendErr := send(highestHeader)
		if sendErr != nil {
			server.Close()
			t.Errorf("round %d: replay probe failed: %v", round+1, sendErr)
			continue
		}
		replayed := replayStatus == http.StatusNoContent && accepted.Load() > beforeReplay
		if replayStatus != http.StatusNoContent && replayStatus != http.StatusUnauthorized {
			t.Errorf("round %d: replay probe returned unexpected status %d", round+1, replayStatus)
		}
		t.Logf("rollback round %d: concurrent requests=%d; highest accepted nc=%s; replay status=%d; replay of that exact accepted header=%t",
			round+1, concurrent, highestNC, replayStatus, replayed)
		server.Close()
	}
}
