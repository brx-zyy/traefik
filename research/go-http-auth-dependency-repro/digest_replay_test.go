package repro

import (
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "github.com/abbot/go-http-auth"
)

const (
	realm    = "dependency-repro"
	username = "repro-user"
	password = "repro-password"
	target   = "/resource"
	workers  = 64
)

func md5hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func makeAuthorization(challenge, method string) (string, error) {
	params := auth.DigestAuthParams(challenge)
	if params == nil {
		return "", fmt.Errorf("could not parse Digest challenge %q", challenge)
	}
	const nc = "00000001"
	const cnonce = "dependency-repro-cnonce"
	const qop = "auth"
	uri := target
	ha1 := md5hex(username + ":" + realm + ":" + password)
	ha2 := md5hex(method + ":" + uri)
	response := md5hex(strings.Join([]string{ha1, params["nonce"], nc, cnonce, qop, ha2}, ":"))
	return fmt.Sprintf(
		`Digest username="%s", realm="%s", nonce="%s", uri="%s", algorithm=MD5, response="%s", opaque="%s", qop=auth, nc=%s, cnonce="%s"`,
		username, realm, params["nonce"], uri, response, params["opaque"], nc, cnonce,
	), nil
}

// This test imports only the pinned go-http-auth dependency. It deliberately
// avoids Traefik middleware so the shared-state race can be isolated.
func TestConcurrentIdenticalDigestReplay(t *testing.T) {
	var accepted atomic.Int64
	da := auth.NewDigestAuthenticator(realm, func(user, requestedRealm string) string {
		if user != username || requestedRealm != realm {
			return ""
		}
		// go-http-auth expects the precomputed HA1 value from SecretProvider.
		return md5hex(username + ":" + realm + ":" + password)
	})

	protected := da.JustCheck(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		accepted.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	server := httptest.NewServer(protected)
	defer server.Close()

	// Obtain a legitimate nonce through the dependency's own challenge handler.
	challengeReq := httptest.NewRequest(http.MethodGet, server.URL+target, nil)
	challengeRec := httptest.NewRecorder()
	da.RequireAuth(challengeRec, challengeReq)
	challenge := challengeRec.Header().Get("WWW-Authenticate")
	if challenge == "" {
		t.Fatal("dependency did not issue a Digest challenge")
	}
	header, err := makeAuthorization(challenge, http.MethodGet)
	if err != nil {
		t.Fatal(err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req, reqErr := http.NewRequest(http.MethodGet, server.URL+target, nil)
			if reqErr != nil {
				errs <- reqErr
				return
			}
			req.Header.Set("Authorization", header)
			resp, doErr := client.Do(req)
			if doErr != nil {
				errs <- doErr
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for requestErr := range errs {
		t.Errorf("request failed: %v", requestErr)
	}

	got := accepted.Load()
	t.Logf("dependency-only identical-header replay: concurrent=%d accepted=%d", workers, got)
	if got > 1 {
		t.Logf("SECURITY OBSERVATION: one exact valid Digest header reached the protected handler %d times", got)
	}
}
