package auth

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	goauth "github.com/abbot/go-http-auth"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
	"github.com/traefik/traefik/v3/pkg/testhelpers"
)

func TestDigestAuthError(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "traefik")
	})

	auth := dynamic.DigestAuth{
		Users: []string{"test:traefik:a2688e031edb4be6a3797f3882655c05", "test"},
	}
	_, err := NewDigest(t.Context(), next, auth, "authName")
	assert.EqualError(t, err, "parsing user at index 1: expected user:realm:hash format")
}

func TestDigestAuthFail(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "traefik")
	})

	auth := dynamic.DigestAuth{
		Users: []string{"test:traefik:a2688e031edb4be6a3797f3882655c05"},
	}
	authMiddleware, err := NewDigest(t.Context(), next, auth, "authName")
	require.NoError(t, err)
	assert.NotNil(t, authMiddleware, "this should not be nil")

	ts := httptest.NewServer(authMiddleware)
	defer ts.Close()

	client := http.DefaultClient
	req := testhelpers.MustNewRequest(http.MethodGet, ts.URL, nil)
	req.SetBasicAuth("test", "test")

	res, err := client.Do(req)
	require.NoError(t, err)

	assert.Equal(t, http.StatusUnauthorized, res.StatusCode)
}

func TestDigestAuthUsersFromFile(t *testing.T) {
	testCases := []struct {
		desc            string
		userFileContent string
		expectedUsers   map[string]string
		givenUsers      []string
		realm           string
	}{
		{
			desc:            "Finds the users in the file",
			userFileContent: "test:traefik:a2688e031edb4be6a3797f3882655c05\ntest2:traefik:518845800f9e2bfb1f1f740ec24f074e\n",
			givenUsers:      []string{},
			expectedUsers:   map[string]string{"test": "test", "test2": "test2"},
		},
		{
			desc:            "Merges given users with users from the file",
			userFileContent: "test:traefik:a2688e031edb4be6a3797f3882655c05\n",
			givenUsers:      []string{"test2:traefik:518845800f9e2bfb1f1f740ec24f074e", "test3:traefik:c8e9f57ce58ecb4424407f665a91646c"},
			expectedUsers:   map[string]string{"test": "test", "test2": "test2", "test3": "test3"},
		},
		{
			desc:            "Given users have priority over users in the file",
			userFileContent: "test:traefik:a2688e031edb4be6a3797f3882655c05\ntest2:traefik:518845800f9e2bfb1f1f740ec24f074e\n",
			givenUsers:      []string{"test2:traefik:8de60a1c52da68ccf41f0c0ffb7c51a0"},
			expectedUsers:   map[string]string{"test": "test", "test2": "overridden"},
		},
		{
			desc:            "Should authenticate the correct user based on the realm",
			userFileContent: "test:traefik:a2688e031edb4be6a3797f3882655c05\ntest:traefiker:a3d334dff2645b914918de78bec50bf4\n",
			givenUsers:      []string{},
			expectedUsers:   map[string]string{"test": "test2"},
			realm:           "traefiker",
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			// Creates the temporary configuration file with the users
			usersFile, err := os.CreateTemp(t.TempDir(), "auth-users")
			require.NoError(t, err)

			_, err = usersFile.WriteString(test.userFileContent)
			require.NoError(t, err)

			// Creates the configuration for our Authenticator
			authenticatorConfiguration := dynamic.DigestAuth{
				Users:     test.givenUsers,
				UsersFile: usersFile.Name(),
				Realm:     test.realm,
			}

			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintln(w, "traefik")
			})

			authenticator, err := NewDigest(t.Context(), next, authenticatorConfiguration, "authName")
			require.NoError(t, err)

			ts := httptest.NewServer(authenticator)
			defer ts.Close()

			for userName, userPwd := range test.expectedUsers {
				req := testhelpers.MustNewRequest(http.MethodGet, ts.URL, nil)
				digestRequest := newDigestRequest(userName, userPwd, http.DefaultClient)

				var res *http.Response
				res, err = digestRequest.Do(req)
				require.NoError(t, err)
				require.Equal(t, http.StatusOK, res.StatusCode, "Cannot authenticate user "+userName)

				var body []byte
				body, err = io.ReadAll(res.Body)
				require.NoError(t, err)
				err = res.Body.Close()
				require.NoError(t, err)

				require.Equal(t, "traefik\n", string(body))
			}

			// Checks that user foo doesn't work
			req := testhelpers.MustNewRequest(http.MethodGet, ts.URL, nil)
			digestRequest := newDigestRequest("foo", "foo", http.DefaultClient)

			var res *http.Response
			res, err = digestRequest.Do(req)
			require.NoError(t, err)
			require.Equal(t, http.StatusUnauthorized, res.StatusCode)

			var body []byte
			body, err = io.ReadAll(res.Body)
			require.NoError(t, err)
			err = res.Body.Close()
			require.NoError(t, err)

			require.NotContains(t, "traefik", string(body))
		})
	}
}

func TestDigestAuthUserHeaderCanonical(t *testing.T) {
	var nextCalled bool
	next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		nextCalled = true
		assert.Empty(t, req.Header.Get("X-User"))
		assert.Equal(t, []string{"test"}, req.Header["x-user"])
	})
	auth := dynamic.DigestAuth{
		Users:       []string{"test:traefik:a2688e031edb4be6a3797f3882655c05"},
		HeaderField: "x-user",
	}
	m, err := NewDigest(t.Context(), next, auth, "test")
	require.NoError(t, err)

	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)

	req := testhelpers.MustNewRequest(http.MethodGet, srv.URL, nil)
	req.Header.Set("X-User", "admin")
	digestReq := newDigestRequest("test", "test", http.DefaultClient)
	res, err := digestReq.Do(req)
	require.NoError(t, err)

	assert.Equal(t, http.StatusOK, res.StatusCode)
	assert.True(t, nextCalled)
}


// TestDigestAuthConcurrentIdenticalReplay exercises the real Traefik DigestAuth
// middleware with one valid Authorization header submitted concurrently.
func TestDigestAuthConcurrentIdenticalReplay(t *testing.T) {
	var accepted atomic.Int64
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		accepted.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	middleware, err := NewDigest(t.Context(), next, dynamic.DigestAuth{
		Users: []string{"repro:traefik:" + getMD5([]string{"repro", "traefik", "secret"})},
	}, "digest-replay-test")
	require.NoError(t, err)

	server := httptest.NewServer(middleware)
	defer server.Close()

	client := &http.Client{Timeout: 10 * time.Second}
	request, err := http.NewRequest(http.MethodGet, server.URL+"/resource", nil)
	require.NoError(t, err)
	dr := newDigestRequest("repro", "secret", client)
	parts, err := dr.makeParts(request)
	require.NoError(t, err)
	require.NotNil(t, parts)
	header := dr.makeAuthorization(request, parts)

	const workers = 128
	start := make(chan struct{})
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req, reqErr := http.NewRequest(http.MethodGet, server.URL+"/resource", nil)
			if reqErr != nil {
				errs <- reqErr
				return
			}
			req.Header.Set(authorization, header)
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
		require.NoError(t, requestErr)
	}
	t.Logf("Traefik middleware identical-header replay: concurrent=%d accepted=%d", workers, accepted.Load())
}

// TestDigestAuthDeterministicConcurrentNonceReplay forces two requests through
// Traefik's real middleware after both have read the same nonce-count state.
func TestDigestAuthDeterministicConcurrentNonceReplay(t *testing.T) {
	var accepted atomic.Int64
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		accepted.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	middleware, err := NewDigest(t.Context(), next, dynamic.DigestAuth{
		Users: []string{"repro:traefik:" + getMD5([]string{"repro", "traefik", "secret"})},
	}, "digest-deterministic-replay-test")
	require.NoError(t, err)

	server := httptest.NewServer(middleware)
	defer server.Close()

	client := &http.Client{Timeout: 10 * time.Second}
	request, err := http.NewRequest(http.MethodGet, server.URL+"/resource", nil)
	require.NoError(t, err)
	dr := newDigestRequest("repro", "secret", client)
	parts, err := dr.makeParts(request)
	require.NoError(t, err)
	require.NotNil(t, parts)
	header := dr.makeAuthorization(request, parts)

	bothRead := make(chan struct{})
	var arrived atomic.Int32
	goauth.DigestAuthAfterNonceRead = func() {
		if arrived.Add(1) == 2 {
			close(bothRead)
		}
		<-bothRead
	}
	defer func() { goauth.DigestAuthAfterNonceRead = nil }()

	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, server.URL+"/resource", nil)
			req.Header.Set(authorization, header)
			middleware.ServeHTTP(httptest.NewRecorder(), req)
		}()
	}
	wg.Wait()
	t.Logf("deterministic Traefik middleware identical-header replay: concurrent=2 accepted=%d", accepted.Load())
	require.EqualValues(t, 2, accepted.Load(), "both identical requests should pass the synchronized nonce-count check")
}
