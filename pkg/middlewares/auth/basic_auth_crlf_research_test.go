package auth

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	goauth "github.com/abbot/go-http-auth"
	"github.com/stretchr/testify/require"
	"github.com/sirupsen/logrus"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
	"github.com/traefik/traefik/v3/pkg/middlewares/accesslog"
)

// This test follows an attacker-controlled BasicAuth username into raw CLF output.
// The Authorization header is valid HTTP because CR/LF are inside its Base64 payload.
func TestResearchBasicAuthCRLFInCommonAccessLog(t *testing.T) {
	const (
		username = "attacker\r\n203.0.113.7 - forged [01/Jan/2000:00:00:00 +0000] \"GET /forged HTTP/1.1\" 200 1"
		password = "test"
	)
	hash := string(goauth.MD5Crypt([]byte(password), []byte("H6uskkkW"), []byte("$apr1$")))
	m, err := NewBasic(t.Context(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), dynamic.BasicAuth{
		Users: []string{username + ":" + hash},
	}, "research")
	require.NoError(t, err)

	ld := &accesslog.LogData{Core: accesslog.CoreLogData{
		accesslog.ClientHost: "192.0.2.10",
		accesslog.RequestMethod: http.MethodGet,
		accesslog.RequestPath: "/",
		accesslog.RequestProtocol: "HTTP/1.1",
	}}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(username+":"+password)))
	req = req.WithContext(context.WithValue(req.Context(), accesslog.DataTableKey, ld))
	rw := httptest.NewRecorder()
	m.ServeHTTP(rw, req)
	require.Equal(t, http.StatusOK, rw.Code)

	raw, err := (&accesslog.CommonLogFormatter{}).Format(&logrus.Entry{Data: logrus.Fields(ld.Core)})
	require.NoError(t, err)
	out := string(raw)
	t.Logf("RAW_CLF_BEGIN\\n%sRAW_CLF_END", out)
	require.Contains(t, out, username)
	require.True(t, strings.Contains(out, "\\n203.0.113.7 - forged"), "expected attacker-controlled CRLF to create a second raw log line")
}
