package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	goauth "github.com/abbot/go-http-auth"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
	"github.com/traefik/traefik/v3/pkg/middlewares/accesslog"
	"github.com/traefik/traefik/v3/pkg/middlewares/capture"
	"github.com/traefik/traefik/v3/pkg/middlewares/observability"
	otypes "github.com/traefik/traefik/v3/pkg/observability/types"
)

// This test sends a real HTTP request over a loopback TCP listener through
// Traefik's access-log, capture, and BasicAuth middleware handlers.
func TestResearchBasicAuthCRLFThroughHTTPServer(t *testing.T) {
	const (
		username = "attacker\r\n203.0.113.7 - forged [forged] \"GET /forged HTTP/1.1\" 200 1"
		password = "test"
	)

	hash := string(goauth.MD5Crypt([]byte(password), []byte("H6uskkkW"), []byte("$apr1$")))
	authHandler, err := NewBasic(t.Context(), http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
		_, _ = rw.Write([]byte("ok"))
	}), dynamic.BasicAuth{Users: []string{"legitimate:" + hash}}, "research")
	require.NoError(t, err)

	logPath := filepath.Join(t.TempDir(), "access.log")
	logConfig := &otypes.AccessLog{FilePath: logPath, Format: accesslog.CommonFormat, Fields: &otypes.AccessLogFields{}}
	logConfig.Fields.SetDefaults()
	logHandler, err := accesslog.NewHandler(context.Background(), logConfig)
	require.NoError(t, err)

	accessLogHandler, err := logHandler.AliceConstructor()(authHandler)
	require.NoError(t, err)
	capturedHandler, err := capture.Wrap(accessLogHandler)
	require.NoError(t, err)
	handler := observability.WithObservabilityHandler(capturedHandler, observability.Observability{AccessLogsEnabled: true})

	server := httptest.NewServer(handler)
	defer server.Close()

	req, err := http.NewRequest(http.MethodGet, server.URL+"/", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(username+":"+password)))
	response, err := server.Client().Do(req)
	require.NoError(t, err)
	_, _ = response.Body.Read(make([]byte, 16))
	require.NoError(t, response.Body.Close())
	require.Equal(t, http.StatusUnauthorized, response.StatusCode)

	server.Close()
	require.NoError(t, logHandler.Close())

	raw, err := os.ReadFile(logPath)
	require.NoError(t, err)
	output := string(raw)
	t.Logf("HTTP_SERVER_RAW_ACCESS_LOG_BEGIN\n%sHTTP_SERVER_RAW_ACCESS_LOG_END", output)

	// Normalize line endings for the assertion; preserve and print the raw bytes above.
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	require.Contains(t, normalized, "attacker\n203.0.113.7 - forged")
	require.Contains(t, normalized, "\n203.0.113.7 - forged", "expected CRLF username to create a second physical access-log line")
}


// TestResearchAccessLogFormatCRLFBehavior compares the affected line-oriented
// formatters with JSON output for an attacker-controlled BasicAuth username.
func TestResearchAccessLogFormatCRLFBehavior(t *testing.T) {
	username := "attacker\r\nforged-log-entry"

	entry := &logrus.Entry{Data: logrus.Fields{accesslog.ClientUsername: username}}

	common, err := (&accesslog.CommonLogFormatter{}).Format(entry)
	require.NoError(t, err)
	require.Contains(t, string(common), "attacker\r\nforged-log-entry")

	generic, err := (&accesslog.GenericCLFLogFormatter{}).Format(entry)
	require.NoError(t, err)
	require.Contains(t, string(generic), "attacker\r\nforged-log-entry")

	jsonLog, err := (&logrus.JSONFormatter{}).Format(entry)
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(jsonLog, &decoded))
	require.Equal(t, username, decoded[accesslog.ClientUsername])
	require.NotContains(t, strings.TrimSuffix(string(jsonLog), "\n"), "\r")
	require.NotContains(t, strings.TrimSuffix(string(jsonLog), "\n"), "\n")
}
