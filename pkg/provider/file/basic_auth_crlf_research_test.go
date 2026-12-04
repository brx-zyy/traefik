package file_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	goauth "github.com/abbot/go-http-auth"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
	authmw "github.com/traefik/traefik/v3/pkg/middlewares/auth"
	"github.com/traefik/traefik/v3/pkg/middlewares/accesslog"
	fileprovider "github.com/traefik/traefik/v3/pkg/provider/file"
)

func TestResearchBasicAuthCRLFLoadedFromDynamicYAML(t *testing.T) {
	const (
		username = "attacker\r\n203.0.113.7 - forged [forged] \"GET /forged HTTP/1.1\" 200 1"
		password = "test"
	)

	hash := string(goauth.MD5Crypt([]byte(password), []byte("H6uskkkW"), []byte("$apr1$")))
	configYAML := fmt.Sprintf("http:\n  middlewares:\n    test:\n      basicAuth:\n        users:\n          - %q\n", username+":"+hash)
	configPath := t.TempDir() + "/dynamic.yml"
	require.NoError(t, os.WriteFile(configPath, []byte(configYAML), 0o600))

	// Exercise Traefik's actual File provider decoder, not a direct struct literal.
	provider := &fileprovider.Provider{}
	configuration, err := provider.DecodeConfiguration(configPath)
	require.NoError(t, err)
	require.NotNil(t, configuration.HTTP)
	require.NotNil(t, configuration.HTTP.Middlewares["test"])
	require.NotNil(t, configuration.HTTP.Middlewares["test"].BasicAuth)
	users := configuration.HTTP.Middlewares["test"].BasicAuth.Users
	require.Len(t, users, 1)
	require.Equal(t, username+":"+hash, users[0])

	m, err := authmw.NewBasic(t.Context(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), *configuration.HTTP.Middlewares["test"].BasicAuth, "research")
	require.NoError(t, err)

	logData := &accesslog.LogData{Core: accesslog.CoreLogData{
		accesslog.ClientHost:       "192.0.2.10",
		accesslog.RequestMethod:    http.MethodGet,
		accesslog.RequestPath:      "/",
		accesslog.RequestProtocol:  "HTTP/1.1",
	}}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(username+":"+password)))
	req = req.WithContext(context.WithValue(req.Context(), accesslog.DataTableKey, logData))
	rw := httptest.NewRecorder()
	m.ServeHTTP(rw, req)
	require.Equal(t, http.StatusOK, rw.Code)

	raw, err := (&accesslog.CommonLogFormatter{}).Format(&logrus.Entry{Data: logrus.Fields(logData.Core)})
	require.NoError(t, err)
	output := string(raw)
	t.Logf("FILE_PROVIDER_RAW_CLF_BEGIN\n%sFILE_PROVIDER_RAW_CLF_END", output)
	require.True(t, strings.Contains(output, "\n203.0.113.7 - forged"), "expected YAML-loaded CRLF username to create a second raw log line")
}
