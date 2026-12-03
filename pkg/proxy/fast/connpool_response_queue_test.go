package fast

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
)

// TestReadLoopAcceptsBytesBeforeNextRequestWrite models the gap in roundTrip:
// expectedResponse is set before writeRequest writes the next request. If
// bytes arrive on the idle backend connection during that gap, readLoop
// treats them as the next request's response once its ResponseWriter is queued.
func TestReadLoopAcceptsBytesBeforeNextRequestWrite(t *testing.T) {
	frontend, backend := net.Pipe()
	t.Cleanup(func() { _ = backend.Close() })

	co := &conn{
		Conn:              frontend,
		br:                bufio.NewReaderSize(frontend, bufioSize),
		RWCh:              make(chan rwWithUpgrade),
		ErrCh:             make(chan error),
		bufferPool:        &pool[[]byte]{},
		limitedReaderPool: &pool[*io.LimitedReader]{},
	}
	go co.readLoop()
	t.Cleanup(func() { _ = co.Close() })

	// This is the state transition performed before writeRequest in roundTrip.
	co.expectedResponse.Store(true)

	// Deliver a complete unsolicited response before the next request is written.
	writeDone := make(chan error, 1)
	go func() {
		_, err := io.WriteString(backend, "HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nSTALE-RESPONSE")
		writeDone <- err
	}()

	select {
	case err := <-writeDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("readLoop did not inspect the unsolicited backend bytes")
	}

	// Only after the unsolicited bytes have been consumed by Peek do we write
	// the next request, matching roundTrip's ordering before it queues RWCh.
	readRequestDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 128)
		_, err := backend.Read(buf)
		readRequestDone <- err
	}()
	_, err := frontend.Write([]byte("GET /next HTTP/1.1\r\nHost: example.test\r\n\r\n"))
	require.NoError(t, err)
	require.NoError(t, <-readRequestDone)

	rw := httptest.NewRecorder()
	co.RWCh <- rwWithUpgrade{
		ReqMethod: http.MethodGet,
		RW:        rw,
		Upgrade:   func(http.ResponseWriter, *fasthttp.Response, net.Conn) {},
	}

	select {
	case err := <-co.ErrCh:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("readLoop did not complete handling the queued response")
	}

	require.Equal(t, http.StatusOK, rw.Code)
	require.Equal(t, "STALE-RESPONSE", rw.Body.String())
}
