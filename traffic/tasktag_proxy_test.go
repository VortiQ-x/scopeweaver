package traffic

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestProxyAttributesTaggedTrafficEndToEnd drives real requests through the
// recording proxy with a task-tagged proxy URL, over plain HTTP and over a
// CONNECT tunnel, and checks attribution, the tag header and credential stripping.
func TestProxyAttributesTaggedTrafficEndToEnd(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]http.Header{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = r.Header.Clone()
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"abc"}`))
	})
	plain := httptest.NewServer(handler)
	defer plain.Close()
	secure := httptest.NewTLSServer(handler)
	defer secure.Close()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	t.Setenv(tagHeaderEnv, "X-Airis-Pentest-Scan")
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.proxy.Close(); tr.Close() })
	go func() { _ = tr.Start() }()
	waitListening(t, addr)

	// Trust the recorder's own MITM CA, exactly like the engine's agents do.
	caPEM, err := os.ReadFile(tr.CACertPath())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("recorder CA is not valid PEM")
	}
	proxyURL, _ := url.Parse("http://task-90:x@" + addr)
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: roots},
		},
	}
	// A hostname, not 127.0.0.1: the MITM re-signs certs with DNS SANs, as for real targets.
	secureURL := strings.Replace(secure.URL, "127.0.0.1", "localhost", 1)
	for _, target := range []string{plain.URL + "/plain", secureURL + "/secure"} {
		resp, err := client.Post(target, "application/json", strings.NewReader(`{"x":1}`))
		if err != nil {
			t.Fatalf("POST %s through proxy: %v", target, err)
		}
		resp.Body.Close()
	}

	for _, path := range []string{"/plain", "/secure"} {
		if got := waitTaskID(t, tr, path); got != 90 {
			t.Errorf("%s recorded task_id = %d, want 90", path, got)
		}
		mu.Lock()
		h := seen[path]
		mu.Unlock()
		if h.Get("X-Airis-Pentest-Scan") != "90" {
			t.Errorf("%s: target saw tag header %q, want 90", path, h.Get("X-Airis-Pentest-Scan"))
		}
		if h.Get("Proxy-Authorization") != "" {
			t.Errorf("%s: task credential leaked to the target", path)
		}
	}
}

func waitListening(t *testing.T, addr string) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("proxy never listened on %s", addr)
}

func waitTaskID(t *testing.T, tr *Traffic, path string) int64 {
	t.Helper()
	var id int64
	for i := 0; i < 100; i++ {
		if err := tr.DB().QueryRow(`SELECT task_id FROM exchanges WHERE url LIKE ?`, "%"+path).Scan(&id); err == nil {
			return id
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no exchange recorded for %s", path)
	return 0
}
