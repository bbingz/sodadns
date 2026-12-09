package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bbingz/sodadns/internal/config"
	"github.com/bbingz/sodadns/internal/render"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writeFakeExportDatBin(t *testing.T, dir string) string {
	t.Helper()
	script := `#!/bin/sh
if [ "$1" = "export-dat" ]; then
  file=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--file" ]; then
      shift
      file="$1"
    fi
    shift
  done
  if [ -z "$file" ] || grep -q "CORRUPT" "$file" 2>/dev/null; then
    echo "export-dat: invalid protobuf dat file" >&2
    exit 1
  fi
  exit 0
fi
exit 0
`
	return writeTestScript(t, filepath.Join(dir, "fake-oxidns-export.sh"), script)
}

type mockSOCKS5Server struct {
	ln           net.Listener
	requireUser  string
	requirePass  string
	blackhole    atomic.Bool
	acceptCount  atomic.Int32
	connectCount atomic.Int32
	authCount    atomic.Int32
}

func startMockSOCKS5Server(t *testing.T, user, pass string) *mockSOCKS5Server {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	s := &mockSOCKS5Server{
		ln:          ln,
		requireUser: user,
		requirePass: pass,
	}
	go s.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *mockSOCKS5Server) Addr() string {
	return s.ln.Addr().String()
}

func (s *mockSOCKS5Server) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *mockSOCKS5Server) handle(conn net.Conn) {
	defer conn.Close()
	s.acceptCount.Add(1)
	if s.blackhole.Load() {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.Copy(io.Discard, conn)
		return
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}

	if s.requireUser != "" {
		hasUserPass := false
		for _, m := range methods {
			if m == 0x02 {
				hasUserPass = true
				break
			}
		}
		if !hasUserPass {
			_, _ = conn.Write([]byte{0x05, 0xFF})
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		authHdr := make([]byte, 2)
		if _, err := io.ReadFull(conn, authHdr); err != nil || authHdr[0] != 0x01 {
			return
		}
		uBuf := make([]byte, int(authHdr[1]))
		if _, err := io.ReadFull(conn, uBuf); err != nil {
			return
		}
		pLen := make([]byte, 1)
		if _, err := io.ReadFull(conn, pLen); err != nil {
			return
		}
		pBuf := make([]byte, int(pLen[0]))
		if _, err := io.ReadFull(conn, pBuf); err != nil {
			return
		}
		if string(uBuf) != s.requireUser || string(pBuf) != s.requirePass {
			_, _ = conn.Write([]byte{0x01, 0x01})
			return
		}
		s.authCount.Add(1)
		if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	}

	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, reqHdr); err != nil || reqHdr[0] != 0x05 || reqHdr[1] != 0x01 {
		return
	}
	var targetHost string
	switch reqHdr[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		targetHost = net.IP(b).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		targetHost = string(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		targetHost = net.IP(b).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return
	}
	targetPort := int(binary.BigEndian.Uint16(portBuf))
	targetAddr := net.JoinHostPort(targetHost, fmt.Sprintf("%d", targetPort))

	upstream, err := net.DialTimeout("tcp", targetAddr, 3*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	s.connectCount.Add(1)

	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, conn)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(conn, upstream)
		done <- struct{}{}
	}()
	<-done
}

func TestRuleUpdaterMirrorDownloadReloadAndFlush(t *testing.T) {
	tmp := t.TempDir()
	rulesDir := filepath.Join(tmp, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), []byte("old-geoip"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "geosite.dat"), []byte("old-geosite"), 0o644); err != nil {
		t.Fatal(err)
	}

	newGeoIP := []byte("valid-geoip-v2")
	newGeoSite := []byte("valid-geosite-v2")
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/geoip.dat":
			_, _ = w.Write(newGeoIP)
		case "/geoip.dat.sha256sum":
			fmt.Fprintf(w, "%s  geoip.dat\n", sha256Hex(newGeoIP))
		case "/geosite.dat":
			_, _ = w.Write(newGeoSite)
		case "/geosite.dat.sha256sum":
			fmt.Fprintf(w, "%s\n", sha256Hex(newGeoSite))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mirror.Close()

	var (
		mu             sync.Mutex
		reqs           []recordedAPIReq
		geoip409Inject bool
	)
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		mu.Lock()
		reqs = append(reqs, recordedAPIReq{Method: r.Method, Path: r.URL.Path, User: user, Pass: pass, HasBA: ok})
		busy := false
		if r.URL.Path == "/api/plugins/geoip_cn/reload" && !geoip409Inject {
			geoip409Inject = true
			busy = true
		}
		mu.Unlock()
		if !ok || user != "ops" || pass != "pass123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if busy {
			http.Error(w, "busy", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer apiSrv.Close()

	fakeOxi := writeFakeExportDatBin(t, tmp)
	cfg := config.Config{
		CNAuto:                 true,
		AutoForward:            true,
		CustomForwardUpstreams: []config.UpstreamEndpoint{{Addr: "198.51.100.53:53"}},
		Update:                 config.UpdateWeekly,
		GeoIPURL:               mirror.URL + "/geoip.dat",
		GeoSiteURL:             mirror.URL + "/geosite.dat",
		APIEnable:              true,
		APIListen:              apiSrv.Listener.Addr().String(),
		APIUser:                "ops",
		APIPass:                "pass123",
		Paths: config.Paths{
			RulesDir:  rulesDir,
			OxiDNSBin: fakeOxi,
		},
	}

	var (
		logBuf syncBuffer
		apiMu  sync.Mutex
	)
	u := newRuleUpdater(cfg, &logBuf, &apiMu, 5*time.Second, nil, nil, nil)
	u.runOnce(context.Background())

	gotGeoIP, err := os.ReadFile(filepath.Join(rulesDir, "geoip.dat"))
	if err != nil || string(gotGeoIP) != string(newGeoIP) {
		t.Fatalf("geoip.dat = %q (%v), want %q", gotGeoIP, err, newGeoIP)
	}
	gotGeoSite, err := os.ReadFile(filepath.Join(rulesDir, "geosite.dat"))
	if err != nil || string(gotGeoSite) != string(newGeoSite) {
		t.Fatalf("geosite.dat = %q (%v), want %q", gotGeoSite, err, newGeoSite)
	}

	wantSeq := []struct{ method, path string }{
		{http.MethodPost, "/api/plugins/geoip_cn/reload"},
		{http.MethodPost, "/api/plugins/geoip_cn/reload"},
		{http.MethodPost, "/api/plugins/geosite_cn/reload"},
		{http.MethodPost, "/api/plugins/geosite_nocn/reload"},
		{http.MethodGet, "/api/plugins/cache_main/flush"},
		{http.MethodGet, "/api/plugins/cache_custom_forward/flush"},
		{http.MethodGet, "/api/plugins/cache_unclassified_autoforward/flush"},
	}
	mu.Lock()
	gotReqs := append([]recordedAPIReq(nil), reqs...)
	mu.Unlock()
	if len(gotReqs) != len(wantSeq) {
		t.Fatalf("got %d API calls (%+v), want %d", len(gotReqs), gotReqs, len(wantSeq))
	}
	for i, w := range wantSeq {
		if gotReqs[i].Method != w.method || gotReqs[i].Path != w.path {
			t.Errorf("req[%d] = %s %s, want %s %s", i, gotReqs[i].Method, gotReqs[i].Path, w.method, w.path)
		}
		if !gotReqs[i].HasBA || gotReqs[i].User != "ops" || gotReqs[i].Pass != "pass123" {
			t.Errorf("req[%d] missing Basic Auth: %+v", i, gotReqs[i])
		}
	}

	logs := logBuf.String()
	if !strings.Contains(logs, "[rules] reloaded providers (geoip_cn, geosite_cn, geosite_nocn) and flushed caches (cache_main, cache_custom_forward, cache_unclassified_autoforward)") {
		t.Errorf("unexpected rules log:\n%s", logs)
	}
}

func TestRuleUpdaterRejectsSHA256MismatchAndCorruptDat(t *testing.T) {
	tmp := t.TempDir()
	rulesDir := filepath.Join(tmp, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), []byte("orig-geoip"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "geosite.dat"), []byte("orig-geosite"), 0o644); err != nil {
		t.Fatal(err)
	}

	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/geoip.dat":
			_, _ = w.Write([]byte("new-geoip-wrong-checksum"))
		case "/geoip.dat.sha256sum":
			fmt.Fprintf(w, "%s  geoip.dat\n", strings.Repeat("0", 64))
		case "/geosite.dat":
			_, _ = w.Write([]byte("CORRUPT-geosite-payload"))
		case "/geosite.dat.sha256sum":
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer mirror.Close()

	var apiCalls atomic.Int32
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer apiSrv.Close()

	fakeOxi := writeFakeExportDatBin(t, tmp)
	cfg := config.Config{
		CNAuto:     true,
		GeoIPURL:   mirror.URL + "/geoip.dat",
		GeoSiteURL: mirror.URL + "/geosite.dat",
		APIEnable:  true,
		APIListen:  apiSrv.Listener.Addr().String(),
		Paths: config.Paths{
			RulesDir:  rulesDir,
			OxiDNSBin: fakeOxi,
		},
	}

	var (
		logBuf syncBuffer
		apiMu  sync.Mutex
	)
	u := newRuleUpdater(cfg, &logBuf, &apiMu, 5*time.Second, nil, nil, nil)
	u.runOnce(context.Background())

	if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != "orig-geoip" {
		t.Fatalf("geoip.dat overwritten despite sha256 mismatch: %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(rulesDir, "geosite.dat")); string(got) != "orig-geosite" {
		t.Fatalf("geosite.dat overwritten despite export-dat failure: %q", got)
	}
	if got := apiCalls.Load(); got != 0 {
		t.Fatalf("expected 0 OxiDNS API calls when all updates fail, got %d", got)
	}
	logs := logBuf.String()
	if !strings.Contains(logs, "sha256 mismatch") || !strings.Contains(logs, "export-dat") {
		t.Fatalf("expected sha256 mismatch and export-dat failure logs, got:\n%s", logs)
	}
}

func TestRuleUpdaterIndependentTargetFailureAndChecksumFormats(t *testing.T) {
	t.Run("one_failing_mirror_does_not_block_sibling", func(t *testing.T) {
		tmp := t.TempDir()
		rulesDir := filepath.Join(tmp, "rules")
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), []byte("orig-geoip"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rulesDir, "geosite.dat"), []byte("orig-geosite"), 0o644); err != nil {
			t.Fatal(err)
		}

		newGeoSite := []byte("valid-geosite-isolated")
		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/geoip.dat":
				http.Error(w, "mirror down", http.StatusServiceUnavailable)
			case "/geosite.dat":
				_, _ = w.Write(newGeoSite)
			case "/geosite.dat.sha256sum":
				fmt.Fprintf(w, "# release checksums\n%s  ./dist/geoip.dat\n%s *geosite.dat\n",
					strings.Repeat("a", 64), sha256Hex(newGeoSite))
			default:
				http.NotFound(w, r)
			}
		}))
		defer mirror.Close()

		var (
			mu   sync.Mutex
			reqs []recordedAPIReq
		)
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			reqs = append(reqs, recordedAPIReq{Method: r.Method, Path: r.URL.Path})
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}))
		defer apiSrv.Close()

		cfg := config.Config{
			CNAuto:     true,
			GeoIPURL:   mirror.URL + "/geoip.dat",
			GeoSiteURL: mirror.URL + "/geosite.dat",
			APIEnable:  true,
			APIListen:  apiSrv.Listener.Addr().String(),
			Paths: config.Paths{
				RulesDir:  rulesDir,
				OxiDNSBin: writeFakeExportDatBin(t, tmp),
			},
		}

		var (
			logBuf syncBuffer
			apiMu  sync.Mutex
		)
		u := newRuleUpdater(cfg, &logBuf, &apiMu, 5*time.Second, nil, nil, nil)
		u.runOnce(context.Background())

		if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != "orig-geoip" {
			t.Fatalf("geoip.dat changed on 503 error: %q", got)
		}
		if got, _ := os.ReadFile(filepath.Join(rulesDir, "geosite.dat")); string(got) != string(newGeoSite) {
			t.Fatalf("geosite.dat = %q, want %q", got, newGeoSite)
		}

		mu.Lock()
		gotReqs := append([]recordedAPIReq(nil), reqs...)
		mu.Unlock()
		wantPaths := []string{
			"/api/plugins/geosite_cn/reload",
			"/api/plugins/geosite_nocn/reload",
			"/api/plugins/cache_main/flush",
		}
		if len(gotReqs) != len(wantPaths) {
			t.Fatalf("got %d API calls (%+v), want %d", len(gotReqs), gotReqs, len(wantPaths))
		}
		for i, wantPath := range wantPaths {
			if gotReqs[i].Path != wantPath {
				t.Errorf("req[%d].Path = %q, want %q", i, gotReqs[i].Path, wantPath)
			}
		}
	})

	t.Run("non_checksum_200_html_fails_closed", func(t *testing.T) {
		tmp := t.TempDir()
		rulesDir := filepath.Join(tmp, "rules")
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), []byte("orig-geoip"), 0o644); err != nil {
			t.Fatal(err)
		}
		newGeoIP := []byte("valid-geoip-html-fallback")
		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/geoip.dat":
				_, _ = w.Write(newGeoIP)
			case "/geoip.dat.sha256sum":
				_, _ = w.Write([]byte("<html><body>not found</body></html>"))
			default:
				http.NotFound(w, r)
			}
		}))
		defer mirror.Close()

		cfg := config.Config{
			CNAuto:   true,
			GeoIPURL: mirror.URL + "/geoip.dat",
			Paths: config.Paths{
				RulesDir:  rulesDir,
				OxiDNSBin: writeFakeExportDatBin(t, tmp),
			},
		}

		var (
			logBuf syncBuffer
			apiMu  sync.Mutex
		)
		u := newRuleUpdater(cfg, &logBuf, &apiMu, 5*time.Second, nil, nil, nil)
		u.runOnce(context.Background())

		if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != "orig-geoip" {
			t.Fatalf("geoip.dat overwritten despite non-checksum HTTP 200: %q", got)
		}
		if !strings.Contains(logBuf.String(), "no valid sha256 entry") {
			t.Fatalf("expected non-checksum rejection error in log:\n%s", logBuf.String())
		}
	})
}

func TestRuleUpdaterUnchangedPayloadSkipsReloadAndFlush(t *testing.T) {
	tmp := t.TempDir()
	rulesDir := filepath.Join(tmp, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	geoipBytes := []byte("same-geoip-bytes")
	geositeBytes := []byte("same-geosite-bytes")
	if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), geoipBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "geosite.dat"), geositeBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/geoip.dat":
			_, _ = w.Write(geoipBytes)
		case "/geoip.dat.sha256sum":
			fmt.Fprintf(w, "%s  geoip.dat\n", sha256Hex(geoipBytes))
		case "/geosite.dat":
			_, _ = w.Write(geositeBytes)
		case "/geosite.dat.sha256sum":
			fmt.Fprintf(w, "%s  geosite.dat\n", sha256Hex(geositeBytes))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mirror.Close()

	var apiCalls atomic.Int32
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer apiSrv.Close()

	cfg := config.Config{
		CNAuto:     true,
		GeoIPURL:   mirror.URL + "/geoip.dat",
		GeoSiteURL: mirror.URL + "/geosite.dat",
		APIEnable:  true,
		APIListen:  apiSrv.Listener.Addr().String(),
		Paths: config.Paths{
			RulesDir:  rulesDir,
			OxiDNSBin: writeFakeExportDatBin(t, tmp),
		},
	}

	var (
		logBuf syncBuffer
		apiMu  sync.Mutex
	)
	u := newRuleUpdater(cfg, &logBuf, &apiMu, 5*time.Second, nil, nil, nil)
	u.runOnce(context.Background())

	if got := apiCalls.Load(); got != 0 {
		t.Fatalf("expected 0 API calls for unchanged payloads, got %d", got)
	}
}

func TestRuleUpdaterAPIOffTriggersRestartWithDatRollback(t *testing.T) {
	tmp := t.TempDir()
	rulesDir := filepath.Join(tmp, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), []byte("old-geoip"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "geosite.dat"), []byte("same-geosite"), 0o644); err != nil {
		t.Fatal(err)
	}

	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/geoip.dat":
			_, _ = w.Write([]byte("updated-geoip-noapi"))
		case "/geosite.dat":
			_, _ = w.Write([]byte("same-geosite"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mirror.Close()

	restartCh := make(chan controlReq, 1)
	doneCh := make(chan controlReq, 1)
	go func() {
		req := <-restartCh
		doneCh <- req
		req.reply <- nil
	}()

	cfg := config.Config{
		CNAuto:     true,
		GeoIPURL:   mirror.URL + "/geoip.dat",
		GeoSiteURL: mirror.URL + "/geosite.dat",
		APIEnable:  false,
		Paths: config.Paths{
			RulesDir:  rulesDir,
			OxiDNSBin: writeFakeExportDatBin(t, tmp),
		},
	}

	var (
		logBuf syncBuffer
		apiMu  sync.Mutex
	)
	u := newRuleUpdater(cfg, &logBuf, &apiMu, 5*time.Second, restartCh, nil, nil)
	u.runOnce(context.Background())

	select {
	case req := <-doneCh:
		if req.rollbackFn == nil {
			t.Fatalf("expected rollbackFn on rule-update restart when backup exists")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for restartOxiCh request")
	}
	if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != "updated-geoip-noapi" {
		t.Fatalf("geoip.dat = %q, want updated-geoip-noapi", got)
	}
	if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat.prev")); string(got) != "old-geoip" {
		t.Fatalf("geoip.dat.prev = %q, want old-geoip", got)
	}
}

func TestRuleUpdaterRedactsSecretURLsInLogs(t *testing.T) {
	tmp := t.TempDir()
	rulesDir := filepath.Join(tmp, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}

	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "mirror unavailable", http.StatusBadGateway)
	}))
	defer mirror.Close()

	hostPort := strings.TrimPrefix(mirror.URL, "http://")
	cfg := config.Config{
		CNAuto:     true,
		GeoIPURL:   "http://alice:TOPSECRET1@" + hostPort + "/secret-path-a/geoip.dat?token=QUERYSECRET1",
		GeoSiteURL: "http://bob:TOPSECRET2@127.0.0.1:1/secret-path-b/geosite.dat?token=QUERYSECRET2",
		Paths: config.Paths{
			RulesDir:  rulesDir,
			OxiDNSBin: writeFakeExportDatBin(t, tmp),
		},
	}

	var (
		logBuf syncBuffer
		apiMu  sync.Mutex
	)
	u := newRuleUpdater(cfg, &logBuf, &apiMu, 5*time.Second, nil, nil, nil)
	u.runOnce(context.Background())

	logs := logBuf.String()
	for _, secret := range []string{"alice", "bob", "TOPSECRET1", "TOPSECRET2", "secret-path-a", "secret-path-b", "QUERYSECRET1", "QUERYSECRET2"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("rules log leaked secret %q:\n%s", secret, logs)
		}
	}
	if !strings.Contains(logs, "[rules]") {
		t.Fatalf("expected [rules] warning logs, got:\n%s", logs)
	}
}

func TestRuleUpdaterSOCKS5ProxyDownload(t *testing.T) {
	for _, tc := range []struct {
		name         string
		serverUser   string
		serverPass   string
		cfgSOCKS5Fmt string
		expectOK     bool
	}{
		{
			name:         "no_auth",
			cfgSOCKS5Fmt: "%s",
			expectOK:     true,
		},
		{
			name:         "user_pass_auth",
			serverUser:   "alice",
			serverPass:   "s3cr3tPass",
			cfgSOCKS5Fmt: "alice:s3cr3tPass@%s",
			expectOK:     true,
		},
		{
			name:         "wrong_password_rejected_without_leak",
			serverUser:   "alice",
			serverPass:   "correctPass",
			cfgSOCKS5Fmt: "alice:WRONGSECRET@%s",
			expectOK:     false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			rulesDir := filepath.Join(tmp, "rules")
			if err := os.MkdirAll(rulesDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), []byte("old-geoip"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(rulesDir, "geosite.dat"), []byte("old-geosite"), 0o644); err != nil {
				t.Fatal(err)
			}

			geoipPayload := []byte("proxied-geoip-" + tc.name)
			geositePayload := []byte("proxied-geosite-" + tc.name)
			mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/geoip.dat":
					_, _ = w.Write(geoipPayload)
				case "/geoip.dat.sha256sum":
					fmt.Fprintf(w, "%s  geoip.dat\n", sha256Hex(geoipPayload))
				case "/geosite.dat":
					_, _ = w.Write(geositePayload)
				case "/geosite.dat.sha256sum":
					fmt.Fprintf(w, "%s  geosite.dat\n", sha256Hex(geositePayload))
				default:
					http.NotFound(w, r)
				}
			}))
			defer mirror.Close()

			socksSrv := startMockSOCKS5Server(t, tc.serverUser, tc.serverPass)

			var apiCalls atomic.Int32
			apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				apiCalls.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer apiSrv.Close()

			cfg := config.Config{
				CNAuto:     true,
				SOCKS5:     fmt.Sprintf(tc.cfgSOCKS5Fmt, socksSrv.Addr()),
				GeoIPURL:   mirror.URL + "/geoip.dat",
				GeoSiteURL: mirror.URL + "/geosite.dat",
				APIEnable:  true,
				APIListen:  apiSrv.Listener.Addr().String(),
				Paths: config.Paths{
					RulesDir:  rulesDir,
					OxiDNSBin: writeFakeExportDatBin(t, tmp),
				},
			}

			var (
				logBuf syncBuffer
				apiMu  sync.Mutex
			)
			u := newRuleUpdater(cfg, &logBuf, &apiMu, 5*time.Second, nil, nil, nil)
			u.runOnce(context.Background())

			if tc.expectOK {
				if socksSrv.connectCount.Load() < 1 {
					t.Fatalf("expected downloads to traverse mock SOCKS5 proxy, connectCount=%d", socksSrv.connectCount.Load())
				}
				if tc.serverUser != "" && socksSrv.authCount.Load() < 1 {
					t.Fatalf("expected RFC 1929 auth count >= 1, got %d", socksSrv.authCount.Load())
				}
				if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != string(geoipPayload) {
					t.Fatalf("geoip.dat = %q, want %q", got, geoipPayload)
				}
				if got, _ := os.ReadFile(filepath.Join(rulesDir, "geosite.dat")); string(got) != string(geositePayload) {
					t.Fatalf("geosite.dat = %q, want %q", got, geositePayload)
				}
				if apiCalls.Load() != 4 {
					t.Fatalf("expected 4 API calls (3 provider reloads + 1 cache flush), got %d", apiCalls.Load())
				}
			} else {
				if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != "old-geoip" {
					t.Fatalf("geoip.dat should remain unchanged on SOCKS5 auth failure, got %q", got)
				}
				if apiCalls.Load() != 0 {
					t.Fatalf("expected 0 API calls on SOCKS5 auth failure, got %d", apiCalls.Load())
				}
				if strings.Contains(logBuf.String(), "WRONGSECRET") {
					t.Fatalf("log leaked SOCKS5 password:\n%s", logBuf.String())
				}
			}
		})
	}
}

func TestSupervisorRuleUpdateTriggerIntegration(t *testing.T) {
	t.Run("api_on_watch_custom_disabled_update_no", func(t *testing.T) {
		tmp := t.TempDir()
		runDir := filepath.Join(tmp, "run")
		rulesDir := filepath.Join(tmp, "rules")
		if err := os.MkdirAll(runDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), []byte("boot-geoip"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rulesDir, "geosite.dat"), []byte("boot-geosite"), 0o644); err != nil {
			t.Fatal(err)
		}

		newGeoIP := []byte("live-geoip-v2")
		newGeoSite := []byte("live-geosite-v2")
		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/geoip.dat":
				_, _ = w.Write(newGeoIP)
			case "/geoip.dat.sha256sum":
				fmt.Fprintf(w, "%s  geoip.dat\n", sha256Hex(newGeoIP))
			case "/geosite.dat":
				_, _ = w.Write(newGeoSite)
			case "/geosite.dat.sha256sum":
				fmt.Fprintf(w, "%s  geosite.dat\n", sha256Hex(newGeoSite))
			default:
				http.NotFound(w, r)
			}
		}))
		defer mirror.Close()

		var (
			mu   sync.Mutex
			reqs []recordedAPIReq
		)
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			reqs = append(reqs, recordedAPIReq{Method: r.Method, Path: r.URL.Path})
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}))
		defer apiSrv.Close()

		oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
		oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(
			"#!/bin/sh\nif [ \"$1\" = \"export-dat\" ] || [ \"$1\" = \"check\" ]; then exit 0; fi\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
			oxidnsPIDLog, helperBinPath,
		))

		paths := render.RenderedPaths{
			UnboundConf: filepath.Join(runDir, "unbound.conf"),
			OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
		}
		writeHelperConfig(t, paths.UnboundConf, map[string]string{})
		writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})

		cfg := config.Config{
			UnboundPort: 5301,
			CNAuto:      true,
			WatchCustom: false,
			Update:      config.UpdateNo,
			GeoIPURL:    mirror.URL + "/geoip.dat",
			GeoSiteURL:  mirror.URL + "/geosite.dat",
			APIEnable:   true,
			APIListen:   apiSrv.Listener.Addr().String(),
			Paths: config.Paths{
				RunDir:     runDir,
				RulesDir:   rulesDir,
				UnboundBin: helperBinPath,
				OxiDNSBin:  oxiWrapper,
			},
		}

		triggerCh := make(chan struct{}, 1)
		var logBuf syncBuffer
		sup := New(cfg, paths, &logBuf)
		sup.ReadyCheck = func(context.Context, string) error { return nil }
		sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
		sup.ShutdownTimeout = 2 * time.Second
		sup.RuleUpdateTrigger = triggerCh

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- sup.Run(ctx) }()
		cleanupSupervisor(t, cancel, errCh)

		waitForCondition(t, 2*time.Second, "oxidns start", func() bool {
			return len(readLines(oxidnsPIDLog)) == 1
		})
		origPID := readLines(oxidnsPIDLog)[0]

		triggerCh <- struct{}{}

		waitForCondition(t, 3*time.Second, "rule update reload + flush", func() bool {
			mu.Lock()
			defer mu.Unlock()
			for _, r := range reqs {
				if r.Method == http.MethodGet && r.Path == "/api/plugins/cache_main/flush" {
					return true
				}
			}
			return false
		})

		if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != string(newGeoIP) {
			t.Fatalf("geoip.dat = %q, want %q", got, newGeoIP)
		}
		if got, _ := os.ReadFile(filepath.Join(rulesDir, "geosite.dat")); string(got) != string(newGeoSite) {
			t.Fatalf("geosite.dat = %q, want %q", got, newGeoSite)
		}
		if pids := readLines(oxidnsPIDLog); len(pids) != 1 || pids[0] != origPID {
			t.Fatalf("expected oxidns PID unchanged on API reload, got %v", pids)
		}
	})

	t.Run("api_off_watch_custom_disabled_restarts_oxidns", func(t *testing.T) {
		tmp := t.TempDir()
		runDir := filepath.Join(tmp, "run")
		rulesDir := filepath.Join(tmp, "rules")
		if err := os.MkdirAll(runDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), []byte("boot-geoip"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rulesDir, "geosite.dat"), []byte("boot-geosite"), 0o644); err != nil {
			t.Fatal(err)
		}

		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/geoip.dat":
				_, _ = w.Write([]byte("api-off-geoip-v2"))
			case "/geosite.dat":
				_, _ = w.Write([]byte("boot-geosite"))
			default:
				http.NotFound(w, r)
			}
		}))
		defer mirror.Close()

		oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
		oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(
			"#!/bin/sh\nif [ \"$1\" = \"export-dat\" ] || [ \"$1\" = \"check\" ]; then exit 0; fi\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
			oxidnsPIDLog, helperBinPath,
		))

		paths := render.RenderedPaths{
			UnboundConf: filepath.Join(runDir, "unbound.conf"),
			OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
		}
		writeHelperConfig(t, paths.UnboundConf, map[string]string{})
		writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})

		cfg := config.Config{
			UnboundPort: 5301,
			CNAuto:      true,
			WatchCustom: false,
			Update:      config.UpdateNo,
			GeoIPURL:    mirror.URL + "/geoip.dat",
			GeoSiteURL:  mirror.URL + "/geosite.dat",
			APIEnable:   false,
			Paths: config.Paths{
				RunDir:     runDir,
				RulesDir:   rulesDir,
				UnboundBin: helperBinPath,
				OxiDNSBin:  oxiWrapper,
			},
		}

		triggerCh := make(chan struct{}, 1)
		var logBuf syncBuffer
		sup := New(cfg, paths, &logBuf)
		sup.ReadyCheck = func(context.Context, string) error { return nil }
		sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
		sup.ShutdownTimeout = 2 * time.Second
		sup.RuleUpdateTrigger = triggerCh

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- sup.Run(ctx) }()
		cleanupSupervisor(t, cancel, errCh)

		waitForCondition(t, 2*time.Second, "oxidns initial start", func() bool {
			return len(readLines(oxidnsPIDLog)) == 1
		})

		triggerCh <- struct{}{}

		waitForCondition(t, 3*time.Second, "oxidns restart on API-off rule update", func() bool {
			return len(readLines(oxidnsPIDLog)) == 2
		})

		if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != "api-off-geoip-v2" {
			t.Fatalf("geoip.dat = %q, want api-off-geoip-v2", got)
		}
	})
}

func TestRuleUpdaterRedirectPolicy(t *testing.T) {
	t.Run("https_to_https_redirect_succeeds", func(t *testing.T) {
		tmp := t.TempDir()
		rulesDir := filepath.Join(tmp, "rules")
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		payload := []byte("https-redirected-geoip")
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/geoip.dat":
				http.Redirect(w, r, "/final/geoip.dat", http.StatusFound)
			case "/final/geoip.dat":
				_, _ = w.Write(payload)
			case "/geoip.dat.sha256sum":
				http.Redirect(w, r, "/final/geoip.dat.sha256sum", http.StatusFound)
			case "/final/geoip.dat.sha256sum":
				fmt.Fprintf(w, "%s  geoip.dat\n", sha256Hex(payload))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		cfg := config.Config{
			CNAuto:   true,
			GeoIPURL: srv.URL + "/geoip.dat",
			Paths: config.Paths{
				RulesDir:  rulesDir,
				RunDir:    filepath.Join(tmp, "run"),
				OxiDNSBin: writeFakeExportDatBin(t, tmp),
			},
		}
		var logBuf syncBuffer
		u := newRuleUpdater(cfg, &logBuf, nil, 5*time.Second, nil, nil, nil)
		u.httpClient.Transport = srv.Client().Transport
		if hadErr := u.runOnce(context.Background()); hadErr {
			t.Fatalf("expected https->https redirect to succeed, logs:\n%s", logBuf.String())
		}
		if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != string(payload) {
			t.Fatalf("geoip.dat = %q, want %q", got, payload)
		}
	})

	t.Run("https_to_http_downgrade_rejected", func(t *testing.T) {
		tmp := t.TempDir()
		rulesDir := filepath.Join(tmp, "rules")
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), []byte("orig-geoip"), 0o644); err != nil {
			t.Fatal(err)
		}
		plainHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("downgraded-payload"))
		}))
		defer plainHTTP.Close()

		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plainHTTP.URL+"/geoip.dat", http.StatusFound)
		}))
		defer tlsSrv.Close()

		cfg := config.Config{
			CNAuto:   true,
			GeoIPURL: tlsSrv.URL + "/geoip.dat",
			Paths: config.Paths{
				RulesDir:  rulesDir,
				RunDir:    filepath.Join(tmp, "run"),
				OxiDNSBin: writeFakeExportDatBin(t, tmp),
			},
		}
		var logBuf syncBuffer
		u := newRuleUpdater(cfg, &logBuf, nil, 5*time.Second, nil, nil, nil)
		u.httpClient.Transport = tlsSrv.Client().Transport
		if hadErr := u.runOnce(context.Background()); !hadErr {
			t.Fatalf("expected https->http downgrade to fail")
		}
		if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != "orig-geoip" {
			t.Fatalf("geoip.dat overwritten on downgrade: %q", got)
		}
		if !strings.Contains(logBuf.String(), "downgraded from https") {
			t.Fatalf("expected downgrade error in log:\n%s", logBuf.String())
		}
	})

	t.Run("too_many_redirects_rejected", func(t *testing.T) {
		tmp := t.TempDir()
		rulesDir := filepath.Join(tmp, "rules")
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), []byte("orig-geoip"), 0o644); err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, r.URL.Path, http.StatusFound)
		}))
		defer srv.Close()

		cfg := config.Config{
			CNAuto:   true,
			GeoIPURL: srv.URL + "/geoip.dat",
			Paths: config.Paths{
				RulesDir:  rulesDir,
				RunDir:    filepath.Join(tmp, "run"),
				OxiDNSBin: writeFakeExportDatBin(t, tmp),
			},
		}
		var logBuf syncBuffer
		u := newRuleUpdater(cfg, &logBuf, nil, 5*time.Second, nil, nil, nil)
		if hadErr := u.runOnce(context.Background()); !hadErr {
			t.Fatalf("expected >10 redirects to fail")
		}
		if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != "orig-geoip" {
			t.Fatalf("geoip.dat overwritten after redirect loop: %q", got)
		}
		if !strings.Contains(logBuf.String(), "stopped after 10 redirects") {
			t.Fatalf("expected redirect cap error in log:\n%s", logBuf.String())
		}
	})
}

func TestRuleUpdaterChecksumFailClosed(t *testing.T) {
	payload := []byte("valid-geoip-checksum-cases")
	cases := []struct {
		name            string
		requireChecksum bool
		handler         func(w http.ResponseWriter, r *http.Request)
		wantPromote     bool
		wantLogSubstr   string
	}{
		{
			name:            "404_allowed_when_optional",
			requireChecksum: false,
			handler:         func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) },
			wantPromote:     true,
		},
		{
			name:            "410_allowed_when_optional",
			requireChecksum: false,
			handler:         func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusGone) },
			wantPromote:     true,
		},
		{
			name:            "404_rejected_when_required",
			requireChecksum: true,
			handler:         func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) },
			wantPromote:     false,
			wantLogSubstr:   "checksum required but unavailable (HTTP 404)",
		},
		{
			name:            "410_rejected_when_required",
			requireChecksum: true,
			handler:         func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusGone) },
			wantPromote:     false,
			wantLogSubstr:   "checksum required but unavailable (HTTP 410)",
		},
		{
			name:            "500_fails_closed",
			requireChecksum: false,
			handler:         func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", http.StatusInternalServerError) },
			wantPromote:     false,
			wantLogSubstr:   "HTTP 500",
		},
		{
			name:            "403_fails_closed",
			requireChecksum: false,
			handler:         func(w http.ResponseWriter, r *http.Request) { http.Error(w, "denied", http.StatusForbidden) },
			wantPromote:     false,
			wantLogSubstr:   "HTTP 403",
		},
		{
			name:            "200_wrong_filename_fails_closed",
			requireChecksum: false,
			handler: func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, "%s  other.dat\n", sha256Hex(payload))
			},
			wantPromote:   false,
			wantLogSubstr: "no valid sha256 entry",
		},
		{
			name:            "200_oversized_body_fails_closed",
			requireChecksum: false,
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(strings.Repeat("a", maxChecksumBodyBytes+10)))
			},
			wantPromote:   false,
			wantLogSubstr: "exceeds",
		},
		{
			name:            "network_timeout_fails_closed",
			requireChecksum: false,
			handler: func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second):
				}
			},
			wantPromote:   false,
			wantLogSubstr: "fetch checksum",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			rulesDir := filepath.Join(tmp, "rules")
			if err := os.MkdirAll(rulesDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), []byte("orig-geoip"), 0o644); err != nil {
				t.Fatal(err)
			}

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/geoip.dat":
					_, _ = w.Write(payload)
				case "/geoip.dat.sha256sum":
					tc.handler(w, r)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			cfg := config.Config{
				CNAuto:               true,
				RulesRequireChecksum: tc.requireChecksum,
				GeoIPURL:             srv.URL + "/geoip.dat",
				Paths: config.Paths{
					RulesDir:  rulesDir,
					RunDir:    filepath.Join(tmp, "run"),
					OxiDNSBin: writeFakeExportDatBin(t, tmp),
				},
			}
			var logBuf syncBuffer
			u := newRuleUpdater(cfg, &logBuf, nil, 5*time.Second, nil, nil, nil)
			if tc.name == "network_timeout_fails_closed" {
				u.httpClient.Timeout = 80 * time.Millisecond
			}
			hadErr := u.runOnce(context.Background())
			if tc.wantPromote {
				if hadErr {
					t.Fatalf("expected promotion to succeed, logs:\n%s", logBuf.String())
				}
				if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != string(payload) {
					t.Fatalf("geoip.dat = %q, want %q", got, payload)
				}
			} else {
				if !hadErr {
					t.Fatalf("expected failure, logs:\n%s", logBuf.String())
				}
				if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != "orig-geoip" {
					t.Fatalf("geoip.dat modified on fail-closed case: %q", got)
				}
				if tc.wantLogSubstr != "" && !strings.Contains(logBuf.String(), tc.wantLogSubstr) {
					t.Fatalf("expected %q in logs:\n%s", tc.wantLogSubstr, logBuf.String())
				}
			}
		})
	}
}

func TestRuleUpdaterBoundedRetries(t *testing.T) {
	tmp := t.TempDir()
	rulesDir := filepath.Join(tmp, "rules")
	runDir := filepath.Join(tmp, "run")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), []byte("v1-geoip"), 0o644); err != nil {
		t.Fatal(err)
	}

	var attempts atomic.Int32
	v2 := []byte("v2-geoip-after-retries")
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/geoip.dat":
			if attempts.Add(1) <= 2 {
				http.Error(w, "temporary outage", http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write(v2)
		case "/geoip.dat.sha256sum":
			fmt.Fprintf(w, "%s  geoip.dat\n", sha256Hex(v2))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mirror.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer apiSrv.Close()

	cfg := config.Config{
		CNAuto:    true,
		Update:    config.UpdateDaily,
		GeoIPURL:  mirror.URL + "/geoip.dat",
		APIEnable: true,
		APIListen: apiSrv.Listener.Addr().String(),
		Paths: config.Paths{
			RulesDir:  rulesDir,
			RunDir:    runDir,
			OxiDNSBin: writeFakeExportDatBin(t, tmp),
		},
	}

	store := newStatusStore(runDir, render.RenderedPaths{BootMode: BootModeNormal}, os.Getpid(), false, io.Discard)
	if err := store.InitAndWrite(time.Now().UTC(), 1, 2); err != nil {
		t.Fatal(err)
	}

	manualCh := make(chan struct{}, 1)
	var logBuf syncBuffer
	u := newRuleUpdater(cfg, &logBuf, nil, 5*time.Second, nil, nil, manualCh)
	u.status = store
	u.retryDelays = []time.Duration{20 * time.Millisecond, 40 * time.Millisecond}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		u.run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()

	manualCh <- struct{}{}

	waitForCondition(t, 3*time.Second, "3rd attempt succeeds and resets ConsecutiveRuleFailures", func() bool {
		st, err := ReadRuntimeStatus(runDir)
		return err == nil &&
			attempts.Load() == 3 &&
			st.ConsecutiveRuleFailures == 0 &&
			st.LastRuleSuccessAt != "" &&
			st.LastRuleError == ""
	})

	if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != string(v2) {
		t.Fatalf("geoip.dat = %q, want %q", got, v2)
	}
}

func TestRuleUpdaterAPIProviderReloadFailureRollsBackAndRetries(t *testing.T) {
	tmp := t.TempDir()
	rulesDir := filepath.Join(tmp, "rules")
	runDir := filepath.Join(tmp, "run")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), []byte("geoip-v1"), 0o644); err != nil {
		t.Fatal(err)
	}

	v2 := []byte("geoip-v2")
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/geoip.dat":
			_, _ = w.Write(v2)
		case "/geoip.dat.sha256sum":
			fmt.Fprintf(w, "%s  geoip.dat\n", sha256Hex(v2))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mirror.Close()

	var failReload atomic.Bool
	failReload.Store(true)
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/plugins/geoip_cn/reload" && failReload.Load() {
			http.Error(w, "provider parse error", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer apiSrv.Close()

	cfg := config.Config{
		CNAuto:    true,
		GeoIPURL:  mirror.URL + "/geoip.dat",
		APIEnable: true,
		APIListen: apiSrv.Listener.Addr().String(),
		Paths: config.Paths{
			RulesDir:  rulesDir,
			RunDir:    runDir,
			OxiDNSBin: writeFakeExportDatBin(t, tmp),
		},
	}

	store := newStatusStore(runDir, render.RenderedPaths{BootMode: BootModeNormal}, os.Getpid(), false, io.Discard)
	if err := store.InitAndWrite(time.Now().UTC(), 10, 11); err != nil {
		t.Fatal(err)
	}

	var logBuf syncBuffer
	u := newRuleUpdater(cfg, &logBuf, nil, 5*time.Second, nil, nil, nil)
	u.status = store

	if hadErr := u.runOnce(context.Background()); !hadErr {
		t.Fatalf("expected error on failed provider reload")
	}
	if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != "geoip-v1" {
		t.Fatalf("geoip.dat not rolled back after reload failure: got %q, want geoip-v1", got)
	}
	st, err := ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Healthy || st.ConsecutiveRuleFailures != 1 || st.LastRuleError == "" {
		t.Fatalf("unexpected status after failed reload rollback: %+v", st)
	}

	failReload.Store(false)
	if hadErr := u.runOnce(context.Background()); hadErr {
		t.Fatalf("expected retry to succeed after rollback, logs:\n%s", logBuf.String())
	}
	if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != string(v2) {
		t.Fatalf("geoip.dat after retry = %q, want %q", got, v2)
	}
	st, err = ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Healthy || st.ConsecutiveRuleFailures != 0 || st.LastRuleError != "" || st.LastRuleSuccessAt == "" {
		t.Fatalf("unexpected status after retry recovery: %+v", st)
	}
}

func TestSupervisorRuleUpdateAPIOffRollbackSurvives(t *testing.T) {
	tmp := t.TempDir()
	runDir := filepath.Join(tmp, "run")
	rulesDir := filepath.Join(tmp, "rules")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), []byte("good-geoip-v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "geosite.dat"), []byte("good-geosite-v1"), 0o644); err != nil {
		t.Fatal(err)
	}

	badV2 := []byte("RUNTIME_BAD_V2_GEOIP")
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/geoip.dat":
			_, _ = w.Write(badV2)
		case "/geoip.dat.sha256sum":
			fmt.Fprintf(w, "%s  geoip.dat\n", sha256Hex(badV2))
		case "/geosite.dat":
			_, _ = w.Write([]byte("good-geosite-v1"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mirror.Close()

	oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
	oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi-runtime-bad.sh"), fmt.Sprintf(`#!/bin/sh
if [ "$1" = "export-dat" ] || [ "$1" = "check" ]; then
  exit 0
fi
if [ "$1" = "start" ] && grep -q "RUNTIME_BAD_V2" %q 2>/dev/null; then
  echo "simulated runtime crash on bad geoip.dat" >&2
  exit 1
fi
HELPER_PID_LOG=%q exec %q "$@"
`, filepath.Join(rulesDir, "geoip.dat"), oxidnsPIDLog, helperBinPath))

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(runDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
		BootMode:    BootModeNormal,
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})

	cfg := config.Config{
		UnboundPort: 5301,
		CNAuto:      true,
		WatchCustom: false,
		Update:      config.UpdateNo,
		GeoIPURL:    mirror.URL + "/geoip.dat",
		GeoSiteURL:  mirror.URL + "/geosite.dat",
		APIEnable:   false,
		Paths: config.Paths{
			RunDir:     runDir,
			RulesDir:   rulesDir,
			UnboundBin: helperBinPath,
			OxiDNSBin:  oxiWrapper,
		},
	}

	triggerCh := make(chan struct{}, 1)
	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(context.Context, string) error { return nil }
	sup.ReadyTimeout = 500 * time.Millisecond
	sup.ReadyInterval = 10 * time.Millisecond
	sup.OxiDNSReadyCheck = func(context.Context, string) error {
		raw, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat"))
		if strings.Contains(string(raw), "RUNTIME_BAD_V2") {
			return fmt.Errorf("oxidns not serving bad geoip.dat")
		}
		return nil
	}
	sup.ShutdownTimeout = 2 * time.Second
	sup.RuleUpdateTrigger = triggerCh

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- sup.Run(ctx) }()
	cleanupSupervisor(t, cancel, errCh)

	waitForCondition(t, 2*time.Second, "initial oxidns start", func() bool {
		st, err := ReadRuntimeStatus(runDir)
		return err == nil && st.Healthy && st.OxiDNSPID > 0 && len(readLines(oxidnsPIDLog)) == 1
	})
	origStatus, err := ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}

	triggerCh <- struct{}{}

	waitForCondition(t, 4*time.Second, "oxidns rolled back to v1 and controller stayed alive", func() bool {
		st, err := ReadRuntimeStatus(runDir)
		return err == nil &&
			st.Healthy &&
			st.ConsecutiveRuleFailures == 1 &&
			st.LastRuleError != "" &&
			st.OxiDNSPID > 0 &&
			st.OxiDNSPID != origStatus.OxiDNSPID &&
			len(readLines(oxidnsPIDLog)) == 2
	})

	select {
	case runErr := <-errCh:
		t.Fatalf("supervisor exited unexpectedly instead of surviving rollback: %v\nlogs:\n%s", runErr, logBuf.String())
	default:
	}

	if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != "good-geoip-v1" {
		t.Fatalf("geoip.dat not rolled back to v1: got %q", got)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("expected clean shutdown after rollback survival, got: %v", err)
	}
}

func TestSupervisorRuleUpdateAPIOffDoubleFailureExitsFatally(t *testing.T) {
	tmp := t.TempDir()
	runDir := filepath.Join(tmp, "run")
	rulesDir := filepath.Join(tmp, "rules")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), []byte("geoip-v1"), 0o644); err != nil {
		t.Fatal(err)
	}

	v2 := []byte("geoip-v2")
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/geoip.dat":
			_, _ = w.Write(v2)
		case "/geoip.dat.sha256sum":
			fmt.Fprintf(w, "%s  geoip.dat\n", sha256Hex(v2))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mirror.Close()

	failAllRestarts := filepath.Join(tmp, "fail-restarts")
	oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
	oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi-double-fail.sh"), fmt.Sprintf(`#!/bin/sh
if [ "$1" = "export-dat" ] || [ "$1" = "check" ]; then
  exit 0
fi
if [ "$1" = "start" ] && [ -f %q ]; then
  echo "double failure on start" >&2
  exit 1
fi
HELPER_PID_LOG=%q exec %q "$@"
`, failAllRestarts, oxidnsPIDLog, helperBinPath))

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(runDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
		BootMode:    BootModeNormal,
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})

	cfg := config.Config{
		UnboundPort: 5301,
		CNAuto:      true,
		WatchCustom: false,
		Update:      config.UpdateNo,
		GeoIPURL:    mirror.URL + "/geoip.dat",
		APIEnable:   false,
		Paths: config.Paths{
			RunDir:     runDir,
			RulesDir:   rulesDir,
			UnboundBin: helperBinPath,
			OxiDNSBin:  oxiWrapper,
		},
	}

	triggerCh := make(chan struct{}, 1)
	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(context.Context, string) error { return nil }
	sup.ReadyTimeout = 500 * time.Millisecond
	sup.ReadyInterval = 10 * time.Millisecond
	sup.OxiDNSReadyCheck = func(context.Context, string) error {
		if _, err := os.Stat(failAllRestarts); err == nil {
			return fmt.Errorf("oxidns not ready during simulated double failure")
		}
		return nil
	}
	sup.ShutdownTimeout = 2 * time.Second
	sup.RuleUpdateTrigger = triggerCh

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- sup.Run(ctx) }()

	waitForCondition(t, 2*time.Second, "initial oxidns start", func() bool {
		return len(readLines(oxidnsPIDLog)) == 1
	})

	if err := os.WriteFile(failAllRestarts, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	triggerCh <- struct{}{}

	select {
	case runErr := <-errCh:
		if runErr == nil || !strings.Contains(runErr.Error(), "recover oxidns after rollback") {
			t.Fatalf("expected fatal recovery error on double start failure, got: %v\nlogs:\n%s", runErr, logBuf.String())
		}
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatalf("timed out waiting for fatal exit on double restart failure\nlogs:\n%s", logBuf.String())
	}
}

func TestRuleUpdaterRollbackUsesFreshContextAndPreservesPendingOnRollbackFailure(t *testing.T) {
	t.Run("fresh_ctx_recovers_after_reload_timeout", func(t *testing.T) {
		tmp := t.TempDir()
		rulesDir := filepath.Join(tmp, "rules")
		runDir := filepath.Join(tmp, "run")
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		v1 := []byte("geosite-v1")
		v2 := []byte("geosite-v2")
		if err := os.WriteFile(filepath.Join(rulesDir, "geosite.dat"), v1, 0o644); err != nil {
			t.Fatal(err)
		}

		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/geosite.dat":
				_, _ = w.Write(v2)
			case "/geosite.dat.sha256sum":
				fmt.Fprintf(w, "%s  geosite.dat\n", sha256Hex(v2))
			default:
				http.NotFound(w, r)
			}
		}))
		defer mirror.Close()

		var (
			mu         sync.Mutex
			calls      []string
			nocnSlowed atomic.Bool
		)
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			calls = append(calls, r.URL.Path)
			mu.Unlock()
			if r.URL.Path == "/api/plugins/geosite_nocn/reload" && nocnSlowed.CompareAndSwap(false, true) {
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second):
				}
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer apiSrv.Close()

		cfg := config.Config{
			CNAuto:     true,
			APIEnable:  true,
			APIListen:  apiSrv.Listener.Addr().String(),
			GeoSiteURL: mirror.URL + "/geosite.dat",
			Paths: config.Paths{
				RulesDir:  rulesDir,
				RunDir:    runDir,
				OxiDNSBin: writeFakeExportDatBin(t, tmp),
			},
		}
		var logBuf syncBuffer
		u := newRuleUpdater(cfg, &logBuf, nil, 120*time.Millisecond, nil, nil, nil)
		if !u.runOnce(context.Background()) {
			t.Fatalf("expected error on reload timeout, logs:\n%s", logBuf.String())
		}
		if got, _ := os.ReadFile(filepath.Join(rulesDir, "geosite.dat")); string(got) != string(v1) {
			t.Fatalf("expected geosite.dat rolled back to v1, got %q", got)
		}
		if len(u.pendingReload) != 0 {
			t.Fatalf("expected pendingReload cleared after fresh-ctx rollback reloads succeeded, got %v", u.pendingReload)
		}
		mu.Lock()
		gotCalls := append([]string(nil), calls...)
		mu.Unlock()
		cnCount, nocnCount := 0, 0
		for _, p := range gotCalls {
			switch p {
			case "/api/plugins/geosite_cn/reload":
				cnCount++
			case "/api/plugins/geosite_nocn/reload":
				nocnCount++
			}
		}
		if cnCount != 2 || nocnCount != 2 {
			t.Fatalf("expected both geosite_cn and geosite_nocn reloaded during fresh-ctx rollback, got calls=%v", gotCalls)
		}
	})

	t.Run("failed_rollback_reload_keeps_pending_reload", func(t *testing.T) {
		tmp := t.TempDir()
		rulesDir := filepath.Join(tmp, "rules")
		runDir := filepath.Join(tmp, "run")
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		v1 := []byte("geosite-v1")
		v2 := []byte("geosite-v2")
		if err := os.WriteFile(filepath.Join(rulesDir, "geosite.dat"), v1, 0o644); err != nil {
			t.Fatal(err)
		}

		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/geosite.dat":
				_, _ = w.Write(v2)
			case "/geosite.dat.sha256sum":
				fmt.Fprintf(w, "%s  geosite.dat\n", sha256Hex(v2))
			default:
				http.NotFound(w, r)
			}
		}))
		defer mirror.Close()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/plugins/geosite_nocn/reload" {
				http.Error(w, "still failing", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer apiSrv.Close()

		cfg := config.Config{
			CNAuto:     true,
			APIEnable:  true,
			APIListen:  apiSrv.Listener.Addr().String(),
			GeoSiteURL: mirror.URL + "/geosite.dat",
			Paths: config.Paths{
				RulesDir:  rulesDir,
				RunDir:    runDir,
				OxiDNSBin: writeFakeExportDatBin(t, tmp),
			},
		}
		var logBuf syncBuffer
		u := newRuleUpdater(cfg, &logBuf, nil, 500*time.Millisecond, nil, nil, nil)
		if !u.runOnce(context.Background()) {
			t.Fatalf("expected error when rollback reload fails, logs:\n%s", logBuf.String())
		}
		if _, ok := u.pendingReload["geosite.dat"]; !ok {
			t.Fatalf("expected geosite.dat retained in pendingReload after rollback reload failure, got %v", u.pendingReload)
		}
	})
}

func TestRuleUpdaterRedirectPolicyMultiHopDowngrade(t *testing.T) {
	client := newRuleDownloadHTTPClient(config.Config{})
	httpStart, _ := url.Parse("http://mirror.example/geoip.dat")
	httpsMid, _ := url.Parse("https://cdn.example/geoip.dat")
	httpEnd, _ := url.Parse("http://downgrade.example/geoip.dat")
	req := &http.Request{URL: httpEnd}
	via := []*http.Request{{URL: httpStart}, {URL: httpsMid}}
	err := client.CheckRedirect(req, via)
	if err == nil || !strings.Contains(err.Error(), "downgraded from https") {
		t.Fatalf("expected http -> https -> http downgrade error, got: %v", err)
	}
}

func TestRuleUpdaterCacheFlushUsesFreshContextAndReportsFailure(t *testing.T) {
	t.Run("fresh_ctx_flushes_after_sibling_timeout", func(t *testing.T) {
		tmp := t.TempDir()
		rulesDir := filepath.Join(tmp, "rules")
		runDir := filepath.Join(tmp, "run")
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), []byte("geoip-v1"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rulesDir, "geosite.dat"), []byte("geosite-v1"), 0o644); err != nil {
			t.Fatal(err)
		}
		geoipV2 := []byte("geoip-v2")
		geositeV2 := []byte("geosite-v2")
		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/geoip.dat":
				_, _ = w.Write(geoipV2)
			case "/geoip.dat.sha256sum":
				fmt.Fprintf(w, "%s  geoip.dat\n", sha256Hex(geoipV2))
			case "/geosite.dat":
				_, _ = w.Write(geositeV2)
			case "/geosite.dat.sha256sum":
				fmt.Fprintf(w, "%s  geosite.dat\n", sha256Hex(geositeV2))
			default:
				http.NotFound(w, r)
			}
		}))
		defer mirror.Close()

		var (
			nocnSlowed atomic.Bool
			flushHits  atomic.Int32
		)
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/plugins/geosite_nocn/reload":
				if nocnSlowed.CompareAndSwap(false, true) {
					select {
					case <-r.Context().Done():
					case <-time.After(2 * time.Second):
					}
					return
				}
				w.WriteHeader(http.StatusOK)
			case "/api/plugins/cache_main/flush":
				flushHits.Add(1)
				w.WriteHeader(http.StatusOK)
			default:
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer apiSrv.Close()

		cfg := config.Config{
			CNAuto:     true,
			APIEnable:  true,
			APIListen:  apiSrv.Listener.Addr().String(),
			GeoIPURL:   mirror.URL + "/geoip.dat",
			GeoSiteURL: mirror.URL + "/geosite.dat",
			Paths: config.Paths{
				RulesDir:  rulesDir,
				RunDir:    runDir,
				OxiDNSBin: writeFakeExportDatBin(t, tmp),
			},
		}
		var logBuf syncBuffer
		u := newRuleUpdater(cfg, &logBuf, nil, 120*time.Millisecond, nil, nil, nil)
		if !u.runOnce(context.Background()) {
			t.Fatalf("expected error from geosite_nocn timeout, logs:\n%s", logBuf.String())
		}
		if flushHits.Load() != 1 {
			t.Fatalf("expected fresh-ctx cache_main flush for succeeded geoip_cn, got %d hits\nlogs:\n%s", flushHits.Load(), logBuf.String())
		}
	})

	t.Run("flush_error_is_reported_as_rule_error", func(t *testing.T) {
		tmp := t.TempDir()
		rulesDir := filepath.Join(tmp, "rules")
		runDir := filepath.Join(tmp, "run")
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), []byte("geoip-v1"), 0o644); err != nil {
			t.Fatal(err)
		}
		geoipV2 := []byte("geoip-v2")
		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/geoip.dat":
				_, _ = w.Write(geoipV2)
			case "/geoip.dat.sha256sum":
				fmt.Fprintf(w, "%s  geoip.dat\n", sha256Hex(geoipV2))
			default:
				http.NotFound(w, r)
			}
		}))
		defer mirror.Close()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/plugins/cache_main/flush" {
				http.Error(w, "flush failed", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer apiSrv.Close()

		cfg := config.Config{
			CNAuto:    true,
			APIEnable: true,
			APIListen: apiSrv.Listener.Addr().String(),
			GeoIPURL:  mirror.URL + "/geoip.dat",
			Paths: config.Paths{
				RulesDir:  rulesDir,
				RunDir:    runDir,
				OxiDNSBin: writeFakeExportDatBin(t, tmp),
			},
		}
		var logBuf syncBuffer
		status := newStatusStore(runDir, render.RenderedPaths{BootMode: BootModeNormal}, os.Getpid(), false, &logBuf)
		_ = status.InitAndWrite(time.Now().UTC(), 100, 200)
		u := newRuleUpdater(cfg, &logBuf, nil, 500*time.Millisecond, nil, nil, nil)
		u.status = status
		if !u.runOnce(context.Background()) {
			t.Fatalf("expected flush failure to return hadErr=true, logs:\n%s", logBuf.String())
		}
		st, err := ReadRuntimeStatus(runDir)
		if err != nil {
			t.Fatal(err)
		}
		if st.ConsecutiveRuleFailures != 1 || !strings.Contains(st.LastRuleError, "flush caches") {
			t.Fatalf("expected flush caches error recorded in status, got: %+v", st)
		}
	})
}

func TestRuleUpdaterSOCKS5Fallback(t *testing.T) {
	newMirror := func(t *testing.T, geoipPayload, geositePayload []byte) *httptest.Server {
		t.Helper()
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/geoip.dat":
				_, _ = w.Write(geoipPayload)
			case "/geoip.dat.sha256sum":
				fmt.Fprintf(w, "%s  geoip.dat\n", sha256Hex(geoipPayload))
			case "/geosite.dat":
				_, _ = w.Write(geositePayload)
			case "/geosite.dat.sha256sum":
				fmt.Fprintf(w, "%s  geosite.dat\n", sha256Hex(geositePayload))
			default:
				http.NotFound(w, r)
			}
		}))
	}

	t.Run("healthy_primary_does_not_touch_backup", func(t *testing.T) {
		tmp := t.TempDir()
		rulesDir := filepath.Join(tmp, "rules")
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		geoipV2 := []byte("dual-primary-geoip")
		geositeV2 := []byte("dual-primary-geosite")
		mirror := newMirror(t, geoipV2, geositeV2)
		defer mirror.Close()

		primary := startMockSOCKS5Server(t, "u1", "p@ss:1,a")
		backup := startMockSOCKS5Server(t, "u2", "b@ck:2,b")
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer apiSrv.Close()

		cfg := config.Config{
			CNAuto:         true,
			SOCKS5:         fmt.Sprintf("u1:p@ss:1,a@%s", primary.Addr()),
			SOCKS5Fallback: fmt.Sprintf("u2:b@ck:2,b@%s", backup.Addr()),
			GeoIPURL:       mirror.URL + "/geoip.dat",
			GeoSiteURL:     mirror.URL + "/geosite.dat",
			APIEnable:      true,
			APIListen:      apiSrv.Listener.Addr().String(),
			Paths: config.Paths{
				RulesDir:  rulesDir,
				OxiDNSBin: writeFakeExportDatBin(t, tmp),
			},
		}
		var logBuf syncBuffer
		u := newRuleUpdater(cfg, &logBuf, nil, 5*time.Second, nil, nil, nil)
		if hadErr := u.runOnce(context.Background()); hadErr {
			t.Fatalf("unexpected error with healthy primary, logs:\n%s", logBuf.String())
		}
		if primary.connectCount.Load() < 1 {
			t.Fatalf("expected primary connectCount >= 1")
		}
		if backup.acceptCount.Load() != 0 {
			t.Fatalf("expected backup untouched when primary healthy, acceptCount=%d", backup.acceptCount.Load())
		}
	})

	t.Run("dead_primary_fails_over_to_backup_without_secret_leaks", func(t *testing.T) {
		tmp := t.TempDir()
		rulesDir := filepath.Join(tmp, "rules")
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		geoipV2 := []byte("failover-dead-geoip")
		geositeV2 := []byte("failover-dead-geosite")
		mirror := newMirror(t, geoipV2, geositeV2)
		defer mirror.Close()

		deadLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		deadAddr := deadLn.Addr().String()
		_ = deadLn.Close()

		backup := startMockSOCKS5Server(t, "u2", "b@ck:2,b")
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer apiSrv.Close()

		cfg := config.Config{
			CNAuto:         true,
			SOCKS5:         fmt.Sprintf("u1:p@ss:1,a@%s", deadAddr),
			SOCKS5Fallback: fmt.Sprintf("u2:b@ck:2,b@%s", backup.Addr()),
			GeoIPURL:       mirror.URL + "/geoip.dat",
			GeoSiteURL:     mirror.URL + "/geosite.dat",
			APIEnable:      true,
			APIListen:      apiSrv.Listener.Addr().String(),
			Paths: config.Paths{
				RulesDir:  rulesDir,
				OxiDNSBin: writeFakeExportDatBin(t, tmp),
			},
		}
		var logBuf syncBuffer
		u := newRuleUpdater(cfg, &logBuf, nil, 5*time.Second, nil, nil, nil)
		if hadErr := u.runOnce(context.Background()); hadErr {
			t.Fatalf("expected backup failover success, logs:\n%s", logBuf.String())
		}
		if backup.connectCount.Load() < 1 || backup.authCount.Load() < 1 {
			t.Fatalf("expected backup to serve authenticated requests, connects=%d auth=%d", backup.connectCount.Load(), backup.authCount.Load())
		}
		if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != string(geoipV2) {
			t.Fatalf("geoip.dat = %q, want %q", got, geoipV2)
		}
		if got, _ := os.ReadFile(filepath.Join(rulesDir, "geosite.dat")); string(got) != string(geositeV2) {
			t.Fatalf("geosite.dat = %q, want %q", got, geositeV2)
		}
		logs := logBuf.String()
		if strings.Contains(logs, "p@ss:1,a") || strings.Contains(logs, "b@ck:2,b") {
			t.Fatalf("logs leaked SOCKS5 credentials:\n%s", logs)
		}
	})

	t.Run("blackhole_primary_handshake_bounded_sticky_per_runOnce_and_recovers_next_run", func(t *testing.T) {
		tmp := t.TempDir()
		rulesDir := filepath.Join(tmp, "rules")
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		geoipV2 := []byte("blackhole-geoip-v2")
		geositeV2 := []byte("blackhole-geosite-v2")
		mirror := newMirror(t, geoipV2, geositeV2)
		defer mirror.Close()

		primary := startMockSOCKS5Server(t, "u1", "p@ss:1,a")
		primary.blackhole.Store(true)
		backup := startMockSOCKS5Server(t, "u2", "b@ck:2,b")

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer apiSrv.Close()

		cfg := config.Config{
			CNAuto:         true,
			SOCKS5:         fmt.Sprintf("u1:p@ss:1,a@%s", primary.Addr()),
			SOCKS5Fallback: fmt.Sprintf("u2:b@ck:2,b@%s", backup.Addr()),
			GeoIPURL:       mirror.URL + "/geoip.dat",
			GeoSiteURL:     mirror.URL + "/geosite.dat",
			APIEnable:      true,
			APIListen:      apiSrv.Listener.Addr().String(),
			Paths: config.Paths{
				RulesDir:  rulesDir,
				OxiDNSBin: writeFakeExportDatBin(t, tmp),
			},
		}
		var logBuf syncBuffer
		u := newRuleUpdater(cfg, &logBuf, nil, 5*time.Second, nil, nil, nil)
		u.httpClient = newRuleDownloadHTTPClientForProxy(cfg.SOCKS5, 5*time.Second, 150*time.Millisecond)
		u.fallbackHTTPClient = newRuleDownloadHTTPClientForProxy(cfg.EffectiveSOCKS5Fallback(), 5*time.Second, 150*time.Millisecond)
		u.downloadTimeout = 5 * time.Second
		u.checksumTimeout = 5 * time.Second

		start := time.Now()
		if hadErr := u.runOnce(context.Background()); hadErr {
			t.Fatalf("expected blackhole failover success, logs:\n%s", logBuf.String())
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("blackhole handshake timeout was not bounded by dial timeout: elapsed=%v", elapsed)
		}
		if got := primary.acceptCount.Load(); got != 1 {
			t.Fatalf("expected per-runOnce stickiness (primary acceptCount=1), got %d", got)
		}
		if backup.connectCount.Load() < 1 {
			t.Fatalf("expected backup connectCount >= 1")
		}

		primary.blackhole.Store(false)
		backupBefore := backup.acceptCount.Load()
		if hadErr := u.runOnce(context.Background()); hadErr {
			t.Fatalf("expected recovery runOnce success, logs:\n%s", logBuf.String())
		}
		if primary.connectCount.Load() < 1 {
			t.Fatalf("expected recovered primary to serve next runOnce, connectCount=%d", primary.connectCount.Load())
		}
		if backup.acceptCount.Load() != backupBefore {
			t.Fatalf("expected backup untouched after primary recovery, before=%d after=%d", backupBefore, backup.acceptCount.Load())
		}
	})

	t.Run("both_fail_labels_primary_and_backup_and_redacts_both_secrets", func(t *testing.T) {
		tmp := t.TempDir()
		runDir := filepath.Join(tmp, "run")
		rulesDir := filepath.Join(tmp, "rules")
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(runDir, 0o755); err != nil {
			t.Fatal(err)
		}
		mirror := newMirror(t, []byte("g"), []byte("s"))
		defer mirror.Close()

		primary := startMockSOCKS5Server(t, "u1", "CORRECT1")
		backup := startMockSOCKS5Server(t, "u2", "CORRECT2")

		cfg := config.Config{
			CNAuto:         true,
			SOCKS5:         fmt.Sprintf("u1:WRONG1@%s", primary.Addr()),
			SOCKS5Fallback: fmt.Sprintf("u2:WRONG2@%s", backup.Addr()),
			GeoIPURL:       mirror.URL + "/geoip.dat",
			Paths: config.Paths{
				RulesDir:  rulesDir,
				RunDir:    runDir,
				OxiDNSBin: writeFakeExportDatBin(t, tmp),
			},
		}
		var logBuf syncBuffer
		status := newStatusStore(runDir, render.RenderedPaths{BootMode: BootModeNormal}, os.Getpid(), false, &logBuf)
		_ = status.InitAndWrite(time.Now().UTC(), 100, 200)
		u := newRuleUpdater(cfg, &logBuf, nil, 2*time.Second, nil, nil, nil)
		u.status = status
		if hadErr := u.runOnce(context.Background()); !hadErr {
			t.Fatalf("expected error when both proxies reject auth")
		}
		st, err := ReadRuntimeStatus(runDir)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(st.LastRuleError, "primary:") || !strings.Contains(st.LastRuleError, "backup:") {
			t.Fatalf("expected primary/backup labeled error, got: %q", st.LastRuleError)
		}
		combined := logBuf.String() + "\n" + st.LastRuleError
		if strings.Contains(combined, "WRONG1") || strings.Contains(combined, "WRONG2") {
			t.Fatalf("secret leaked in logs or status:\n%s", combined)
		}
	})

	t.Run("non_retryable_redirect_policy_and_http_status_do_not_hit_backup", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			handler http.HandlerFunc
		}{
			{
				name: "http_500",
				handler: func(w http.ResponseWriter, r *http.Request) {
					http.Error(w, "upstream error", http.StatusInternalServerError)
				},
			},
			{
				name: "disallowed_redirect_scheme",
				handler: func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Location", "file:///etc/passwd")
					w.WriteHeader(http.StatusFound)
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tmp := t.TempDir()
				rulesDir := filepath.Join(tmp, "rules")
				if err := os.MkdirAll(rulesDir, 0o755); err != nil {
					t.Fatal(err)
				}
				mirror := httptest.NewServer(tc.handler)
				defer mirror.Close()

				primary := startMockSOCKS5Server(t, "", "")
				backup := startMockSOCKS5Server(t, "", "")

				cfg := config.Config{
					CNAuto:         true,
					SOCKS5:         primary.Addr(),
					SOCKS5Fallback: backup.Addr(),
					GeoIPURL:       mirror.URL + "/geoip.dat",
					Paths: config.Paths{
						RulesDir:  rulesDir,
						OxiDNSBin: writeFakeExportDatBin(t, tmp),
					},
				}
				var logBuf syncBuffer
				u := newRuleUpdater(cfg, &logBuf, nil, 2*time.Second, nil, nil, nil)
				if hadErr := u.runOnce(context.Background()); !hadErr {
					t.Fatalf("expected error for %s", tc.name)
				}
				if backup.acceptCount.Load() != 0 {
					t.Fatalf("non-retryable %s must not touch backup proxy, acceptCount=%d", tc.name, backup.acceptCount.Load())
				}
			})
		}
	})

	t.Run("checksum_stage_failover_and_parent_cancel_no_retry", func(t *testing.T) {
		tmp := t.TempDir()
		rulesDir := filepath.Join(tmp, "rules")
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		geoipV2 := []byte("checksum-stage-geoip")
		primary := startMockSOCKS5Server(t, "u1", "p@ss:1,a")
		backup := startMockSOCKS5Server(t, "u2", "b@ck:2,b")

		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/geoip.dat":
				_, _ = w.Write(geoipV2)
				_ = primary.ln.Close()
			case "/geoip.dat.sha256sum":
				fmt.Fprintf(w, "%s  geoip.dat\n", sha256Hex(geoipV2))
			default:
				http.NotFound(w, r)
			}
		}))
		defer mirror.Close()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer apiSrv.Close()

		cfg := config.Config{
			CNAuto:         true,
			SOCKS5:         fmt.Sprintf("u1:p@ss:1,a@%s", primary.Addr()),
			SOCKS5Fallback: fmt.Sprintf("u2:b@ck:2,b@%s", backup.Addr()),
			GeoIPURL:       mirror.URL + "/geoip.dat",
			APIEnable:      true,
			APIListen:      apiSrv.Listener.Addr().String(),
			Paths: config.Paths{
				RulesDir:  rulesDir,
				OxiDNSBin: writeFakeExportDatBin(t, tmp),
			},
		}
		var logBuf syncBuffer
		u := newRuleUpdater(cfg, &logBuf, nil, 5*time.Second, nil, nil, nil)
		// Disable HTTP keep-alive on primary so .sha256sum dials the closed primary proxy.
		u.httpClient.Transport.(*http.Transport).DisableKeepAlives = true
		if hadErr := u.runOnce(context.Background()); hadErr {
			t.Fatalf("expected checksum-stage failover success, logs:\n%s", logBuf.String())
		}
		if backup.connectCount.Load() < 1 {
			t.Fatalf("expected backup to serve checksum after primary closed")
		}

		backupBefore := backup.acceptCount.Load()
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		u.runOnce(canceledCtx)
		if backup.acceptCount.Load() != backupBefore {
			t.Fatalf("canceled parent ctx must not hit backup proxy")
		}
	})

	t.Run("prefer_backup_skips_primary_and_retries_primary_once_if_backup_fails", func(t *testing.T) {
		tmp := t.TempDir()
		rulesDir := filepath.Join(tmp, "rules")
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		geoipV1 := []byte("prefer-backup-geoip-v1")
		geositeV1 := []byte("prefer-backup-geosite-v1")

		primary := startMockSOCKS5Server(t, "u1", "p@ss:1,a")
		backup := startMockSOCKS5Server(t, "u2", "b@ck:2,b")

		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/geoip.dat":
				_, _ = w.Write(geoipV1)
			case "/geoip.dat.sha256sum":
				fmt.Fprintf(w, "%s  geoip.dat\n", sha256Hex(geoipV1))
			case "/geosite.dat":
				_, _ = w.Write(geositeV1)
			case "/geosite.dat.sha256sum":
				fmt.Fprintf(w, "%s  geosite.dat\n", sha256Hex(geositeV1))
			default:
				http.NotFound(w, r)
			}
		}))
		defer mirror.Close()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer apiSrv.Close()

		cfg := config.Config{
			CNAuto:         true,
			SOCKS5:         fmt.Sprintf("u1:p@ss:1,a@%s", primary.Addr()),
			SOCKS5Fallback: fmt.Sprintf("u2:b@ck:2,b@%s", backup.Addr()),
			GeoIPURL:       mirror.URL + "/geoip.dat",
			GeoSiteURL:     mirror.URL + "/geosite.dat",
			APIEnable:      true,
			APIListen:      apiSrv.Listener.Addr().String(),
			Paths: config.Paths{
				RulesDir:  rulesDir,
				OxiDNSBin: writeFakeExportDatBin(t, tmp),
			},
		}

		var logBuf syncBuffer
		u := newRuleUpdater(cfg, &logBuf, nil, 5*time.Second, nil, nil, nil)
		u.preferBackup = func() bool { return true }
		if hadErr := u.runOnce(context.Background()); hadErr {
			t.Fatalf("expected preferBackup runOnce success, logs:\n%s", logBuf.String())
		}
		if primary.acceptCount.Load() != 0 {
			t.Fatalf("expected 0 primary accepts when preferBackup=true and backup healthy, got %d", primary.acceptCount.Load())
		}
		if backup.connectCount.Load() < 1 {
			t.Fatalf("expected backup connects >= 1")
		}

		_ = backup.ln.Close()
		geoipV1 = []byte("prefer-backup-geoip-v2")
		geositeV1 = []byte("prefer-backup-geosite-v2")
		u2 := newRuleUpdater(cfg, &logBuf, nil, 5*time.Second, nil, nil, nil)
		u2.preferBackup = func() bool { return true }
		if hadErr := u2.runOnce(context.Background()); hadErr {
			t.Fatalf("expected fallback to primary when pre-seeded backup is dead, logs:\n%s", logBuf.String())
		}
		if primary.connectCount.Load() < 1 {
			t.Fatalf("expected primary to serve rules when pre-seeded backup failed")
		}
		if !strings.Contains(logBuf.String(), "retrying via primary SOCKS5") {
			t.Fatalf("expected backup->primary retry warning log, got:\n%s", logBuf.String())
		}
	})
}

func TestRuleUpdaterRedirectSSRFGuard(t *testing.T) {
	client := newRuleDownloadHTTPClient(config.Config{})
	pubOrigin, _ := url.Parse("https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat")
	lanOrigin, _ := url.Parse("http://192.168.1.50/geoip.dat")

	blockedFromPublic := []string{
		"https://127.0.0.1/geoip.dat",
		"https://[::1]/geoip.dat",
		"https://localhost/geoip.dat",
		"https://169.254.169.254/latest/meta-data/",
		"https://[::ffff:169.254.169.254]/latest/meta-data/",
		"https://[fe80::1]/geoip.dat",
		"https://10.0.0.1/geoip.dat",
		"https://172.16.0.5/geoip.dat",
		"https://192.168.1.1/geoip.dat",
		"https://100.64.0.1/geoip.dat",
		"https://[fd00::1]/geoip.dat",
		"https://0.0.0.0/geoip.dat",
		"https://metadata.internal/geoip.dat",
	}
	for _, target := range blockedFromPublic {
		t.Run("public_to_"+target, func(t *testing.T) {
			dst, err := url.Parse(target)
			if err != nil {
				t.Fatal(err)
			}
			req := &http.Request{URL: dst}
			gotErr := client.CheckRedirect(req, []*http.Request{{URL: pubOrigin}})
			if !errors.Is(gotErr, errRedirectPolicy) {
				t.Fatalf("expected errRedirectPolicy for %s -> %s, got %v", pubOrigin, target, gotErr)
			}
		})
	}

	t.Run("lan_origin_to_link_local_metadata_rejected", func(t *testing.T) {
		dst, _ := url.Parse("http://169.254.169.254/latest/meta-data/")
		req := &http.Request{URL: dst}
		gotErr := client.CheckRedirect(req, []*http.Request{{URL: lanOrigin}})
		if !errors.Is(gotErr, errRedirectPolicy) {
			t.Fatalf("expected errRedirectPolicy for LAN -> metadata redirect, got %v", gotErr)
		}
	})

	t.Run("lan_origin_to_lan_mirror_allowed", func(t *testing.T) {
		dst, _ := url.Parse("http://192.168.1.51/rules/geoip.dat")
		req := &http.Request{URL: dst}
		if gotErr := client.CheckRedirect(req, []*http.Request{{URL: lanOrigin}}); gotErr != nil {
			t.Fatalf("expected LAN -> LAN redirect allowed, got %v", gotErr)
		}
	})

	t.Run("public_to_public_redirect_allowed_and_blocks_private_dns_dial", func(t *testing.T) {
		directClient := newRuleDownloadHTTPClientForProxy("", 5*time.Second, 5*time.Second)
		tr, ok := directClient.Transport.(*http.Transport)
		if !ok || tr.DialContext == nil {
			t.Fatalf("expected custom direct DialContext for public redirect SSRF guard")
		}
		tr.Proxy = nil

		dst, _ := url.Parse("https://cdn.example/geoip.dat")
		req := (&http.Request{URL: dst}).WithContext(context.Background())
		if gotErr := directClient.CheckRedirect(req, []*http.Request{{URL: pubOrigin}}); gotErr != nil {
			t.Fatalf("expected public -> public redirect allowed, got %v", gotErr)
		}
		_, dialErr := tr.DialContext(req.Context(), "tcp", "127.0.0.1:443")
		if !errors.Is(dialErr, errRedirectPolicy) {
			t.Fatalf("expected direct dial of redirected loopback IP to fail with errRedirectPolicy, got %v", dialErr)
		}
	})

	t.Run("env_loopback_http_proxy_survives_public_redirect_while_still_blocking_ssrf_targets", func(t *testing.T) {
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Host + r.URL.Path {
			case "mirror.example/geoip.dat":
				w.Header().Set("Connection", "close")
				http.Redirect(w, r, "http://cdn.example/final/geoip.dat", http.StatusFound)
			case "cdn.example/final/geoip.dat":
				_, _ = w.Write([]byte("proxied-redirect-ok"))
			case "mirror.example/ssrf-meta":
				w.Header().Set("Connection", "close")
				http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		defer proxy.Close()

		proxyURL, err := url.Parse(proxy.URL)
		if err != nil {
			t.Fatal(err)
		}
		proxiedClient := newRuleDownloadHTTPClientForProxy("", 5*time.Second, 5*time.Second)
		proxiedClient.Transport.(*http.Transport).Proxy = http.ProxyURL(proxyURL)

		resp, err := proxiedClient.Get("http://mirror.example/geoip.dat")
		if err != nil {
			t.Fatalf("expected public redirect via loopback HTTP proxy to succeed, got: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(body) != "proxied-redirect-ok" {
			t.Fatalf("unexpected body %q, want proxied-redirect-ok", body)
		}

		_, ssrfErr := proxiedClient.Get("http://mirror.example/ssrf-meta")
		if !errors.Is(ssrfErr, errRedirectPolicy) {
			t.Fatalf("expected metadata redirect via HTTP proxy to still fail with errRedirectPolicy, got: %v", ssrfErr)
		}
	})

	t.Run("additional_non_public_ip_ranges_blocked", func(t *testing.T) {
		for _, target := range []string{
			"https://0.1.2.3/geoip.dat",
			"https://198.18.0.1/geoip.dat",
			"https://240.0.0.1/geoip.dat",
			"https://[64:ff9b::10.0.0.1]/geoip.dat",
			"https://[64:ff9b::169.254.169.254]/geoip.dat",
		} {
			dst, _ := url.Parse(target)
			req := &http.Request{URL: dst}
			if gotErr := client.CheckRedirect(req, []*http.Request{{URL: pubOrigin}}); !errors.Is(gotErr, errRedirectPolicy) {
				t.Fatalf("expected errRedirectPolicy for %s, got %v", target, gotErr)
			}
		}
	})
}
