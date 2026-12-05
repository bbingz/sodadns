package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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

	t.Run("non_checksum_200_html_falls_through_to_export_dat", func(t *testing.T) {
		tmp := t.TempDir()
		rulesDir := filepath.Join(tmp, "rules")
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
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

		if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != string(newGeoIP) {
			t.Fatalf("geoip.dat = %q, want %q", got, newGeoIP)
		}
		if !strings.Contains(logBuf.String(), "no valid sha256 entry") {
			t.Fatalf("expected non-checksum fallback note in log:\n%s", logBuf.String())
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

func TestRuleUpdaterAPIOffTriggersRestartWithoutRollback(t *testing.T) {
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
		if req.rollback {
			t.Fatalf("expected rollback=false on rule-update restart")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for restartOxiCh request")
	}
	if got, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat")); string(got) != "updated-geoip-noapi" {
		t.Fatalf("geoip.dat = %q, want updated-geoip-noapi", got)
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
