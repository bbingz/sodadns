package supervisor

import (
	"context"
	"encoding/json"
	"errors"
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

func startRawSOCKS5Listener(t *testing.T, network, addr string, handler func(net.Conn)) net.Listener {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Skipf("cannot listen on %s %s: %v", network, addr, err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				handler(conn)
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln
}

func TestProbeSOCKS5Handshake(t *testing.T) {
	t.Run("no_auth_and_auth_and_ipv6_ok", func(t *testing.T) {
		noAuth := startMockSOCKS5Server(t, "", "")
		if err := probeSOCKS5Handshake(context.Background(), noAuth.Addr(), time.Second); err != nil {
			t.Fatalf("no-auth probe failed: %v", err)
		}
		if noAuth.connectCount.Load() != 0 {
			t.Fatalf("handshake probe must not send CONNECT, got connects=%d", noAuth.connectCount.Load())
		}

		auth := startMockSOCKS5Server(t, "u1", "p@ss/1:2,3")
		if err := probeSOCKS5Handshake(context.Background(), fmt.Sprintf("u1:p@ss/1:2,3@%s", auth.Addr()), time.Second); err != nil {
			t.Fatalf("auth probe failed: %v", err)
		}
		if auth.connectCount.Load() != 0 {
			t.Fatalf("auth handshake probe must not send CONNECT, got connects=%d", auth.connectCount.Load())
		}

		ln6 := startRawSOCKS5Listener(t, "tcp6", "[::1]:0", func(conn net.Conn) {
			hdr := make([]byte, 2)
			if _, err := io.ReadFull(conn, hdr); err != nil {
				return
			}
			methods := make([]byte, int(hdr[1]))
			if _, err := io.ReadFull(conn, methods); err != nil {
				return
			}
			_, _ = conn.Write([]byte{0x05, 0x00})
		})
		if err := probeSOCKS5Handshake(context.Background(), ln6.Addr().String(), time.Second); err != nil {
			t.Fatalf("ipv6 literal probe failed: %v", err)
		}
	})

	t.Run("auth_rejected_and_method_rejected_and_refused_and_blackhole", func(t *testing.T) {
		authSrv := startMockSOCKS5Server(t, "u1", "expected-secret")
		err := probeSOCKS5Handshake(context.Background(), fmt.Sprintf("u1:WRONG/SECRET@1,2@%s", authSrv.Addr()), time.Second)
		if !errors.Is(err, errSOCKS5AuthRejected) {
			t.Fatalf("expected errSOCKS5AuthRejected, got: %v", err)
		}
		if got := formatSOCKS5ProbeError(err); got != "auth rejected" {
			t.Fatalf("formatSOCKS5ProbeError() = %q, want auth rejected", got)
		}

		rejectAll := startRawSOCKS5Listener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
			hdr := make([]byte, 2)
			if _, err := io.ReadFull(conn, hdr); err != nil {
				return
			}
			methods := make([]byte, int(hdr[1]))
			if _, err := io.ReadFull(conn, methods); err != nil {
				return
			}
			_, _ = conn.Write([]byte{0x05, 0xFF})
		})
		if err := probeSOCKS5Handshake(context.Background(), rejectAll.Addr().String(), time.Second); err == nil {
			t.Fatalf("expected error on 0xFF rejection")
		}

		closedLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		deadAddr := closedLn.Addr().String()
		_ = closedLn.Close()
		if err := probeSOCKS5Handshake(context.Background(), deadAddr, time.Second); err == nil {
			t.Fatalf("expected error on closed port")
		}

		releaseBH := make(chan struct{})
		t.Cleanup(func() { close(releaseBH) })
		bh := startRawSOCKS5Listener(t, "tcp4", "127.0.0.1:0", func(conn net.Conn) {
			<-releaseBH
		})
		start := time.Now()
		err = probeSOCKS5Handshake(context.Background(), bh.Addr().String(), 120*time.Millisecond)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatalf("expected blackhole timeout")
		}
		if elapsed > time.Second {
			t.Fatalf("blackhole probe exceeded bounded timeout: %s", elapsed)
		}
	})
}

type fakeMatcherAPIServer struct {
	srv            *httptest.Server
	mu             sync.Mutex
	mode           string
	requireUser    string
	requirePass    string
	getStatusCode  int
	postStatusCode int
	getCalls       int
	postCalls      int
	lastPostBody   string
	lastContentTyp string
}

func newFakeMatcherAPIServer(t *testing.T, user, pass string) *fakeMatcherAPIServer {
	t.Helper()
	f := &fakeMatcherAPIServer{
		mode:           matcherModeNormal,
		requireUser:    user,
		requirePass:    pass,
		getStatusCode:  http.StatusOK,
		postStatusCode: http.StatusOK,
	}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.requireUser != "" {
			u, p, ok := r.BasicAuth()
			if !ok || u != f.requireUser || p != f.requirePass {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.URL.Path {
		case "/api/plugins/" + render.SOCKS5UseBackupMatcherTag + "/status":
			f.getCalls++
			if f.getStatusCode != http.StatusOK {
				http.Error(w, `{"code":"plugin_runtime_control_unavailable"}`, f.getStatusCode)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":      true,
				"matcher": render.SOCKS5UseBackupMatcherTag,
				"mode":    f.mode,
			})
		case "/api/plugins/" + render.SOCKS5UseBackupMatcherTag + "/mode":
			f.postCalls++
			f.lastContentTyp = r.Header.Get("Content-Type")
			raw, _ := io.ReadAll(r.Body)
			f.lastPostBody = strings.TrimSpace(string(raw))
			if f.postStatusCode != http.StatusOK {
				http.Error(w, `{"code":"plugin_runtime_control_unavailable"}`, f.postStatusCode)
				return
			}
			var req struct {
				Mode string `json:"mode"`
			}
			if err := json.Unmarshal(raw, &req); err != nil || req.Mode == "" {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			f.mode = req.Mode
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":      true,
				"matcher": render.SOCKS5UseBackupMatcherTag,
				"mode":    f.mode,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeMatcherAPIServer) getMode() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.mode
}

func (f *fakeMatcherAPIServer) resetModeToNormal() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mode = matcherModeNormal
}

func (f *fakeMatcherAPIServer) setStatuses(getCode, postCode int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.getStatusCode = getCode
	f.postStatusCode = postCode
}

func (f *fakeMatcherAPIServer) counts() (gets, posts int, lastBody, lastCT string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.getCalls, f.postCalls, f.lastPostBody, f.lastContentTyp
}

func TestSOCKS5MonitorSteadyStateFailoverDriftAndRecovery(t *testing.T) {
	runDir := t.TempDir()
	api := newFakeMatcherAPIServer(t, "admin", "api-pass-123")

	primarySecret := "PRIM/SECRET@1,2"
	backupSecret := "BACK/SECRET@3,4"
	cfg := config.Config{
		CNAuto:         true,
		APIEnable:      true,
		APIListen:      api.srv.Listener.Addr().String(),
		APIUser:        "admin",
		APIPass:        "api-pass-123",
		SOCKS5:         "u1:" + primarySecret + "@198.51.100.1:1080",
		SOCKS5Fallback: "u2:" + backupSecret + "@198.51.100.2:1081",
	}

	var logBuf syncBuffer
	store := newStatusStore(runDir, render.RenderedPaths{BootMode: BootModeNormal}, 42, true, &logBuf)
	store.SetInitialSOCKS5Active(SOCKS5ActivePrimary)
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	if err := store.InitAndWrite(t0, 43, 44); err != nil {
		t.Fatal(err)
	}

	var (
		primaryDown   atomic.Bool
		backupDown    atomic.Bool
		primaryProbes atomic.Int32
		backupProbes  atomic.Int32
	)

	var apiMu sync.Mutex
	mon := newSOCKS5Monitor(cfg, &logBuf, &apiMu, store)
	mon.confirmDelay = 10 * time.Millisecond
	mon.probeInterval = 30 * time.Millisecond
	mon.probeFn = func(ctx context.Context, rawProxy string, timeout time.Duration) error {
		if rawProxy == cfg.SOCKS5 {
			primaryProbes.Add(1)
			if primaryDown.Load() {
				return errors.New("connection refused")
			}
			return nil
		}
		backupProbes.Add(1)
		if backupDown.Load() {
			return errors.New("backup refused")
		}
		return nil
	}

	mon.step(context.Background())
	mon.step(context.Background())
	if backupProbes.Load() != 0 {
		t.Fatalf("expected 0 backup probes when primary healthy, got %d", backupProbes.Load())
	}
	_, posts, _, _ := api.counts()
	if posts != 0 {
		t.Fatalf("expected 0 POST calls in healthy steady state, got %d", posts)
	}
	st, err := ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if st.SOCKS5Active != SOCKS5ActivePrimary || st.UpdatedAt != st.StartedAt || st.SOCKS5LastChangeAt != "" {
		t.Fatalf("expected untouched boot status in steady state, got %+v", st)
	}

	primaryDown.Store(true)
	mon.step(context.Background())
	if !mon.PreferBackup() {
		t.Fatalf("expected PreferBackup() == true after primary failover")
	}
	if got := api.getMode(); got != matcherModeAlwaysTrue {
		t.Fatalf("expected OxiDNS mode=%q, got %q", matcherModeAlwaysTrue, got)
	}
	_, posts, lastBody, lastCT := api.counts()
	if posts != 1 || lastBody != `{"mode":"always_true"}` || !strings.HasPrefix(lastCT, "application/json") {
		t.Fatalf("unexpected POST state: posts=%d body=%q ct=%q", posts, lastBody, lastCT)
	}
	st, err = ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if st.SOCKS5Active != SOCKS5ActiveBackup || st.SOCKS5LastChangeAt == "" || !st.Healthy || st.State != StateHealthy {
		t.Fatalf("expected healthy status with socks5_active=backup, got %+v", st)
	}

	api.resetModeToNormal()
	mon.step(context.Background())
	if got := api.getMode(); got != matcherModeAlwaysTrue {
		t.Fatalf("expected drift reconcile to restore always_true, got %q", got)
	}
	if !strings.Contains(logBuf.String(), "re-applied socks5_use_backup mode=always_true") {
		t.Fatalf("expected re-apply log on runtime reset, logs:\n%s", logBuf.String())
	}

	primaryDown.Store(false)
	mon.step(context.Background())
	mon.step(context.Background())
	if !mon.PreferBackup() || api.getMode() != matcherModeAlwaysTrue {
		t.Fatalf("expected backup retained during recovery hysteresis (2/3 successes)")
	}
	mon.step(context.Background())
	if mon.PreferBackup() || api.getMode() != matcherModeNormal {
		t.Fatalf("expected primary restored after 3rd consecutive success: preferBackup=%t mode=%q", mon.PreferBackup(), api.getMode())
	}
	st, err = ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if st.SOCKS5Active != SOCKS5ActivePrimary || !st.Healthy {
		t.Fatalf("expected socks5_active=primary after recovery, got %+v", st)
	}

	rawStatus, _ := st.FormatJSON()
	combined := logBuf.String() + "\n" + string(rawStatus)
	for _, secret := range []string{primarySecret, backupSecret, "api-pass-123"} {
		if strings.Contains(combined, secret) {
			t.Fatalf("secret %q leaked in logs/status:\n%s", secret, combined)
		}
	}
}

func TestSOCKS5MonitorTransientAndBothDownNoSpam(t *testing.T) {
	api := newFakeMatcherAPIServer(t, "", "")
	cfg := config.Config{
		CNAuto:         true,
		APIEnable:      true,
		APIListen:      api.srv.Listener.Addr().String(),
		SOCKS5:         "198.51.100.1:1080",
		SOCKS5Fallback: "198.51.100.2:1081",
	}

	var logBuf syncBuffer
	var (
		primaryCalls atomic.Int32
		primaryDown  atomic.Bool
		backupDown   atomic.Bool
		backupCalls  atomic.Int32
	)
	mon := newSOCKS5Monitor(cfg, &logBuf, nil, nil)
	mon.confirmDelay = 5 * time.Millisecond
	mon.probeFn = func(ctx context.Context, rawProxy string, timeout time.Duration) error {
		if rawProxy == cfg.SOCKS5 {
			n := primaryCalls.Add(1)
			if n == 1 {
				return errors.New("single transient glitch")
			}
			if primaryDown.Load() {
				return errors.New("connection refused")
			}
			return nil
		}
		backupCalls.Add(1)
		if backupDown.Load() {
			return errors.New("backup down")
		}
		return nil
	}

	mon.step(context.Background())
	if mon.PreferBackup() || backupCalls.Load() != 0 {
		t.Fatalf("transient primary glitch must not fail over: preferBackup=%t backupCalls=%d", mon.PreferBackup(), backupCalls.Load())
	}

	primaryDown.Store(true)
	backupDown.Store(true)
	mon.step(context.Background())
	mon.step(context.Background())
	mon.step(context.Background())
	if mon.PreferBackup() || api.getMode() != matcherModeNormal {
		t.Fatalf("both proxies down must keep primary route: preferBackup=%t mode=%q", mon.PreferBackup(), api.getMode())
	}
	if got := strings.Count(logBuf.String(), "backup SOCKS5 198.51.100.2:1081 is also unreachable"); got != 1 {
		t.Fatalf("expected both-down warning logged once without spam, got %d:\n%s", got, logBuf.String())
	}

	backupDown.Store(false)
	mon.step(context.Background())
	if !mon.PreferBackup() || api.getMode() != matcherModeAlwaysTrue {
		t.Fatalf("expected failover once backup recovered while primary stayed down")
	}
}

func TestSOCKS5MonitorReloadRaceAndRetryOnAPIErrors(t *testing.T) {
	runDir := t.TempDir()
	api := newFakeMatcherAPIServer(t, "", "")
	api.setStatuses(http.StatusOK, http.StatusNotFound)

	cfg := config.Config{
		CNAuto:         true,
		APIEnable:      true,
		APIListen:      api.srv.Listener.Addr().String(),
		SOCKS5:         "198.51.100.1:1080",
		SOCKS5Fallback: "198.51.100.2:1081",
	}

	var logBuf syncBuffer
	store := newStatusStore(runDir, render.RenderedPaths{BootMode: BootModeNormal}, 99, true, &logBuf)
	store.SetInitialSOCKS5Active(SOCKS5ActivePrimary)
	if err := store.InitAndWrite(time.Now().UTC(), 100, 101); err != nil {
		t.Fatal(err)
	}

	var primaryDown atomic.Bool
	primaryDown.Store(true)

	var apiMu sync.Mutex
	mon := newSOCKS5Monitor(cfg, &logBuf, &apiMu, store)
	mon.probeInterval = 40 * time.Millisecond
	mon.confirmDelay = 5 * time.Millisecond
	mon.probeFn = func(ctx context.Context, rawProxy string, timeout time.Duration) error {
		if rawProxy == cfg.SOCKS5 && primaryDown.Load() {
			return errors.New("connection refused")
		}
		return nil
	}

	apiMu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		mon.run(ctx)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !mon.PreferBackup() {
		time.Sleep(10 * time.Millisecond)
	}
	if !mon.PreferBackup() {
		apiMu.Unlock()
		cancel()
		<-done
		t.Fatalf("expected desiredBackup=true while waiting on apiMu")
	}
	apiMu.Unlock()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, posts, _, _ := api.counts()
		if posts >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, failedPosts, _, _ := api.counts()
	if failedPosts < 1 {
		cancel()
		<-done
		t.Fatalf("expected at least one 404 POST attempt after apiMu release, got %d", failedPosts)
	}
	st, err := ReadRuntimeStatus(runDir)
	if err != nil {
		cancel()
		<-done
		t.Fatal(err)
	}
	if st.SOCKS5Active != SOCKS5ActivePrimary {
		cancel()
		<-done
		t.Fatalf("status.json transitioned to %q before POST succeeded", st.SOCKS5Active)
	}

	api.setStatuses(http.StatusOK, http.StatusOK)
	mon.Kick()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st, err = ReadRuntimeStatus(runDir)
		if err == nil && api.getMode() == matcherModeAlwaysTrue && st.SOCKS5Active == SOCKS5ActiveBackup {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if api.getMode() != matcherModeAlwaysTrue || err != nil || st.SOCKS5Active != SOCKS5ActiveBackup {
		cancel()
		<-done
		t.Fatalf("expected Kick() to converge mode and status: mode=%q status=%+v err=%v", api.getMode(), st, err)
	}

	api.setStatuses(http.StatusOK, http.StatusServiceUnavailable)
	api.resetModeToNormal()
	primaryDown.Store(false)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st, err = ReadRuntimeStatus(runDir)
		if err == nil && st.SOCKS5Active == SOCKS5ActivePrimary && !mon.PreferBackup() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	<-done

	if st.SOCKS5Active != SOCKS5ActivePrimary || mon.PreferBackup() {
		t.Fatalf("expected reconcile GET to sync socks5_active=primary when OxiDNS already reset to normal, got %+v preferBackup=%t", st, mon.PreferBackup())
	}
	if strings.Contains(logBuf.String(), "re-applied socks5_use_backup mode=normal") {
		t.Fatalf("unexpected false re-apply log on recovery:\n%s", logBuf.String())
	}
}

func TestCustomWatcherReloadKicksSOCKS5Monitor(t *testing.T) {
	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	rulesDir := filepath.Join(tmp, "rules")
	runDir := filepath.Join(tmp, "run")
	stagedDir := filepath.Join(runDir, "custom")
	for _, d := range []string{customDir, rulesDir, runDir, stagedDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	seedEmptyCustomFiles(t, customDir)
	seedEmptyCustomFiles(t, stagedDir)
	for _, f := range []string{"geoip.dat", "geosite.dat"} {
		if err := os.WriteFile(filepath.Join(rulesDir, f), []byte("dummy"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(customDir, "force_ttl_rules.txt"), []byte("# init\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedDir, "force_ttl_rules.txt"), []byte("# init\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oxiYAMLPath := filepath.Join(runDir, "oxidns.yaml")
	if err := os.WriteFile(oxiYAMLPath, []byte("initial-oxidns-yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(`#!/bin/sh
if [ "$1" = "check" ]; then
  exit 0
fi
exec %q "$@"
`, helperBinPath))

	var (
		mu          sync.Mutex
		mode        = matcherModeNormal
		reloadCount int
	)
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/reload":
			reloadCount++
			mode = matcherModeNormal
			w.WriteHeader(http.StatusOK)
		case "/api/reload/status":
			w.WriteHeader(http.StatusNotFound)
		case "/api/plugins/" + render.SOCKS5UseBackupMatcherTag + "/status":
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "mode": mode})
		case "/api/plugins/" + render.SOCKS5UseBackupMatcherTag + "/mode":
			var req struct {
				Mode string `json:"mode"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mode = req.Mode
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "mode": mode})
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer apiSrv.Close()

	cfg := config.Config{
		CNAuto:         true,
		APIEnable:      true,
		APIListen:      apiSrv.Listener.Addr().String(),
		WatchCustom:    false,
		SOCKS5:         "198.51.100.1:1080",
		SOCKS5Fallback: "198.51.100.2:1081",
		Paths: config.Paths{
			DataDir:   tmp,
			CustomDir: customDir,
			RulesDir:  rulesDir,
			RunDir:    runDir,
			OxiDNSBin: oxiWrapper,
		},
	}
	paths := render.RenderedPaths{
		OxiDNSYAML: oxiYAMLPath,
		StagedDir:  stagedDir,
	}

	var (
		apiMu  sync.Mutex
		logBuf syncBuffer
	)
	sup := New(cfg, paths, &logBuf)
	sup.ReloadTimeout = 3 * time.Second

	mon := newSOCKS5Monitor(cfg, &logBuf, &apiMu, nil)
	mon.probeInterval = 10 * time.Second
	mon.confirmDelay = 5 * time.Millisecond
	mon.probeFn = func(ctx context.Context, rawProxy string, timeout time.Duration) error {
		if rawProxy == cfg.SOCKS5 {
			return errors.New("connection refused")
		}
		return nil
	}

	w := newCustomWatcher(sup, &logBuf, &apiMu, "127.0.0.1:5301", nil, nil, nil, false, nil, nil, nil)
	w.onOxiDNSReload = mon.Kick

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		mon.run(ctx)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		m := mode
		mu.Unlock()
		if m == matcherModeAlwaysTrue {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if mode != matcherModeAlwaysTrue {
		mu.Unlock()
		cancel()
		<-done
		t.Fatalf("expected initial mode always_true, got %q", mode)
	}
	mu.Unlock()

	if err := os.WriteFile(filepath.Join(customDir, "force_ttl_rules.txt"), []byte("kick.example@@192.0.2.5\n"), 0o644); err != nil {
		cancel()
		<-done
		t.Fatal(err)
	}
	w.runPass(ctx, "sighup", true)

	deadline = time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		m := mode
		rc := reloadCount
		mu.Unlock()
		if rc == 1 && m == matcherModeAlwaysTrue {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	mu.Lock()
	gotMode := mode
	gotReloads := reloadCount
	mu.Unlock()
	if gotReloads != 1 || gotMode != matcherModeAlwaysTrue {
		t.Fatalf("expected reload=1 and Kick()-restored mode=always_true, got reloads=%d mode=%q\nlogs:\n%s", gotReloads, gotMode, logBuf.String())
	}
}

func TestSupervisorRunStartsSOCKS5MonitorAndFailsOver(t *testing.T) {
	tmp := t.TempDir()
	runDir := filepath.Join(tmp, "run")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}

	closedLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPrimaryAddr := closedLn.Addr().String()
	_ = closedLn.Close()

	backup := startMockSOCKS5Server(t, "u2", "b@ck:2,b")
	api := newFakeMatcherAPIServer(t, "s5u", "s5p")

	ubConf := filepath.Join(runDir, "unbound.conf")
	oxiYAML := filepath.Join(runDir, "oxidns.yaml")
	writeHelperConfig(t, ubConf, map[string]string{})
	writeHelperConfig(t, oxiYAML, map[string]string{})

	cfg := config.Config{
		CNAuto:         true,
		UnboundPort:    5301,
		APIEnable:      true,
		APIListen:      api.srv.Listener.Addr().String(),
		APIUser:        "s5u",
		APIPass:        "s5p",
		SOCKS5:         deadPrimaryAddr,
		SOCKS5Fallback: fmt.Sprintf("u2:b@ck:2,b@%s", backup.Addr()),
		Paths: config.Paths{
			RunDir:     runDir,
			UnboundBin: helperBinPath,
			OxiDNSBin:  helperBinPath,
		},
	}
	paths := render.RenderedPaths{
		UnboundConf: ubConf,
		OxiDNSYAML:  oxiYAML,
		BootMode:    BootModeNormal,
	}

	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(ctx context.Context, addr string) error { return nil }
	sup.OxiDNSReadyCheck = func(ctx context.Context, addr string) error { return nil }
	sup.SOCKS5ProbeInterval = 30 * time.Millisecond
	sup.SOCKS5ProbeTimeout = 150 * time.Millisecond
	sup.SOCKS5ConfirmDelay = 10 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- sup.Run(ctx)
	}()

	deadline := time.Now().Add(3 * time.Second)
	var st RuntimeStatus
	for time.Now().Before(deadline) {
		var readErr error
		st, readErr = ReadRuntimeStatus(runDir)
		if readErr == nil && api.getMode() == matcherModeAlwaysTrue && st.SOCKS5Active == SOCKS5ActiveBackup {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	cancel()
	if runErr := <-errCh; runErr != nil {
		t.Fatalf("Supervisor.Run returned error on shutdown: %v\nlogs:\n%s", runErr, logBuf.String())
	}
	if api.getMode() != matcherModeAlwaysTrue || st.SOCKS5Active != SOCKS5ActiveBackup || !st.Healthy {
		t.Fatalf("expected Supervisor.Run SOCKS5 monitor failover, got mode=%q status=%+v\nlogs:\n%s", api.getMode(), st, logBuf.String())
	}
	if strings.Contains(logBuf.String(), "b@ck:2,b") || strings.Contains(logBuf.String(), "s5p") {
		t.Fatalf("Supervisor.Run logs leaked secret:\n%s", logBuf.String())
	}
}
