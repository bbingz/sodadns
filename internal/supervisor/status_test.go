package supervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bbingz/sodadns/internal/config"
	"github.com/bbingz/sodadns/internal/render"
)

func TestStatusStoreLifecycleAndRedaction(t *testing.T) {
	runDir := t.TempDir()
	var logBuf bytes.Buffer
	store := newStatusStore(runDir, render.RenderedPaths{BootMode: BootModeNormal}, 4242, true, &logBuf)
	t0 := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

	if err := store.InitAndWrite(t0, 4243, 4244); err != nil {
		t.Fatalf("InitAndWrite failed: %v", err)
	}

	statusPath := StatusFilePath(runDir)
	info, err := os.Stat(statusPath)
	if err != nil {
		t.Fatalf("stat status.json: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o644 {
		t.Fatalf("status.json mode = %04o, want 0644", perm)
	}

	st, err := ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatalf("ReadRuntimeStatus failed: %v", err)
	}
	if !st.Healthy || st.State != StateHealthy || st.BootMode != BootModeNormal || st.LKGActive {
		t.Fatalf("unexpected initial status: %+v", st)
	}
	if st.ControllerPID != 4242 || st.UnboundPID != 4243 || st.OxiDNSPID != 4244 || !st.WatchCustom {
		t.Fatalf("unexpected PIDs/watch state: %+v", st)
	}
	if len(st.DegradedReasons) != 0 {
		t.Fatalf("expected no degraded reasons on healthy boot, got %v", st.DegradedReasons)
	}

	t1 := t0.Add(2 * time.Second)
	if err := store.SetOxiDNSPID(t1, 5555); err != nil {
		t.Fatalf("SetOxiDNSPID failed: %v", err)
	}
	st, err = ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatalf("ReadRuntimeStatus after SetOxiDNSPID: %v", err)
	}
	if st.OxiDNSPID != 5555 {
		t.Fatalf("OxiDNSPID = %d, want 5555", st.OxiDNSPID)
	}

	t2 := t1.Add(3 * time.Second)
	err = store.UpdateCustomState(t2, "watch", false, false, false, map[string]FileReloadStatus{
		"hosts.txt": {
			State:     FileStateRejected,
			Error:     "bad upstream socks5://alice:TOPSECRET99@198.51.100.5:1080 and https://dns.nextdns.io/secret-token-42",
			UpdatedAt: t2.Format(time.RFC3339Nano),
		},
		"unbound_custom.conf": {
			State:     FileStateOK,
			UpdatedAt: t2.Format(time.RFC3339Nano),
		},
	})
	if err != nil {
		t.Fatalf("UpdateCustomState(rejected) failed: %v", err)
	}

	rawOnDisk, err := os.ReadFile(statusPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"TOPSECRET99", "alice:TOPSECRET99", "secret-token-42"} {
		if strings.Contains(string(rawOnDisk), secret) {
			t.Fatalf("status.json leaked secret %q:\n%s", secret, string(rawOnDisk))
		}
	}

	st, err = ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Healthy || st.State != StateDegraded {
		t.Fatalf("expected degraded status on rejected file, got healthy=%v state=%q", st.Healthy, st.State)
	}
	if !slices.Equal(st.DegradedReasons, []string{"custom_file_rejected:hosts.txt"}) {
		t.Fatalf("DegradedReasons = %v, want [custom_file_rejected:hosts.txt]", st.DegradedReasons)
	}
	if st.LastReloadAt != "" || st.LastReloadTrigger != "" {
		t.Fatalf("rejected scan must not set LastReloadAt/LastReloadTrigger, got %q / %q", st.LastReloadAt, st.LastReloadTrigger)
	}

	txt := st.FormatText()
	for _, needle := range []string{"state: degraded", "custom_file_rejected:hosts.txt", "hosts.txt: rejected"} {
		if !strings.Contains(txt, needle) {
			t.Fatalf("FormatText missing %q:\n%s", needle, txt)
		}
	}

	t3 := t2.Add(4 * time.Second)
	err = store.UpdateCustomState(t3, "watch", false, true, false, map[string]FileReloadStatus{
		"force_cn.txt": {State: FileStateRetryPending, Error: "transient timeout"},
	})
	if err != nil {
		t.Fatal(err)
	}
	st, err = ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	wantReasons := []string{"custom_file_retry:force_cn.txt", "oxidns_local_sync_pending"}
	if !slices.Equal(st.DegradedReasons, wantReasons) {
		t.Fatalf("DegradedReasons = %v, want %v", st.DegradedReasons, wantReasons)
	}

	t4 := t3.Add(5 * time.Second)
	err = store.UpdateCustomState(t4, "sighup", true, false, true, map[string]FileReloadStatus{
		"force_cn.txt": {State: FileStateOK},
		"hosts.txt":    {State: FileStateOK},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordRuleUpdate(t4.Add(time.Second), "download failed via socks5://bob:RULEPASS@198.51.100.7:1080"); err != nil {
		t.Fatal(err)
	}
	st, err = ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Healthy || st.State != StateHealthy {
		t.Fatalf("rule update error must not mark DNS unhealthy, got healthy=%v state=%q reasons=%v", st.Healthy, st.State, st.DegradedReasons)
	}
	if st.LastRuleError == "" || strings.Contains(st.LastRuleError, "RULEPASS") {
		t.Fatalf("expected redacted LastRuleError, got %q", st.LastRuleError)
	}
	if st.LastReloadTrigger != "sighup" || st.LastReloadAt == "" {
		t.Fatalf("expected sighup LastReloadTrigger and LastReloadAt, got %q / %q", st.LastReloadTrigger, st.LastReloadAt)
	}

	if err := store.RecordRuleUpdate(t4.Add(2*time.Second), ""); err != nil {
		t.Fatal(err)
	}
	st, err = ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastRuleError != "" {
		t.Fatalf("expected LastRuleError cleared on clean rule update, got %q", st.LastRuleError)
	}

	encoded, err := st.FormatJSON()
	if err != nil {
		t.Fatalf("FormatJSON failed: %v", err)
	}
	var roundTrip RuntimeStatus
	if err := json.Unmarshal(encoded, &roundTrip); err != nil {
		t.Fatalf("FormatJSON output invalid JSON: %v", err)
	}
}

func TestStatusStoreLKGFallbackRecovery(t *testing.T) {
	runDir := t.TempDir()
	store := newStatusStore(runDir, render.RenderedPaths{
		BootMode:  BootModeLKGFallback,
		LKGReason: "parse failed for https://alice:LKGSECRET@dns.example/tok-123",
		LKGFiles:  []string{"unbound_custom.conf", "hosts.txt"},
	}, 9001, false, nil)

	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	if err := store.InitAndWrite(t0, 9002, 9003); err != nil {
		t.Fatal(err)
	}
	st, err := ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Healthy || st.State != StateDegraded || st.BootMode != BootModeLKGFallback || !st.LKGActive {
		t.Fatalf("unexpected LKG boot status: %+v", st)
	}
	if !slices.Equal(st.DegradedReasons, []string{"lkg_fallback"}) {
		t.Fatalf("DegradedReasons = %v, want [lkg_fallback]", st.DegradedReasons)
	}
	if !slices.Equal(st.LKGFiles, []string{"hosts.txt", "unbound_custom.conf"}) {
		t.Fatalf("expected sorted LKGFiles, got %v", st.LKGFiles)
	}
	if strings.Contains(st.LKGReason, "LKGSECRET") || strings.Contains(st.LKGReason, "tok-123") {
		t.Fatalf("LKGReason leaked secret: %q", st.LKGReason)
	}

	if err := store.UpdateCustomState(t0.Add(time.Second), "sighup", false, false, false, map[string]FileReloadStatus{
		"hosts.txt": {State: FileStateRejected, Error: "still bad"},
	}); err != nil {
		t.Fatal(err)
	}
	st, err = ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Healthy || !st.LKGActive {
		t.Fatalf("LKGActive must stay true while disk differs: %+v", st)
	}

	if err := store.UpdateCustomState(t0.Add(2*time.Second), "sighup", true, true, true, map[string]FileReloadStatus{
		"hosts.txt": {State: FileStateOK},
	}); err != nil {
		t.Fatal(err)
	}
	st, err = ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Healthy || !st.LKGActive {
		t.Fatalf("LKGActive must stay true while oxiSyncPending is true: %+v", st)
	}

	if err := store.UpdateCustomState(t0.Add(3*time.Second), "sighup", true, false, true, map[string]FileReloadStatus{
		"hosts.txt":           {State: FileStateOK},
		"unbound_custom.conf": {State: FileStateOK},
	}); err != nil {
		t.Fatal(err)
	}
	st, err = ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Healthy || st.State != StateHealthy || st.LKGActive {
		t.Fatalf("expected LKG recovery to healthy with LKGActive=false, got %+v", st)
	}
	if st.BootMode != BootModeLKGFallback {
		t.Fatalf("BootMode must preserve audit history %q, got %q", BootModeLKGFallback, st.BootMode)
	}
	if len(st.DegradedReasons) != 0 {
		t.Fatalf("expected zero DegradedReasons after recovery, got %v", st.DegradedReasons)
	}
}

func TestReadRuntimeStatusErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := ReadRuntimeStatus(dir); err == nil {
		t.Fatalf("expected error reading missing status.json")
	}
	if err := os.WriteFile(StatusFilePath(dir), []byte("{not-json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRuntimeStatus(dir); err == nil {
		t.Fatalf("expected error parsing invalid status.json")
	}
	if err := os.WriteFile(StatusFilePath(dir), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRuntimeStatus(dir); err == nil {
		t.Fatalf("expected error parsing empty status.json without state")
	}
}

func TestCustomWatcherUnreadableFileDegradesAndRecoversStatus(t *testing.T) {
	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	runDir := filepath.Join(tmp, "run")
	stagedDir := filepath.Join(runDir, "custom")
	if err := os.MkdirAll(customDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stagedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	hostsPath := filepath.Join(customDir, "hosts.txt")
	orig := []byte("192.0.2.10 ok.lan\n")
	if err := os.WriteFile(hostsPath, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedDir, "hosts.txt"), orig, 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.Config{
		UseHosts:    true,
		WatchCustom: true,
		Paths: config.Paths{
			CustomDir: customDir,
			RunDir:    runDir,
		},
	}
	paths := render.RenderedPaths{
		StagedDir: stagedDir,
		BootMode:  BootModeNormal,
	}
	store := newStatusStore(runDir, paths, os.Getpid(), true, io.Discard)
	if err := store.InitAndWrite(time.Now().UTC(), 100, 101); err != nil {
		t.Fatal(err)
	}
	sup := New(cfg, paths, io.Discard)
	sup.WatchDebounce = time.Millisecond
	w := newCustomWatcher(sup, io.Discard, nil, "127.0.0.1:5301", nil, nil, nil, true, nil, nil, store)

	if err := os.Remove(hostsPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(hostsPath, 0o755); err != nil {
		t.Fatal(err)
	}
	w.runPass(context.Background(), "watch", false)

	st, err := ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Healthy || st.State != StateDegraded {
		t.Fatalf("expected degraded status on unreadable hosts.txt, got %+v", st)
	}
	if st.CustomFiles["hosts.txt"].State != FileStateRetryPending || st.CustomFiles["hosts.txt"].Error == "" {
		t.Fatalf("expected hosts.txt retry_pending with error, got %+v", st.CustomFiles["hosts.txt"])
	}

	if err := os.Remove(hostsPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostsPath, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	w.runPass(context.Background(), "watch", false)

	st, err = ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Healthy || st.State != StateHealthy {
		t.Fatalf("expected healthy status after hosts.txt became readable again, got %+v", st)
	}
	if st.CustomFiles["hosts.txt"].State != FileStateOK || st.CustomFiles["hosts.txt"].Error != "" {
		t.Fatalf("expected hosts.txt ok with empty error, got %+v", st.CustomFiles["hosts.txt"])
	}
}

func TestPrepareForRunRemovesStaleStatusJSON(t *testing.T) {
	tmp := t.TempDir()
	runDir := filepath.Join(tmp, "run")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stale := StatusFilePath(runDir)
	if err := os.WriteFile(stale, []byte(`{"healthy":true,"state":"healthy","controller_pid":1}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		Paths: config.Paths{
			DataDir:   filepath.Join(tmp, "data"),
			CustomDir: filepath.Join(tmp, "data", "custom"),
			RulesDir:  filepath.Join(tmp, "data", "rules"),
			CacheDir:  filepath.Join(tmp, "data", "cache"),
			RunDir:    runDir,
		},
	}
	_, _ = render.PrepareForRun(context.Background(), cfg, true, io.Discard)
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("expected stale status.json removed by PrepareForRun, stat err=%v", err)
	}
}

func TestStatusStoreRuleFreshnessAndConsecutiveFailures(t *testing.T) {
	runDir := t.TempDir()
	store := newStatusStore(runDir, render.RenderedPaths{BootMode: BootModeNormal}, 5150, true, io.Discard)
	t0 := time.Date(2026, 12, 6, 4, 15, 0, 0, time.UTC)
	if err := store.InitAndWrite(t0, 5151, 5152); err != nil {
		t.Fatal(err)
	}

	t1 := t0.Add(time.Minute)
	if err := store.RecordRuleUpdate(t1, ""); err != nil {
		t.Fatal(err)
	}
	st, err := ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	wantSuccess := t1.Format(time.RFC3339Nano)
	if st.LastRuleSuccessAt != wantSuccess || st.ConsecutiveRuleFailures != 0 || st.LastRuleError != "" {
		t.Fatalf("after initial success: got success=%q failures=%d err=%q", st.LastRuleSuccessAt, st.ConsecutiveRuleFailures, st.LastRuleError)
	}
	if !st.Healthy || st.State != StateHealthy {
		t.Fatalf("expected healthy after rule success, got %+v", st)
	}
	if txt := st.FormatText(); !strings.Contains(txt, "last_rule_success_at: "+wantSuccess) || strings.Contains(txt, "consecutive_rule_failures:") {
		t.Fatalf("unexpected FormatText after success:\n%s", txt)
	}

	t2 := t1.Add(time.Minute)
	if err := store.RecordRuleUpdate(t2, "download failed: https://alice:MIRRORSECRET@mirror.example/tok-1/geoip.dat"); err != nil {
		t.Fatal(err)
	}
	st, err = ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if st.ConsecutiveRuleFailures != 1 || st.LastRuleSuccessAt != wantSuccess {
		t.Fatalf("after 1st failure: failures=%d success=%q", st.ConsecutiveRuleFailures, st.LastRuleSuccessAt)
	}
	if strings.Contains(st.LastRuleError, "MIRRORSECRET") || strings.Contains(st.LastRuleError, "tok-1") {
		t.Fatalf("LastRuleError leaked secret: %q", st.LastRuleError)
	}
	t3 := t2.Add(time.Minute)
	if err := store.RecordRuleUpdate(t3, "checksum 503"); err != nil {
		t.Fatal(err)
	}
	st, err = ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Healthy || st.State != StateHealthy {
		t.Fatalf("rule failures must not mark serving DNS unhealthy, got %+v", st)
	}
	if st.LastRuleSuccessAt != wantSuccess {
		t.Fatalf("LastRuleSuccessAt changed on failure: got %q, want %q", st.LastRuleSuccessAt, wantSuccess)
	}
	if st.ConsecutiveRuleFailures != 2 {
		t.Fatalf("ConsecutiveRuleFailures = %d, want 2", st.ConsecutiveRuleFailures)
	}
	if st.LastRuleError != "checksum 503" {
		t.Fatalf("LastRuleError = %q, want %q", st.LastRuleError, "checksum 503")
	}
	if raw, err := os.ReadFile(StatusFilePath(runDir)); err != nil || strings.Contains(string(raw), "MIRRORSECRET") {
		t.Fatalf("status.json read err=%v or leaked secret:\n%s", err, string(raw))
	}
	txt := st.FormatText()
	for _, needle := range []string{"last_rule_success_at: " + wantSuccess, "consecutive_rule_failures: 2", "last_rule_error: checksum 503"} {
		if !strings.Contains(txt, needle) {
			t.Fatalf("FormatText missing %q:\n%s", needle, txt)
		}
	}
	encoded, err := st.FormatJSON()
	if err != nil {
		t.Fatal(err)
	}
	var decoded RuntimeStatus
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.LastRuleSuccessAt != wantSuccess || decoded.ConsecutiveRuleFailures != 2 {
		t.Fatalf("FormatJSON round-trip mismatch: %+v", decoded)
	}

	t4 := t3.Add(time.Minute)
	if err := store.RecordRuleUpdate(t4, "   "); err != nil {
		t.Fatal(err)
	}
	st, err = ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	wantSuccess2 := t4.Format(time.RFC3339Nano)
	if st.LastRuleSuccessAt != wantSuccess2 || st.ConsecutiveRuleFailures != 0 || st.LastRuleError != "" {
		t.Fatalf("after recovery: got success=%q failures=%d err=%q", st.LastRuleSuccessAt, st.ConsecutiveRuleFailures, st.LastRuleError)
	}
}

func TestInitialStatusSeedsCustomFilesNormalAndLKG(t *testing.T) {
	t.Run("normal_boot_seeds_all_active_targets_ok_with_zero_idle_writes", func(t *testing.T) {
		tmp := t.TempDir()
		customDir := filepath.Join(tmp, "custom")
		runDir := filepath.Join(tmp, "run")
		stagedDir := filepath.Join(runDir, "custom")
		if err := os.MkdirAll(customDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(stagedDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"force_cn.txt", "force_nocn.txt", "hosts.txt", "force_ttl_rules.txt", "unbound_custom.conf"} {
			body := []byte("# " + name + "\n")
			if err := os.WriteFile(filepath.Join(customDir, name), body, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stagedDir, name), body, 0o644); err != nil {
				t.Fatal(err)
			}
		}

		cfg := config.Config{
			CNAuto:      true,
			UseHosts:    true,
			WatchCustom: true,
			Paths: config.Paths{
				CustomDir: customDir,
				RunDir:    runDir,
			},
		}
		paths := render.RenderedPaths{
			StagedDir: stagedDir,
			BootMode:  BootModeNormal,
		}
		store := newStatusStore(runDir, paths, os.Getpid(), true, io.Discard)
		sup := New(cfg, paths, io.Discard)
		sup.WatchDebounce = time.Millisecond
		w := newCustomWatcher(sup, io.Discard, nil, "127.0.0.1:5301", nil, nil, nil, true, nil, nil, store)

		t0 := time.Date(2026, 12, 6, 6, 0, 0, 0, time.UTC)
		if err := store.InitAndWriteWithFiles(t0, 100, 101, w.initialFileStates(t0)); err != nil {
			t.Fatalf("InitAndWriteWithFiles failed: %v", err)
		}

		st, err := ReadRuntimeStatus(runDir)
		if err != nil {
			t.Fatal(err)
		}
		if !st.Healthy || st.State != StateHealthy || len(st.DegradedReasons) != 0 {
			t.Fatalf("expected healthy initial status, got %+v", st)
		}
		wantTS := t0.Format(time.RFC3339Nano)
		for _, name := range []string{"force_cn.txt", "force_nocn.txt", "hosts.txt", "force_ttl_rules.txt", "unbound_custom.conf"} {
			fs, ok := st.CustomFiles[name]
			if !ok {
				t.Fatalf("missing initial custom_files[%q] in %+v", name, st.CustomFiles)
			}
			if fs.State != FileStateOK || fs.Error != "" || fs.UpdatedAt != wantTS {
				t.Fatalf("custom_files[%q] = %+v, want state=ok error='' updated_at=%q", name, fs, wantTS)
			}
		}

		w.runPass(context.Background(), "watch", false)
		w.runPass(context.Background(), "watch", false)
		stAfter, err := ReadRuntimeStatus(runDir)
		if err != nil {
			t.Fatal(err)
		}
		if stAfter.UpdatedAt != st.UpdatedAt {
			t.Fatalf("idle watch passes rewrote status.json: before=%q after=%q", st.UpdatedAt, stAfter.UpdatedAt)
		}
	})

	t.Run("lkg_boot_marks_mismatched_disk_file_rejected_at_t0_and_recovers_on_revert", func(t *testing.T) {
		tmp := t.TempDir()
		customDir := filepath.Join(tmp, "custom")
		runDir := filepath.Join(tmp, "run")
		stagedDir := filepath.Join(runDir, "custom")
		if err := os.MkdirAll(customDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(stagedDir, 0o755); err != nil {
			t.Fatal(err)
		}
		goodHosts := []byte("192.0.2.10 ok.lan\n")
		badHosts := []byte("not-an-ip broken.lan\n")
		goodUnbound := []byte("# ok\n")
		goodTTL := []byte("# ok\n")
		if err := os.WriteFile(filepath.Join(stagedDir, "hosts.txt"), goodHosts, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), badHosts, 0o644); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string][]byte{
			"unbound_custom.conf": goodUnbound,
			"force_ttl_rules.txt": goodTTL,
		} {
			if err := os.WriteFile(filepath.Join(stagedDir, name), body, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(customDir, name), body, 0o644); err != nil {
				t.Fatal(err)
			}
		}

		cfg := config.Config{
			CNAuto:      false,
			UseHosts:    true,
			WatchCustom: false,
			Paths: config.Paths{
				CustomDir: customDir,
				RunDir:    runDir,
			},
		}
		paths := render.RenderedPaths{
			StagedDir: stagedDir,
			BootMode:  BootModeLKGFallback,
			LKGReason: "oxidns start probe failed on hosts.txt",
			LKGFiles:  []string{"hosts.txt", "force_ttl_rules.txt", "unbound_custom.conf"},
		}
		store := newStatusStore(runDir, paths, os.Getpid(), false, io.Discard)
		sup := New(cfg, paths, io.Discard)
		w := newCustomWatcher(sup, io.Discard, nil, "127.0.0.1:5301", nil, nil, nil, false, nil, nil, store)

		t0 := time.Date(2026, 12, 6, 6, 5, 0, 0, time.UTC)
		if err := store.InitAndWriteWithFiles(t0, 200, 201, w.initialFileStates(t0)); err != nil {
			t.Fatalf("InitAndWriteWithFiles failed: %v", err)
		}

		st, err := ReadRuntimeStatus(runDir)
		if err != nil {
			t.Fatal(err)
		}
		if st.Healthy || !st.LKGActive {
			t.Fatalf("expected degraded LKG boot status, got %+v", st)
		}
		if st.CustomFiles["hosts.txt"].State != FileStateRejected || !strings.Contains(st.CustomFiles["hosts.txt"].Error, "last-known-good") {
			t.Fatalf("expected hosts.txt rejected at t=0 under LKG, got %+v", st.CustomFiles["hosts.txt"])
		}
		if st.CustomFiles["unbound_custom.conf"].State != FileStateOK || st.CustomFiles["force_ttl_rules.txt"].State != FileStateOK {
			t.Fatalf("expected matching files ok at t=0 under LKG, got %+v", st.CustomFiles)
		}
		wantReasons := []string{"custom_file_rejected:hosts.txt", "lkg_fallback"}
		if !slices.Equal(st.DegradedReasons, wantReasons) {
			t.Fatalf("DegradedReasons = %v, want %v", st.DegradedReasons, wantReasons)
		}

		if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), goodHosts, 0o644); err != nil {
			t.Fatal(err)
		}
		w.runPass(context.Background(), "sighup", true)

		stRec, err := ReadRuntimeStatus(runDir)
		if err != nil {
			t.Fatal(err)
		}
		if !stRec.Healthy || stRec.LKGActive || len(stRec.DegradedReasons) != 0 {
			t.Fatalf("expected clean LKG recovery after reverting hosts.txt, got %+v", stRec)
		}
		if stRec.CustomFiles["hosts.txt"].State != FileStateOK || stRec.CustomFiles["hosts.txt"].Error != "" {
			t.Fatalf("expected hosts.txt ok after revert, got %+v", stRec.CustomFiles["hosts.txt"])
		}
	})
}

func TestReadCgroupV2SwapCurrentBytes(t *testing.T) {
	t.Run("container_cgroupns_root", func(t *testing.T) {
		procRoot := t.TempDir()
		cgRoot := t.TempDir()
		pidDir := filepath.Join(procRoot, "123")
		if err := os.MkdirAll(pidDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pidDir, "cgroup"), []byte("0::/\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cgRoot, "memory.swap.current"), []byte("0\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		got, ok := readCgroupV2SwapCurrentBytesFrom(procRoot, cgRoot, 123)
		if !ok || got != 0 {
			t.Fatalf("readCgroupV2SwapCurrentBytesFrom(0) = (%d, %v), want (0, true)", got, ok)
		}

		if err := os.WriteFile(filepath.Join(cgRoot, "memory.swap.current"), []byte("62914560\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		got, ok = readCgroupV2SwapCurrentBytesFrom(procRoot, cgRoot, 123)
		if !ok || got != 62914560 {
			t.Fatalf("readCgroupV2SwapCurrentBytesFrom(60MiB) = (%d, %v), want (62914560, true)", got, ok)
		}
	})

	t.Run("nested_host_scope_and_hybrid_lines", func(t *testing.T) {
		procRoot := t.TempDir()
		cgRoot := t.TempDir()
		pidDir := filepath.Join(procRoot, "456")
		scopeDir := filepath.Join(cgRoot, "system.slice", "docker-abc.scope")
		if err := os.MkdirAll(pidDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(scopeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		cgData := "1:name=systemd:/system.slice/docker-abc.scope\n0::/system.slice/docker-abc.scope\n"
		if err := os.WriteFile(filepath.Join(pidDir, "cgroup"), []byte(cgData), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(scopeDir, "memory.swap.current"), []byte("4096\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		got, ok := readCgroupV2SwapCurrentBytesFrom(procRoot, cgRoot, 456)
		if !ok || got != 4096 {
			t.Fatalf("readCgroupV2SwapCurrentBytesFrom(nested) = (%d, %v), want (4096, true)", got, ok)
		}
	})

	t.Run("invalid_missing_v1_and_traversal", func(t *testing.T) {
		procRoot := t.TempDir()
		cgRoot := t.TempDir()
		for _, tc := range []struct {
			pid     int
			cgText  string
			swapVal string
			mkSwap  bool
		}{
			{0, "", "", false},
			{10, "1:memory:/docker/abc\n", "", false},
			{11, "0::/../../etc\n", "0\n", false},
			{12, "0::/\n", "max\n", true},
			{13, "0::/\n", "-1\n", true},
			{14, "0::/missing.scope\n", "", false},
		} {
			if tc.pid > 0 {
				pidDir := filepath.Join(procRoot, strconv.Itoa(tc.pid))
				if err := os.MkdirAll(pidDir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(pidDir, "cgroup"), []byte(tc.cgText), 0o644); err != nil {
					t.Fatal(err)
				}
				if tc.mkSwap {
					if err := os.WriteFile(filepath.Join(cgRoot, "memory.swap.current"), []byte(tc.swapVal), 0o644); err != nil {
						t.Fatal(err)
					}
				}
			}
			if got, ok := readCgroupV2SwapCurrentBytesFrom(procRoot, cgRoot, tc.pid); ok {
				t.Fatalf("pid=%d expected unavailable, got (%d, true)", tc.pid, got)
			}
		}
	})

	t.Run("format_json_and_text_swap_optional", func(t *testing.T) {
		stNil := RuntimeStatus{Healthy: true, State: StateHealthy, BootMode: BootModeNormal}
		rawNil, err := stNil.FormatJSON()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(rawNil), "swap_current_bytes") {
			t.Fatalf("expected swap_current_bytes omitted when nil, got:\n%s", rawNil)
		}
		if strings.Contains(stNil.FormatText(), "swap_current_bytes") {
			t.Fatalf("expected swap_current_bytes omitted in text when nil, got:\n%s", stNil.FormatText())
		}

		zero := int64(0)
		stZero := RuntimeStatus{Healthy: true, State: StateHealthy, BootMode: BootModeNormal, SwapCurrentBytes: &zero}
		rawZero, err := stZero.FormatJSON()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(rawZero), `"swap_current_bytes": 0`) {
			t.Fatalf("expected swap_current_bytes: 0 in JSON, got:\n%s", rawZero)
		}
		if !strings.Contains(stZero.FormatText(), "swap_current_bytes: 0\n") {
			t.Fatalf("expected swap_current_bytes: 0 in text, got:\n%s", stZero.FormatText())
		}
	})
}

func TestStatusStoreSOCKS5ActiveZeroIdleWriteAndDecoupledHealthy(t *testing.T) {
	runDir := t.TempDir()
	store := newStatusStore(runDir, render.RenderedPaths{BootMode: BootModeNormal}, 700, true, io.Discard)
	store.SetInitialSOCKS5Active(SOCKS5ActivePrimary)
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	if err := store.InitAndWrite(t0, 701, 702); err != nil {
		t.Fatal(err)
	}

	st, err := ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if st.SOCKS5Active != SOCKS5ActivePrimary || st.SOCKS5LastChangeAt != "" || !st.Healthy {
		t.Fatalf("unexpected initial status: %+v", st)
	}

	if err := store.SetSOCKS5Active(t0.Add(time.Minute), SOCKS5ActivePrimary); err != nil {
		t.Fatal(err)
	}
	st2, err := ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if st2.UpdatedAt != st.StartedAt || st2.SOCKS5LastChangeAt != "" {
		t.Fatalf("expected no-op write on unchanged socks5_active, got %+v", st2)
	}

	t2 := t0.Add(2 * time.Minute)
	if err := store.SetSOCKS5Active(t2, SOCKS5ActiveBackup); err != nil {
		t.Fatal(err)
	}
	st3, err := ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	wantTS := t2.Format(time.RFC3339Nano)
	if st3.SOCKS5Active != SOCKS5ActiveBackup || st3.SOCKS5LastChangeAt != wantTS || !st3.Healthy || st3.State != StateHealthy || len(st3.DegradedReasons) != 0 {
		t.Fatalf("unexpected backup status: %+v", st3)
	}
	if txt := st3.FormatText(); !strings.Contains(txt, "socks5_active: backup (last_change_at="+wantTS+")\n") {
		t.Fatalf("missing socks5_active line in FormatText:\n%s", txt)
	}

	var nilStore *statusStore
	nilStore.SetInitialSOCKS5Active(SOCKS5ActivePrimary)
	if err := nilStore.SetSOCKS5Active(t2, SOCKS5ActiveBackup); err != nil {
		t.Fatalf("nil SetSOCKS5Active returned error: %v", err)
	}
}
