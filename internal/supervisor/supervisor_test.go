package supervisor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/bbingz/sodadns/internal/config"
	"github.com/bbingz/sodadns/internal/render"
)

var helperBinPath string

const helperProgramSrc = `package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "check" {
		os.Exit(0)
	}

	var cfgPath string
	for i := 1; i < len(os.Args)-1; i++ {
		if os.Args[i] == "-c" {
			cfgPath = os.Args[i+1]
			break
		}
	}
	var rawCfg string
	kv := map[string]string{}
	if cfgPath != "" {
		if raw, err := os.ReadFile(cfgPath); err == nil {
			rawCfg = string(raw)
			for _, line := range strings.Split(rawCfg, "\n") {
				if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
					kv[k] = v
				}
			}
		}
	}

	isProbe := filepath.Base(cfgPath) == "probe.yaml"
	if isProbe {
		if probeHasBadFile(rawCfg) {
			fmt.Fprintln(os.Stderr, "simulated runtime plugin init failure: BAD_RUNTIME")
			os.Exit(1)
		}
		if listenAddr := extractYAMLAPIListen(rawCfg); listenAddr != "" {
			ln, err := net.Listen("tcp", listenAddr)
			if err != nil {
				fmt.Fprintf(os.Stderr, "probe api listen failed: %v\n", err)
				os.Exit(1)
			}
			mux := http.NewServeMux()
			mux.HandleFunc("/api/readyz", func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			})
			srv := &http.Server{Handler: mux}
			go func() { _ = srv.Serve(ln) }()
			sigCh := make(chan os.Signal, 2)
			signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
			<-sigCh
			_ = ln.Close()
			os.Exit(0)
		}
	}

	if p := kv["ARGS_FILE"]; p != "" {
		writeAtomic(p, strings.Join(os.Args[1:], "\n")+"\n")
	}

	sigCh := make(chan os.Signal, 4)
	if kv["IGNORE_TERM"] == "1" {
		signal.Ignore(syscall.SIGTERM)
		signal.Notify(sigCh, syscall.SIGINT)
	} else {
		signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	}

	hupPath := kv["HUP_FILE"]
	if hupPath == "" {
		hupPath = os.Getenv("HELPER_HUP_FILE")
	}
	if hupPath != "" {
		hupCh := make(chan os.Signal, 8)
		signal.Notify(hupCh, syscall.SIGHUP)
		go func() {
			for range hupCh {
				appendLine(hupPath, "hup")
			}
		}()
	}

	if msg := kv["BANNER"]; msg != "" {
		fmt.Println(msg)
	}
	if p := kv["PID_FILE"]; p != "" {
		writeAtomic(p, strconv.Itoa(os.Getpid())+"\n")
	}
	if p := os.Getenv("HELPER_PID_LOG"); p != "" && !isProbe {
		appendLine(p, strconv.Itoa(os.Getpid()))
	}
	if failMarker := os.Getenv("HELPER_FAIL_ON_YAML_SUBSTR"); failMarker != "" && !isProbe && strings.Contains(rawCfg, failMarker) {
		fmt.Fprintf(os.Stderr, "simulated early exit on %s\n", failMarker)
		os.Exit(1)
	}

	if waitPath := kv["WAIT_FILE"]; waitPath != "" {
		for {
			if st, err := os.Stat(waitPath); err == nil && st.Size() > 0 {
				break
			}
			select {
			case <-sigCh:
				handleExit(kv)
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}

	if codeStr, ok := kv["EXIT_CODE"]; ok {
		delayMs, _ := strconv.Atoi(kv["EXIT_AFTER_MS"])
		if delayMs > 0 {
			select {
			case <-sigCh:
				handleExit(kv)
				return
			case <-time.After(time.Duration(delayMs) * time.Millisecond):
			}
		}
		code, _ := strconv.Atoi(codeStr)
		os.Exit(code)
	}

	<-sigCh
	handleExit(kv)
}

func extractYAMLAPIListen(raw string) string {
	inAPI := false
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(line, "api:") {
			inAPI = true
			continue
		}
		if inAPI && len(line) > 0 && line[0] != ' ' {
			inAPI = false
		}
		if inAPI {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "listen:") {
				v := strings.TrimSpace(strings.TrimPrefix(trimmed, "listen:"))
				if unq, err := strconv.Unquote(v); err == nil {
					return unq
				}
				return strings.Trim(v, "\"'")
			}
		}
	}
	return ""
}

func probeHasBadFile(raw string) bool {
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "- \"") {
			continue
		}
		q := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
		path, err := strconv.Unquote(q)
		if err != nil {
			continue
		}
		if !strings.HasSuffix(path, ".txt") {
			continue
		}
		if data, err := os.ReadFile(path); err == nil && strings.Contains(string(data), "BAD_RUNTIME") {
			return true
		}
	}
	return false
}

func handleExit(kv map[string]string) {
	if orderFile := kv["ORDER_FILE"]; orderFile != "" {
		appendLine(orderFile, kv["TAG"]+"-term")
	}
	if ms, _ := strconv.Atoi(kv["TERM_DELAY_MS"]); ms > 0 {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
	if orderFile := kv["ORDER_FILE"]; orderFile != "" && kv["LOG_EXIT"] == "1" {
		appendLine(orderFile, kv["TAG"]+"-exit")
	}
	os.Exit(0)
}

func writeAtomic(path, data string) {
	tmp := filepath.Join(filepath.Dir(path), ".tmp-"+filepath.Base(path))
	_ = os.WriteFile(tmp, []byte(data), 0o644)
	_ = os.Rename(tmp, path)
}

func appendLine(path, line string) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line + "\n")
}
`

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "sodadns-supervisor-helper-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "create helper temp dir: %v\n", err)
		os.Exit(1)
	}
	srcPath := filepath.Join(dir, "main.go")
	helperBinPath = filepath.Join(dir, "child-helper")
	if err := os.WriteFile(srcPath, []byte(helperProgramSrc), 0o644); err != nil {
		_ = os.RemoveAll(dir)
		fmt.Fprintf(os.Stderr, "write helper source: %v\n", err)
		os.Exit(1)
	}
	cmd := exec.Command("go", "build", "-o", helperBinPath, srcPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = os.RemoveAll(dir)
		fmt.Fprintf(os.Stderr, "build helper binary: %v\n%s\n", err, string(out))
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func writeHelperConfig(t *testing.T, path string, kv map[string]string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	var b strings.Builder
	for k, v := range kv {
		fmt.Fprintf(&b, "%s=%s\n", k, v)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatalf("write helper config %s: %v", path, err)
	}
}

func readPIDFile(t *testing.T, path string) int {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read pid file %s: %v", path, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("parse pid %q: %v", string(raw), err)
	}
	return pid
}

func waitForFile(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if st, err := os.Stat(path); err == nil && st.Size() > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for file %s", path)
}

func assertProcessDead(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("process %d is still alive after supervisor exit", pid)
}

func startMockUDPResponder(t *testing.T, respond func(req []byte) []byte) (int, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			reply := respond(buf[:n])
			if reply != nil {
				_, _ = pc.WriteTo(reply, addr)
			}
		}
	}()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	cleanup := func() {
		_ = pc.Close()
		wg.Wait()
	}
	t.Cleanup(cleanup)
	return port, cleanup
}

const (
	dnsFlagQR byte = 0x80
	dnsFlagRD byte = 0x01
	dnsFlagRA byte = 0x80
)

func dnsReply(req []byte, rcode byte) []byte {
	resp := make([]byte, len(req))
	copy(resp, req)
	resp[2] = dnsFlagQR | dnsFlagRD
	resp[3] = dnsFlagRA | (rcode & 0x0f)
	resp[6] = 0
	resp[7] = 0
	resp[8] = 0
	resp[9] = 0
	resp[10] = 0
	resp[11] = 0
	return resp
}

func TestDefaultReadyCheck(t *testing.T) {
	wantQuestion := []byte{
		9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0x00,
		0x00, 0x01,
		0x00, 0x01,
	}

	t.Run("accepts_noerror_and_servfail", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			rcode byte
		}{
			{name: "NOERROR", rcode: 0},
			{name: "SERVFAIL", rcode: 2},
		} {
			t.Run(tc.name, func(t *testing.T) {
				port, _ := startMockUDPResponder(t, func(req []byte) []byte {
					if len(req) < 12+len(wantQuestion) || !bytes.Equal(req[12:12+len(wantQuestion)], wantQuestion) {
						return nil
					}
					return dnsReply(req, tc.rcode)
				})
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				addr := fmt.Sprintf("127.0.0.1:%d", port)
				if err := DefaultReadyCheck(ctx, addr); err != nil {
					t.Fatalf("expected ready check to accept %s reply, got: %v", tc.name, err)
				}
			})
		}
	})

	t.Run("rejects_malformed_replies", func(t *testing.T) {
		cases := []struct {
			name    string
			respond func(req []byte) []byte
		}{
			{
				name:    "short_packet",
				respond: func(req []byte) []byte { return []byte{req[0], req[1], 0x80} },
			},
			{
				name: "wrong_txid",
				respond: func(req []byte) []byte {
					r := dnsReply(req, 0)
					r[0] ^= 0xff
					return r
				},
			},
			{
				name: "not_a_response_qr_zero",
				respond: func(req []byte) []byte {
					r := dnsReply(req, 0)
					r[2] &^= 0x80
					return r
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				port, _ := startMockUDPResponder(t, tc.respond)
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				addr := fmt.Sprintf("127.0.0.1:%d", port)
				if err := DefaultReadyCheck(ctx, addr); err == nil {
					t.Fatalf("expected error for %s", tc.name)
				}
			})
		}
	})
}

func TestSupervisorNormalLifecycleAndOrderedShutdown(t *testing.T) {
	tmp := t.TempDir()
	orderFile := filepath.Join(tmp, "order.log")
	unboundPIDFile := filepath.Join(tmp, "unbound.pid")
	oxidnsPIDFile := filepath.Join(tmp, "oxidns.pid")
	unboundArgsFile := filepath.Join(tmp, "unbound.args")
	oxidnsArgsFile := filepath.Join(tmp, "oxidns.args")

	var readyGate atomic.Bool
	port, _ := startMockUDPResponder(t, func(req []byte) []byte {
		if !readyGate.Load() {
			return nil
		}
		return dnsReply(req, 0)
	})

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(tmp, "run", "unbound.conf"),
		OxiDNSYAML:  filepath.Join(tmp, "run", "oxidns.yaml"),
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{
		"TAG":        "unbound",
		"PID_FILE":   unboundPIDFile,
		"ARGS_FILE":  unboundArgsFile,
		"ORDER_FILE": orderFile,
		"BANNER":     "unbound started",
	})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{
		"TAG":           "oxidns",
		"PID_FILE":      oxidnsPIDFile,
		"ARGS_FILE":     oxidnsArgsFile,
		"ORDER_FILE":    orderFile,
		"TERM_DELAY_MS": "80",
		"LOG_EXIT":      "1",
		"BANNER":        "oxidns started",
	})

	cfg := config.Config{
		UnboundPort: port,
		Paths: config.Paths{
			RunDir:     filepath.Join(tmp, "run"),
			UnboundBin: helperBinPath,
			OxiDNSBin:  helperBinPath,
		},
	}

	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
	sup.ReadyTimeout = 5 * time.Second
	sup.ReadyInterval = 25 * time.Millisecond
	sup.ShutdownTimeout = 2 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- sup.Run(ctx)
	}()
	cleanupSupervisor(t, cancel, errCh)

	waitForFile(t, unboundPIDFile, 2*time.Second)

	time.Sleep(100 * time.Millisecond)
	if _, err := os.Stat(oxidnsPIDFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("oxidns started before unbound passed readiness check")
	}

	readyGate.Store(true)
	waitForFile(t, oxidnsPIDFile, 2*time.Second)

	unboundPID := readPIDFile(t, unboundPIDFile)
	oxidnsPID := readPIDFile(t, oxidnsPIDFile)

	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("expected nil on graceful shutdown, got: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("supervisor did not exit after ctx cancel\nlogs:\n%s", logBuf.String())
	}

	assertProcessDead(t, oxidnsPID)
	assertProcessDead(t, unboundPID)

	gotUnboundArgs := strings.TrimSpace(string(mustReadFile(t, unboundArgsFile)))
	wantUnboundArgs := strings.Join([]string{"-d", "-p", "-c", paths.UnboundConf}, "\n")
	if gotUnboundArgs != wantUnboundArgs {
		t.Fatalf("unbound args mismatch:\ngot:  %q\nwant: %q", gotUnboundArgs, wantUnboundArgs)
	}
	gotOxiArgs := strings.TrimSpace(string(mustReadFile(t, oxidnsArgsFile)))
	wantOxiArgs := strings.Join([]string{"start", "-c", paths.OxiDNSYAML, "-d", cfg.Paths.RunDir}, "\n")
	if gotOxiArgs != wantOxiArgs {
		t.Fatalf("oxidns args mismatch:\ngot:  %q\nwant: %q", gotOxiArgs, wantOxiArgs)
	}

	order := strings.TrimSpace(string(mustReadFile(t, orderFile)))
	wantOrder := "oxidns-term\noxidns-exit\nunbound-term"
	if order != wantOrder {
		t.Fatalf("shutdown order mismatch:\ngot:\n%s\nwant:\n%s", order, wantOrder)
	}

	logs := logBuf.String()
	for _, want := range []string{"[unbound] unbound started", "[oxidns] oxidns started", "[supervisor]"} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected logs to contain %q, got:\n%s", want, logs)
		}
	}
}

func TestSupervisorChildCrashTearsDownSibling(t *testing.T) {
	cases := []struct {
		name          string
		crashChild    string
		exitCode      string
		wantErrNonNil bool
	}{
		{name: "unbound_crashes_kills_oxidns", crashChild: "unbound", exitCode: "1", wantErrNonNil: true},
		{name: "oxidns_crashes_kills_unbound", crashChild: "oxidns", exitCode: "2", wantErrNonNil: true},
		{name: "oxidns_unexpected_exit_zero_kills_unbound", crashChild: "oxidns", exitCode: "0", wantErrNonNil: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			unboundPIDFile := filepath.Join(tmp, "unbound.pid")
			oxidnsPIDFile := filepath.Join(tmp, "oxidns.pid")

			paths := render.RenderedPaths{
				UnboundConf: filepath.Join(tmp, "unbound.conf"),
				OxiDNSYAML:  filepath.Join(tmp, "oxidns.yaml"),
			}

			unboundKV := map[string]string{"PID_FILE": unboundPIDFile}
			oxidnsKV := map[string]string{"PID_FILE": oxidnsPIDFile}
			if tc.crashChild == "unbound" {
				unboundKV["WAIT_FILE"] = oxidnsPIDFile
				unboundKV["EXIT_AFTER_MS"] = "30"
				unboundKV["EXIT_CODE"] = tc.exitCode
			} else {
				oxidnsKV["EXIT_AFTER_MS"] = "30"
				oxidnsKV["EXIT_CODE"] = tc.exitCode
			}
			writeHelperConfig(t, paths.UnboundConf, unboundKV)
			writeHelperConfig(t, paths.OxiDNSYAML, oxidnsKV)

			cfg := config.Config{
				UnboundPort: 5301,
				Paths: config.Paths{
					RunDir:     tmp,
					UnboundBin: helperBinPath,
					OxiDNSBin:  helperBinPath,
				},
			}

			var logBuf syncBuffer
			sup := New(cfg, paths, &logBuf)
			sup.ReadyCheck = func(context.Context, string) error {
				if st, err := os.Stat(unboundPIDFile); err == nil && st.Size() > 0 {
					return nil
				}
				return errors.New("waiting for unbound pid")
			}
			sup.ReadyInterval = 10 * time.Millisecond
			sup.ShutdownTimeout = 2 * time.Second

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			err := sup.Run(ctx)
			var exitErr *ProcessExitError
			if !errors.As(err, &exitErr) {
				t.Fatalf("expected *ProcessExitError, got: %T (%v)", err, err)
			}
			if exitErr.Name != tc.crashChild {
				t.Fatalf("expected crashed child %q, got %q", tc.crashChild, exitErr.Name)
			}
			if tc.wantErrNonNil && exitErr.Err == nil {
				t.Fatalf("expected non-nil wrapped Err for non-zero exit")
			}
			if !tc.wantErrNonNil && exitErr.Err != nil {
				t.Fatalf("expected nil wrapped Err for exit 0, got %v", exitErr.Err)
			}

			assertProcessDead(t, readPIDFile(t, unboundPIDFile))
			assertProcessDead(t, readPIDFile(t, oxidnsPIDFile))
		})
	}
}

func TestSupervisorReadinessFailures(t *testing.T) {
	t.Run("unbound_dies_early_exits_promptly", func(t *testing.T) {
		tmp := t.TempDir()
		oxidnsPIDFile := filepath.Join(tmp, "oxidns.pid")

		paths := render.RenderedPaths{
			UnboundConf: filepath.Join(tmp, "u.conf"),
			OxiDNSYAML:  filepath.Join(tmp, "o.yaml"),
		}
		writeHelperConfig(t, paths.UnboundConf, map[string]string{
			"EXIT_AFTER_MS": "30",
			"EXIT_CODE":     "3",
		})
		writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{
			"PID_FILE": oxidnsPIDFile,
		})

		cfg := config.Config{
			UnboundPort: 5301,
			Paths: config.Paths{
				RunDir:     tmp,
				UnboundBin: helperBinPath,
				OxiDNSBin:  helperBinPath,
			},
		}

		var logBuf syncBuffer
		sup := New(cfg, paths, &logBuf)
		sup.ReadyTimeout = 5 * time.Second
		sup.ReadyInterval = 25 * time.Millisecond
		sup.ReadyCheck = func(context.Context, string) error { return errors.New("not ready") }

		start := time.Now()
		err := sup.Run(context.Background())
		elapsed := time.Since(start)

		var exitErr *ProcessExitError
		if !errors.As(err, &exitErr) || exitErr.Name != "unbound" {
			t.Fatalf("expected *ProcessExitError for unbound, got: %v", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("expected prompt failure when unbound dies early, took %s", elapsed)
		}
		if _, statErr := os.Stat(oxidnsPIDFile); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("oxidns must not start when unbound fails readiness")
		}
	})

	t.Run("unbound_never_ready_times_out_and_reaps_child", func(t *testing.T) {
		tmp := t.TempDir()
		unboundPIDFile := filepath.Join(tmp, "unbound.pid")
		oxidnsPIDFile := filepath.Join(tmp, "oxidns.pid")

		paths := render.RenderedPaths{
			UnboundConf: filepath.Join(tmp, "u.conf"),
			OxiDNSYAML:  filepath.Join(tmp, "o.yaml"),
		}
		writeHelperConfig(t, paths.UnboundConf, map[string]string{"PID_FILE": unboundPIDFile})
		writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{"PID_FILE": oxidnsPIDFile})

		cfg := config.Config{
			UnboundPort: 5301,
			Paths: config.Paths{
				RunDir:     tmp,
				UnboundBin: helperBinPath,
				OxiDNSBin:  helperBinPath,
			},
		}

		var logBuf syncBuffer
		sup := New(cfg, paths, &logBuf)
		sup.ReadyTimeout = 250 * time.Millisecond
		sup.ReadyInterval = 25 * time.Millisecond
		sup.ShutdownTimeout = 2 * time.Second
		sup.ReadyCheck = func(context.Context, string) error { return errors.New("no response") }

		err := sup.Run(context.Background())
		if err == nil || !strings.Contains(err.Error(), "readiness") {
			t.Fatalf("expected readiness timeout error, got: %v", err)
		}
		assertProcessDead(t, readPIDFile(t, unboundPIDFile))
		if _, statErr := os.Stat(oxidnsPIDFile); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("oxidns must not start when unbound readiness times out")
		}
	})

	t.Run("ctx_canceled_during_readiness_stops_unbound", func(t *testing.T) {
		tmp := t.TempDir()
		unboundPIDFile := filepath.Join(tmp, "unbound.pid")

		paths := render.RenderedPaths{
			UnboundConf: filepath.Join(tmp, "u.conf"),
			OxiDNSYAML:  filepath.Join(tmp, "o.yaml"),
		}
		writeHelperConfig(t, paths.UnboundConf, map[string]string{"PID_FILE": unboundPIDFile})
		writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})

		cfg := config.Config{
			UnboundPort: 5301,
			Paths: config.Paths{
				RunDir:     tmp,
				UnboundBin: helperBinPath,
				OxiDNSBin:  helperBinPath,
			},
		}

		var logBuf syncBuffer
		sup := New(cfg, paths, &logBuf)
		sup.ReadyTimeout = 5 * time.Second
		sup.ReadyInterval = 25 * time.Millisecond
		sup.ShutdownTimeout = 2 * time.Second
		sup.ReadyCheck = func(context.Context, string) error { return errors.New("waiting") }

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			errCh <- sup.Run(ctx)
		}()
		cleanupSupervisor(t, cancel, errCh)

		waitForFile(t, unboundPIDFile, 2*time.Second)
		cancel()

		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("expected nil on ctx cancel during readiness, got: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("supervisor hung during readiness cancellation\nlogs:\n%s", logBuf.String())
		}
		assertProcessDead(t, readPIDFile(t, unboundPIDFile))
	})
}

func TestSupervisorEscalatesToSIGKILL(t *testing.T) {
	tmp := t.TempDir()
	unboundPIDFile := filepath.Join(tmp, "unbound.pid")
	oxidnsPIDFile := filepath.Join(tmp, "oxidns.pid")

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(tmp, "u.conf"),
		OxiDNSYAML:  filepath.Join(tmp, "o.yaml"),
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{"PID_FILE": unboundPIDFile})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{"PID_FILE": oxidnsPIDFile, "IGNORE_TERM": "1"})

	cfg := config.Config{
		UnboundPort: 5301,
		Paths: config.Paths{
			RunDir:     tmp,
			UnboundBin: helperBinPath,
			OxiDNSBin:  helperBinPath,
		},
	}

	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(context.Context, string) error { return nil }
	sup.ShutdownTimeout = 150 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- sup.Run(ctx)
	}()
	cleanupSupervisor(t, cancel, errCh)

	waitForFile(t, unboundPIDFile, 2*time.Second)
	waitForFile(t, oxidnsPIDFile, 2*time.Second)
	unboundPID := readPIDFile(t, unboundPIDFile)
	oxidnsPID := readPIDFile(t, oxidnsPIDFile)

	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("expected nil after SIGKILL escalation, got: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("supervisor hung waiting on SIGTERM-ignoring oxidns\nlogs:\n%s", logBuf.String())
	}

	assertProcessDead(t, oxidnsPID)
	assertProcessDead(t, unboundPID)
}

func TestSupervisorOxiDNSStartFailureStopsUnbound(t *testing.T) {
	tmp := t.TempDir()
	unboundPIDFile := filepath.Join(tmp, "unbound.pid")

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(tmp, "u.conf"),
		OxiDNSYAML:  filepath.Join(tmp, "o.yaml"),
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{"PID_FILE": unboundPIDFile})

	cfg := config.Config{
		UnboundPort: 5301,
		Paths: config.Paths{
			RunDir:     tmp,
			UnboundBin: helperBinPath,
			OxiDNSBin:  filepath.Join(tmp, "nonexistent-oxidns"),
		},
	}

	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyInterval = 10 * time.Millisecond
	sup.ReadyCheck = func(context.Context, string) error {
		if st, err := os.Stat(unboundPIDFile); err == nil && st.Size() > 0 {
			return nil
		}
		return errors.New("waiting for unbound pid")
	}
	sup.ShutdownTimeout = 2 * time.Second

	err := sup.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "start oxidns") {
		t.Fatalf("expected start oxidns error, got: %v", err)
	}
	assertProcessDead(t, readPIDFile(t, unboundPIDFile))
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}

func writeTestScript(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatalf("write script %s: %v", path, err)
	}
	return path
}

func readLines(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func seedEmptyCustomFiles(t *testing.T, customDir string) {
	t.Helper()
	if err := os.MkdirAll(customDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", customDir, err)
	}
	for _, name := range []string{
		"force_cn.txt",
		"force_nocn.txt",
		"force_forward.txt",
		"force_ttl_rules.txt",
		"hosts.txt",
		"unbound_custom.conf",
	} {
		if err := os.WriteFile(filepath.Join(customDir, name), nil, 0o644); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}
}

type recordedAPIReq struct {
	Method string
	Path   string
	User   string
	Pass   string
	HasBA  bool
}

func TestAPIBaseURL(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "127.0.0.1:9199", want: "http://127.0.0.1:9199"},
		{in: "0.0.0.0:9199", want: "http://127.0.0.1:9199"},
		{in: ":9199", want: "http://127.0.0.1:9199"},
		{in: "[::]:9199", want: "http://[::1]:9199"},
		{in: "[::1]:9199", want: "http://[::1]:9199"},
		{in: "localhost:9199", want: "http://localhost:9199"},
		{in: "", wantErr: true},
		{in: "not-a-hostport", wantErr: true},
	}
	for _, tc := range cases {
		got, err := oxiDNSAPIBaseURL(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("oxiDNSAPIBaseURL(%q) = %q, want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("oxiDNSAPIBaseURL(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("oxiDNSAPIBaseURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSupervisorWatchProviderFastPathWithBasicAuth(t *testing.T) {
	// Ensure HTTP_PROXY cannot intercept loopback reload API calls.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")

	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	runDir := filepath.Join(tmp, "run")
	seedEmptyCustomFiles(t, customDir)

	var (
		mu             sync.Mutex
		reqs           []recordedAPIReq
		reloadAttempts int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		mu.Lock()
		reqs = append(reqs, recordedAPIReq{
			Method: r.Method,
			Path:   r.URL.Path,
			User:   user,
			Pass:   pass,
			HasBA:  ok,
		})
		if r.URL.Path == "/api/plugins/force_cn/reload" {
			reloadAttempts++
			attempt := reloadAttempts
			mu.Unlock()
			if !ok || user != "admin" || pass != "s3cret" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if attempt == 1 {
				http.Error(w, "provider_reload_busy", http.StatusConflict)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		mu.Unlock()
		if !ok || user != "admin" || pass != "s3cret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	unboundPIDFile := filepath.Join(tmp, "unbound.pid")
	oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
	oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(
		"#!/bin/sh\nif [ \"$1\" = \"check\" ]; then exit 0; fi\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
		oxidnsPIDLog, helperBinPath,
	))

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(runDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{"PID_FILE": unboundPIDFile})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})

	cfg := config.Config{
		UnboundPort: 5301,
		CNAuto:      true,
		WatchCustom: true,
		APIEnable:   true,
		APIListen:   srv.Listener.Addr().String(),
		APIUser:     "admin",
		APIPass:     "s3cret",
		Paths: config.Paths{
			CustomDir:  customDir,
			RunDir:     runDir,
			RulesDir:   filepath.Join(tmp, "rules"),
			UnboundBin: helperBinPath,
			OxiDNSBin:  oxiWrapper,
		},
	}

	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(context.Context, string) error { return nil }
	sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
	sup.WatchInterval = 25 * time.Millisecond
	sup.WatchDebounce = 25 * time.Millisecond
	sup.ReloadSettle = 25 * time.Millisecond
	sup.ShutdownTimeout = 2 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- sup.Run(ctx) }()
	cleanupSupervisor(t, cancel, errCh)

	waitForCondition(t, 2*time.Second, "oxidns start", func() bool {
		return len(readLines(oxidnsPIDLog)) == 1
	})
	origOxiPID := readLines(oxidnsPIDLog)[0]

	if err := os.WriteFile(filepath.Join(customDir, "force_cn.txt"), []byte("domain:hot.cn\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	waitForCondition(t, 3*time.Second, "provider reload and cache flush", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, r := range reqs {
			if r.Method == http.MethodGet && r.Path == "/api/plugins/cache_main/flush" {
				return true
			}
		}
		return false
	})

	mu.Lock()
	gotReqs := append([]recordedAPIReq(nil), reqs...)
	mu.Unlock()

	if len(gotReqs) != 3 {
		t.Fatalf("expected 3 API requests (409 + retry 200 + flush), got %d: %+v", len(gotReqs), gotReqs)
	}
	wantSeq := []struct{ method, path string }{
		{http.MethodPost, "/api/plugins/force_cn/reload"},
		{http.MethodPost, "/api/plugins/force_cn/reload"},
		{http.MethodGet, "/api/plugins/cache_main/flush"},
	}
	for i, w := range wantSeq {
		if gotReqs[i].Method != w.method || gotReqs[i].Path != w.path {
			t.Errorf("req[%d] = %s %s, want %s %s", i, gotReqs[i].Method, gotReqs[i].Path, w.method, w.path)
		}
		if !gotReqs[i].HasBA || gotReqs[i].User != "admin" || gotReqs[i].Pass != "s3cret" {
			t.Errorf("req[%d] missing expected Basic Auth: %+v", i, gotReqs[i])
		}
	}

	if pids := readLines(oxidnsPIDLog); len(pids) != 1 || pids[0] != origOxiPID {
		t.Fatalf("expected oxidns NOT to restart on provider fast path, pids=%v", pids)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("expected nil on cancel, got: %v", err)
	}
	if !strings.Contains(logBuf.String(), "[watch] hot-reloaded providers [force_cn] and flushed cache") {
		t.Fatalf("expected watch provider reload log, got:\n%s", logBuf.String())
	}
}

func TestSupervisorWatchTTLRulesValidAndInvalid(t *testing.T) {
	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	runDir := filepath.Join(tmp, "run")
	seedEmptyCustomFiles(t, customDir)

	var (
		mu          sync.Mutex
		reloadCount int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/reload" {
			mu.Lock()
			reloadCount++
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	unboundPIDFile := filepath.Join(tmp, "unbound.pid")
	oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
	oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(
		"#!/bin/sh\nif [ \"$1\" = \"check\" ]; then exit 0; fi\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
		oxidnsPIDLog, helperBinPath,
	))

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(runDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{"PID_FILE": unboundPIDFile})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})

	cfg := config.Config{
		DNSPort:     15353,
		ListenAddr:  "127.0.0.1",
		UnboundPort: 15301,
		RulesTTL:    7,
		WatchCustom: true,
		APIEnable:   true,
		APIListen:   srv.Listener.Addr().String(),
		Paths: config.Paths{
			CustomDir:  customDir,
			RunDir:     runDir,
			RulesDir:   filepath.Join(tmp, "rules"),
			UnboundBin: helperBinPath,
			OxiDNSBin:  oxiWrapper,
		},
	}

	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(context.Context, string) error { return nil }
	sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
	sup.WatchInterval = 25 * time.Millisecond
	sup.WatchDebounce = 25 * time.Millisecond
	sup.ReloadSettle = 25 * time.Millisecond
	sup.ShutdownTimeout = 2 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- sup.Run(ctx) }()
	cleanupSupervisor(t, cancel, errCh)

	waitForCondition(t, 2*time.Second, "oxidns start", func() bool {
		return len(readLines(oxidnsPIDLog)) == 1
	})

	ttlPath := filepath.Join(customDir, "force_ttl_rules.txt")
	if err := os.WriteFile(ttlPath, []byte("static-test.example@@192.0.2.88\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	waitForCondition(t, 3*time.Second, "POST /api/reload after valid TTL rule", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return reloadCount == 1
	})

	validYAML := string(mustReadFile(t, paths.OxiDNSYAML))
	if !strings.Contains(validYAML, "ttl_rules_hosts") || !strings.Contains(validYAML, "192.0.2.88") {
		t.Fatalf("expected oxidns.yaml to contain updated TTL rule, got:\n%s", validYAML)
	}

	if err := os.WriteFile(ttlPath, []byte("broken-rule-without-at\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	waitForCondition(t, 3*time.Second, "validation failure log for invalid TTL rule", func() bool {
		return strings.Contains(logBuf.String(), "[watch] oxidns config validation failed (keeping active config):")
	})

	// Let several poll intervals elapse to confirm no retry spam and no extra /api/reload.
	time.Sleep(150 * time.Millisecond)

	mu.Lock()
	finalReloads := reloadCount
	mu.Unlock()
	if finalReloads != 1 {
		t.Fatalf("invalid edit must not trigger /api/reload, count=%d", finalReloads)
	}
	if afterYAML := string(mustReadFile(t, paths.OxiDNSYAML)); afterYAML != validYAML {
		t.Fatalf("invalid edit must leave oxidns.yaml untouched")
	}
	if pids := readLines(oxidnsPIDLog); len(pids) != 1 {
		t.Fatalf("expected oxidns NOT to restart with API_ENABLE=yes, pids=%v", pids)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("expected nil on cancel, got: %v", err)
	}
	if gotCount := strings.Count(logBuf.String(), "[watch] oxidns config validation failed (keeping active config):"); gotCount != 1 {
		t.Fatalf("expected invalid edit to log once (no retry spam), got %d occurrences:\n%s", gotCount, logBuf.String())
	}
}

func TestSupervisorWatchHostsRestartWithoutAPI(t *testing.T) {
	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	runDir := filepath.Join(tmp, "run")
	seedEmptyCustomFiles(t, customDir)

	unboundPIDLog := filepath.Join(tmp, "unbound-pids.log")
	oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
	ubWrapper := writeTestScript(t, filepath.Join(tmp, "fake-ub.sh"), fmt.Sprintf(
		"#!/bin/sh\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
		unboundPIDLog, helperBinPath,
	))
	oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(
		"#!/bin/sh\nif [ \"$1\" = \"check\" ]; then exit 0; fi\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
		oxidnsPIDLog, helperBinPath,
	))

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(runDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})

	cfg := config.Config{
		DNSPort:     15353,
		ListenAddr:  "127.0.0.1",
		UnboundPort: 15301,
		UseHosts:    true,
		WatchCustom: true,
		APIEnable:   false,
		Paths: config.Paths{
			CustomDir:  customDir,
			RunDir:     runDir,
			RulesDir:   filepath.Join(tmp, "rules"),
			UnboundBin: ubWrapper,
			OxiDNSBin:  oxiWrapper,
		},
	}

	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(context.Context, string) error { return nil }
	sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
	sup.WatchInterval = 25 * time.Millisecond
	sup.WatchDebounce = 25 * time.Millisecond
	sup.ReloadSettle = 25 * time.Millisecond
	sup.ShutdownTimeout = 2 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- sup.Run(ctx) }()
	cleanupSupervisor(t, cancel, errCh)

	waitForCondition(t, 2*time.Second, "initial unbound and oxidns start", func() bool {
		return len(readLines(unboundPIDLog)) == 1 && len(readLines(oxidnsPIDLog)) == 1
	})
	origUnboundPID, err := strconv.Atoi(readLines(unboundPIDLog)[0])
	if err != nil {
		t.Fatal(err)
	}
	origOxiPID, err := strconv.Atoi(readLines(oxidnsPIDLog)[0])
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("192.0.2.15 edited.local\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	waitForCondition(t, 3*time.Second, "oxidns clean restart", func() bool {
		return len(readLines(oxidnsPIDLog)) == 2
	})

	oxiPIDs := readLines(oxidnsPIDLog)
	newOxiPID, err := strconv.Atoi(oxiPIDs[1])
	if err != nil {
		t.Fatal(err)
	}
	if newOxiPID == origOxiPID {
		t.Fatalf("expected new oxidns PID after restart, still %d", origOxiPID)
	}
	assertProcessDead(t, origOxiPID)

	if ubPIDs := readLines(unboundPIDLog); len(ubPIDs) != 1 {
		t.Fatalf("expected unbound NOT to restart, pids=%v", ubPIDs)
	}
	if err := syscall.Kill(origUnboundPID, 0); err != nil {
		t.Fatalf("expected unbound pid %d to remain alive: %v", origUnboundPID, err)
	}
	if err := syscall.Kill(newOxiPID, 0); err != nil {
		t.Fatalf("expected new oxidns pid %d to be alive: %v", newOxiPID, err)
	}

	select {
	case runErr := <-errCh:
		t.Fatalf("supervisor exited unexpectedly after oxidns restart: %v\nlogs:\n%s", runErr, logBuf.String())
	default:
	}

	cancel()
	select {
	case runErr := <-errCh:
		if runErr != nil {
			t.Fatalf("expected nil on cancel after oxidns restart, got: %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("supervisor hung on shutdown\nlogs:\n%s", logBuf.String())
	}

	assertProcessDead(t, newOxiPID)
	assertProcessDead(t, origUnboundPID)
}

func TestSupervisorWatchUnboundCustomValidAndInvalid(t *testing.T) {
	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	runDir := filepath.Join(tmp, "run")
	seedEmptyCustomFiles(t, customDir)

	unboundCustomPath := filepath.Join(customDir, "unbound_custom.conf")
	unboundPIDFile := filepath.Join(tmp, "unbound.pid")
	oxidnsPIDFile := filepath.Join(tmp, "oxidns.pid")
	hupFile := filepath.Join(tmp, "unbound.hup")

	checkScript := writeTestScript(t, filepath.Join(tmp, "fake-unbound-checkconf.sh"), fmt.Sprintf(`#!/bin/sh
if grep -q "INVALID" %q 2>/dev/null; then
  echo "invalid unbound syntax" >&2
  exit 1
fi
exit 0
`, unboundCustomPath))

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(runDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{
		"PID_FILE": unboundPIDFile,
		"HUP_FILE": hupFile,
	})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{
		"PID_FILE": oxidnsPIDFile,
	})

	cfg := config.Config{
		UnboundPort: 5301,
		WatchCustom: true,
		Paths: config.Paths{
			CustomDir:       customDir,
			RunDir:          runDir,
			UnboundBin:      helperBinPath,
			UnboundCheckBin: checkScript,
			OxiDNSBin:       helperBinPath,
		},
	}

	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(context.Context, string) error { return nil }
	sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
	sup.WatchInterval = 25 * time.Millisecond
	sup.WatchDebounce = 25 * time.Millisecond
	sup.ReloadSettle = 25 * time.Millisecond
	sup.ShutdownTimeout = 2 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- sup.Run(ctx) }()
	cleanupSupervisor(t, cancel, errCh)

	waitForFile(t, unboundPIDFile, 2*time.Second)
	waitForFile(t, oxidnsPIDFile, 2*time.Second)
	unboundPID := readPIDFile(t, unboundPIDFile)

	if err := os.WriteFile(unboundCustomPath, []byte("server:\n  local-zone: \"ok.example.\" static\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, 3*time.Second, "unbound SIGHUP after valid edit", func() bool {
		return len(readLines(hupFile)) == 1
	})
	if err := syscall.Kill(unboundPID, 0); err != nil {
		t.Fatalf("expected unbound pid %d to survive SIGHUP: %v", unboundPID, err)
	}

	if err := os.WriteFile(unboundCustomPath, []byte("INVALID directive\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, 3*time.Second, "unbound validation failure log", func() bool {
		return strings.Contains(logBuf.String(), "[watch] unbound_custom.conf validation failed (keeping active config):")
	})

	time.Sleep(150 * time.Millisecond)
	if hups := readLines(hupFile); len(hups) != 1 {
		t.Fatalf("invalid unbound_custom.conf must not send SIGHUP, got %d HUPs", len(hups))
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("expected nil on cancel, got: %v", err)
	}
	if !strings.Contains(logBuf.String(), "[watch] reloaded unbound_custom.conf via SIGHUP") {
		t.Fatalf("expected SIGHUP reload log, got:\n%s", logBuf.String())
	}
}

func TestSupervisorWatchDisabledTriggersZeroReloads(t *testing.T) {
	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	runDir := filepath.Join(tmp, "run")
	seedEmptyCustomFiles(t, customDir)

	var apiHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	unboundPIDFile := filepath.Join(tmp, "unbound.pid")
	oxidnsPIDFile := filepath.Join(tmp, "oxidns.pid")
	hupFile := filepath.Join(tmp, "unbound.hup")

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(runDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{
		"PID_FILE": unboundPIDFile,
		"HUP_FILE": hupFile,
	})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{
		"PID_FILE": oxidnsPIDFile,
	})

	cfg := config.Config{
		UnboundPort: 5301,
		CNAuto:      true,
		UseHosts:    true,
		WatchCustom: false,
		APIEnable:   true,
		APIListen:   srv.Listener.Addr().String(),
		Paths: config.Paths{
			CustomDir:  customDir,
			RunDir:     runDir,
			UnboundBin: helperBinPath,
			OxiDNSBin:  helperBinPath,
		},
	}

	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(context.Context, string) error { return nil }
	sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
	sup.WatchInterval = 25 * time.Millisecond
	sup.WatchDebounce = 25 * time.Millisecond
	sup.ReloadSettle = 25 * time.Millisecond
	sup.ShutdownTimeout = 2 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- sup.Run(ctx) }()
	cleanupSupervisor(t, cancel, errCh)

	waitForFile(t, oxidnsPIDFile, 2*time.Second)

	for name, body := range map[string]string{
		"force_cn.txt":        "domain:ignored.cn\n",
		"force_ttl_rules.txt": "ignored.example@@192.0.2.50\n",
		"hosts.txt":           "192.0.2.51 ignored.local\n",
		"unbound_custom.conf": "server:\n",
	} {
		if err := os.WriteFile(filepath.Join(customDir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	time.Sleep(200 * time.Millisecond)

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("expected nil on cancel, got: %v", err)
	}

	if hits := apiHits.Load(); hits != 0 {
		t.Fatalf("WATCH_CUSTOM=no must trigger 0 API calls, got %d", hits)
	}
	if hups := readLines(hupFile); len(hups) != 0 {
		t.Fatalf("WATCH_CUSTOM=no must trigger 0 SIGHUPs, got %d", len(hups))
	}
	if strings.Contains(logBuf.String(), "[watch]") {
		t.Fatalf("WATCH_CUSTOM=no must emit no [watch] logs, got:\n%s", logBuf.String())
	}
}

func TestSupervisorWatchRejectsCheckPassStartFailAndTouchNoop(t *testing.T) {
	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	runDir := filepath.Join(tmp, "run")
	seedEmptyCustomFiles(t, customDir)
	if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("192.0.2.10 ok.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	unboundPIDLog := filepath.Join(tmp, "unbound-pids.log")
	oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
	ubWrapper := writeTestScript(t, filepath.Join(tmp, "fake-ub.sh"), fmt.Sprintf(
		"#!/bin/sh\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
		unboundPIDLog, helperBinPath,
	))
	oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(
		"#!/bin/sh\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
		oxidnsPIDLog, helperBinPath,
	))

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(runDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
		StagedDir:   filepath.Join(runDir, "custom"),
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})
	seedEmptyCustomFiles(t, paths.StagedDir)
	if err := os.WriteFile(filepath.Join(paths.StagedDir, "hosts.txt"), []byte("192.0.2.10 ok.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.Config{
		DNSPort:     15353,
		ListenAddr:  "127.0.0.1",
		UnboundPort: 15301,
		UseHosts:    true,
		WatchCustom: true,
		APIEnable:   false,
		Paths: config.Paths{
			CustomDir:  customDir,
			RunDir:     runDir,
			RulesDir:   filepath.Join(tmp, "rules"),
			UnboundBin: ubWrapper,
			OxiDNSBin:  oxiWrapper,
		},
	}

	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(context.Context, string) error { return nil }
	sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
	sup.WatchInterval = 25 * time.Millisecond
	sup.WatchDebounce = 25 * time.Millisecond
	sup.ShutdownTimeout = 2 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- sup.Run(ctx) }()
	cleanupSupervisor(t, cancel, errCh)

	waitForCondition(t, 2*time.Second, "initial start", func() bool {
		return len(readLines(oxidnsPIDLog)) == 1
	})

	hostsPath := filepath.Join(customDir, "hosts.txt")
	future := time.Now().Add(time.Minute)
	if err := os.Chtimes(hostsPath, future, future); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if pids := readLines(oxidnsPIDLog); len(pids) != 1 {
		t.Fatalf("touch must not restart oxidns, pids=%v", pids)
	}

	if err := os.WriteFile(hostsPath, []byte("BAD_RUNTIME broken.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, 3*time.Second, "start probe validation failure", func() bool {
		return strings.Contains(logBuf.String(), "[watch] oxidns config validation failed (keeping active config):")
	})
	time.Sleep(150 * time.Millisecond)

	if pids := readLines(oxidnsPIDLog); len(pids) != 1 {
		t.Fatalf("invalid runtime edit must NOT restart oxidns, pids=%v\nlogs:\n%s", pids, logBuf.String())
	}
	if got := string(mustReadFile(t, filepath.Join(paths.StagedDir, "hosts.txt"))); got != "192.0.2.10 ok.lan\n" {
		t.Fatalf("staged hosts.txt was clobbered on bad edit: %q", got)
	}
	if count := strings.Count(logBuf.String(), "[watch] oxidns config validation failed (keeping active config):"); count != 1 {
		t.Fatalf("expected single validation error log, got %d:\n%s", count, logBuf.String())
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("expected clean shutdown, got: %v", err)
	}
}

func TestSupervisorWatchRestartRollbackOnEarlyExit(t *testing.T) {
	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	runDir := filepath.Join(tmp, "run")
	seedEmptyCustomFiles(t, customDir)

	unboundPIDLog := filepath.Join(tmp, "unbound-pids.log")
	oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
	ubWrapper := writeTestScript(t, filepath.Join(tmp, "fake-ub.sh"), fmt.Sprintf(
		"#!/bin/sh\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
		unboundPIDLog, helperBinPath,
	))
	oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(
		"#!/bin/sh\nHELPER_PID_LOG=%q HELPER_FAIL_ON_YAML_SUBSTR=crash-on-live.example exec %q \"$@\"\n",
		oxidnsPIDLog, helperBinPath,
	))

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(runDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
		StagedDir:   filepath.Join(runDir, "custom"),
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{"TAG": "good-initial"})
	seedEmptyCustomFiles(t, paths.StagedDir)

	cfg := config.Config{
		DNSPort:     15353,
		ListenAddr:  "127.0.0.1",
		UnboundPort: 15301,
		WatchCustom: true,
		APIEnable:   false,
		Paths: config.Paths{
			CustomDir:  customDir,
			RunDir:     runDir,
			RulesDir:   filepath.Join(tmp, "rules"),
			UnboundBin: ubWrapper,
			OxiDNSBin:  oxiWrapper,
		},
	}

	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(context.Context, string) error { return nil }
	sup.OxiDNSReadyCheck = func(ctx context.Context, _ string) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(60 * time.Millisecond):
			return nil
		}
	}
	sup.WatchInterval = 25 * time.Millisecond
	sup.WatchDebounce = 25 * time.Millisecond
	sup.ShutdownTimeout = 2 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- sup.Run(ctx) }()
	cleanupSupervisor(t, cancel, errCh)

	waitForCondition(t, 2*time.Second, "initial start", func() bool {
		return len(readLines(oxidnsPIDLog)) == 1
	})

	if err := os.WriteFile(filepath.Join(customDir, "force_ttl_rules.txt"), []byte("crash-on-live.example@@192.0.2.77\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	waitForCondition(t, 3*time.Second, "rollback to previous config", func() bool {
		return strings.Contains(logBuf.String(), "rolled back oxidns")
	})

	if ubPIDs := readLines(unboundPIDLog); len(ubPIDs) != 1 {
		t.Fatalf("unbound must stay running across oxidns rollback, pids=%v", ubPIDs)
	}
	if gotYAML := string(mustReadFile(t, paths.OxiDNSYAML)); !strings.Contains(gotYAML, "good-initial") {
		t.Fatalf("expected oxidns.yaml rolled back to good-initial, got:\n%s", gotYAML)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("expected clean shutdown after rollback, got: %v", err)
	}
}

func TestSupervisorWatchTransientFailureRetriedAndAsync202Confirmed(t *testing.T) {
	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	runDir := filepath.Join(tmp, "run")
	seedEmptyCustomFiles(t, customDir)

	var (
		mu             sync.Mutex
		providerCalls  int
		reloadCalls    int
		readyzCalls    int
		flushedTargets []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/plugins/force_cn/reload":
			providerCalls++
			if providerCalls == 1 {
				http.Error(w, "temporary unavailable", http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/api/reload":
			reloadCalls++
			w.WriteHeader(http.StatusAccepted)
		case "/api/readyz":
			readyzCalls++
			w.WriteHeader(http.StatusOK)
		default:
			if strings.HasPrefix(r.URL.Path, "/api/plugins/") && strings.HasSuffix(r.URL.Path, "/flush") {
				flushedTargets = append(flushedTargets, r.URL.Path)
				w.WriteHeader(http.StatusOK)
				return
			}
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
	oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(
		"#!/bin/sh\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
		oxidnsPIDLog, helperBinPath,
	))

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(runDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
		StagedDir:   filepath.Join(runDir, "custom"),
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})
	seedEmptyCustomFiles(t, paths.StagedDir)

	cfg := config.Config{
		DNSPort:     15353,
		ListenAddr:  "127.0.0.1",
		UnboundPort: 15301,
		CNAuto:      true,
		WatchCustom: true,
		APIEnable:   true,
		APIListen:   srv.Listener.Addr().String(),
		Paths: config.Paths{
			CustomDir:  customDir,
			RunDir:     runDir,
			RulesDir:   filepath.Join(tmp, "rules"),
			UnboundBin: helperBinPath,
			OxiDNSBin:  oxiWrapper,
		},
	}

	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(context.Context, string) error { return nil }
	sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
	sup.WatchInterval = 25 * time.Millisecond
	sup.WatchDebounce = 20 * time.Millisecond
	sup.ReloadSettle = 20 * time.Millisecond
	sup.ShutdownTimeout = 2 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- sup.Run(ctx) }()
	cleanupSupervisor(t, cancel, errCh)

	waitForCondition(t, 2*time.Second, "oxidns start", func() bool {
		return len(readLines(oxidnsPIDLog)) == 1
	})

	if err := os.WriteFile(filepath.Join(customDir, "force_cn.txt"), []byte("domain:retry.cn\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, 3*time.Second, "retried provider reload succeeds", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return providerCalls >= 2 && len(flushedTargets) >= 1
	})

	if err := os.WriteFile(filepath.Join(customDir, "force_ttl_rules.txt"), []byte("async202.example@@192.0.2.88\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, 3*time.Second, "async 202 confirmed via readyz", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return reloadCalls == 1 && readyzCalls >= 1 && strings.Contains(logBuf.String(), "hot-reloaded oxidns config via /api/reload")
	})

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("expected clean shutdown, got: %v", err)
	}
}

func TestSupervisorWatchAsyncReloadStatusAndNoPrevCacheClearRestart(t *testing.T) {
	t.Run("slow_async_reload_waits_for_completion_and_reports_last_error", func(t *testing.T) {
		tmp := t.TempDir()
		customDir := filepath.Join(tmp, "custom")
		runDir := filepath.Join(tmp, "run")
		seedEmptyCustomFiles(t, customDir)

		var (
			mu          sync.Mutex
			reloadCalls int
			statusPolls int
			failReload  bool
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch r.URL.Path {
			case "/api/reload":
				reloadCalls++
				statusPolls = 0
				w.WriteHeader(http.StatusAccepted)
			case "/api/reload/status":
				if reloadCalls == 0 {
					_, _ = w.Write([]byte(`{"status":"idle","pending":false,"in_progress":false,"last_completed_ms":null,"last_error":null,"running_version":"v0"}`))
					return
				}
				statusPolls++
				if statusPolls <= 3 {
					_, _ = w.Write([]byte(`{"status":"reloading","pending":false,"in_progress":true,"last_completed_ms":null,"last_error":null,"running_version":"v0"}`))
					return
				}
				if failReload {
					_, _ = w.Write([]byte(`{"status":"failed","pending":false,"in_progress":false,"last_completed_ms":200,"last_error":"plugin init failed","running_version":"v1"}`))
					return
				}
				_, _ = w.Write([]byte(`{"status":"ok","pending":false,"in_progress":false,"last_completed_ms":100,"last_error":null,"running_version":"v1"}`))
			case "/api/readyz":
				w.WriteHeader(http.StatusOK)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
		oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(
			"#!/bin/sh\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
			oxidnsPIDLog, helperBinPath,
		))

		paths := render.RenderedPaths{
			UnboundConf: filepath.Join(runDir, "unbound.conf"),
			OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
			StagedDir:   filepath.Join(runDir, "custom"),
		}
		writeHelperConfig(t, paths.UnboundConf, map[string]string{"HUP_FILE": filepath.Join(tmp, "ub-hup.log")})
		writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{"TAG": "v0"})
		seedEmptyCustomFiles(t, paths.StagedDir)

		cfg := config.Config{
			DNSPort:     15353,
			ListenAddr:  "127.0.0.1",
			UnboundPort: 15301,
			WatchCustom: true,
			APIEnable:   true,
			APIListen:   srv.Listener.Addr().String(),
			Paths: config.Paths{
				CustomDir:  customDir,
				RunDir:     runDir,
				RulesDir:   filepath.Join(tmp, "rules"),
				UnboundBin: helperBinPath,
				OxiDNSBin:  oxiWrapper,
			},
		}

		var logBuf syncBuffer
		sup := New(cfg, paths, &logBuf)
		sup.ReadyCheck = func(context.Context, string) error { return nil }
		sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
		sup.WatchInterval = 20 * time.Millisecond
		sup.WatchDebounce = 20 * time.Millisecond
		sup.ReloadSettle = 15 * time.Millisecond
		sup.ShutdownTimeout = 2 * time.Second

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- sup.Run(ctx) }()
		cleanupSupervisor(t, cancel, errCh)

		waitForCondition(t, 2*time.Second, "oxidns start", func() bool {
			return len(readLines(oxidnsPIDLog)) == 1
		})

		if err := os.WriteFile(filepath.Join(customDir, "force_ttl_rules.txt"), []byte("slow.example@@192.0.2.10\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 3*time.Second, "slow reload completes without false rollback", func() bool {
			return strings.Contains(logBuf.String(), "hot-reloaded oxidns config via /api/reload")
		})

		mu.Lock()
		failReload = true
		mu.Unlock()
		if err := os.WriteFile(filepath.Join(customDir, "force_ttl_rules.txt"), []byte("fail.example@@192.0.2.11\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 3*time.Second, "failed reload status triggers rollback despite readyz 200", func() bool {
			return strings.Contains(logBuf.String(), "reload status reported error: plugin init failed")
		})
		if gotYAML := string(mustReadFile(t, paths.OxiDNSYAML)); strings.Contains(gotYAML, "fail.example") {
			t.Fatalf("expected oxidns.yaml rolled back after reload status error, got:\n%s", gotYAML)
		}

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("expected clean shutdown, got: %v", err)
		}
	})

	t.Run("api_off_unbound_sighup_cache_clear_restart_retries_without_prev_rollback", func(t *testing.T) {
		tmp := t.TempDir()
		customDir := filepath.Join(tmp, "custom")
		runDir := filepath.Join(tmp, "run")
		seedEmptyCustomFiles(t, customDir)

		oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
		oxiCountFile := filepath.Join(tmp, "oxi-count")
		checkScript := writeTestScript(t, filepath.Join(tmp, "checkconf.sh"), "#!/bin/sh\nexit 0\n")
		oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(
			"#!/bin/sh\nc=0\n[ -f %q ] && c=$(cat %q)\nc=$((c+1))\necho \"$c\" > %q\nif [ \"$c\" -eq 2 ]; then exit 1; fi\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
			oxiCountFile, oxiCountFile, oxiCountFile, oxidnsPIDLog, helperBinPath,
		))

		paths := render.RenderedPaths{
			UnboundConf: filepath.Join(runDir, "unbound.conf"),
			OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
			StagedDir:   filepath.Join(runDir, "custom"),
		}
		writeHelperConfig(t, paths.UnboundConf, map[string]string{"HUP_FILE": filepath.Join(tmp, "ub-hup.log")})
		writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{"TAG": "initial"})
		seedEmptyCustomFiles(t, paths.StagedDir)

		cfg := config.Config{
			DNSPort:     15353,
			ListenAddr:  "127.0.0.1",
			UnboundPort: 15301,
			WatchCustom: true,
			APIEnable:   false,
			Paths: config.Paths{
				CustomDir:       customDir,
				RunDir:          runDir,
				RulesDir:        filepath.Join(tmp, "rules"),
				UnboundBin:      helperBinPath,
				UnboundCheckBin: checkScript,
				OxiDNSBin:       oxiWrapper,
			},
		}

		var logBuf syncBuffer
		sup := New(cfg, paths, &logBuf)
		sup.ReadyCheck = func(context.Context, string) error { return nil }
		sup.OxiDNSReadyCheck = func(ctx context.Context, _ string) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(40 * time.Millisecond):
				return nil
			}
		}
		sup.WatchInterval = 20 * time.Millisecond
		sup.WatchDebounce = 20 * time.Millisecond
		sup.ShutdownTimeout = 2 * time.Second

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- sup.Run(ctx) }()
		t.Cleanup(func() {
			cancel()
			select {
			case <-errCh:
			case <-time.After(3 * time.Second):
			}
		})

		waitForCondition(t, 2*time.Second, "initial oxidns start", func() bool {
			return len(readLines(oxidnsPIDLog)) == 1
		})

		if err := os.WriteFile(filepath.Join(customDir, "unbound_custom.conf"), []byte("# updated\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 3*time.Second, "cache-clear restart succeeds on retry without rollback", func() bool {
			return strings.Contains(logBuf.String(), "restarted oxidns on retry") &&
				strings.Contains(logBuf.String(), "reloaded unbound_custom.conf via SIGHUP")
		})

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("expected clean shutdown, got: %v", err)
		}
	})
}

func TestSupervisorWatchCrossFileGroupFingerprintAndBackoffReset(t *testing.T) {
	t.Run("reverting_bad_file_unpins_valid_sibling_edit_immediately", func(t *testing.T) {
		tmp := t.TempDir()
		customDir := filepath.Join(tmp, "custom")
		runDir := filepath.Join(tmp, "run")
		seedEmptyCustomFiles(t, customDir)
		if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("192.0.2.10 ok.lan\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
		oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(
			"#!/bin/sh\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
			oxidnsPIDLog, helperBinPath,
		))

		paths := render.RenderedPaths{
			UnboundConf: filepath.Join(runDir, "unbound.conf"),
			OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
			StagedDir:   filepath.Join(runDir, "custom"),
		}
		writeHelperConfig(t, paths.UnboundConf, map[string]string{})
		writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})
		seedEmptyCustomFiles(t, paths.StagedDir)
		if err := os.WriteFile(filepath.Join(paths.StagedDir, "hosts.txt"), []byte("192.0.2.10 ok.lan\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		cfg := config.Config{
			DNSPort:     15353,
			ListenAddr:  "127.0.0.1",
			UnboundPort: 15301,
			UseHosts:    true,
			WatchCustom: true,
			APIEnable:   false,
			Paths: config.Paths{
				CustomDir:  customDir,
				RunDir:     runDir,
				RulesDir:   filepath.Join(tmp, "rules"),
				UnboundBin: helperBinPath,
				OxiDNSBin:  oxiWrapper,
			},
		}

		var logBuf syncBuffer
		sup := New(cfg, paths, &logBuf)
		sup.ReadyCheck = func(context.Context, string) error { return nil }
		sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
		sup.WatchInterval = 20 * time.Millisecond
		sup.WatchDebounce = 20 * time.Millisecond
		sup.ShutdownTimeout = 2 * time.Second

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- sup.Run(ctx) }()
		t.Cleanup(func() {
			cancel()
			select {
			case <-errCh:
			case <-time.After(3 * time.Second):
			}
		})

		waitForCondition(t, 2*time.Second, "initial oxidns start", func() bool {
			return len(readLines(oxidnsPIDLog)) == 1
		})

		if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("BAD_RUNTIME broken.lan\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(customDir, "force_ttl_rules.txt"), []byte("unpinned.example@@192.0.2.55\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 3*time.Second, "combined bad+good edit rejected", func() bool {
			return strings.Contains(logBuf.String(), "[watch] oxidns config validation failed (keeping active config):")
		})

		if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("192.0.2.10 ok.lan\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 3*time.Second, "valid force_ttl_rules.txt applies after reverting bad hosts.txt", func() bool {
			return strings.Contains(string(mustReadFile(t, paths.OxiDNSYAML)), "unpinned.example")
		})

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("expected clean shutdown, got: %v", err)
		}
	})

	t.Run("content_change_during_retry_backoff_applies_immediately", func(t *testing.T) {
		tmp := t.TempDir()
		customDir := filepath.Join(tmp, "custom")
		runDir := filepath.Join(tmp, "run")
		seedEmptyCustomFiles(t, customDir)

		var (
			mu    sync.Mutex
			calls int
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch r.URL.Path {
			case "/api/plugins/force_cn/reload":
				calls++
				if calls == 1 {
					http.Error(w, "busy", http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusOK)
			default:
				if strings.HasPrefix(r.URL.Path, "/api/plugins/") && strings.HasSuffix(r.URL.Path, "/flush") {
					w.WriteHeader(http.StatusOK)
					return
				}
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		paths := render.RenderedPaths{
			UnboundConf: filepath.Join(runDir, "unbound.conf"),
			OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
			StagedDir:   filepath.Join(runDir, "custom"),
		}
		writeHelperConfig(t, paths.UnboundConf, map[string]string{})
		writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})
		seedEmptyCustomFiles(t, paths.StagedDir)

		cfg := config.Config{
			DNSPort:     15353,
			ListenAddr:  "127.0.0.1",
			UnboundPort: 15301,
			CNAuto:      true,
			WatchCustom: true,
			APIEnable:   true,
			APIListen:   srv.Listener.Addr().String(),
			Paths: config.Paths{
				CustomDir:  customDir,
				RunDir:     runDir,
				RulesDir:   filepath.Join(tmp, "rules"),
				UnboundBin: helperBinPath,
				OxiDNSBin:  helperBinPath,
			},
		}

		var logBuf syncBuffer
		sup := New(cfg, paths, &logBuf)
		sup.ReadyCheck = func(context.Context, string) error { return nil }
		sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
		sup.WatchInterval = 40 * time.Millisecond
		sup.WatchDebounce = 20 * time.Millisecond
		sup.ShutdownTimeout = 2 * time.Second

		w := &customWatcher{
			targets:       []watchTarget{{name: "force_cn.txt", kind: watchProvider}},
			applied:       map[string]contentSnap{"force_cn.txt": {exists: true}},
			appliedOK:     map[string]bool{"force_cn.txt": true},
			retryAt:       map[string]time.Time{"force_cn.txt": time.Now().Add(10 * time.Minute)},
			retryBackoff:  map[string]time.Duration{"force_cn.txt": 10 * time.Minute},
			lastRetrySnap: map[string]contentSnap{"force_cn.txt": {exists: true, sum: [32]byte{1}}},
		}
		if w.needsApply(w.targets[0], contentSnap{exists: true, sum: [32]byte{1}}, time.Now(), [32]byte{}) {
			t.Fatalf("expected same failing content to stay blocked during 10m backoff")
		}
		if !w.needsApply(w.targets[0], contentSnap{exists: true, sum: [32]byte{2}}, time.Now(), [32]byte{}) {
			t.Fatalf("expected changed content to immediately bypass 10m retry backoff")
		}

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- sup.Run(ctx) }()
		cleanupSupervisor(t, cancel, errCh)

		if err := os.WriteFile(filepath.Join(customDir, "force_cn.txt"), []byte("domain:first.cn\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 2*time.Second, "first transient failure schedules backoff", func() bool {
			return strings.Contains(logBuf.String(), "provider reload failed for force_cn.txt (will retry):")
		})

		if err := os.WriteFile(filepath.Join(customDir, "force_cn.txt"), []byte("domain:second.cn\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 2*time.Second, "new content bypasses backoff", func() bool {
			return strings.Contains(logBuf.String(), "hot-reloaded providers [force_cn]")
		})

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("expected clean shutdown, got: %v", err)
		}
	})
}

func cleanupSupervisor(t *testing.T, cancel context.CancelFunc, errCh <-chan error) {
	t.Helper()
	t.Cleanup(func() {
		cancel()
		select {
		case <-errCh:
		case <-time.After(3 * time.Second):
		}
	})
}

func TestSupervisorWatchUnboundLocalSyncPendingAndAPIOnDecoupling(t *testing.T) {
	t.Run("unbound_local_domain_syncs_after_bad_hosts_reverted", func(t *testing.T) {
		tmp := t.TempDir()
		customDir := filepath.Join(tmp, "custom")
		runDir := filepath.Join(tmp, "run")
		seedEmptyCustomFiles(t, customDir)
		if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("192.0.2.10 ok.lan\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
		ubHupLog := filepath.Join(tmp, "unbound-hup.log")
		oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(
			"#!/bin/sh\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
			oxidnsPIDLog, helperBinPath,
		))
		ubWrapper := writeTestScript(t, filepath.Join(tmp, "fake-ub.sh"), fmt.Sprintf(
			"#!/bin/sh\nHELPER_HUP_FILE=%q exec %q \"$@\"\n",
			ubHupLog, helperBinPath,
		))
		okCheck := writeTestScript(t, filepath.Join(tmp, "ok-check.sh"), "#!/bin/sh\nexit 0\n")

		paths := render.RenderedPaths{
			UnboundConf: filepath.Join(runDir, "unbound.conf"),
			OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
			StagedDir:   filepath.Join(runDir, "custom"),
		}
		writeHelperConfig(t, paths.UnboundConf, map[string]string{})
		writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})
		seedEmptyCustomFiles(t, paths.StagedDir)
		if err := os.WriteFile(filepath.Join(paths.StagedDir, "hosts.txt"), []byte("192.0.2.10 ok.lan\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		cfg := config.Config{
			DNSPort:     15353,
			ListenAddr:  "127.0.0.1",
			UnboundPort: 15301,
			CNAuto:      true,
			UseHosts:    true,
			WatchCustom: true,
			APIEnable:   false,
			Paths: config.Paths{
				DataDir:         filepath.Join(tmp, "data"),
				CustomDir:       customDir,
				RunDir:          runDir,
				RulesDir:        filepath.Join(tmp, "rules"),
				UnboundBin:      ubWrapper,
				UnboundCheckBin: okCheck,
				OxiDNSBin:       oxiWrapper,
			},
		}

		var logBuf syncBuffer
		sup := New(cfg, paths, &logBuf)
		sup.ReadyCheck = func(context.Context, string) error { return nil }
		sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
		sup.WatchInterval = 20 * time.Millisecond
		sup.WatchDebounce = 20 * time.Millisecond
		sup.ShutdownTimeout = 2 * time.Second

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- sup.Run(ctx) }()
		cleanupSupervisor(t, cancel, errCh)

		waitForCondition(t, 2*time.Second, "initial oxidns start", func() bool {
			return len(readLines(oxidnsPIDLog)) == 1
		})

		if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("BAD_RUNTIME broken.lan\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 3*time.Second, "bad hosts pinned", func() bool {
			return strings.Contains(logBuf.String(), "oxidns config validation failed")
		})

		if err := os.WriteFile(filepath.Join(customDir, "unbound_custom.conf"), []byte("server:\n  local-data: \"nas2.corp.example. 60 IN A 192.168.50.10\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 3*time.Second, "unbound reloaded and synced local domain while bad hosts stays pinned", func() bool {
			return strings.Contains(logBuf.String(), "reloaded unbound_custom.conf via SIGHUP") &&
				strings.Contains(string(mustReadFile(t, paths.OxiDNSYAML)), "full:nas2.corp.example")
		})
		if stagedHosts := string(mustReadFile(t, filepath.Join(paths.StagedDir, "hosts.txt"))); strings.Contains(stagedHosts, "BAD_RUNTIME") {
			t.Fatalf("expected active staged hosts.txt to remain clean during active sync, got: %q", stagedHosts)
		}

		if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("192.0.2.20 fixed.lan\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 3*time.Second, "fixed hosts.txt applies while keeping unbound local domain", func() bool {
			return strings.Contains(string(mustReadFile(t, filepath.Join(paths.StagedDir, "hosts.txt"))), "fixed.lan") &&
				strings.Contains(string(mustReadFile(t, paths.OxiDNSYAML)), "full:nas2.corp.example")
		})

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("expected clean shutdown, got: %v", err)
		}
	})

	t.Run("unbound_local_domain_retries_after_transient_api_reload_error", func(t *testing.T) {
		tmp := t.TempDir()
		customDir := filepath.Join(tmp, "custom")
		runDir := filepath.Join(tmp, "run")
		seedEmptyCustomFiles(t, customDir)

		var (
			mu          sync.Mutex
			reloadCalls int
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch r.URL.Path {
			case "/api/reload":
				reloadCalls++
				if reloadCalls == 1 {
					http.Error(w, "busy", http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusOK)
			case "/api/reload/status":
				w.WriteHeader(http.StatusNotFound)
			case "/api/readyz":
				w.WriteHeader(http.StatusOK)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
		oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(
			"#!/bin/sh\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
			oxidnsPIDLog, helperBinPath,
		))
		ubHupLog := filepath.Join(tmp, "unbound-hup.log")
		ubWrapper := writeTestScript(t, filepath.Join(tmp, "fake-ub.sh"), fmt.Sprintf(
			"#!/bin/sh\nHELPER_HUP_FILE=%q exec %q \"$@\"\n",
			ubHupLog, helperBinPath,
		))
		okCheck := writeTestScript(t, filepath.Join(tmp, "ok-check.sh"), "#!/bin/sh\nexit 0\n")

		paths := render.RenderedPaths{
			UnboundConf: filepath.Join(runDir, "unbound.conf"),
			OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
			StagedDir:   filepath.Join(runDir, "custom"),
		}
		writeHelperConfig(t, paths.UnboundConf, map[string]string{})
		writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})
		seedEmptyCustomFiles(t, paths.StagedDir)

		cfg := config.Config{
			DNSPort:     15353,
			ListenAddr:  "127.0.0.1",
			UnboundPort: 15301,
			CNAuto:      true,
			WatchCustom: true,
			APIEnable:   true,
			APIListen:   srv.Listener.Addr().String(),
			Paths: config.Paths{
				DataDir:         filepath.Join(tmp, "data"),
				CustomDir:       customDir,
				RunDir:          runDir,
				RulesDir:        filepath.Join(tmp, "rules"),
				UnboundBin:      ubWrapper,
				UnboundCheckBin: okCheck,
				OxiDNSBin:       oxiWrapper,
			},
		}

		var logBuf syncBuffer
		sup := New(cfg, paths, &logBuf)
		sup.ReadyCheck = func(context.Context, string) error { return nil }
		sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
		sup.WatchInterval = 25 * time.Millisecond
		sup.WatchDebounce = 20 * time.Millisecond
		sup.ShutdownTimeout = 2 * time.Second

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- sup.Run(ctx) }()
		cleanupSupervisor(t, cancel, errCh)

		waitForCondition(t, 2*time.Second, "initial oxidns start", func() bool {
			return len(readLines(oxidnsPIDLog)) == 1
		})

		if err := os.WriteFile(filepath.Join(customDir, "unbound_custom.conf"), []byte("forward-zone:\n  name: \"retry.corp.example.\"\n  forward-addr: 192.0.2.53\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(logBuf.String(), "hot-reloaded oxidns config via /api/reload") &&
				strings.Contains(string(mustReadFile(t, paths.OxiDNSYAML)), "domain:retry.corp.example") {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !strings.Contains(logBuf.String(), "hot-reloaded oxidns config via /api/reload") ||
			!strings.Contains(string(mustReadFile(t, paths.OxiDNSYAML)), "domain:retry.corp.example") {
			t.Fatalf("transient /api/reload failure did not retry and sync\nlogs:\n%s\nyaml:\n%s", logBuf.String(), string(mustReadFile(t, paths.OxiDNSYAML)))
		}

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("expected clean shutdown, got: %v", err)
		}
	})

	t.Run("api_on_bad_hosts_does_not_block_valid_provider_reload", func(t *testing.T) {
		tmp := t.TempDir()
		customDir := filepath.Join(tmp, "custom")
		runDir := filepath.Join(tmp, "run")
		seedEmptyCustomFiles(t, customDir)
		if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("192.0.2.10 ok.lan\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/api/plugins/force_cn/reload":
				w.WriteHeader(http.StatusOK)
			case strings.HasPrefix(r.URL.Path, "/api/plugins/") && strings.HasSuffix(r.URL.Path, "/flush"):
				w.WriteHeader(http.StatusOK)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		paths := render.RenderedPaths{
			UnboundConf: filepath.Join(runDir, "unbound.conf"),
			OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
			StagedDir:   filepath.Join(runDir, "custom"),
		}
		writeHelperConfig(t, paths.UnboundConf, map[string]string{})
		writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})
		seedEmptyCustomFiles(t, paths.StagedDir)
		if err := os.WriteFile(filepath.Join(paths.StagedDir, "hosts.txt"), []byte("192.0.2.10 ok.lan\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		cfg := config.Config{
			DNSPort:     15353,
			ListenAddr:  "127.0.0.1",
			UnboundPort: 15301,
			CNAuto:      true,
			UseHosts:    true,
			WatchCustom: true,
			APIEnable:   true,
			APIListen:   srv.Listener.Addr().String(),
			Paths: config.Paths{
				CustomDir:  customDir,
				RunDir:     runDir,
				RulesDir:   filepath.Join(tmp, "rules"),
				UnboundBin: helperBinPath,
				OxiDNSBin:  helperBinPath,
			},
		}

		var logBuf syncBuffer
		sup := New(cfg, paths, &logBuf)
		sup.ReadyCheck = func(context.Context, string) error { return nil }
		sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
		sup.WatchInterval = 20 * time.Millisecond
		sup.WatchDebounce = 20 * time.Millisecond
		sup.ShutdownTimeout = 2 * time.Second

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- sup.Run(ctx) }()
		cleanupSupervisor(t, cancel, errCh)

		if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("BAD_RUNTIME broken.lan\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 3*time.Second, "bad hosts rejected", func() bool {
			return strings.Contains(logBuf.String(), "oxidns config validation failed")
		})
		failCountBefore := strings.Count(logBuf.String(), "oxidns config validation failed")

		if err := os.WriteFile(filepath.Join(customDir, "force_cn.txt"), []byte("domain:decoupled.cn\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 3*time.Second, "force_cn reloads cleanly without re-triggering full validation", func() bool {
			return strings.Contains(logBuf.String(), "hot-reloaded providers [force_cn]")
		})
		if gotCount := strings.Count(logBuf.String(), "oxidns config validation failed"); gotCount != failCountBefore {
			t.Fatalf("provider edit unnecessarily triggered full validation (count %d -> %d)", failCountBefore, gotCount)
		}

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("expected clean shutdown, got: %v", err)
		}
	})

	t.Run("api_off_restart_readiness_failure_during_local_sync_retries_with_backoff", func(t *testing.T) {
		tmp := t.TempDir()
		customDir := filepath.Join(tmp, "custom")
		runDir := filepath.Join(tmp, "run")
		seedEmptyCustomFiles(t, customDir)

		oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
		ubHupLog := filepath.Join(tmp, "unbound-hup.log")
		oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(
			"#!/bin/sh\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
			oxidnsPIDLog, helperBinPath,
		))
		ubWrapper := writeTestScript(t, filepath.Join(tmp, "fake-ub.sh"), fmt.Sprintf(
			"#!/bin/sh\nHELPER_HUP_FILE=%q exec %q \"$@\"\n",
			ubHupLog, helperBinPath,
		))
		okCheck := writeTestScript(t, filepath.Join(tmp, "ok-check.sh"), "#!/bin/sh\nexit 0\n")

		paths := render.RenderedPaths{
			UnboundConf: filepath.Join(runDir, "unbound.conf"),
			OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
			StagedDir:   filepath.Join(runDir, "custom"),
		}
		writeHelperConfig(t, paths.UnboundConf, map[string]string{})
		writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})
		seedEmptyCustomFiles(t, paths.StagedDir)

		cfg := config.Config{
			DNSPort:     15353,
			ListenAddr:  "127.0.0.1",
			UnboundPort: 15301,
			CNAuto:      true,
			WatchCustom: true,
			APIEnable:   false,
			Paths: config.Paths{
				DataDir:         filepath.Join(tmp, "data"),
				CustomDir:       customDir,
				RunDir:          runDir,
				RulesDir:        filepath.Join(tmp, "rules"),
				UnboundBin:      ubWrapper,
				UnboundCheckBin: okCheck,
				OxiDNSBin:       oxiWrapper,
			},
		}

		var (
			failOnce atomic.Bool
			failed   atomic.Bool
		)
		var logBuf syncBuffer
		sup := New(cfg, paths, &logBuf)
		sup.ReadyCheck = func(context.Context, string) error { return nil }
		sup.ReadyTimeout = 120 * time.Millisecond
		sup.ReadyInterval = 20 * time.Millisecond
		sup.OxiDNSReadyCheck = func(context.Context, string) error {
			raw, _ := os.ReadFile(paths.OxiDNSYAML)
			if failOnce.Load() && strings.Contains(string(raw), "domain:backoff.corp.example") {
				if !failed.Load() {
					return errors.New("simulated transient readiness stall")
				}
			}
			return nil
		}
		sup.WatchInterval = 40 * time.Millisecond
		sup.WatchDebounce = 20 * time.Millisecond
		sup.ShutdownTimeout = 2 * time.Second

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- sup.Run(ctx) }()
		cleanupSupervisor(t, cancel, errCh)

		waitForCondition(t, 2*time.Second, "initial oxidns start", func() bool {
			return len(readLines(oxidnsPIDLog)) == 1
		})

		failOnce.Store(true)
		if err := os.WriteFile(filepath.Join(customDir, "unbound_custom.conf"), []byte("forward-zone:\n  name: \"backoff.corp.example.\"\n  forward-addr: 192.0.2.53\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 6*time.Second, "rolled back restart schedules backoff retry", func() bool {
			return strings.Contains(logBuf.String(), "will retry with backoff")
		})

		failed.Store(true)
		waitForCondition(t, 6*time.Second, "backoff retry syncs domain:backoff.corp.example", func() bool {
			raw, _ := os.ReadFile(paths.OxiDNSYAML)
			return strings.Contains(logBuf.String(), "restarted oxidns with updated config") &&
				strings.Contains(string(raw), "domain:backoff.corp.example")
		})

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("expected clean shutdown, got: %v", err)
		}
	})

	t.Run("same_tick_bad_user_readiness_failure_pins_user_and_syncs_local_domain", func(t *testing.T) {
		tmp := t.TempDir()
		customDir := filepath.Join(tmp, "custom")
		runDir := filepath.Join(tmp, "run")
		seedEmptyCustomFiles(t, customDir)
		if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("192.0.2.10 ok.lan\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
		ubHupLog := filepath.Join(tmp, "unbound-hup.log")
		oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(
			"#!/bin/sh\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
			oxidnsPIDLog, helperBinPath,
		))
		ubWrapper := writeTestScript(t, filepath.Join(tmp, "fake-ub.sh"), fmt.Sprintf(
			"#!/bin/sh\nHELPER_HUP_FILE=%q exec %q \"$@\"\n",
			ubHupLog, helperBinPath,
		))
		okCheck := writeTestScript(t, filepath.Join(tmp, "ok-check.sh"), "#!/bin/sh\nexit 0\n")

		paths := render.RenderedPaths{
			UnboundConf: filepath.Join(runDir, "unbound.conf"),
			OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
			StagedDir:   filepath.Join(runDir, "custom"),
		}
		writeHelperConfig(t, paths.UnboundConf, map[string]string{})
		writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})
		seedEmptyCustomFiles(t, paths.StagedDir)
		if err := os.WriteFile(filepath.Join(paths.StagedDir, "hosts.txt"), []byte("192.0.2.10 ok.lan\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		cfg := config.Config{
			DNSPort:     15353,
			ListenAddr:  "127.0.0.1",
			UnboundPort: 15301,
			CNAuto:      true,
			UseHosts:    true,
			WatchCustom: true,
			APIEnable:   false,
			Paths: config.Paths{
				DataDir:         filepath.Join(tmp, "data"),
				CustomDir:       customDir,
				RunDir:          runDir,
				RulesDir:        filepath.Join(tmp, "rules"),
				UnboundBin:      ubWrapper,
				UnboundCheckBin: okCheck,
				OxiDNSBin:       oxiWrapper,
			},
		}

		var logBuf syncBuffer
		sup := New(cfg, paths, &logBuf)
		sup.ReadyCheck = func(context.Context, string) error { return nil }
		sup.ReadyTimeout = 100 * time.Millisecond
		sup.ReadyInterval = 20 * time.Millisecond
		sup.OxiDNSReadyCheck = func(context.Context, string) error {
			raw, _ := os.ReadFile(filepath.Join(paths.StagedDir, "hosts.txt"))
			if strings.Contains(string(raw), "SLOW_START") {
				return errors.New("simulated slow real start")
			}
			return nil
		}
		sup.WatchInterval = 30 * time.Millisecond
		sup.WatchDebounce = 20 * time.Millisecond
		sup.ShutdownTimeout = 2 * time.Second

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- sup.Run(ctx) }()
		cleanupSupervisor(t, cancel, errCh)

		waitForCondition(t, 2*time.Second, "initial oxidns start", func() bool {
			return len(readLines(oxidnsPIDLog)) == 1
		})

		if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("192.0.2.99 slow.lan # SLOW_START\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(customDir, "unbound_custom.conf"), []byte("server:\n  local-data: \"pend.corp.example. 60 IN A 192.168.60.3\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		waitForCondition(t, 6*time.Second, "bad user edit pinned and pending local domain synced from active", func() bool {
			logs := logBuf.String()
			raw, _ := os.ReadFile(paths.OxiDNSYAML)
			return strings.Contains(logs, "rolled back to previous config (fix custom rules to retry)") &&
				strings.Contains(logs, "restarted oxidns with updated config") &&
				strings.Contains(string(raw), "full:pend.corp.example") &&
				len(readLines(oxidnsPIDLog)) >= 4
		})
		if staged := string(mustReadFile(t, filepath.Join(paths.StagedDir, "hosts.txt"))); strings.Contains(staged, "SLOW_START") {
			t.Fatalf("expected rolled-back staged hosts.txt without SLOW_START, got: %q", staged)
		}

		pidsAfterSync := len(readLines(oxidnsPIDLog))
		restartsAfterSync := strings.Count(logBuf.String(), "restarting oxidns with updated custom config")
		time.Sleep(300 * time.Millisecond)
		if got := len(readLines(oxidnsPIDLog)); got != pidsAfterSync {
			t.Fatalf("expected bounded restarts after pinning bad user edit, PID count grew %d -> %d\nlogs:\n%s", pidsAfterSync, got, logBuf.String())
		}
		if got := strings.Count(logBuf.String(), "restarting oxidns with updated custom config"); got != restartsAfterSync || got != 2 {
			t.Fatalf("expected exactly 2 oxidns restarts (1 failed user + 1 active sync), got %d -> %d\nlogs:\n%s", restartsAfterSync, got, logBuf.String())
		}

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("expected clean shutdown, got: %v", err)
		}
	})
}

func TestMultiListenAddrReadiness(t *testing.T) {
	t.Run("probe_addrs_normalization", func(t *testing.T) {
		cases := []struct {
			name string
			cfg  config.Config
			want []string
		}{
			{
				name: "empty_default",
				cfg:  config.Config{DNSPort: 5353},
				want: []string{"127.0.0.1:5353"},
			},
			{
				name: "legacy_single_listen_addr",
				cfg:  config.Config{DNSPort: 5353, ListenAddr: "192.0.2.10"},
				want: []string{"192.0.2.10:5353"},
			},
			{
				name: "unspecified_v4",
				cfg:  config.Config{DNSPort: 5353, ListenAddr: "0.0.0.0", ListenAddrs: []string{"0.0.0.0"}},
				want: []string{"127.0.0.1:5353"},
			},
			{
				name: "unspecified_v6",
				cfg:  config.Config{DNSPort: 5353, ListenAddr: "::", ListenAddrs: []string{"::"}},
				want: []string{"[::1]:5353"},
			},
			{
				name: "multi_dual_stack",
				cfg: config.Config{
					DNSPort:     5353,
					ListenAddr:  "127.0.0.1",
					ListenAddrs: []string{"127.0.0.1", "192.0.2.10", "::1"},
				},
				want: []string{"127.0.0.1:5353", "192.0.2.10:5353", "[::1]:5353"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got := oxiDNSProbeAddrs(tc.cfg)
				if strings.Join(got, ",") != strings.Join(tc.want, ",") {
					t.Fatalf("oxiDNSProbeAddrs() = %v, want %v", got, tc.want)
				}
			})
		}
	})

	t.Run("checks_every_listen_addr_and_fails_if_second_unreachable", func(t *testing.T) {
		newSup := func(t *testing.T, check func(ctx context.Context, addr string) error) (*Supervisor, *syncBuffer) {
			t.Helper()
			tmp := t.TempDir()
			runDir := filepath.Join(tmp, "run")
			paths := render.RenderedPaths{
				UnboundConf: filepath.Join(runDir, "unbound.conf"),
				OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
				StagedDir:   filepath.Join(runDir, "custom"),
			}
			writeHelperConfig(t, paths.UnboundConf, map[string]string{})
			writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})
			seedEmptyCustomFiles(t, paths.StagedDir)

			cfg := config.Config{
				DNSPort:     15353,
				ListenAddr:  "127.0.0.1",
				ListenAddrs: []string{"127.0.0.1", "::1"},
				UnboundPort: 15301,
				WatchCustom: false,
				Paths: config.Paths{
					DataDir:    filepath.Join(tmp, "data"),
					CustomDir:  filepath.Join(tmp, "custom"),
					RunDir:     runDir,
					RulesDir:   filepath.Join(tmp, "rules"),
					UnboundBin: helperBinPath,
					OxiDNSBin:  helperBinPath,
				},
			}
			var logBuf syncBuffer
			sup := New(cfg, paths, &logBuf)
			sup.ReadyCheck = func(context.Context, string) error { return nil }
			sup.OxiDNSReadyCheck = check
			sup.ReadyTimeout = 250 * time.Millisecond
			sup.ReadyInterval = 20 * time.Millisecond
			sup.ShutdownTimeout = 2 * time.Second
			return sup, &logBuf
		}

		t.Run("all_addrs_ready", func(t *testing.T) {
			var (
				mu     sync.Mutex
				probed []string
			)
			sup, _ := newSup(t, func(_ context.Context, addr string) error {
				mu.Lock()
				probed = append(probed, addr)
				mu.Unlock()
				return nil
			})
			ctx, cancel := context.WithCancel(context.Background())
			errCh := make(chan error, 1)
			go func() { errCh <- sup.Run(ctx) }()
			cleanupSupervisor(t, cancel, errCh)

			waitForCondition(t, 2*time.Second, "both listen addrs probed", func() bool {
				mu.Lock()
				defer mu.Unlock()
				return len(probed) >= 2
			})
			cancel()
			if err := <-errCh; err != nil {
				t.Fatalf("expected clean shutdown, got: %v", err)
			}
			mu.Lock()
			got := append([]string(nil), probed...)
			mu.Unlock()
			want := []string{"127.0.0.1:15353", "[::1]:15353"}
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("OxiDNSReadyCheck probed %v, want %v", got, want)
			}
		})

		t.Run("second_addr_unreachable_fails_startup", func(t *testing.T) {
			sup, _ := newSup(t, func(_ context.Context, addr string) error {
				if addr == "[::1]:15353" {
					return errors.New("connection refused on second listener")
				}
				return nil
			})
			err := sup.Run(context.Background())
			if err == nil {
				t.Fatalf("expected startup readiness failure when second address is unreachable")
			}
			if !strings.Contains(err.Error(), "[::1]:15353") {
				t.Fatalf("expected error naming unreachable second address [::1]:15353, got: %v", err)
			}
		})
	})
}

func TestSupervisorStatusAndManualReloadUnderWatchDisabled(t *testing.T) {
	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	runDir := filepath.Join(tmp, "run")
	seedEmptyCustomFiles(t, customDir)
	origHosts := "192.0.2.10 ok.lan\n"
	if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte(origHosts), 0o644); err != nil {
		t.Fatal(err)
	}

	var reloadHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/reload":
			reloadHits.Add(1)
			w.WriteHeader(http.StatusOK)
		case "/api/readyz":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(runDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
		StagedDir:   filepath.Join(runDir, "custom"),
		BootMode:    BootModeNormal,
	}
	seedEmptyCustomFiles(t, paths.StagedDir)
	if err := os.WriteFile(filepath.Join(paths.StagedDir, "hosts.txt"), []byte(origHosts), 0o644); err != nil {
		t.Fatal(err)
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})

	cfg := config.Config{
		UnboundPort: 5301,
		CNAuto:      false,
		UseHosts:    true,
		WatchCustom: false,
		APIEnable:   true,
		APIListen:   srv.Listener.Addr().String(),
		Paths: config.Paths{
			DataDir:         filepath.Join(tmp, "data"),
			CustomDir:       customDir,
			RunDir:          runDir,
			UnboundBin:      helperBinPath,
			UnboundCheckBin: helperBinPath,
			OxiDNSBin:       helperBinPath,
		},
	}

	triggerCh := make(chan struct{}, 4)
	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(context.Context, string) error { return nil }
	sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
	sup.WatchInterval = 25 * time.Millisecond
	sup.WatchDebounce = 25 * time.Millisecond
	sup.ReloadSettle = 25 * time.Millisecond
	sup.ShutdownTimeout = 2 * time.Second
	sup.ReloadTrigger = triggerCh

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- sup.Run(ctx) }()
	cleanupSupervisor(t, cancel, errCh)

	waitForCondition(t, 2*time.Second, "initial status.json written", func() bool {
		st, err := ReadRuntimeStatus(runDir)
		return err == nil && st.Healthy && st.UnboundPID > 0 && st.OxiDNSPID > 0
	})

	st, err := ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if st.ControllerPID != os.Getpid() || st.WatchCustom || st.BootMode != BootModeNormal || st.State != StateHealthy {
		t.Fatalf("unexpected initial runtime status: %+v", st)
	}
	info, err := os.Stat(StatusFilePath(runDir))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("status.json mode = %04o, want 0644", info.Mode().Perm())
	}

	if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("BAD_RUNTIME broken.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	if hits := reloadHits.Load(); hits != 0 {
		t.Fatalf("WATCH_CUSTOM=no must not poll before trigger, got %d reload hits", hits)
	}
	st, err = ReadRuntimeStatus(runDir)
	if err != nil || !st.Healthy {
		t.Fatalf("expected untouched healthy status before manual trigger, got err=%v st=%+v", err, st)
	}

	triggerCh <- struct{}{}
	waitForCondition(t, 3*time.Second, "rejected hosts.txt persisted in status.json", func() bool {
		cur, err := ReadRuntimeStatus(runDir)
		if err != nil {
			return false
		}
		fs, ok := cur.CustomFiles["hosts.txt"]
		return !cur.Healthy && cur.State == StateDegraded && ok && fs.State == FileStateRejected && fs.Error != ""
	})

	if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte(origHosts), 0o644); err != nil {
		t.Fatal(err)
	}
	triggerCh <- struct{}{}
	waitForCondition(t, 3*time.Second, "reverted hosts.txt recovers status.json", func() bool {
		cur, err := ReadRuntimeStatus(runDir)
		if err != nil {
			return false
		}
		fs, ok := cur.CustomFiles["hosts.txt"]
		return cur.Healthy && cur.State == StateHealthy && ok && fs.State == FileStateOK && fs.Error == ""
	})

	if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("192.0.2.55 fixed.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	triggerCh <- struct{}{}
	waitForCondition(t, 3*time.Second, "valid hosts.txt reloaded on manual trigger", func() bool {
		cur, err := ReadRuntimeStatus(runDir)
		return err == nil && cur.Healthy && cur.LastReloadTrigger == "manual" && cur.LastReloadAt != "" && reloadHits.Load() >= 1
	})

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("expected clean shutdown, got: %v", err)
	}
}

func TestSupervisorStatusLKGRecoveryAndSIGHUPUpdatesOxiDNSPID(t *testing.T) {
	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	runDir := filepath.Join(tmp, "run")
	seedEmptyCustomFiles(t, customDir)
	if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("BAD_RUNTIME broken-on-disk.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	stagedDir := filepath.Join(runDir, "custom")
	seedEmptyCustomFiles(t, stagedDir)
	if err := os.WriteFile(filepath.Join(stagedDir, "hosts.txt"), []byte("192.0.2.10 lkg-ok.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(runDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
		StagedDir:   stagedDir,
		BootMode:    BootModeLKGFallback,
		LKGReason:   "boot validation failed on hosts.txt",
		LKGFiles:    []string{"hosts.txt", "unbound_custom.conf"},
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})

	cfg := config.Config{
		UnboundPort: 5301,
		CNAuto:      false,
		UseHosts:    true,
		WatchCustom: false,
		APIEnable:   false,
		Paths: config.Paths{
			DataDir:         filepath.Join(tmp, "data"),
			CustomDir:       customDir,
			RunDir:          runDir,
			UnboundBin:      helperBinPath,
			UnboundCheckBin: helperBinPath,
			OxiDNSBin:       helperBinPath,
		},
	}

	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(context.Context, string) error { return nil }
	sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
	sup.WatchInterval = 25 * time.Millisecond
	sup.WatchDebounce = 25 * time.Millisecond
	sup.ReloadSettle = 25 * time.Millisecond
	sup.ShutdownTimeout = 2 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- sup.Run(ctx) }()
	cleanupSupervisor(t, cancel, errCh)

	waitForCondition(t, 2*time.Second, "initial LKG status.json written", func() bool {
		st, err := ReadRuntimeStatus(runDir)
		return err == nil && !st.Healthy && st.LKGActive && st.BootMode == BootModeLKGFallback && st.OxiDNSPID > 0
	})

	initial, err := ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	initialOxiPID := initial.OxiDNSPID

	if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("192.0.2.66 sighup-recovered.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("send SIGHUP: %v", err)
	}

	waitForCondition(t, 4*time.Second, "SIGHUP reloads hosts.txt, updates OxiDNSPID, and clears LKGActive", func() bool {
		cur, err := ReadRuntimeStatus(runDir)
		return err == nil &&
			cur.Healthy &&
			cur.State == StateHealthy &&
			!cur.LKGActive &&
			cur.BootMode == BootModeLKGFallback &&
			cur.LastReloadTrigger == "sighup" &&
			cur.OxiDNSPID > 0 &&
			cur.OxiDNSPID != initialOxiPID
	})

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("expected clean shutdown, got: %v", err)
	}
}

func TestSupervisorWatchIdleTicksAvoidStatusDiskChurn(t *testing.T) {
	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	runDir := filepath.Join(tmp, "run")
	seedEmptyCustomFiles(t, customDir)

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(runDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
		StagedDir:   filepath.Join(runDir, "custom"),
		BootMode:    BootModeNormal,
	}
	seedEmptyCustomFiles(t, paths.StagedDir)
	writeHelperConfig(t, paths.UnboundConf, map[string]string{})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})

	cfg := config.Config{
		UnboundPort: 5301,
		CNAuto:      false,
		UseHosts:    true,
		WatchCustom: true,
		APIEnable:   false,
		Paths: config.Paths{
			DataDir:         filepath.Join(tmp, "data"),
			CustomDir:       customDir,
			RunDir:          runDir,
			UnboundBin:      helperBinPath,
			UnboundCheckBin: helperBinPath,
			OxiDNSBin:       helperBinPath,
		},
	}

	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(context.Context, string) error { return nil }
	sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
	sup.WatchInterval = 20 * time.Millisecond
	sup.WatchDebounce = 15 * time.Millisecond
	sup.ReloadSettle = 15 * time.Millisecond
	sup.ShutdownTimeout = 2 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- sup.Run(ctx) }()
	cleanupSupervisor(t, cancel, errCh)

	waitForCondition(t, 2*time.Second, "initial status.json written", func() bool {
		st, err := ReadRuntimeStatus(runDir)
		return err == nil && st.Healthy
	})

	beforeSt, err := ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	beforeInfo, err := os.Stat(StatusFilePath(runDir))
	if err != nil {
		t.Fatal(err)
	}

	time.Sleep(160 * time.Millisecond)

	afterSt, err := ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	afterInfo, err := os.Stat(StatusFilePath(runDir))
	if err != nil {
		t.Fatal(err)
	}
	if afterSt.UpdatedAt != beforeSt.UpdatedAt || !afterInfo.ModTime().Equal(beforeInfo.ModTime()) {
		t.Fatalf("idle WATCH_CUSTOM=yes ticks must not rewrite status.json: before=%s (%v), after=%s (%v)",
			beforeSt.UpdatedAt, beforeInfo.ModTime(), afterSt.UpdatedAt, afterInfo.ModTime())
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("expected clean shutdown, got: %v", err)
	}
}

func TestCustomWatcherUnlockedStagingAndRulesGenGuard(t *testing.T) {
	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	runDir := filepath.Join(tmp, "run")
	stagedDir := filepath.Join(runDir, "custom")
	seedEmptyCustomFiles(t, customDir)
	seedEmptyCustomFiles(t, stagedDir)

	origHosts := "192.0.2.10 v1.lan\n"
	if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte(origHosts), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedDir, "hosts.txt"), []byte(origHosts), 0o644); err != nil {
		t.Fatal(err)
	}

	origYAML := "initial-live-oxidns-yaml\n"
	oxiYAMLPath := filepath.Join(runDir, "oxidns.yaml")
	if err := os.WriteFile(oxiYAMLPath, []byte(origYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	enterMarker := filepath.Join(tmp, "stage1-entered")
	releaseGate := filepath.Join(tmp, "stage1-release")
	checkCountFile := filepath.Join(tmp, "check-count")
	oxiWrapper := writeTestScript(t, filepath.Join(tmp, "gated-oxi.sh"), fmt.Sprintf(`#!/bin/sh
if [ "$1" = "check" ]; then
  if [ ! -f %q ]; then
    echo "1" > %q
    echo "entered" > %q
    while [ ! -f %q ]; do
      sleep 0.02
    done
  else
    echo "2" >> %q
  fi
  exit 0
fi
exec %q "$@"
`, enterMarker, checkCountFile, enterMarker, releaseGate, checkCountFile, helperBinPath))

	var reloadHits atomic.Int32
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/reload" {
			reloadHits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer apiSrv.Close()

	cfg := config.Config{
		CNAuto:    false,
		UseHosts:  true,
		APIEnable: true,
		APIListen: apiSrv.Listener.Addr().String(),
		Paths: config.Paths{
			DataDir:   filepath.Join(tmp, "data"),
			CustomDir: customDir,
			RunDir:    runDir,
			OxiDNSBin: oxiWrapper,
		},
	}
	paths := render.RenderedPaths{
		OxiDNSYAML: oxiYAMLPath,
		StagedDir:  stagedDir,
	}

	var (
		logBuf   syncBuffer
		apiMu    sync.Mutex
		rulesGen atomic.Uint64
	)
	sup := New(cfg, paths, &logBuf)
	sup.ReloadTimeout = 5 * time.Second
	w := newCustomWatcher(sup, &logBuf, &apiMu, "127.0.0.1:5301", nil, nil, nil, false, nil, nil, nil)
	w.rulesGen = &rulesGen

	if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("192.0.2.20 v2.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customDir, "force_ttl_rules.txt"), []byte("gen-guard.example@@192.0.2.77\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		w.runPass(context.Background(), "sighup", true)
	}()

	waitForCondition(t, 2*time.Second, "staging entered unlocked check", func() bool {
		_, err := os.Stat(enterMarker)
		return err == nil
	})

	if !apiMu.TryLock() {
		t.Fatalf("expected apiMu to remain unlocked during PrepareStagedOxiDNS")
	}
	if got := string(mustReadFile(t, oxiYAMLPath)); got != origYAML {
		apiMu.Unlock()
		t.Fatalf("live oxidns.yaml mutated before apiMu promotion: %q", got)
	}
	rulesGen.Add(1)
	apiMu.Unlock()

	if err := os.WriteFile(releaseGate, []byte("go\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for reload pass after rulesGen bump\nlogs:\n%s", logBuf.String())
	}

	if !strings.Contains(logBuf.String(), "re-staging against updated rules") {
		t.Fatalf("expected re-stage log on rulesGen change, got:\n%s", logBuf.String())
	}
	if reloadHits.Load() != 1 {
		t.Fatalf("expected 1 /api/reload call after re-staging, got %d", reloadHits.Load())
	}
	if got := string(mustReadFile(t, oxiYAMLPath)); !strings.Contains(got, "gen-guard.example") {
		t.Fatalf("expected promoted oxidns.yaml containing gen-guard.example")
	}
	if got := string(mustReadFile(t, filepath.Join(stagedDir, "hosts.txt"))); !strings.Contains(got, "v2.lan") {
		t.Fatalf("expected promoted active hosts.txt containing v2.lan, got %q", got)
	}
}

func TestSupervisorQueuedEarlySIGHUPAndSIGUSR1ProcessedAfterBoot(t *testing.T) {
	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	rulesDir := filepath.Join(tmp, "rules")
	runDir := filepath.Join(tmp, "run")
	stagedDir := filepath.Join(runDir, "custom")
	seedEmptyCustomFiles(t, customDir)
	seedEmptyCustomFiles(t, stagedDir)
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "geoip.dat"), []byte("early-v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedDir, "hosts.txt"), []byte("192.0.2.10 boot.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("192.0.2.20 early-sighup.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	v2 := []byte("early-v2")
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

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer apiSrv.Close()

	oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(
		"#!/bin/sh\nif [ \"$1\" = \"export-dat\" ] || [ \"$1\" = \"check\" ]; then exit 0; fi\nexec %q \"$@\"\n",
		helperBinPath,
	))

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(runDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
		StagedDir:   stagedDir,
		BootMode:    BootModeNormal,
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})

	cfg := config.Config{
		UnboundPort: 5301,
		CNAuto:      true,
		UseHosts:    true,
		WatchCustom: false,
		Update:      config.UpdateNo,
		GeoIPURL:    mirror.URL + "/geoip.dat",
		APIEnable:   true,
		APIListen:   apiSrv.Listener.Addr().String(),
		Paths: config.Paths{
			DataDir:         filepath.Join(tmp, "data"),
			CustomDir:       customDir,
			RulesDir:        rulesDir,
			RunDir:          runDir,
			UnboundBin:      helperBinPath,
			UnboundCheckBin: helperBinPath,
			OxiDNSBin:       oxiWrapper,
		},
	}

	customSigCh := make(chan os.Signal, 1)
	ruleSigCh := make(chan os.Signal, 1)
	customSigCh <- syscall.SIGHUP
	ruleSigCh <- syscall.SIGUSR1

	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(context.Context, string) error { return nil }
	sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
	sup.ShutdownTimeout = 2 * time.Second
	sup.CustomSigCh = customSigCh
	sup.RuleSigCh = ruleSigCh

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- sup.Run(ctx) }()
	cleanupSupervisor(t, cancel, errCh)

	waitForCondition(t, 4*time.Second, "queued early SIGHUP and SIGUSR1 processed", func() bool {
		st, err := ReadRuntimeStatus(runDir)
		if err != nil {
			return false
		}
		gotGeoIP, _ := os.ReadFile(filepath.Join(rulesDir, "geoip.dat"))
		return st.Healthy &&
			st.LastReloadTrigger == "sighup" &&
			st.LastRuleSuccessAt != "" &&
			string(gotGeoIP) == string(v2)
	})

	if got := string(mustReadFile(t, filepath.Join(stagedDir, "hosts.txt"))); !strings.Contains(got, "early-sighup.lan") {
		t.Fatalf("expected early SIGHUP to promote hosts.txt, got %q", got)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("expected clean shutdown, got: %v", err)
	}
}

func TestCustomWatcherRestagesOnValidationFailureWhenRulesGenChanges(t *testing.T) {
	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	runDir := filepath.Join(tmp, "run")
	stagedDir := filepath.Join(runDir, "custom")
	seedEmptyCustomFiles(t, customDir)
	seedEmptyCustomFiles(t, stagedDir)
	if err := os.WriteFile(filepath.Join(stagedDir, "hosts.txt"), []byte("192.0.2.10 v1.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("192.0.2.20 valid-edit.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var (
		apiMu        sync.Mutex
		rulesGen     atomic.Uint64
		reloadHits   atomic.Int32
		checkCount   atomic.Int32
		bumpSignaled = make(chan struct{})
	)

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/reload" && r.Method == http.MethodPost {
			reloadHits.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer apiSrv.Close()

	firstCheckFailMarker := filepath.Join(tmp, "first-check-ran")
	oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi-fail-once.sh"), fmt.Sprintf(`#!/bin/sh
if [ "$1" = "check" ]; then
  if [ ! -f %q ]; then
    touch %q
    sleep 0.15
    echo "transient bad dat during check" >&2
    exit 1
  fi
  exit 0
fi
exec %q "$@"
`, firstCheckFailMarker, firstCheckFailMarker, helperBinPath))

	oxiYAMLPath := filepath.Join(runDir, "oxidns.yaml")
	writeHelperConfig(t, oxiYAMLPath, map[string]string{})
	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(runDir, "unbound.conf"),
		OxiDNSYAML:  oxiYAMLPath,
		StagedDir:   stagedDir,
		BootMode:    BootModeNormal,
	}
	cfg := config.Config{
		ListenAddr:  "127.0.0.1",
		ListenAddrs: []string{"127.0.0.1"},
		DNSPort:     5353,
		UnboundPort: 5301,
		UseHosts:    true,
		APIEnable:   true,
		APIListen:   apiSrv.Listener.Addr().String(),
		Paths: config.Paths{
			DataDir:   filepath.Join(tmp, "data"),
			CustomDir: customDir,
			RunDir:    runDir,
			OxiDNSBin: oxiWrapper,
		},
	}

	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReloadTimeout = 5 * time.Second
	status := newStatusStore(runDir, paths, os.Getpid(), false, &logBuf)
	_ = status.InitAndWrite(time.Now().UTC(), 100, 200)
	w := newCustomWatcher(sup, &logBuf, &apiMu, "127.0.0.1:5301", nil, nil, nil, false, nil, nil, status)
	w.rulesGen = &rulesGen

	go func() {
		waitForCondition(t, 2*time.Second, "first check started", func() bool {
			_, err := os.Stat(firstCheckFailMarker)
			return err == nil
		})
		apiMu.Lock()
		rulesGen.Add(1)
		checkCount.Add(1)
		apiMu.Unlock()
		close(bumpSignaled)
	}()

	w.runPass(context.Background(), "sighup", true)
	<-bumpSignaled

	if reloadHits.Load() != 1 {
		t.Fatalf("expected re-stage and 1 /api/reload after rulesGen bump on staging failure, got %d\nlogs:\n%s", reloadHits.Load(), logBuf.String())
	}
	st, err := ReadRuntimeStatus(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Healthy || st.CustomFiles["hosts.txt"].State != FileStateOK {
		t.Fatalf("expected healthy status with hosts.txt ok (not pinned rejected), got: %+v", st)
	}
	if got := string(mustReadFile(t, filepath.Join(stagedDir, "hosts.txt"))); !strings.Contains(got, "valid-edit.lan") {
		t.Fatalf("expected valid-edit.lan promoted, got %q", got)
	}
}

func TestSupervisorClosedExternalSignalChannelsDoNotSpin(t *testing.T) {
	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	rulesDir := filepath.Join(tmp, "rules")
	runDir := filepath.Join(tmp, "run")
	stagedDir := filepath.Join(runDir, "custom")
	seedEmptyCustomFiles(t, customDir)
	seedEmptyCustomFiles(t, stagedDir)
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(runDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
		StagedDir:   stagedDir,
		BootMode:    BootModeNormal,
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})
	cfg := config.Config{
		UnboundPort: 5301,
		CNAuto:      true,
		WatchCustom: false,
		Update:      config.UpdateNo,
		Paths: config.Paths{
			DataDir:    filepath.Join(tmp, "data"),
			CustomDir:  customDir,
			RulesDir:   rulesDir,
			RunDir:     runDir,
			UnboundBin: helperBinPath,
			OxiDNSBin:  helperBinPath,
		},
	}

	customSigCh := make(chan os.Signal)
	ruleSigCh := make(chan os.Signal)
	close(customSigCh)
	close(ruleSigCh)

	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(context.Context, string) error { return nil }
	sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
	sup.ShutdownTimeout = 2 * time.Second
	sup.CustomSigCh = customSigCh
	sup.RuleSigCh = ruleSigCh

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- sup.Run(ctx) }()
	cleanupSupervisor(t, cancel, errCh)

	waitForCondition(t, 2*time.Second, "status written", func() bool {
		_, err := ReadRuntimeStatus(runDir)
		return err == nil
	})
	time.Sleep(150 * time.Millisecond)

	if strings.Contains(logBuf.String(), "received sighup reload trigger") {
		t.Fatalf("closed CustomSigCh triggered spurious reload:\n%s", logBuf.String())
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("expected clean shutdown with closed signal channels, got: %v", err)
	}
}

func TestSupervisorAPIOffReadinessRollbackPinsToPreventRestartStormAndRecoversOnSIGHUP(t *testing.T) {
	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	runDir := filepath.Join(tmp, "run")
	stagedDir := filepath.Join(runDir, "custom")
	seedEmptyCustomFiles(t, customDir)
	seedEmptyCustomFiles(t, stagedDir)
	if err := os.WriteFile(filepath.Join(stagedDir, "hosts.txt"), []byte("192.0.2.10 v1.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("192.0.2.10 v1.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(runDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
		StagedDir:   stagedDir,
		BootMode:    BootModeNormal,
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})

	cfg := config.Config{
		ListenAddr:  "127.0.0.1",
		ListenAddrs: []string{"127.0.0.1"},
		DNSPort:     5353,
		UnboundPort: 5301,
		UseHosts:    true,
		WatchCustom: true,
		APIEnable:   false,
		Paths: config.Paths{
			DataDir:         filepath.Join(tmp, "data"),
			CustomDir:       customDir,
			RunDir:          runDir,
			UnboundBin:      helperBinPath,
			UnboundCheckBin: helperBinPath,
			OxiDNSBin:       helperBinPath,
		},
	}

	var failCandidate atomic.Bool
	failCandidate.Store(true)

	customSigCh := make(chan os.Signal, 1)
	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(context.Context, string) error { return nil }
	sup.ReadyTimeout = 100 * time.Millisecond
	sup.ReadyInterval = 15 * time.Millisecond
	sup.OxiDNSReadyCheck = func(context.Context, string) error {
		raw, _ := os.ReadFile(filepath.Join(stagedDir, "hosts.txt"))
		if failCandidate.Load() && strings.Contains(string(raw), "transient-retry.lan") {
			return errors.New("transient readiness timeout")
		}
		return nil
	}
	sup.WatchInterval = 30 * time.Millisecond
	sup.WatchDebounce = 20 * time.Millisecond
	sup.ReloadSettle = 20 * time.Millisecond
	sup.ShutdownTimeout = 2 * time.Second
	sup.CustomSigCh = customSigCh

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- sup.Run(ctx) }()
	cleanupSupervisor(t, cancel, errCh)

	waitForCondition(t, 2*time.Second, "initial healthy status", func() bool {
		st, err := ReadRuntimeStatus(runDir)
		return err == nil && st.Healthy
	})

	if err := os.WriteFile(filepath.Join(customDir, "hosts.txt"), []byte("192.0.2.20 transient-retry.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	waitForCondition(t, 4*time.Second, "rolled back and pinned rejected to avoid restart storm", func() bool {
		st, err := ReadRuntimeStatus(runDir)
		return err == nil && !st.Healthy && st.CustomFiles["hosts.txt"].State == FileStateRejected
	})

	restartsBefore := strings.Count(logBuf.String(), "restarting oxidns with updated custom config")
	time.Sleep(250 * time.Millisecond)
	if got := strings.Count(logBuf.String(), "restarting oxidns with updated custom config"); got != restartsBefore {
		t.Fatalf("expected pinned edit to stop restarting oxidns under API_ENABLE=no, got %d -> %d", restartsBefore, got)
	}

	failCandidate.Store(false)
	customSigCh <- syscall.SIGHUP

	waitForCondition(t, 4*time.Second, "SIGHUP unpins and applies edit once readiness succeeds", func() bool {
		st, err := ReadRuntimeStatus(runDir)
		if err != nil {
			return false
		}
		got, _ := os.ReadFile(filepath.Join(stagedDir, "hosts.txt"))
		return st.Healthy &&
			st.CustomFiles["hosts.txt"].State == FileStateOK &&
			strings.Contains(string(got), "transient-retry.lan")
	})

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("expected clean shutdown, got: %v", err)
	}
}

func TestCustomWatcherSIGHUPRehashesUnchangedStat(t *testing.T) {
	tmp := t.TempDir()
	customDir := filepath.Join(tmp, "custom")
	runDir := filepath.Join(tmp, "run")
	seedEmptyCustomFiles(t, customDir)

	hostsPath := filepath.Join(customDir, "hosts.txt")
	origContent := "192.0.2.10 alpha.sodadns.test\n"
	nextContent := "192.0.2.20 bravo.sodadns.test\n"
	if len(origContent) != len(nextContent) {
		t.Fatalf("test setup error: content lengths differ (%d vs %d)", len(origContent), len(nextContent))
	}
	if err := os.WriteFile(hostsPath, []byte(origContent), 0o644); err != nil {
		t.Fatal(err)
	}
	origInfo, err := os.Stat(hostsPath)
	if err != nil {
		t.Fatal(err)
	}

	var reloadCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/reload":
			reloadCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		case strings.HasPrefix(r.URL.Path, "/api/plugins/") && strings.HasSuffix(r.URL.Path, "/reload"):
			reloadCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(r.URL.Path, "/flush") || r.URL.Path == "/api/readyz":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	paths := render.RenderedPaths{
		UnboundConf: filepath.Join(runDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
		StagedDir:   filepath.Join(runDir, "custom"),
	}
	writeHelperConfig(t, paths.UnboundConf, map[string]string{})
	writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{})
	seedEmptyCustomFiles(t, paths.StagedDir)
	if err := os.WriteFile(filepath.Join(paths.StagedDir, "hosts.txt"), []byte(origContent), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.Config{
		DNSPort:     15353,
		ListenAddr:  "127.0.0.1",
		UnboundPort: 15301,
		UseHosts:    true,
		WatchCustom: true,
		APIEnable:   true,
		APIListen:   srv.Listener.Addr().String(),
		Paths: config.Paths{
			DataDir:    filepath.Join(tmp, "data"),
			CustomDir:  customDir,
			RunDir:     runDir,
			RulesDir:   filepath.Join(tmp, "rules"),
			UnboundBin: helperBinPath,
			OxiDNSBin:  helperBinPath,
		},
	}

	customSigCh := make(chan os.Signal, 2)
	var logBuf syncBuffer
	sup := New(cfg, paths, &logBuf)
	sup.ReadyCheck = func(context.Context, string) error { return nil }
	sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
	sup.WatchInterval = 25 * time.Millisecond
	sup.WatchDebounce = 20 * time.Millisecond
	sup.ShutdownTimeout = 2 * time.Second
	sup.CustomSigCh = customSigCh

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- sup.Run(ctx) }()
	cleanupSupervisor(t, cancel, errCh)

	waitForCondition(t, 2*time.Second, "initial status written", func() bool {
		st, err := ReadRuntimeStatus(runDir)
		return err == nil && st.Healthy
	})

	if err := os.WriteFile(hostsPath, []byte(nextContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(hostsPath, origInfo.ModTime(), origInfo.ModTime()); err != nil {
		t.Fatal(err)
	}

	customSigCh <- syscall.SIGHUP

	waitForCondition(t, 3*time.Second, "SIGHUP reloads same-size same-mtime file", func() bool {
		got, _ := os.ReadFile(filepath.Join(paths.StagedDir, "hosts.txt"))
		return string(got) == nextContent && reloadCalls.Load() >= 1
	})

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("expected clean shutdown, got: %v", err)
	}
}

func TestCustomWatcherAsyncReloadRollbackReappliesPreviousConfig(t *testing.T) {
	t.Run("rollback_reloads_prev_via_api_without_restarting_process", func(t *testing.T) {
		tmp := t.TempDir()
		customDir := filepath.Join(tmp, "custom")
		runDir := filepath.Join(tmp, "run")
		seedEmptyCustomFiles(t, customDir)

		paths := render.RenderedPaths{
			UnboundConf: filepath.Join(runDir, "unbound.conf"),
			OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
			StagedDir:   filepath.Join(runDir, "custom"),
		}
		writeHelperConfig(t, paths.UnboundConf, map[string]string{})
		writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{"TAG": "v0"})
		seedEmptyCustomFiles(t, paths.StagedDir)

		var (
			mu                sync.Mutex
			reloadCalls       int
			observedYAML      []string
			lastReloadFailed  bool
			rollbackReloadHit bool
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch r.URL.Path {
			case "/api/reload":
				reloadCalls++
				raw, _ := os.ReadFile(paths.OxiDNSYAML)
				content := string(raw)
				observedYAML = append(observedYAML, content)
				if strings.Contains(content, "bad-runtime.example") {
					lastReloadFailed = true
				} else {
					lastReloadFailed = false
					if reloadCalls >= 3 {
						rollbackReloadHit = true
					}
				}
				w.WriteHeader(http.StatusAccepted)
			case "/api/reload/status":
				if lastReloadFailed {
					fmt.Fprintf(w, `{"status":"failed","pending":false,"in_progress":false,"last_completed_ms":%d,"last_error":"runtime bind failed","running_version":"v%d"}`, reloadCalls*100, reloadCalls)
					return
				}
				fmt.Fprintf(w, `{"status":"ok","pending":false,"in_progress":false,"last_completed_ms":%d,"last_error":null,"running_version":"v%d"}`, reloadCalls*100, reloadCalls)
			case "/api/readyz":
				w.WriteHeader(http.StatusOK)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
		oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(
			"#!/bin/sh\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
			oxidnsPIDLog, helperBinPath,
		))

		cfg := config.Config{
			DNSPort:     15353,
			ListenAddr:  "127.0.0.1",
			UnboundPort: 15301,
			WatchCustom: true,
			APIEnable:   true,
			APIListen:   srv.Listener.Addr().String(),
			Paths: config.Paths{
				CustomDir:  customDir,
				RunDir:     runDir,
				RulesDir:   filepath.Join(tmp, "rules"),
				UnboundBin: helperBinPath,
				OxiDNSBin:  oxiWrapper,
			},
		}

		var logBuf syncBuffer
		sup := New(cfg, paths, &logBuf)
		sup.ReadyCheck = func(context.Context, string) error { return nil }
		sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
		sup.WatchInterval = 20 * time.Millisecond
		sup.WatchDebounce = 20 * time.Millisecond
		sup.ReloadSettle = 15 * time.Millisecond
		sup.ShutdownTimeout = 2 * time.Second

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- sup.Run(ctx) }()
		cleanupSupervisor(t, cancel, errCh)

		waitForCondition(t, 2*time.Second, "oxidns initial start", func() bool {
			return len(readLines(oxidnsPIDLog)) == 1
		})

		if err := os.WriteFile(filepath.Join(customDir, "force_ttl_rules.txt"), []byte("good-prev.example@@192.0.2.10\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 3*time.Second, "baseline good reload", func() bool {
			return strings.Contains(logBuf.String(), "hot-reloaded oxidns config via /api/reload")
		})

		if err := os.WriteFile(filepath.Join(customDir, "force_ttl_rules.txt"), []byte("bad-runtime.example@@192.0.2.11\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 3*time.Second, "rollback re-applies previous config via /api/reload", func() bool {
			mu.Lock()
			defer mu.Unlock()
			return rollbackReloadHit
		})

		mu.Lock()
		lastYAML := observedYAML[len(observedYAML)-1]
		mu.Unlock()
		if !strings.Contains(lastYAML, "good-prev.example") || strings.Contains(lastYAML, "bad-runtime.example") {
			t.Fatalf("expected rollback /api/reload to load good-prev.example, got:\n%s", lastYAML)
		}
		if gotPIDs := len(readLines(oxidnsPIDLog)); gotPIDs != 1 {
			t.Fatalf("expected zero process restarts when rollback /api/reload succeeds, got %d PIDs", gotPIDs)
		}

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("expected clean shutdown, got: %v", err)
		}
	})

	t.Run("rollback_falls_back_to_restart_when_rollback_reload_also_fails", func(t *testing.T) {
		tmp := t.TempDir()
		customDir := filepath.Join(tmp, "custom")
		runDir := filepath.Join(tmp, "run")
		seedEmptyCustomFiles(t, customDir)

		paths := render.RenderedPaths{
			UnboundConf: filepath.Join(runDir, "unbound.conf"),
			OxiDNSYAML:  filepath.Join(runDir, "oxidns.yaml"),
			StagedDir:   filepath.Join(runDir, "custom"),
		}
		writeHelperConfig(t, paths.UnboundConf, map[string]string{})
		writeHelperConfig(t, paths.OxiDNSYAML, map[string]string{"TAG": "v0"})
		seedEmptyCustomFiles(t, paths.StagedDir)

		var (
			mu         sync.Mutex
			failAlways bool
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			switch r.URL.Path {
			case "/api/reload":
				w.WriteHeader(http.StatusAccepted)
			case "/api/reload/status":
				if failAlways {
					_, _ = w.Write([]byte(`{"status":"failed","pending":false,"in_progress":false,"last_completed_ms":200,"last_error":"wedged reload","running_version":"v1"}`))
					return
				}
				_, _ = w.Write([]byte(`{"status":"ok","pending":false,"in_progress":false,"last_completed_ms":100,"last_error":null,"running_version":"v1"}`))
			case "/api/readyz":
				w.WriteHeader(http.StatusOK)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		oxidnsPIDLog := filepath.Join(tmp, "oxidns-pids.log")
		oxiWrapper := writeTestScript(t, filepath.Join(tmp, "fake-oxi.sh"), fmt.Sprintf(
			"#!/bin/sh\nHELPER_PID_LOG=%q exec %q \"$@\"\n",
			oxidnsPIDLog, helperBinPath,
		))

		cfg := config.Config{
			DNSPort:     15353,
			ListenAddr:  "127.0.0.1",
			UnboundPort: 15301,
			WatchCustom: true,
			APIEnable:   true,
			APIListen:   srv.Listener.Addr().String(),
			Paths: config.Paths{
				CustomDir:  customDir,
				RunDir:     runDir,
				RulesDir:   filepath.Join(tmp, "rules"),
				UnboundBin: helperBinPath,
				OxiDNSBin:  oxiWrapper,
			},
		}

		var logBuf syncBuffer
		sup := New(cfg, paths, &logBuf)
		sup.ReadyCheck = func(context.Context, string) error { return nil }
		sup.OxiDNSReadyCheck = func(context.Context, string) error { return nil }
		sup.WatchInterval = 20 * time.Millisecond
		sup.WatchDebounce = 20 * time.Millisecond
		sup.ReloadSettle = 15 * time.Millisecond
		sup.ShutdownTimeout = 2 * time.Second

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() { errCh <- sup.Run(ctx) }()
		cleanupSupervisor(t, cancel, errCh)

		waitForCondition(t, 2*time.Second, "oxidns initial start", func() bool {
			return len(readLines(oxidnsPIDLog)) == 1
		})

		if err := os.WriteFile(filepath.Join(customDir, "force_ttl_rules.txt"), []byte("good-prev.example@@192.0.2.10\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 3*time.Second, "baseline good reload", func() bool {
			return strings.Contains(logBuf.String(), "hot-reloaded oxidns config via /api/reload")
		})

		mu.Lock()
		failAlways = true
		mu.Unlock()
		if err := os.WriteFile(filepath.Join(customDir, "force_ttl_rules.txt"), []byte("bad-wedged.example@@192.0.2.11\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		waitForCondition(t, 3*time.Second, "fallback restart after rollback reload failure", func() bool {
			return len(readLines(oxidnsPIDLog)) >= 2
		})

		if gotYAML := string(mustReadFile(t, paths.OxiDNSYAML)); !strings.Contains(gotYAML, "good-prev.example") || strings.Contains(gotYAML, "bad-wedged.example") {
			t.Fatalf("expected oxidns.yaml restored to good-prev.example, got:\n%s", gotYAML)
		}

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("expected clean shutdown, got: %v", err)
		}
	})
}
