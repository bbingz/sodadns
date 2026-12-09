package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/bbingz/sodadns/internal/probe"
	"github.com/bbingz/sodadns/internal/supervisor"
)

func TestHelperProcess(t *testing.T) {
	if os.Getenv("SODADNS_HELPER_PROCESS") != "1" {
		return
	}

	sep := -1
	for i, arg := range os.Args {
		if arg == "--" {
			sep = i
			break
		}
	}
	if sep < 0 || sep+1 >= len(os.Args) {
		os.Exit(2)
	}

	role := os.Args[sep+1]
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)

	switch role {
	case "fake-unbound":
		port := os.Getenv("SODADNS_HELPER_UB_PORT")
		pc, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", port))
		if err != nil {
			fmt.Fprintf(os.Stderr, "fake-unbound listen: %v\n", err)
			os.Exit(1)
		}
		defer pc.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 512)
			for {
				n, addr, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				if resp := buildDNSReply(buf[:n], probe.RcodeNoError, []mockRR{{
					qtype: probe.TypeA,
					ttl:   60,
					rdata: []byte{127, 0, 0, 1},
				}}); len(resp) > 0 {
					_, _ = pc.WriteTo(resp, addr)
				}
			}
		}()

		<-sigCh
		_ = pc.Close()
		<-done
		os.Exit(0)

	case "fake-oxidns":
		var cfgPath string
		for i := sep + 2; i < len(os.Args)-1; i++ {
			if os.Args[i] == "-c" {
				cfgPath = os.Args[i+1]
				break
			}
		}
		if filepath.Base(cfgPath) == "probe.yaml" {
			raw, _ := os.ReadFile(cfgPath)
			listenAddr := extractTestYAMLAPIListen(string(raw))
			if listenAddr == "" {
				os.Exit(1)
			}
			ln, err := net.Listen("tcp", listenAddr)
			if err != nil {
				fmt.Fprintf(os.Stderr, "fake-oxidns probe listen: %v\n", err)
				os.Exit(1)
			}
			mux := http.NewServeMux()
			mux.HandleFunc("/api/readyz", func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			})
			srv := &http.Server{Handler: mux}
			go func() { _ = srv.Serve(ln) }()
			<-sigCh
			_ = ln.Close()
			os.Exit(0)
		}
		if marker := os.Getenv("SODADNS_HELPER_OXIDNS_MARKER"); marker != "" {
			_ = os.WriteFile(marker, []byte("started"), 0o644)
		}
		if os.Getenv("SODADNS_HELPER_CRASH") == "1" {
			fmt.Fprintln(os.Stderr, "simulated oxidns crash")
			os.Exit(7)
		}
		<-sigCh
		os.Exit(0)

	default:
		os.Exit(2)
	}
}

func extractTestYAMLAPIListen(raw string) string {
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

func TestVersionSubcommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"version"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%q)", code, stderr.String())
	}
	want := fmt.Sprintf("sodadns %s\n", version)
	if stdout.String() != want {
		t.Fatalf("stdout = %q, want %q", stdout.String(), want)
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr, got %q", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"version", "extra"}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit 2 on extra args, got %d", code)
	}
}

func TestUsageAndUnknownCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runCLI(nil, &stdout, &stderr); code != 2 {
		t.Fatalf("no args: expected exit 2, got %d", code)
	}
	for _, cmd := range []string{"version", "render", "run", "status", "test", "bench"} {
		if !strings.Contains(stderr.String(), cmd) {
			t.Errorf("usage missing command %q:\n%s", cmd, stderr.String())
		}
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"--help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("--help: expected exit 0, got %d", code)
	}
	if !strings.Contains(stdout.String(), "Usage: sodadns") {
		t.Fatalf("--help stdout missing usage: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"bogus"}, &stdout, &stderr); code != 2 {
		t.Fatalf("unknown cmd: expected exit 2, got %d", code)
	}
	if !strings.Contains(stderr.String(), `unknown command "bogus"`) {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
}

func TestLoadProbeDefaults(t *testing.T) {
	t.Run("listen_addr_variants", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
			set  bool
			want string
		}{
			{name: "unset", set: false, want: "127.0.0.1"},
			{name: "loopback_v4", raw: "127.0.0.1", set: true, want: "127.0.0.1"},
			{name: "specific_v4", raw: "192.0.2.10", set: true, want: "192.0.2.10"},
			{name: "unspecified_v4", raw: "0.0.0.0", set: true, want: "127.0.0.1"},
			{name: "unspecified_v6", raw: "::", set: true, want: "::1"},
			{name: "loopback_v6", raw: "::1", set: true, want: "::1"},
			{name: "bracketed_v6", raw: " [::1] ", set: true, want: "::1"},
			{name: "invalid_ip", raw: "not-an-ip", set: true, want: "127.0.0.1"},
			{name: "multi_v4_v6", raw: "127.0.0.1,::1", set: true, want: "127.0.0.1"},
			{name: "multi_bracketed_v6_first", raw: "[::1],127.0.0.1", set: true, want: "::1"},
			{name: "multi_lan_dual_stack", raw: "192.168.1.2,fd00::2", set: true, want: "192.168.1.2"},
			{name: "multi_invalid_wildcard_mix", raw: "0.0.0.0,127.0.0.1", set: true, want: "127.0.0.1"},
			{name: "multi_invalid_v6_wildcard_mix", raw: "::,::1", set: true, want: "127.0.0.1"},
			{name: "multi_invalid_empty_segment", raw: "192.168.1.2,", set: true, want: "127.0.0.1"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("LISTEN_ADDR", tc.raw)
				if !tc.set {
					_ = os.Unsetenv("LISTEN_ADDR")
				}
				got := loadProbeDefaults().ListenAddr
				if got != tc.want {
					t.Fatalf("LISTEN_ADDR=%q (set=%v) -> ListenAddr=%q, want %q", tc.raw, tc.set, got, tc.want)
				}
			})
		}
	})

	t.Run("dnssec_bad_domain_default", func(t *testing.T) {
		cases := []struct {
			raw  string
			want string
		}{
			{raw: "", want: ""},
			{raw: "no", want: ""},
			{raw: "false", want: ""},
			{raw: "yes", want: "dnssec-failed.org"},
			{raw: "true", want: "dnssec-failed.org"},
			{raw: "1", want: "dnssec-failed.org"},
			{raw: "ON", want: "dnssec-failed.org"},
		}
		for _, tc := range cases {
			t.Setenv("DNSSEC", tc.raw)
			got := loadProbeDefaults().DNSSECBadDomain
			if got != tc.want {
				t.Errorf("DNSSEC=%q -> DNSSECBadDomain=%q, want %q", tc.raw, got, tc.want)
			}
		}
	})

	t.Run("cnauto_overseas_domain_default", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
			set  bool
			want string
		}{
			{name: "unset", set: false, want: probe.DefaultOverseasDomain},
			{name: "yes", raw: "yes", set: true, want: probe.DefaultOverseasDomain},
			{name: "true", raw: "true", set: true, want: probe.DefaultOverseasDomain},
			{name: "one", raw: "1", set: true, want: probe.DefaultOverseasDomain},
			{name: "on_upper", raw: " ON ", set: true, want: probe.DefaultOverseasDomain},
			{name: "no", raw: "no", set: true, want: ""},
			{name: "false", raw: "false", set: true, want: ""},
			{name: "zero", raw: "0", set: true, want: ""},
			{name: "off_upper", raw: " OFF ", set: true, want: ""},
			{name: "invalid", raw: "maybe", set: true, want: probe.DefaultOverseasDomain},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("CNAUTO", tc.raw)
				if !tc.set {
					_ = os.Unsetenv("CNAUTO")
				}
				got := loadProbeDefaults().OverseasDomain
				if got != tc.want {
					t.Errorf("CNAUTO=%q (set=%v) -> OverseasDomain=%q, want %q", tc.raw, tc.set, got, tc.want)
				}
			})
		}
	})
}

func TestRenderSubcommand(t *testing.T) {
	envDir := t.TempDir()
	dataDir := filepath.Join(envDir, "data")
	runDir := filepath.Join(envDir, "run")
	defaultsDir := filepath.Join(envDir, "defaults")
	if err := os.MkdirAll(defaultsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(defaultsDir, "root.hints"), []byte(". 3600000 NS A.ROOT-SERVERS.NET.\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("DATA_DIR", dataDir)
	t.Setenv("RUN_DIR", runDir)
	t.Setenv("DEFAULTS_DIR", defaultsDir)
	t.Setenv("CNAUTO", "no")
	t.Setenv("DNSPORT", "15353")
	t.Setenv("UNBOUND_PORT", "15301")

	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"render"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("render failed: code=%d stderr=%q", code, stderr.String())
	}

	out := stdout.String()
	for _, needle := range []string{
		filepath.Join(runDir, "unbound.conf"),
		filepath.Join(runDir, "oxidns.yaml"),
		"threads=",
		"slabs=",
		"outgoing-range=",
		"num-queries-per-thread=",
		"oxidns-cache=",
		"target-nofile=",
	} {
		if !strings.Contains(out, needle) {
			t.Errorf("render stdout missing %q:\n%s", needle, out)
		}
	}

	if _, err := os.Stat(filepath.Join(runDir, "unbound.conf")); err != nil {
		t.Fatalf("unbound.conf not materialized: %v", err)
	}
	if _, err := os.Stat(filepath.Join(runDir, "oxidns.yaml")); err != nil {
		t.Fatalf("oxidns.yaml not materialized: %v", err)
	}

	t.Run("plain_render_refuses_overwrite_existing_run_dir", func(t *testing.T) {
		stagedHosts := filepath.Join(runDir, "custom", "hosts.txt")
		origHosts, err := os.ReadFile(stagedHosts)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dataDir, "custom", "hosts.txt"), []byte("not-an-ip broken.lan\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = os.WriteFile(filepath.Join(dataDir, "custom", "hosts.txt"), origHosts, 0o644)
		}()

		var outBuf, errBuf bytes.Buffer
		if code := runCLI([]string{"render"}, &outBuf, &errBuf); code != 1 {
			t.Fatalf("expected plain render on populated RUN_DIR to exit 1, got %d (stderr=%q)", code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "refusing to overwrite") {
			t.Fatalf("expected refusal message, got %q", errBuf.String())
		}
		afterHosts, err := os.ReadFile(stagedHosts)
		if err != nil {
			t.Fatal(err)
		}
		if string(afterHosts) != string(origHosts) {
			t.Fatalf("plain render clobbered live RunDir/custom/hosts.txt: %q", string(afterHosts))
		}
	})

	t.Run("validate_passes", func(t *testing.T) {
		okCheck := writeExecScript(t, filepath.Join(envDir, "ok-check.sh"), "#!/bin/sh\nexit 0\n")
		oxiOK := writeExecScript(t, filepath.Join(envDir, "ok-oxi.sh"), fmt.Sprintf(
			"#!/bin/sh\nif [ \"$1\" = \"start\" ]; then shift; exec %q -test.run=^TestHelperProcess$ -- fake-oxidns \"$@\"; fi\nexit 0\n",
			os.Args[0],
		))
		t.Setenv("SODADNS_HELPER_PROCESS", "1")
		t.Setenv("UNBOUND_CHECK_BIN", okCheck)
		t.Setenv("OXIDNS_BIN", oxiOK)

		var outBuf, errBuf bytes.Buffer
		if code := runCLI([]string{"render", "--validate"}, &outBuf, &errBuf); code != 0 {
			t.Fatalf("render --validate expected exit 0, got %d (stderr=%q)", code, errBuf.String())
		}
		if !strings.Contains(outBuf.String(), "validated: ok") {
			t.Fatalf("expected validated: ok in stdout, got %q", outBuf.String())
		}
		if !strings.Contains(outBuf.String(), "(planned, not written)") {
			t.Fatalf("expected (planned, not written) in render --validate stdout, got %q", outBuf.String())
		}
	})

	t.Run("validate_fails", func(t *testing.T) {
		okCheck := writeExecScript(t, filepath.Join(envDir, "ok-ub.sh"), "#!/bin/sh\nexit 0\n")
		failCheck := writeExecScript(t, filepath.Join(envDir, "fail-oxi.sh"), "#!/bin/sh\necho 'bad yaml syntax' >&2\nexit 1\n")
		t.Setenv("UNBOUND_CHECK_BIN", okCheck)
		t.Setenv("OXIDNS_BIN", failCheck)

		var outBuf, errBuf bytes.Buffer
		if code := runCLI([]string{"render", "--validate"}, &outBuf, &errBuf); code != 1 {
			t.Fatalf("render --validate expected exit 1, got %d", code)
		}
		if !strings.Contains(errBuf.String(), "bad yaml syntax") {
			t.Fatalf("expected validator stderr in output, got %q", errBuf.String())
		}
	})

	t.Run("legacy_warnings_emitted_and_exit_zero", func(t *testing.T) {
		legacyDir := t.TempDir()
		legacyData := filepath.Join(legacyDir, "data")
		legacyRun := filepath.Join(legacyDir, "run")
		if err := os.MkdirAll(legacyData, 0o755); err != nil {
			t.Fatal(err)
		}
		legacyFile := filepath.Join(legacyData, "force_cn_list.txt")
		if err := os.WriteFile(legacyFile, []byte("example.cn\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		t.Setenv("DATA_DIR", legacyData)
		t.Setenv("RUN_DIR", legacyRun)
		t.Setenv("SERVER_IP", "192.0.2.5")
		t.Setenv("CUSTOM_FORWARD", "udp://192.0.2.53:53")
		t.Setenv("AUTO_FORWARD", "no")
		t.Setenv("RULES_TTL", "7")

		var outBuf, errBuf bytes.Buffer
		if code := runCLI([]string{"render"}, &outBuf, &errBuf); code != 0 {
			t.Fatalf("render with legacy env/file expected exit 0, got %d (stderr=%q)", code, errBuf.String())
		}
		errStr := errBuf.String()
		for _, want := range []string{
			"sodadns: warning:",
			"SERVER_IP",
			"force_cn_list.txt",
		} {
			if !strings.Contains(errStr, want) {
				t.Errorf("stderr missing legacy warning %q:\n%s", want, errStr)
			}
		}
		for _, notLegacy := range []string{"CUSTOM_FORWARD", "AUTO_FORWARD", "RULES_TTL"} {
			if strings.Contains(errStr, notLegacy) {
				t.Errorf("stderr must not emit legacy warning for %q:\n%s", notLegacy, errStr)
			}
		}
	})

	t.Run("invalid_config", func(t *testing.T) {
		t.Setenv("DNSPORT", "not-a-port")
		var outBuf, errBuf bytes.Buffer
		if code := runCLI([]string{"render"}, &outBuf, &errBuf); code != 1 {
			t.Fatalf("expected exit 1 on invalid config, got %d", code)
		}
		if !strings.Contains(errBuf.String(), "DNSPORT") {
			t.Fatalf("expected DNSPORT error, got %q", errBuf.String())
		}
	})
}

func TestRunSubcommand(t *testing.T) {
	t.Run("validation_fail_fast_prevents_spawn", func(t *testing.T) {
		envDir := t.TempDir()
		defaultsDir := filepath.Join(envDir, "defaults")
		if err := os.MkdirAll(defaultsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(defaultsDir, "root.hints"), []byte(". 3600000 NS A.ROOT-SERVERS.NET.\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		spawnMarker := filepath.Join(envDir, "should-not-spawn")
		ubBin := writeExecScript(t, filepath.Join(envDir, "ub.sh"), fmt.Sprintf("#!/bin/sh\ntouch %q\nexit 0\n", spawnMarker))
		failCheck := writeExecScript(t, filepath.Join(envDir, "ub-check.sh"), "#!/bin/sh\necho 'invalid unbound conf' >&2\nexit 1\n")

		t.Setenv("DATA_DIR", filepath.Join(envDir, "data"))
		t.Setenv("RUN_DIR", filepath.Join(envDir, "run"))
		t.Setenv("DEFAULTS_DIR", defaultsDir)
		t.Setenv("CNAUTO", "no")
		t.Setenv("UNBOUND_BIN", ubBin)
		t.Setenv("UNBOUND_CHECK_BIN", failCheck)
		t.Setenv("OXIDNS_BIN", ubBin)

		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"run"}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1 on validation failure, got %d", code)
		}
		if !strings.Contains(stderr.String(), "invalid unbound conf") {
			t.Fatalf("expected validator error, got %q", stderr.String())
		}
		if _, err := os.Stat(spawnMarker); !os.IsNotExist(err) {
			t.Fatalf("expected child process NOT to spawn when validation fails")
		}
	})

	t.Run("heals_corrupt_geoip_dat_on_run_and_stays_strict_on_render", func(t *testing.T) {
		envDir := t.TempDir()
		defaultsDir := filepath.Join(envDir, "defaults")
		dataDir := filepath.Join(envDir, "data")
		rulesDir := filepath.Join(dataDir, "rules")
		if err := os.MkdirAll(defaultsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(rulesDir, 0o755); err != nil {
			t.Fatal(err)
		}

		past := time.Now().Add(-10 * time.Minute)
		for name, content := range map[string]string{
			"root.hints":  ". 3600000 NS A.ROOT-SERVERS.NET.\n",
			"geoip.dat":   "VALID_GEOIP_DATA",
			"geosite.dat": "VALID_GEOSITE_DATA",
		} {
			p := filepath.Join(defaultsDir, name)
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(p, past, past); err != nil {
				t.Fatal(err)
			}
		}

		corruptGeoIP := filepath.Join(rulesDir, "geoip.dat")
		if err := os.WriteFile(corruptGeoIP, []byte("CORRUPT_GEOIP_DATA"), 0o644); err != nil {
			t.Fatal(err)
		}
		future := time.Now().Add(time.Minute)
		if err := os.Chtimes(corruptGeoIP, future, future); err != nil {
			t.Fatal(err)
		}

		ubPort := pickFreeUDPPort(t)
		dnsPort := pickFreeUDPPort(t)
		for dnsPort == ubPort {
			dnsPort = pickFreeUDPPort(t)
		}
		marker := filepath.Join(envDir, "oxidns-started")
		testBin := os.Args[0]

		okCheck := writeExecScript(t, filepath.Join(envDir, "ub-check-ok.sh"), "#!/bin/sh\nexit 0\n")
		ubScript := writeExecScript(t, filepath.Join(envDir, "fake-ub.sh"),
			fmt.Sprintf("#!/bin/sh\nexec %q -test.run=^TestHelperProcess$ -- fake-unbound \"$@\"\n", testBin))
		oxiScript := writeExecScript(t, filepath.Join(envDir, "fake-oxi-heal.sh"), fmt.Sprintf(`#!/bin/sh
cmd="$1"
shift
case "$cmd" in
  check)
    exit 0
    ;;
  export-dat)
    file=""
    while [ $# -gt 0 ]; do
      if [ "$1" = "--file" ]; then
        file="$2"
        shift 2
        continue
      fi
      shift
    done
    if grep -q "CORRUPT" "$file" 2>/dev/null; then
      echo "corrupt dat protobuf: $file" >&2
      exit 1
    fi
    exit 0
    ;;
  start)
    exec %q -test.run=^TestHelperProcess$ -- fake-oxidns "$@"
    ;;
  *)
    exit 2
    ;;
esac
`, testBin))

		t.Setenv("SODADNS_HELPER_PROCESS", "1")
		t.Setenv("SODADNS_HELPER_UB_PORT", strconv.Itoa(ubPort))
		t.Setenv("SODADNS_HELPER_OXIDNS_MARKER", marker)
		t.Setenv("DATA_DIR", dataDir)
		t.Setenv("RUN_DIR", filepath.Join(envDir, "run"))
		t.Setenv("DEFAULTS_DIR", defaultsDir)
		t.Setenv("CNAUTO", "yes")
		t.Setenv("DNSPORT", strconv.Itoa(dnsPort))
		t.Setenv("UNBOUND_PORT", strconv.Itoa(ubPort))
		t.Setenv("UNBOUND_BIN", ubScript)
		t.Setenv("UNBOUND_CHECK_BIN", okCheck)
		t.Setenv("OXIDNS_BIN", oxiScript)

		var renderOut, renderErr bytes.Buffer
		if code := runCLI([]string{"render", "--validate"}, &renderOut, &renderErr); code != 1 {
			t.Fatalf("render --validate expected exit 1 on corrupt geoip.dat, got %d (stderr=%q)", code, renderErr.String())
		}
		gotStillCorrupt, err := os.ReadFile(corruptGeoIP)
		if err != nil {
			t.Fatal(err)
		}
		if string(gotStillCorrupt) != "CORRUPT_GEOIP_DATA" {
			t.Fatalf("render --validate must not mutate corrupt geoip.dat, got %q", string(gotStillCorrupt))
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var runOut, runErr bytes.Buffer
		doneCh := make(chan int, 1)
		go func() {
			doneCh <- runCLIContext(ctx, []string{"run"}, &runOut, &runErr)
		}()

		deadline := time.Now().Add(5 * time.Second)
		for {
			if _, err := os.Stat(marker); err == nil {
				break
			}
			if time.Now().After(deadline) {
				cancel()
				t.Fatalf("timed out waiting for healed oxidns to start (stderr=%q)", runErr.String())
			}
			time.Sleep(20 * time.Millisecond)
		}

		cancel()
		select {
		case code := <-doneCh:
			if code != 0 {
				t.Fatalf("expected clean exit 0 after heal and cancel, got %d (stderr=%q)", code, runErr.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for healed run to exit after cancel")
		}

		healed, err := os.ReadFile(corruptGeoIP)
		if err != nil {
			t.Fatal(err)
		}
		if string(healed) != "VALID_GEOIP_DATA" {
			t.Fatalf("expected geoip.dat restored to VALID_GEOIP_DATA, got %q", string(healed))
		}
		if !strings.Contains(runErr.String(), "healed geoip.dat from") {
			t.Fatalf("expected heal log in stderr, got %q", runErr.String())
		}
	})

	t.Run("skip_validate_lifecycle_and_clean_shutdown", func(t *testing.T) {
		envDir := t.TempDir()
		defaultsDir := filepath.Join(envDir, "defaults")
		if err := os.MkdirAll(defaultsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(defaultsDir, "root.hints"), []byte(". 3600000 NS A.ROOT-SERVERS.NET.\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		ubPort := pickFreeUDPPort(t)
		dnsPort := pickFreeUDPPort(t)
		for dnsPort == ubPort {
			dnsPort = pickFreeUDPPort(t)
		}
		marker := filepath.Join(envDir, "oxidns-started")
		testBin := os.Args[0]

		ubScript := writeExecScript(t, filepath.Join(envDir, "fake-ub.sh"),
			fmt.Sprintf("#!/bin/sh\nexec %q -test.run=^TestHelperProcess$ -- fake-unbound \"$@\"\n", testBin))
		oxiScript := writeExecScript(t, filepath.Join(envDir, "fake-oxi.sh"),
			fmt.Sprintf("#!/bin/sh\nexec %q -test.run=^TestHelperProcess$ -- fake-oxidns \"$@\"\n", testBin))

		t.Setenv("SODADNS_HELPER_PROCESS", "1")
		t.Setenv("SODADNS_HELPER_UB_PORT", strconv.Itoa(ubPort))
		t.Setenv("SODADNS_HELPER_OXIDNS_MARKER", marker)
		t.Setenv("DATA_DIR", filepath.Join(envDir, "data"))
		t.Setenv("RUN_DIR", filepath.Join(envDir, "run"))
		t.Setenv("DEFAULTS_DIR", defaultsDir)
		t.Setenv("CNAUTO", "no")
		t.Setenv("DNSPORT", strconv.Itoa(dnsPort))
		t.Setenv("UNBOUND_PORT", strconv.Itoa(ubPort))
		t.Setenv("UNBOUND_BIN", ubScript)
		t.Setenv("OXIDNS_BIN", oxiScript)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var stdout, stderr bytes.Buffer
		doneCh := make(chan int, 1)
		go func() {
			doneCh <- runCLIContext(ctx, []string{"run", "--skip-validate"}, &stdout, &stderr)
		}()

		deadline := time.Now().Add(5 * time.Second)
		for {
			if _, err := os.Stat(marker); err == nil {
				break
			}
			if time.Now().After(deadline) {
				cancel()
				t.Fatalf("timed out waiting for fake oxidns to start (stderr=%q)", stderr.String())
			}
			time.Sleep(20 * time.Millisecond)
		}

		cancel()
		select {
		case code := <-doneCh:
			if code != 0 {
				t.Fatalf("expected clean exit 0 on cancel, got %d (stderr=%q)", code, stderr.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for run to exit after cancel")
		}
	})

	t.Run("child_crash_returns_nonzero", func(t *testing.T) {
		envDir := t.TempDir()
		defaultsDir := filepath.Join(envDir, "defaults")
		if err := os.MkdirAll(defaultsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(defaultsDir, "root.hints"), []byte(". 3600000 NS A.ROOT-SERVERS.NET.\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		ubPort := pickFreeUDPPort(t)
		dnsPort := pickFreeUDPPort(t)
		for dnsPort == ubPort {
			dnsPort = pickFreeUDPPort(t)
		}
		testBin := os.Args[0]
		ubScript := writeExecScript(t, filepath.Join(envDir, "fake-ub.sh"),
			fmt.Sprintf("#!/bin/sh\nexec %q -test.run=^TestHelperProcess$ -- fake-unbound \"$@\"\n", testBin))
		oxiScript := writeExecScript(t, filepath.Join(envDir, "fake-oxi.sh"),
			fmt.Sprintf("#!/bin/sh\nexec %q -test.run=^TestHelperProcess$ -- fake-oxidns \"$@\"\n", testBin))

		t.Setenv("SODADNS_HELPER_PROCESS", "1")
		t.Setenv("SODADNS_HELPER_UB_PORT", strconv.Itoa(ubPort))
		t.Setenv("SODADNS_HELPER_CRASH", "1")
		t.Setenv("DATA_DIR", filepath.Join(envDir, "data"))
		t.Setenv("RUN_DIR", filepath.Join(envDir, "run"))
		t.Setenv("DEFAULTS_DIR", defaultsDir)
		t.Setenv("CNAUTO", "no")
		t.Setenv("DNSPORT", strconv.Itoa(dnsPort))
		t.Setenv("UNBOUND_PORT", strconv.Itoa(ubPort))
		t.Setenv("UNBOUND_BIN", ubScript)
		t.Setenv("OXIDNS_BIN", oxiScript)

		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"run", "--skip-validate"}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1 on child crash, got %d (stderr=%q)", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "oxidns exited unexpectedly") {
			t.Fatalf("expected crash detail in stderr, got %q", stderr.String())
		}
	})
}

func TestTestSubcommand(t *testing.T) {
	var returnAAAA atomic.Bool
	var blockedSOAMName atomic.Value
	blockedSOAMName.Store(probe.DefaultSyntheticBlockedSOAMName)
	var dnssecPassNoError atomic.Bool
	var targetDNSSECLeakNoError atomic.Bool
	unboundSrv := startMockDNS(t, false, func(qname string, qtype probe.QType, req []byte) []byte {
		if qname == "localhost" && qtype == probe.TypeA {
			return buildDNSReply(req, probe.RcodeNoError, []mockRR{{
				qtype: probe.TypeA,
				ttl:   300,
				rdata: []byte{127, 0, 0, 1},
			}})
		}
		if (qname == "dnssec-failed.org" || qname == "bad.dnssec.test") && qtype == probe.TypeA {
			if dnssecPassNoError.Load() {
				return buildDNSReply(req, probe.RcodeNoError, []mockRR{{
					qtype: probe.TypeA,
					ttl:   60,
					rdata: []byte{198, 51, 100, 99},
				}})
			}
			return buildDNSReply(req, probe.RcodeServFail, nil)
		}
		return buildDNSReply(req, probe.RcodeNXDomain, nil)
	})

	targetSrv := startMockDNS(t, true, func(qname string, qtype probe.QType, req []byte) []byte {
		switch qtype {
		case probe.TypeAAAA:
			if returnAAAA.Load() {
				return buildDNSReply(req, probe.RcodeNoError, []mockRR{{
					qtype: probe.TypeAAAA,
					ttl:   60,
					rdata: net.ParseIP("2001:db8::1").To16(),
				}})
			}
			return buildDNSReplyWithAuthoritySOA(req, probe.RcodeNoError, nil, blockedSOAMName.Load().(string))
		case probe.TypeHTTPS:
			return buildDNSReplyWithAuthoritySOA(req, probe.RcodeNoError, nil, blockedSOAMName.Load().(string))
		case probe.TypeA:
			switch qname {
			case "www.baidu.com", "cn.test":
				return buildDNSReply(req, probe.RcodeNoError, []mockRR{{
					qtype: probe.TypeA,
					ttl:   60,
					rdata: []byte{203, 0, 113, 10},
				}})
			case "cloudflare.com", "overseas.test":
				return buildDNSReply(req, probe.RcodeNoError, []mockRR{{
					qtype: probe.TypeA,
					ttl:   60,
					rdata: []byte{198, 51, 100, 42},
				}})
			case "dnssec-failed.org", "bad.dnssec.test":
				if dnssecPassNoError.Load() || targetDNSSECLeakNoError.Load() {
					return buildDNSReply(req, probe.RcodeNoError, []mockRR{{
						qtype: probe.TypeA,
						ttl:   60,
						rdata: []byte{198, 51, 100, 99},
					}})
				}
				return buildDNSReply(req, probe.RcodeServFail, nil)
			default:
				return buildDNSReply(req, probe.RcodeNXDomain, nil)
			}
		default:
			return buildDNSReply(req, probe.RcodeNoError, nil)
		}
	})

	_, targetPort, err := net.SplitHostPort(targetSrv.addr)
	if err != nil {
		t.Fatal(err)
	}
	_, ubPort, err := net.SplitHostPort(unboundSrv.addr)
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("LISTEN_ADDR", "127.0.0.1")
	t.Setenv("DNSPORT", targetPort)
	t.Setenv("UNBOUND_PORT", ubPort)
	t.Setenv("IPV6", "no")
	t.Setenv("BLOCK_HTTPS", "yes")
	t.Setenv("DNSSEC", "no")

	t.Run("quick_healthcheck_uses_env_ports_and_listen_addr", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"test", "--quick"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("test --quick expected exit 0, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		for _, want := range []string{"Self-Test: PASS", "unbound_alive", "dns_alive"} {
			if !strings.Contains(stdout.String(), want) {
				t.Errorf("stdout missing %q:\n%s", want, stdout.String())
			}
		}

		t.Setenv("LISTEN_ADDR", "0.0.0.0")
		stdout.Reset()
		stderr.Reset()
		if code := runCLI([]string{"test", "--quick"}, &stdout, &stderr); code != 0 {
			t.Fatalf("test --quick with LISTEN_ADDR=0.0.0.0 expected exit 0, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}

		t.Setenv("LISTEN_ADDR", "127.0.0.1,::1")
		stdout.Reset()
		stderr.Reset()
		if code := runCLI([]string{"test", "--quick"}, &stdout, &stderr); code != 0 {
			t.Fatalf("test --quick with LISTEN_ADDR=127.0.0.1,::1 expected exit 0, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
	})

	t.Run("full_selftest_auto_derives_policies_from_env", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{
			"test",
			"--cn-domain", "cn.test",
			"--overseas-domain", "overseas.test",
			"--nx-domain", "nx.test",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("full test expected exit 0, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		for _, want := range []string{
			"Self-Test: PASS",
			"unbound_alive",
			"cn_resolution",
			"overseas_resolution",
			"negative_cache_fastpath",
			"ipv6_policy",
			"https_qtype_policy",
			"tcp_listener",
		} {
			if !strings.Contains(stdout.String(), want) {
				t.Errorf("stdout missing %q:\n%s", want, stdout.String())
			}
		}
		if strings.Contains(stdout.String(), "dnssec_validation") {
			t.Errorf("expected dnssec_validation skipped when DNSSEC=no, got:\n%s", stdout.String())
		}
	})

	t.Run("dnssec_validation_from_env_and_flag", func(t *testing.T) {
		t.Setenv("DNSSEC", "yes")
		dnssecPassNoError.Store(false)

		var stdout, stderr bytes.Buffer
		code := runCLI([]string{
			"test",
			"--cn-domain", "cn.test",
			"--overseas-domain", "overseas.test",
			"--nx-domain", "nx.test",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("DNSSEC=yes with SERVFAIL expected exit 0, got %d\nstdout=%s", code, stdout.String())
		}
		if !strings.Contains(stdout.String(), "[PASS] dnssec_validation") || !strings.Contains(stdout.String(), "dnssec-failed.org") {
			t.Fatalf("expected passing dnssec_validation for dnssec-failed.org, got:\n%s", stdout.String())
		}

		dnssecPassNoError.Store(true)
		defer dnssecPassNoError.Store(false)

		stdout.Reset()
		stderr.Reset()
		code = runCLI([]string{
			"test",
			"--cn-domain", "cn.test",
			"--overseas-domain", "overseas.test",
			"--nx-domain", "nx.test",
			"--dnssec-bad-domain", "bad.dnssec.test",
		}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1 when dnssec-bad-domain returns NOERROR, got %d\nstdout=%s", code, stdout.String())
		}
		if !strings.Contains(stdout.String(), "[FAIL] dnssec_validation") {
			t.Fatalf("expected failed dnssec_validation in report:\n%s", stdout.String())
		}

		stdout.Reset()
		stderr.Reset()
		code = runCLI([]string{
			"test",
			"--cn-domain", "cn.test",
			"--overseas-domain", "overseas.test",
			"--nx-domain", "nx.test",
			"--dnssec-bad-domain=",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0 when --dnssec-bad-domain='' skips check, got %d\nstdout=%s", code, stdout.String())
		}
		if strings.Contains(stdout.String(), "dnssec_validation") {
			t.Fatalf("expected dnssec_validation skipped when --dnssec-bad-domain='', got:\n%s", stdout.String())
		}
	})

	t.Run("env_disables_policy_checks_and_flag_overrides", func(t *testing.T) {
		t.Setenv("IPV6", "yes")
		t.Setenv("BLOCK_HTTPS", "no")
		returnAAAA.Store(true)
		defer returnAAAA.Store(false)

		var stdout, stderr bytes.Buffer
		code := runCLI([]string{
			"test",
			"--unbound=",
			"--overseas-domain=",
			"--cn-domain", "cn.test",
			"--nx-domain", "nx.test",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0 when IPv6/HTTPS checks skipped, got %d\nstdout=%s", code, stdout.String())
		}
		for _, absent := range []string{"unbound_alive", "overseas_resolution", "ipv6_policy", "https_qtype_policy"} {
			if strings.Contains(stdout.String(), absent) {
				t.Errorf("expected %q to be skipped, got:\n%s", absent, stdout.String())
			}
		}

		stdout.Reset()
		stderr.Reset()
		code = runCLI([]string{
			"test",
			"--unbound=",
			"--overseas-domain=",
			"--cn-domain", "cn.test",
			"--nx-domain", "nx.test",
			"--expect-ipv6-blocked=true",
		}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1 when --expect-ipv6-blocked=true overridden against AAAA answer, got %d\nstdout=%s", code, stdout.String())
		}
		if !strings.Contains(stdout.String(), "[FAIL] ipv6_policy") {
			t.Fatalf("expected failed ipv6_policy in report:\n%s", stdout.String())
		}
	})

	t.Run("unrelated_invalid_env_preserves_probe_defaults", func(t *testing.T) {
		t.Setenv("DNSPORT", targetPort)
		t.Setenv("UNBOUND_PORT", ubPort)
		t.Setenv("SOCKS5", "http://invalid-scheme:1080")

		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"test", "--quick"}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0 despite unrelated invalid SOCKS5, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
	})

	t.Run("cnauto_no_skips_overseas_by_default_and_flag_overrides", func(t *testing.T) {
		t.Setenv("CNAUTO", "no")

		var stdout, stderr bytes.Buffer
		code := runCLI([]string{
			"test",
			"--cn-domain", "cn.test",
			"--nx-domain", "nx.test",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("CNAUTO=no test expected exit 0, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		if strings.Contains(stdout.String(), "overseas_resolution") {
			t.Fatalf("expected overseas_resolution skipped when CNAUTO=no, got:\n%s", stdout.String())
		}

		stdout.Reset()
		stderr.Reset()
		code = runCLI([]string{
			"test",
			"--cn-domain", "cn.test",
			"--overseas-domain", "overseas.test",
			"--nx-domain", "nx.test",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("CNAUTO=no with explicit --overseas-domain expected exit 0, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "[PASS] overseas_resolution") {
			t.Fatalf("expected overseas_resolution when explicitly overridden, got:\n%s", stdout.String())
		}
	})

	t.Run("json_output_pass_fail_and_dnssec_e2e_split", func(t *testing.T) {
		type jsonEnvelope struct {
			Passed      bool                `json:"passed"`
			PassedCount int                 `json:"passed_count"`
			TotalCount  int                 `json:"total_count"`
			Checks      []probe.CheckResult `json:"checks"`
		}
		findJSONCheck := func(t *testing.T, env jsonEnvelope, name string) probe.CheckResult {
			t.Helper()
			for _, c := range env.Checks {
				if c.Name == name {
					return c
				}
			}
			t.Fatalf("check %q missing from JSON report: %+v", name, env.Checks)
			return probe.CheckResult{}
		}

		t.Setenv("CNAUTO", "yes")
		t.Setenv("DNSSEC", "no")

		var stdout, stderr bytes.Buffer
		code := runCLI([]string{
			"test",
			"--json",
			"--cn-domain", "cn.test",
			"--overseas-domain", "overseas.test",
			"--nx-domain", "nx.test",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("test --json passing run expected exit 0, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		var passEnv jsonEnvelope
		if err := json.Unmarshal(stdout.Bytes(), &passEnv); err != nil {
			t.Fatalf("unmarshal passing json: %v\n%s", err, stdout.String())
		}
		if !passEnv.Passed || passEnv.TotalCount == 0 || passEnv.PassedCount != passEnv.TotalCount {
			t.Fatalf("unexpected passing json envelope: %+v", passEnv)
		}
		if !strings.Contains(stdout.String(), `"latency_ns"`) {
			t.Fatalf("expected latency_ns field in JSON output:\n%s", stdout.String())
		}
		for _, want := range []string{"unbound_alive", "cn_resolution", "overseas_resolution", "negative_cache_fastpath", "ipv6_policy", "https_qtype_policy", "tcp_listener"} {
			if c := findJSONCheck(t, passEnv, want); !c.Passed {
				t.Fatalf("expected %s passed in JSON output, got %+v", want, c)
			}
		}

		returnAAAA.Store(true)
		defer returnAAAA.Store(false)
		stdout.Reset()
		stderr.Reset()
		code = runCLI([]string{
			"test",
			"--json",
			"--cn-domain", "cn.test",
			"--overseas-domain", "overseas.test",
			"--nx-domain", "nx.test",
		}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("test --json failing run expected exit 1, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		var failEnv jsonEnvelope
		if err := json.Unmarshal(stdout.Bytes(), &failEnv); err != nil {
			t.Fatalf("unmarshal failing json: %v\n%s", err, stdout.String())
		}
		if failEnv.Passed || failEnv.PassedCount != failEnv.TotalCount-1 {
			t.Fatalf("unexpected failing json envelope: %+v", failEnv)
		}
		if c := findJSONCheck(t, failEnv, "ipv6_policy"); c.Passed {
			t.Fatalf("expected ipv6_policy failed in JSON output, got %+v", c)
		}
		returnAAAA.Store(false)

		t.Setenv("DNSSEC", "yes")
		dnssecPassNoError.Store(false)
		targetDNSSECLeakNoError.Store(true)
		defer targetDNSSECLeakNoError.Store(false)

		stdout.Reset()
		stderr.Reset()
		code = runCLI([]string{
			"test",
			"--json",
			"--cn-domain", "cn.test",
			"--overseas-domain", "overseas.test",
			"--nx-domain", "nx.test",
		}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("DNSSEC target leak expected exit 1, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		var leakEnv jsonEnvelope
		if err := json.Unmarshal(stdout.Bytes(), &leakEnv); err != nil {
			t.Fatalf("unmarshal dnssec leak json: %v\n%s", err, stdout.String())
		}
		if leakEnv.Passed {
			t.Fatalf("expected passed=false on target DNSSEC leak: %+v", leakEnv)
		}
		if c := findJSONCheck(t, leakEnv, "dnssec_validation"); c.Passed || !strings.Contains(c.Detail, "addr="+targetSrv.addr) {
			t.Fatalf("expected dnssec_validation FAIL against target %s, got %+v", targetSrv.addr, c)
		}
		if c := findJSONCheck(t, leakEnv, "unbound_dnssec"); !c.Passed || !strings.Contains(c.Detail, "addr="+unboundSrv.addr) {
			t.Fatalf("expected unbound_dnssec PASS against unbound %s, got %+v", unboundSrv.addr, c)
		}

		targetDNSSECLeakNoError.Store(false)
		stdout.Reset()
		stderr.Reset()
		code = runCLI([]string{
			"test",
			"--json",
			"--cn-domain", "cn.test",
			"--overseas-domain", "overseas.test",
			"--nx-domain", "nx.test",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("DNSSEC both SERVFAIL expected exit 0, got %d\nstdout=%s\nstderr=%s", code, stdout.String(), stderr.String())
		}
		var dsPassEnv jsonEnvelope
		if err := json.Unmarshal(stdout.Bytes(), &dsPassEnv); err != nil {
			t.Fatalf("unmarshal dnssec pass json: %v\n%s", err, stdout.String())
		}
		if !dsPassEnv.Passed || dsPassEnv.PassedCount != dsPassEnv.TotalCount {
			t.Fatalf("expected all checks passed in DNSSEC JSON run: %+v", dsPassEnv)
		}
		if c := findJSONCheck(t, dsPassEnv, "dnssec_validation"); !c.Passed || !strings.Contains(c.Detail, "addr="+targetSrv.addr) {
			t.Fatalf("expected dnssec_validation PASS against target %s, got %+v", targetSrv.addr, c)
		}
		if c := findJSONCheck(t, dsPassEnv, "unbound_dnssec"); !c.Passed || !strings.Contains(c.Detail, "addr="+unboundSrv.addr) {
			t.Fatalf("expected unbound_dnssec PASS against unbound %s, got %+v", unboundSrv.addr, c)
		}
	})

	t.Run("blocked_policy_soa_and_neg_cache_zero_env_modes", func(t *testing.T) {
		blockedSOAMName.Store("dns.baidu.com")
		defer blockedSOAMName.Store(probe.DefaultSyntheticBlockedSOAMName)

		var stdout, stderr bytes.Buffer
		code := runCLI([]string{
			"test",
			"--unbound=",
			"--overseas-domain=",
			"--cn-domain", "cn.test",
			"--nx-domain", "nx.test",
		}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1 when upstream SOA leaks on blocked qtype, got %d\nstdout=%s", code, stdout.String())
		}
		if !strings.Contains(stdout.String(), "expected synthetic SOA ns.sodadns.invalid") {
			t.Fatalf("expected synthetic SOA failure detail, got:\n%s", stdout.String())
		}

		stdout.Reset()
		stderr.Reset()
		code = runCLI([]string{
			"test",
			"--unbound=",
			"--overseas-domain=",
			"--cn-domain", "cn.test",
			"--nx-domain", "nx.test",
			"--expect-blocked-soa=",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0 with --expect-blocked-soa='', got %d\nstdout=%s", code, stdout.String())
		}

		t.Setenv("NEG_CACHE_TTL", "0")
		stdout.Reset()
		stderr.Reset()
		code = runCLI([]string{
			"test",
			"--unbound=",
			"--overseas-domain=",
			"--cn-domain", "cn.test",
			"--nx-domain", "nx.test",
		}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1 with NEG_CACHE_TTL=0 when upstream SOA is present, got %d\nstdout=%s", code, stdout.String())
		}

		blockedSOAMName.Store("")
		stdout.Reset()
		stderr.Reset()
		code = runCLI([]string{
			"test",
			"--unbound=",
			"--overseas-domain=",
			"--cn-domain", "cn.test",
			"--nx-domain", "nx.test",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0 with NEG_CACHE_TTL=0 and 0-authority NODATA, got %d\nstdout=%s", code, stdout.String())
		}
	})

	t.Run("invalid_flags", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		if code := runCLI([]string{"test", "--timeout", "0s"}, &stdout, &stderr); code != 2 {
			t.Fatalf("expected exit 2 on invalid timeout, got %d", code)
		}
		if code := runCLI([]string{"test", "--target", ""}, &stdout, &stderr); code != 2 {
			t.Fatalf("expected exit 2 on empty target, got %d", code)
		}
	})
}

func TestBenchSubcommand(t *testing.T) {
	var failEveryOther atomic.Bool
	var failAll atomic.Bool
	var seq atomic.Int64

	srv := startMockDNS(t, false, func(qname string, qtype probe.QType, req []byte) []byte {
		n := seq.Add(1)
		if failAll.Load() || (failEveryOther.Load() && n%2 == 0) {
			return buildDNSReply(req, probe.RcodeServFail, nil)
		}
		if strings.HasPrefix(qname, "nx") {
			return buildDNSReply(req, probe.RcodeNXDomain, nil)
		}
		return buildDNSReply(req, probe.RcodeNoError, []mockRR{{
			qtype: probe.TypeA,
			ttl:   60,
			rdata: []byte{192, 0, 2, 10},
		}})
	})

	t.Run("honors_listen_addr_and_dnsport_env", func(t *testing.T) {
		_, port, err := net.SplitHostPort(srv.addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("LISTEN_ADDR", "127.0.0.1")
		t.Setenv("DNSPORT", port)

		var stdout, stderr bytes.Buffer
		code := runCLI([]string{
			"bench",
			"--workload", "warm",
			"--concurrency", "2",
			"--duration", "80ms",
			"--runs", "1",
			"--json",
			"--query", "custom.lan:A",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("bench using LISTEN_ADDR expected exit 0, got %d (stderr=%q)", code, stderr.String())
		}
		var rep probe.BenchReport
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("invalid json output: %v\n%s", err, stdout.String())
		}
		if rep.TargetAddr != srv.addr || rep.TotalErrors != 0 || len(rep.Runs) != 1 || rep.Runs[0].Succeeded == 0 {
			t.Fatalf("unexpected bench report: %+v (want target=%s)", rep, srv.addr)
		}
	})

	t.Run("text_output_with_custom_queries", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{
			"bench",
			"--target", srv.addr,
			"--workload", "warm",
			"--concurrency", "4",
			"--duration", "120ms",
			"--runs", "2",
			"--query", "custom.lan:A",
			"--query", "other.lan:AAAA",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("bench expected exit 0, got %d (stderr=%q)", code, stderr.String())
		}
		out := stdout.String()
		for _, want := range []string{"DNS Benchmark:", "workload=warm", "total_errors=0", "Run 1:", "Run 2:"} {
			if !strings.Contains(out, want) {
				t.Errorf("bench text output missing %q:\n%s", want, out)
			}
		}
	})

	t.Run("json_output_nxdomain", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{
			"bench",
			"--target", srv.addr,
			"--workload", "nxdomain",
			"--concurrency", "2",
			"--duration", "120ms",
			"--runs", "1",
			"--json",
			"--query", "nx.lan:A",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("bench --json expected exit 0, got %d (stderr=%q)", code, stderr.String())
		}
		var rep probe.BenchReport
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("invalid json output: %v\n%s", err, stdout.String())
		}
		if rep.Workload != probe.WorkloadNXDomain || rep.TotalErrors != 0 || len(rep.Runs) != 1 || rep.Runs[0].Succeeded == 0 {
			t.Fatalf("unexpected bench report: %+v", rep)
		}
	})

	t.Run("partial_errors_and_fail_on_error", func(t *testing.T) {
		failEveryOther.Store(true)
		defer failEveryOther.Store(false)

		var stdout, stderr bytes.Buffer
		code := runCLI([]string{
			"bench",
			"--target", srv.addr,
			"--workload", "warm",
			"--concurrency", "2",
			"--duration", "120ms",
			"--runs", "1",
			"--query", "custom.lan:A",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("partial errors without --fail-on-error: expected exit 0, got %d", code)
		}
		if !strings.Contains(stdout.String(), "Summary:") {
			t.Fatalf("expected summary even with errors, got %q", stdout.String())
		}

		stdout.Reset()
		stderr.Reset()
		code = runCLI([]string{
			"bench",
			"--target", srv.addr,
			"--workload", "warm",
			"--concurrency", "2",
			"--duration", "120ms",
			"--runs", "1",
			"--fail-on-error",
			"--query", "custom.lan:A",
		}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("partial errors with --fail-on-error: expected exit 1, got %d", code)
		}
		if !strings.Contains(stdout.String(), "Summary:") {
			t.Fatalf("expected summary printed before non-zero exit, got %q", stdout.String())
		}
	})

	t.Run("zero_successes_exits_nonzero", func(t *testing.T) {
		failAll.Store(true)
		defer failAll.Store(false)

		var stdout, stderr bytes.Buffer
		code := runCLI([]string{
			"bench",
			"--target", srv.addr,
			"--workload", "warm",
			"--concurrency", "2",
			"--duration", "100ms",
			"--runs", "1",
			"--warmup=false",
			"--query", "custom.lan:A",
		}, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("all-error run: expected exit 1, got %d", code)
		}
		if !strings.Contains(stdout.String(), "Summary:") {
			t.Fatalf("expected summary printed on zero-success run, got %q", stdout.String())
		}
	})

	t.Run("mixed_workload_defaults_warmup_false_and_override", func(t *testing.T) {
		var hits atomic.Int64
		firstFailsSrv := startMockDNS(t, false, func(qname string, qtype probe.QType, req []byte) []byte {
			if hits.Add(1) == 1 {
				return buildDNSReply(req, probe.RcodeServFail, nil)
			}
			return buildDNSReply(req, probe.RcodeNoError, []mockRR{{
				qtype: probe.TypeA,
				ttl:   60,
				rdata: []byte{192, 0, 2, 1},
			}})
		})

		var stdout, stderr bytes.Buffer
		code := runCLI([]string{
			"bench",
			"--target", firstFailsSrv.addr,
			"--workload", "mixed",
			"--concurrency", "1",
			"--duration", "80ms",
			"--runs", "1",
			"--json",
			"--query", "a.lan:A",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("mixed bench expected exit 0, got %d (stderr=%q)", code, stderr.String())
		}
		var rep probe.BenchReport
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("decode mixed json: %v", err)
		}
		if rep.TotalErrors == 0 {
			t.Fatalf("expected hit #1 SERVFAIL to be measured when mixed defaults warmup=false, got total_errors=0")
		}

		hits.Store(0)
		stdout.Reset()
		stderr.Reset()
		code = runCLI([]string{
			"bench",
			"--target", firstFailsSrv.addr,
			"--workload", "mixed",
			"--warmup=true",
			"--concurrency", "1",
			"--duration", "80ms",
			"--runs", "1",
			"--json",
			"--query", "a.lan:A",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("mixed --warmup=true expected exit 0, got %d (stderr=%q)", code, stderr.String())
		}
		rep = probe.BenchReport{}
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("decode mixed warmup json: %v", err)
		}
		if rep.TotalErrors != 0 {
			t.Fatalf("expected hit #1 SERVFAIL absorbed by --warmup=true, got total_errors=%d", rep.TotalErrors)
		}
	})

	t.Run("invalid_flags", func(t *testing.T) {
		cases := [][]string{
			{"bench", "--workload", "unknown"},
			{"bench", "--query", "missing-type"},
			{"bench", "--query", "example.com:BOGUS"},
			{"bench", "--concurrency", "0"},
			{"bench", "--duration", "0s"},
			{"bench", "--runs", "0"},
		}
		for _, tc := range cases {
			var stdout, stderr bytes.Buffer
			if code := runCLI(tc, &stdout, &stderr); code != 2 {
				t.Errorf("args %v: expected exit 2, got %d (stderr=%q)", tc, code, stderr.String())
			}
		}
	})
}

func TestParseBenchQuery(t *testing.T) {
	q, err := parseBenchQuery("custom.lan:https")
	if err != nil {
		t.Fatalf("parseBenchQuery failed: %v", err)
	}
	if q.Name != "custom.lan" || q.QType != probe.TypeHTTPS {
		t.Fatalf("got %+v, want custom.lan HTTPS", q)
	}

	qNum, err := parseBenchQuery("example.com:65")
	if err != nil || qNum.QType != probe.TypeHTTPS {
		t.Fatalf("numeric qtype failed: q=%+v err=%v", qNum, err)
	}

	qTypePrefix, err := parseBenchQuery("example.com:TYPE28")
	if err != nil || qTypePrefix.QType != probe.TypeAAAA {
		t.Fatalf("TYPE28 failed: q=%+v err=%v", qTypePrefix, err)
	}
}

type mockRR struct {
	qtype probe.QType
	ttl   uint32
	rdata []byte
}

type mockDNSServer struct {
	addr    string
	udpConn net.PacketConn
	tcpLn   net.Listener
	wg      sync.WaitGroup
}

func startMockDNS(t *testing.T, withTCP bool, handler func(qname string, qtype probe.QType, req []byte) []byte) *mockDNSServer {
	t.Helper()

	var udpConn net.PacketConn
	var tcpLn net.Listener
	var err error
	for attempt := 0; attempt < 16; attempt++ {
		udpConn, err = net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen udp: %v", err)
		}
		if !withTCP {
			break
		}
		tcpLn, err = net.Listen("tcp", udpConn.LocalAddr().String())
		if err == nil {
			break
		}
		_ = udpConn.Close()
		udpConn = nil
	}
	if udpConn == nil {
		t.Fatalf("could not bind matching udp+tcp port: %v", err)
	}

	srv := &mockDNSServer{
		addr:    udpConn.LocalAddr().String(),
		udpConn: udpConn,
		tcpLn:   tcpLn,
	}

	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		buf := make([]byte, 4096)
		for {
			n, addr, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			req := append([]byte(nil), buf[:n]...)
			qname, qtype, ok := parseQuestion(req)
			if !ok {
				continue
			}
			if resp := handler(qname, qtype, req); len(resp) > 0 {
				_, _ = udpConn.WriteTo(resp, addr)
			}
		}
	}()

	if tcpLn != nil {
		srv.wg.Add(1)
		go func() {
			defer srv.wg.Done()
			for {
				conn, err := tcpLn.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					var lenBuf [2]byte
					if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
						return
					}
					msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
					req := make([]byte, msgLen)
					if _, err := io.ReadFull(c, req); err != nil {
						return
					}
					qname, qtype, ok := parseQuestion(req)
					if !ok {
						return
					}
					resp := handler(qname, qtype, req)
					if len(resp) == 0 {
						return
					}
					frame := make([]byte, 2+len(resp))
					binary.BigEndian.PutUint16(frame[0:2], uint16(len(resp)))
					copy(frame[2:], resp)
					_, _ = c.Write(frame)
				}(conn)
			}
		}()
	}

	t.Cleanup(func() {
		_ = udpConn.Close()
		if tcpLn != nil {
			_ = tcpLn.Close()
		}
		srv.wg.Wait()
	})
	return srv
}

func parseQuestion(req []byte) (string, probe.QType, bool) {
	if len(req) < 17 {
		return "", 0, false
	}
	pos := 12
	var labels []string
	for pos < len(req) {
		l := int(req[pos])
		if l == 0 {
			pos++
			break
		}
		if pos+1+l > len(req) {
			return "", 0, false
		}
		labels = append(labels, string(req[pos+1:pos+1+l]))
		pos += 1 + l
	}
	if pos+4 > len(req) {
		return "", 0, false
	}
	qtype := probe.QType(binary.BigEndian.Uint16(req[pos : pos+2]))
	if len(labels) == 0 {
		return ".", qtype, true
	}
	return strings.ToLower(strings.Join(labels, ".")), qtype, true
}

func buildDNSReply(req []byte, rcode probe.Rcode, answers []mockRR) []byte {
	return buildDNSReplyWithAuthoritySOA(req, rcode, answers, "")
}

func buildDNSReplyWithAuthoritySOA(req []byte, rcode probe.Rcode, answers []mockRR, soaMName string) []byte {
	if len(req) < 17 {
		return nil
	}
	pos := 12
	for pos < len(req) {
		l := int(req[pos])
		if l == 0 {
			pos++
			break
		}
		pos += 1 + l
	}
	if pos+4 > len(req) {
		return nil
	}
	question := req[12 : pos+4]

	resp := make([]byte, 12, 12+len(question)+64)
	copy(resp[0:2], req[0:2])
	binary.BigEndian.PutUint16(resp[2:4], 0x8180|(uint16(rcode)&0x000f))
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(answers)))
	if soaMName != "" {
		binary.BigEndian.PutUint16(resp[8:10], 1)
	}
	resp = append(resp, question...)
	for _, rr := range answers {
		resp = append(resp, 0xc0, 0x0c)
		resp = binary.BigEndian.AppendUint16(resp, uint16(rr.qtype))
		resp = binary.BigEndian.AppendUint16(resp, 1)
		resp = binary.BigEndian.AppendUint32(resp, rr.ttl)
		resp = binary.BigEndian.AppendUint16(resp, uint16(len(rr.rdata)))
		resp = append(resp, rr.rdata...)
	}
	if soaMName != "" {
		var rdata []byte
		for _, label := range strings.Split(strings.TrimSuffix(soaMName, "."), ".") {
			rdata = append(rdata, byte(len(label)))
			rdata = append(rdata, label...)
		}
		rdata = append(rdata, 0)
		for _, label := range []string{"hostmaster", "sodadns", "invalid"} {
			rdata = append(rdata, byte(len(label)))
			rdata = append(rdata, label...)
		}
		rdata = append(rdata, 0)
		rdata = binary.BigEndian.AppendUint32(rdata, 1)
		rdata = binary.BigEndian.AppendUint32(rdata, 3600)
		rdata = binary.BigEndian.AppendUint32(rdata, 600)
		rdata = binary.BigEndian.AppendUint32(rdata, 86400)
		rdata = binary.BigEndian.AppendUint32(rdata, 300)

		resp = append(resp, 0xc0, 0x0c)
		resp = binary.BigEndian.AppendUint16(resp, uint16(probe.TypeSOA))
		resp = binary.BigEndian.AppendUint16(resp, 1)
		resp = binary.BigEndian.AppendUint32(resp, 300)
		resp = binary.BigEndian.AppendUint16(resp, uint16(len(rdata)))
		resp = append(resp, rdata...)
	}
	return resp
}

func writeExecScript(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatalf("write script %q: %v", path, err)
	}
	return path
}

func pickFreeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func spawnReapedDeadPID(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", "exit 0")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start short-lived helper: %v", err)
	}
	pid := cmd.Process.Pid
	if err := cmd.Wait(); err != nil {
		t.Fatalf("wait short-lived helper: %v", err)
	}
	if err := syscall.Kill(pid, 0); !os.IsNotExist(err) && err != syscall.ESRCH {
		t.Fatalf("expected reaped pid %d to return ESRCH, got %v", pid, err)
	}
	return pid
}

func writeTestStatus(t *testing.T, runDir string, st supervisor.RuntimeStatus) {
	t.Helper()
	data, err := st.FormatJSON()
	if err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	if err := os.WriteFile(supervisor.StatusFilePath(runDir), append(data, '\n'), 0o644); err != nil {
		t.Fatalf("write status.json: %v", err)
	}
}

func TestStatusSubcommand(t *testing.T) {
	now := time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC).Format(time.RFC3339Nano)

	t.Run("missing_status_text_and_json", func(t *testing.T) {
		emptyDir := t.TempDir()
		var stdout, stderr bytes.Buffer
		if code := runCLI([]string{"status", "--run-dir", emptyDir}, &stdout, &stderr); code != 1 {
			t.Fatalf("missing status text: got exit %d, want 1", code)
		}
		if !strings.Contains(stderr.String(), "status.json") {
			t.Fatalf("expected status.json error in stderr, got %q", stderr.String())
		}

		stdout.Reset()
		stderr.Reset()
		if code := runCLI([]string{"status", "--json", "--run-dir", emptyDir}, &stdout, &stderr); code != 1 {
			t.Fatalf("missing status json: got exit %d, want 1", code)
		}
		var payload map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
			t.Fatalf("expected valid JSON error payload, got err=%v stdout=%q", err, stdout.String())
		}
		if payload["healthy"] != false || payload["state"] != "unavailable" || payload["error"] == "" {
			t.Fatalf("unexpected unavailable JSON payload: %+v", payload)
		}
	})

	t.Run("invalid_json_returns_exit_1", func(t *testing.T) {
		badDir := t.TempDir()
		if err := os.WriteFile(supervisor.StatusFilePath(badDir), []byte("{corrupt"), 0o644); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		if code := runCLI([]string{"status", "--json", "--run-dir", badDir}, &stdout, &stderr); code != 1 {
			t.Fatalf("corrupt status.json: got exit %d, want 1", code)
		}
		var payload map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
			t.Fatalf("expected valid JSON payload on corrupt file, got %q", stdout.String())
		}
		if payload["healthy"] != false || payload["state"] != "unavailable" {
			t.Fatalf("unexpected payload: %+v", payload)
		}
	})

	t.Run("healthy_status_text_and_json", func(t *testing.T) {
		runDir := t.TempDir()
		writeTestStatus(t, runDir, supervisor.RuntimeStatus{
			Healthy:       true,
			State:         supervisor.StateHealthy,
			BootMode:      supervisor.BootModeNormal,
			StartedAt:     now,
			UpdatedAt:     now,
			ControllerPID: os.Getpid(),
			UnboundPID:    1001,
			OxiDNSPID:     1002,
			WatchCustom:   true,
		})

		var stdout, stderr bytes.Buffer
		if code := runCLI([]string{"status", "--run-dir", runDir}, &stdout, &stderr); code != 0 {
			t.Fatalf("healthy text: got exit %d, want 0 (stderr=%q)", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "state: healthy") {
			t.Fatalf("unexpected text output:\n%s", stdout.String())
		}

		stdout.Reset()
		stderr.Reset()
		if code := runCLI([]string{"status", "--json", "--run-dir", runDir}, &stdout, &stderr); code != 0 {
			t.Fatalf("healthy json: got exit %d, want 0 (stderr=%q)", code, stderr.String())
		}
		var got supervisor.RuntimeStatus
		if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
			t.Fatalf("unmarshal status json: %v", err)
		}
		if !got.Healthy || got.State != supervisor.StateHealthy || got.ControllerPID != os.Getpid() {
			t.Fatalf("unexpected healthy json: %+v", got)
		}
	})

	t.Run("degraded_lkg_fallback_returns_exit_1", func(t *testing.T) {
		runDir := t.TempDir()
		writeTestStatus(t, runDir, supervisor.RuntimeStatus{
			Healthy:         false,
			State:           supervisor.StateDegraded,
			DegradedReasons: []string{"lkg_fallback"},
			BootMode:        supervisor.BootModeLKGFallback,
			LKGActive:       true,
			LKGReason:       "hosts.txt parse failed",
			LKGFiles:        []string{"hosts.txt"},
			StartedAt:       now,
			UpdatedAt:       now,
			ControllerPID:   os.Getpid(),
		})

		var stdout, stderr bytes.Buffer
		if code := runCLI([]string{"status", "--json", "--run-dir", runDir}, &stdout, &stderr); code != 1 {
			t.Fatalf("LKG fallback: got exit %d, want 1", code)
		}
		var got supervisor.RuntimeStatus
		if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Healthy || !got.LKGActive || got.BootMode != supervisor.BootModeLKGFallback {
			t.Fatalf("unexpected LKG status: %+v", got)
		}
	})

	t.Run("degraded_rejected_custom_file_returns_exit_1", func(t *testing.T) {
		runDir := t.TempDir()
		writeTestStatus(t, runDir, supervisor.RuntimeStatus{
			Healthy:         false,
			State:           supervisor.StateDegraded,
			DegradedReasons: []string{"custom_file_rejected:hosts.txt"},
			BootMode:        supervisor.BootModeNormal,
			StartedAt:       now,
			UpdatedAt:       now,
			ControllerPID:   os.Getpid(),
			CustomFiles: map[string]supervisor.FileReloadStatus{
				"hosts.txt": {State: supervisor.FileStateRejected, Error: "invalid IP"},
			},
		})

		var stdout, stderr bytes.Buffer
		if code := runCLI([]string{"status", "--json", "--run-dir", runDir}, &stdout, &stderr); code != 1 {
			t.Fatalf("rejected custom file: got exit %d, want 1", code)
		}
		var got supervisor.RuntimeStatus
		if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Healthy || got.CustomFiles["hosts.txt"].State != supervisor.FileStateRejected {
			t.Fatalf("unexpected rejected status: %+v", got)
		}
	})

	t.Run("stale_dead_controller_pid_returns_exit_1", func(t *testing.T) {
		runDir := t.TempDir()
		deadPID := spawnReapedDeadPID(t)
		writeTestStatus(t, runDir, supervisor.RuntimeStatus{
			Healthy:       true,
			State:         supervisor.StateHealthy,
			BootMode:      supervisor.BootModeNormal,
			StartedAt:     now,
			UpdatedAt:     now,
			ControllerPID: deadPID,
		})

		var stdout, stderr bytes.Buffer
		if code := runCLI([]string{"status", "--json", "--run-dir", runDir}, &stdout, &stderr); code != 1 {
			t.Fatalf("dead controller PID: got exit %d, want 1", code)
		}
		var got supervisor.RuntimeStatus
		if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Healthy || got.State != supervisor.StateDegraded || !slices.Contains(got.DegradedReasons, "controller_not_running") {
			t.Fatalf("expected degraded controller_not_running, got %+v", got)
		}
	})

	t.Run("run_dir_env_and_flag_precedence", func(t *testing.T) {
		envDir := t.TempDir()
		flagDir := t.TempDir()
		writeTestStatus(t, envDir, supervisor.RuntimeStatus{
			Healthy:         false,
			State:           supervisor.StateDegraded,
			DegradedReasons: []string{"lkg_fallback"},
			BootMode:        supervisor.BootModeLKGFallback,
			LKGActive:       true,
			StartedAt:       now,
			UpdatedAt:       now,
			ControllerPID:   os.Getpid(),
		})
		writeTestStatus(t, flagDir, supervisor.RuntimeStatus{
			Healthy:       true,
			State:         supervisor.StateHealthy,
			BootMode:      supervisor.BootModeNormal,
			StartedAt:     now,
			UpdatedAt:     now,
			ControllerPID: os.Getpid(),
		})

		t.Setenv("RUN_DIR", envDir)
		var stdout, stderr bytes.Buffer
		if code := runCLI([]string{"status"}, &stdout, &stderr); code != 1 {
			t.Fatalf("RUN_DIR env degraded: got exit %d, want 1", code)
		}
		stdout.Reset()
		stderr.Reset()
		if code := runCLI([]string{"status", "--run-dir", flagDir}, &stdout, &stderr); code != 0 {
			t.Fatalf("--run-dir override healthy: got exit %d, want 0 (stderr=%q)", code, stderr.String())
		}
	})

	t.Run("live_swap_current_bytes_informational_and_zero_disk_write", func(t *testing.T) {
		runDir := t.TempDir()
		writeTestStatus(t, runDir, supervisor.RuntimeStatus{
			Healthy:       true,
			State:         supervisor.StateHealthy,
			BootMode:      supervisor.BootModeNormal,
			StartedAt:     now,
			UpdatedAt:     now,
			ControllerPID: os.Getpid(),
			UnboundPID:    1001,
			OxiDNSPID:     1002,
		})
		statusPath := supervisor.StatusFilePath(runDir)
		rawBefore, err := os.ReadFile(statusPath)
		if err != nil {
			t.Fatal(err)
		}

		origReader := readControllerSwapBytes
		t.Cleanup(func() { readControllerSwapBytes = origReader })

		var calledPID int
		readControllerSwapBytes = func(pid int) (int64, bool) {
			calledPID = pid
			return 62914560, true
		}

		var stdout, stderr bytes.Buffer
		if code := runCLI([]string{"status", "--json", "--run-dir", runDir}, &stdout, &stderr); code != 0 {
			t.Fatalf("non-zero swap must remain healthy (exit 0), got %d (stderr=%q)", code, stderr.String())
		}
		if calledPID != os.Getpid() {
			t.Fatalf("readControllerSwapBytes called with pid=%d, want %d", calledPID, os.Getpid())
		}
		var got supervisor.RuntimeStatus
		if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if !got.Healthy || got.State != supervisor.StateHealthy || len(got.DegradedReasons) != 0 {
			t.Fatalf("swap_current_bytes must never degrade healthy status, got %+v", got)
		}
		if got.SwapCurrentBytes == nil || *got.SwapCurrentBytes != 62914560 {
			t.Fatalf("SwapCurrentBytes = %v, want 62914560", got.SwapCurrentBytes)
		}

		stdout.Reset()
		stderr.Reset()
		if code := runCLI([]string{"status", "--run-dir", runDir}, &stdout, &stderr); code != 0 {
			t.Fatalf("text status with non-zero swap: got %d, want 0", code)
		}
		if !strings.Contains(stdout.String(), "swap_current_bytes: 62914560\n") {
			t.Fatalf("expected swap_current_bytes in text output, got:\n%s", stdout.String())
		}

		rawAfter, err := os.ReadFile(statusPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(rawBefore, rawAfter) {
			t.Fatalf("sodadns status mutated status.json on disk")
		}
		if strings.Contains(string(rawAfter), "swap_current_bytes") {
			t.Fatalf("status.json on disk should remain event-driven without swap_current_bytes")
		}

		staleSwap := int64(999)
		deadDir := t.TempDir()
		deadPID := spawnReapedDeadPID(t)
		writeTestStatus(t, deadDir, supervisor.RuntimeStatus{
			Healthy:          true,
			State:            supervisor.StateHealthy,
			BootMode:         supervisor.BootModeNormal,
			StartedAt:        now,
			UpdatedAt:        now,
			ControllerPID:    deadPID,
			SwapCurrentBytes: &staleSwap,
		})
		calledOnDead := false
		readControllerSwapBytes = func(int) (int64, bool) {
			calledOnDead = true
			return 0, true
		}
		stdout.Reset()
		stderr.Reset()
		if code := runCLI([]string{"status", "--json", "--run-dir", deadDir}, &stdout, &stderr); code != 1 {
			t.Fatalf("dead controller status: got %d, want 1", code)
		}
		if calledOnDead {
			t.Fatalf("readControllerSwapBytes must not be called for a dead controller PID")
		}
		if strings.Contains(stdout.String(), "swap_current_bytes") {
			t.Fatalf("dead controller JSON should omit swap_current_bytes, got:\n%s", stdout.String())
		}
	})
}
