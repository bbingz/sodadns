package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bbingz/sodadns/internal/config"
	"github.com/bbingz/sodadns/internal/probe"
	"github.com/bbingz/sodadns/internal/render"
	"github.com/bbingz/sodadns/internal/supervisor"
)

var version = "dev"

const validateTimeout = 30 * time.Second

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	return runCLIContext(context.Background(), args, stdout, stderr)
}

func runCLIContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printRootUsage(stderr)
		return 2
	}

	switch args[0] {
	case "-h", "--help", "help":
		printRootUsage(stdout)
		return 0
	case "version":
		return runVersion(args[1:], stdout, stderr)
	case "render":
		return runRender(ctx, args[1:], stdout, stderr)
	case "run":
		return runServe(ctx, args[1:], stderr)
	case "status":
		return runStatus(args[1:], stdout, stderr)
	case "test":
		return runTest(ctx, args[1:], stdout, stderr)
	case "bench":
		return runBench(ctx, args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "sodadns: unknown command %q\n\n", args[0])
		printRootUsage(stderr)
		return 2
	}
}

func printRootUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: sodadns <command> [flags]

Commands:
  version    Print sodadns version
  render     Materialize unbound.conf and oxidns.yaml from environment config
  run        Render, validate, and supervise Unbound + OxiDNS
  status     Show runtime health, LKG fallback, and custom-file reload status
  test       Run DNS health and policy self-tests
  bench      Run concurrent UDP DNS latency and QPS benchmarks
`)
}

func emitLegacyWarnings(stderr io.Writer, dataDir string) {
	for _, warn := range config.DetectLegacyWarnings(os.LookupEnv, dataDir) {
		fmt.Fprintf(stderr, "sodadns: warning: %s\n", warn)
	}
}

func emitConfigWarnings(stderr io.Writer, cfg config.Config) {
	for _, warn := range config.DetectConfigWarnings(cfg) {
		fmt.Fprintf(stderr, "sodadns: warning: %s\n", warn)
	}
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "sodadns version: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	fmt.Fprintf(stdout, "sodadns %s\n", version)
	return 0
}

func runRender(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var validate bool
	fs.BoolVar(&validate, "validate", false, "validate rendered configs with unbound-checkconf and oxidns check")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "sodadns render: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	cfg, err := config.Load(config.DetectSystemResources())
	if err != nil {
		fmt.Fprintf(stderr, "sodadns render: load config: %v\n", err)
		return 1
	}
	emitLegacyWarnings(stderr, cfg.Paths.DataDir)
	emitConfigWarnings(stderr, cfg)

	var (
		paths render.RenderedPaths
		rerr  error
	)
	if validate {
		valCtx, cancel := context.WithTimeout(ctx, validateTimeout)
		paths, rerr = render.RenderAndValidateReadOnly(valCtx, cfg)
		cancel()
		if rerr != nil {
			fmt.Fprintf(stderr, "sodadns render: validate: %v\n", rerr)
			return 1
		}
	} else {
		paths, rerr = render.MaterializeIfNotLive(cfg)
		if rerr != nil {
			fmt.Fprintf(stderr, "sodadns render: %v\n", rerr)
			return 1
		}
	}

	if validate {
		fmt.Fprintf(stdout, "unbound.conf: %s (planned, not written)\n", paths.UnboundConf)
		fmt.Fprintf(stdout, "oxidns.yaml: %s (planned, not written)\n", paths.OxiDNSYAML)
	} else {
		fmt.Fprintf(stdout, "unbound.conf: %s\n", paths.UnboundConf)
		fmt.Fprintf(stdout, "oxidns.yaml: %s\n", paths.OxiDNSYAML)
	}
	fmt.Fprintf(
		stdout,
		"sizing: threads=%d slabs=%d outgoing-range=%d num-queries-per-thread=%d oxidns-cache=%d target-nofile=%d\n",
		cfg.Sizing.UnboundThreads,
		cfg.Sizing.UnboundSlabs,
		cfg.Sizing.OutgoingRange,
		cfg.Sizing.NumQueriesPerThread,
		cfg.Sizing.OxiDNSCacheEntries,
		cfg.Sizing.TargetNofile,
	)
	if validate {
		fmt.Fprintln(stdout, "validated: ok")
	}
	return 0
}

func runServe(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var skipValidate bool
	fs.BoolVar(&skipValidate, "skip-validate", false, "skip unbound-checkconf and oxidns check before spawning children")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "sodadns run: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	cfg, err := config.Load(config.DetectSystemResources())
	if err != nil {
		fmt.Fprintf(stderr, "sodadns run: load config: %v\n", err)
		return 1
	}
	emitLegacyWarnings(stderr, cfg.Paths.DataDir)
	emitConfigWarnings(stderr, cfg)

	runCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	sighupCh := make(chan os.Signal, 1)
	signal.Notify(sighupCh, syscall.SIGHUP)
	defer signal.Stop(sighupCh)

	sigusr1Ch := make(chan os.Signal, 1)
	signal.Notify(sigusr1Ch, syscall.SIGUSR1)
	defer signal.Stop(sigusr1Ch)

	paths, err := render.PrepareForRun(runCtx, cfg, skipValidate, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "sodadns run: validate: %v\n", err)
		return 1
	}

	sup := supervisor.New(cfg, paths, stderr)
	sup.CustomSigCh = sighupCh
	sup.RuleSigCh = sigusr1Ch
	if err := sup.Run(runCtx); err != nil {
		fmt.Fprintf(stderr, "sodadns run: %v\n", err)
		return 1
	}
	return 0
}

func runStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		emitJSON bool
		runDir   string
	)
	fs.BoolVar(&emitJSON, "json", false, "emit JSON status instead of human-readable text")
	fs.StringVar(&runDir, "run-dir", defaultStatusRunDir(), "runtime directory containing status.json")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "sodadns status: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	runDir = strings.TrimSpace(runDir)
	if runDir == "" {
		fmt.Fprintln(stderr, "sodadns status: --run-dir must not be empty")
		return 2
	}

	st, err := supervisor.ReadRuntimeStatus(runDir)
	if err != nil {
		errMsg := config.RedactSecretsInText(err.Error())
		if emitJSON {
			data, mErr := json.MarshalIndent(struct {
				Healthy bool   `json:"healthy"`
				State   string `json:"state"`
				Error   string `json:"error"`
			}{
				Healthy: false,
				State:   "unavailable",
				Error:   errMsg,
			}, "", "  ")
			if mErr != nil {
				fmt.Fprintf(stderr, "sodadns status: format json: %v\n", mErr)
				return 1
			}
			fmt.Fprintf(stdout, "%s\n", data)
		} else {
			fmt.Fprintf(stderr, "sodadns status: %s\n", errMsg)
		}
		return 1
	}

	st.SwapCurrentBytes = nil
	controllerAlive := true
	if st.ControllerPID > 0 && !isProcessAlive(st.ControllerPID) {
		controllerAlive = false
		st.Healthy = false
		st.State = supervisor.StateDegraded
		if !slices.Contains(st.DegradedReasons, "controller_not_running") {
			st.DegradedReasons = append(st.DegradedReasons, "controller_not_running")
			slices.Sort(st.DegradedReasons)
		}
	}
	if controllerAlive && st.ControllerPID > 0 {
		if swapBytes, ok := readControllerSwapBytes(st.ControllerPID); ok {
			st.SwapCurrentBytes = &swapBytes
		}
	}

	if emitJSON {
		data, err := st.FormatJSON()
		if err != nil {
			fmt.Fprintf(stderr, "sodadns status: format json: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "%s\n", data)
	} else {
		fmt.Fprint(stdout, st.FormatText())
	}

	if !st.Healthy {
		return 1
	}
	return 0
}

func defaultStatusRunDir() string {
	if raw, ok := os.LookupEnv("RUN_DIR"); ok {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			return trimmed
		}
	}
	return "/run/sodadns"
}

var readControllerSwapBytes = supervisor.ReadCgroupV2SwapCurrentBytes

func isProcessAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return !errors.Is(err, syscall.ESRCH)
}

func runTest(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	defaults := loadProbeDefaults()
	defaultTarget := net.JoinHostPort(defaults.ListenAddr, strconv.Itoa(defaults.DNSPort))
	defaultUnbound := net.JoinHostPort("127.0.0.1", strconv.Itoa(defaults.UnboundPort))
	defaultExpectIPv6 := defaults.ExpectIPv6Blocked
	defaultExpectHTTPS := defaults.ExpectHTTPSBlocked

	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		quick              bool
		emitJSON           bool
		target             string
		unboundAddr        string
		cnDomain           string
		overseasDomain     string
		nxDomain           string
		dnssecBadDomain    string
		timeout            time.Duration
		negMax             time.Duration
		expectIPv6Blocked  bool
		expectHTTPSBlocked bool
		expectBlockedSOA   string
	)

	fs.BoolVar(&quick, "quick", false, "run quick health checks suitable for container HEALTHCHECK")
	fs.BoolVar(&emitJSON, "json", false, "emit JSON report instead of human-readable text")
	fs.StringVar(&target, "target", defaultTarget, "target DNS server host:port")
	fs.StringVar(&unboundAddr, "unbound", defaultUnbound, "Unbound host:port (pass empty string to skip)")
	fs.StringVar(&cnDomain, "cn-domain", probe.DefaultCNDomain, "domain used for CN and listener checks")
	fs.StringVar(&overseasDomain, "overseas-domain", defaults.OverseasDomain, "domain used for overseas check (empty skips; defaults to empty when CNAUTO=no)")
	fs.StringVar(&nxDomain, "nx-domain", "", "domain used for negative-cache check (default: auto nonce under example.com)")
	fs.StringVar(&dnssecBadDomain, "dnssec-bad-domain", defaults.DNSSECBadDomain, "domain expected to SERVFAIL under DNSSEC (pass empty string to skip)")
	fs.DurationVar(&timeout, "timeout", probe.DefaultSelfTestTimeout, "per-query timeout")
	fs.DurationVar(&negMax, "neg-max", probe.DefaultNegCacheMaxLatency, "maximum warm latency for negative-cache hit")
	fs.BoolVar(&expectIPv6Blocked, "expect-ipv6-blocked", defaultExpectIPv6, "expect AAAA queries to return synthetic NODATA")
	fs.BoolVar(&expectHTTPSBlocked, "expect-https-blocked", defaultExpectHTTPS, "expect HTTPS/65 queries to return synthetic NODATA")
	fs.StringVar(&expectBlockedSOA, "expect-blocked-soa", defaults.ExpectBlockedSOAMName, "expected authority SOA MNAME for blocked AAAA/HTTPS (empty disables SOA check)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "sodadns test: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if strings.TrimSpace(target) == "" {
		fmt.Fprintln(stderr, "sodadns test: --target must not be empty")
		return 2
	}
	if timeout <= 0 {
		fmt.Fprintf(stderr, "sodadns test: --timeout must be > 0 (got %s)\n", timeout)
		return 2
	}
	if negMax <= 0 {
		fmt.Fprintf(stderr, "sodadns test: --neg-max must be > 0 (got %s)\n", negMax)
		return 2
	}

	expectBlockedNoAuth := defaults.ExpectBlockedNoAuthority
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "expect-blocked-soa" {
			expectBlockedNoAuth = false
		}
	})

	testCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	report := probe.RunSelfTest(testCtx, probe.SelfTestOptions{
		TargetAddr:               target,
		UnboundAddr:              unboundAddr,
		Quick:                    quick,
		ExpectIPv6Blocked:        expectIPv6Blocked,
		ExpectHTTPSBlocked:       expectHTTPSBlocked,
		ExpectBlockedSOAMName:    expectBlockedSOA,
		ExpectBlockedNoAuthority: expectBlockedNoAuth,
		CNDomain:                 cnDomain,
		OverseasDomain:           overseasDomain,
		NXDomain:                 nxDomain,
		DNSSECBadDomain:          dnssecBadDomain,
		Timeout:                  timeout,
		NegCacheMaxLatency:       negMax,
	})
	if emitJSON {
		data, err := report.FormatJSON()
		if err != nil {
			fmt.Fprintf(stderr, "sodadns test: format json: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "%s\n", data)
	} else {
		fmt.Fprint(stdout, report.FormatText())
	}
	if !report.Passed {
		return 1
	}
	return 0
}

func runBench(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	defaults := loadProbeDefaults()
	defaultTarget := net.JoinHostPort(defaults.ListenAddr, strconv.Itoa(defaults.DNSPort))

	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		target      string
		workloadRaw string
		concurrency int
		duration    time.Duration
		runs        int
		timeout     time.Duration
		warmup      bool
		emitJSON    bool
		failOnError bool
		queries     queryListFlag
	)

	fs.StringVar(&target, "target", defaultTarget, "target DNS server host:port")
	fs.StringVar(&workloadRaw, "workload", string(probe.WorkloadWarm), "benchmark workload: warm|nxdomain|nodata|mixed")
	fs.IntVar(&concurrency, "concurrency", probe.DefaultBenchConcurrency, "number of concurrent worker sockets")
	fs.DurationVar(&duration, "duration", probe.DefaultBenchDuration, "duration of each benchmark run")
	fs.IntVar(&runs, "runs", probe.DefaultBenchRuns, "number of measured runs")
	fs.DurationVar(&timeout, "timeout", probe.DefaultBenchTimeout, "per-query UDP timeout")
	fs.BoolVar(&warmup, "warmup", true, "warm up queries before measuring (defaults to workload policy)")
	fs.BoolVar(&emitJSON, "json", false, "emit JSON report instead of human-readable text")
	fs.BoolVar(&failOnError, "fail-on-error", false, "exit non-zero if any benchmark query returns an error")
	fs.Var(&queries, "query", "repeatable query in domain:TYPE form (e.g. custom.lan:A)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "sodadns bench: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	workload, err := parseWorkloadMode(workloadRaw)
	if err != nil {
		fmt.Fprintf(stderr, "sodadns bench: %v\n", err)
		return 2
	}
	if strings.TrimSpace(target) == "" {
		fmt.Fprintln(stderr, "sodadns bench: --target must not be empty")
		return 2
	}
	if concurrency <= 0 {
		fmt.Fprintf(stderr, "sodadns bench: --concurrency must be > 0 (got %d)\n", concurrency)
		return 2
	}
	if duration <= 0 {
		fmt.Fprintf(stderr, "sodadns bench: --duration must be > 0 (got %s)\n", duration)
		return 2
	}
	if runs <= 0 {
		fmt.Fprintf(stderr, "sodadns bench: --runs must be > 0 (got %d)\n", runs)
		return 2
	}
	if timeout <= 0 {
		fmt.Fprintf(stderr, "sodadns bench: --timeout must be > 0 (got %s)\n", timeout)
		return 2
	}

	opts := probe.DefaultBenchOptions(target, workload)
	opts.Concurrency = concurrency
	opts.Duration = duration
	opts.Runs = runs
	opts.Timeout = timeout
	if len(queries) > 0 {
		opts.Queries = []probe.BenchQuery(queries)
	}

	warmupExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "warmup" {
			warmupExplicit = true
		}
	})
	if warmupExplicit {
		opts.Warmup = warmup
	}

	benchCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	report, err := probe.RunBenchmark(benchCtx, opts)
	if err != nil {
		fmt.Fprintf(stderr, "sodadns bench: %v\n", err)
		return 1
	}

	if emitJSON {
		data, err := report.FormatJSON()
		if err != nil {
			fmt.Fprintf(stderr, "sodadns bench: format json: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "%s\n", data)
	} else {
		fmt.Fprint(stdout, report.FormatText())
	}

	for _, run := range report.Runs {
		if run.Succeeded == 0 {
			return 1
		}
	}
	if failOnError && report.TotalErrors > 0 {
		return 1
	}
	return 0
}

type probeDefaults struct {
	ListenAddr               string
	DNSPort                  int
	UnboundPort              int
	ExpectIPv6Blocked        bool
	ExpectHTTPSBlocked       bool
	ExpectBlockedSOAMName    string
	ExpectBlockedNoAuthority bool
	OverseasDomain           string
	DNSSECBadDomain          string
}

func loadProbeDefaults() probeDefaults {
	defaults := probeDefaults{
		ListenAddr:            "127.0.0.1",
		DNSPort:               53,
		UnboundPort:           5301,
		ExpectIPv6Blocked:     true,
		ExpectHTTPSBlocked:    true,
		ExpectBlockedSOAMName: probe.DefaultSyntheticBlockedSOAMName,
		OverseasDomain:        probe.DefaultOverseasDomain,
	}
	if raw, ok := os.LookupEnv("LISTEN_ADDR"); ok {
		if addrs, err := config.ParseListenAddrs(raw); err == nil && len(addrs) > 0 {
			if ip, err := netip.ParseAddr(addrs[0]); err == nil {
				if ip.IsUnspecified() {
					if ip.Is6() {
						defaults.ListenAddr = "::1"
					} else {
						defaults.ListenAddr = "127.0.0.1"
					}
				} else {
					defaults.ListenAddr = ip.String()
				}
			}
		}
	}
	if raw, ok := os.LookupEnv("DNSPORT"); ok {
		if p, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && p >= 1 && p <= 65535 {
			defaults.DNSPort = p
		}
	}
	if raw, ok := os.LookupEnv("UNBOUND_PORT"); ok {
		if p, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && p >= 1 && p <= 65535 {
			defaults.UnboundPort = p
		}
	}
	if raw, ok := os.LookupEnv("IPV6"); ok {
		if mode, err := config.ParseIPv6Mode(raw); err == nil {
			defaults.ExpectIPv6Blocked = mode == config.IPv6No
		}
	}
	if raw, ok := os.LookupEnv("BLOCK_HTTPS"); ok {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "yes", "true", "1", "on":
			defaults.ExpectHTTPSBlocked = true
		case "no", "false", "0", "off":
			defaults.ExpectHTTPSBlocked = false
		}
	}
	if raw, ok := os.LookupEnv("CNAUTO"); ok {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "yes", "true", "1", "on":
			defaults.OverseasDomain = probe.DefaultOverseasDomain
		case "no", "false", "0", "off":
			defaults.OverseasDomain = ""
		}
	}
	if raw, ok := os.LookupEnv("DNSSEC"); ok {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "yes", "true", "1", "on":
			defaults.DNSSECBadDomain = "dnssec-failed.org"
		}
	}
	if raw, ok := os.LookupEnv("NEG_CACHE_TTL"); ok {
		if ttl, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && ttl >= 0 {
			if ttl == 0 {
				defaults.ExpectBlockedSOAMName = ""
				defaults.ExpectBlockedNoAuthority = true
			} else {
				defaults.ExpectBlockedSOAMName = probe.DefaultSyntheticBlockedSOAMName
				defaults.ExpectBlockedNoAuthority = false
			}
		}
	}
	return defaults
}

func parseWorkloadMode(raw string) (probe.WorkloadMode, error) {
	mode := probe.WorkloadMode(strings.ToLower(strings.TrimSpace(raw)))
	switch mode {
	case probe.WorkloadWarm, probe.WorkloadNXDomain, probe.WorkloadNoData, probe.WorkloadMixed:
		return mode, nil
	default:
		return "", fmt.Errorf("invalid --workload %q (must be one of warm, nxdomain, nodata, mixed)", raw)
	}
}

type queryListFlag []probe.BenchQuery

func (q *queryListFlag) String() string {
	parts := make([]string, len(*q))
	for i, item := range *q {
		parts[i] = fmt.Sprintf("%s:%s", item.Name, item.QType)
	}
	return strings.Join(parts, ",")
}

func (q *queryListFlag) Set(raw string) error {
	parsed, err := parseBenchQuery(raw)
	if err != nil {
		return err
	}
	*q = append(*q, parsed)
	return nil
}

func parseBenchQuery(raw string) (probe.BenchQuery, error) {
	s := strings.TrimSpace(raw)
	colon := strings.LastIndex(s, ":")
	if colon <= 0 || colon == len(s)-1 {
		return probe.BenchQuery{}, fmt.Errorf("invalid --query %q (expected domain:TYPE, e.g. custom.lan:A)", raw)
	}
	name := strings.TrimSpace(s[:colon])
	typeRaw := strings.TrimSpace(s[colon+1:])
	qtype, err := parseQType(typeRaw)
	if err != nil {
		return probe.BenchQuery{}, fmt.Errorf("invalid --query %q: %w", raw, err)
	}
	if _, err := probe.EncodeQuery(0, name, qtype); err != nil {
		return probe.BenchQuery{}, fmt.Errorf("invalid --query %q: %w", raw, err)
	}
	return probe.BenchQuery{Name: name, QType: qtype}, nil
}

func parseQType(raw string) (probe.QType, error) {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	switch upper {
	case "A":
		return probe.TypeA, nil
	case "NS":
		return probe.TypeNS, nil
	case "CNAME":
		return probe.TypeCNAME, nil
	case "SOA":
		return probe.TypeSOA, nil
	case "PTR":
		return probe.TypePTR, nil
	case "TXT":
		return probe.TypeTXT, nil
	case "AAAA":
		return probe.TypeAAAA, nil
	case "HTTPS":
		return probe.TypeHTTPS, nil
	}
	numStr := strings.TrimPrefix(upper, "TYPE")
	n, err := strconv.ParseUint(numStr, 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("unsupported query type %q", raw)
	}
	return probe.QType(n), nil
}
