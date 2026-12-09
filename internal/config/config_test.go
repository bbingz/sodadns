package config_test

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bbingz/sodadns/internal/config"
)

func envMap(pairs map[string]string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		v, ok := pairs[key]
		return v, ok
	}
}

func assertValidationField(t *testing.T, err error, wantField string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected ValidationError on field %q, got nil", wantField)
	}
	var verr *config.ValidationError
	if !errors.As(err, &verr) {
		t.Fatalf("expected *ValidationError, got %T: %v", err, err)
	}
	if verr.Field != wantField {
		t.Fatalf("ValidationError.Field = %q, want %q (err: %v)", verr.Field, wantField, err)
	}
}

var defaultLinuxRes = config.SystemResources{
	CPUs:       4,
	MemoryMB:   4096,
	NofileSoft: 1024,
	NofileHard: 524288,
	GOOS:       "linux",
}

func TestLoadFromEnvDefaults(t *testing.T) {
	cfg, err := config.LoadFromEnv(nil, defaultLinuxRes)
	if err != nil {
		t.Fatalf("LoadFromEnv(nil) unexpected error: %v", err)
	}

	if cfg.TZ != "Asia/Shanghai" {
		t.Errorf("TZ = %q, want Asia/Shanghai", cfg.TZ)
	}
	if cfg.DNSPort != 53 {
		t.Errorf("DNSPort = %d, want 53", cfg.DNSPort)
	}
	if cfg.ListenAddr != "" {
		t.Errorf("ListenAddr = %q, want empty", cfg.ListenAddr)
	}
	if got := cfg.ListenAddress(); got != ":53" {
		t.Errorf("ListenAddress() = %q, want :53", got)
	}
	if cfg.UnboundPort != 5301 {
		t.Errorf("UnboundPort = %d, want 5301", cfg.UnboundPort)
	}
	if cfg.UnboundIPv6 {
		t.Errorf("UnboundIPv6 = true, want false")
	}
	wantAllowClients := []string{
		"127.0.0.0/8",
		"::1/128",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"100.64.0.0/10",
		"fc00::/7",
		"fe80::/10",
	}
	if !reflect.DeepEqual(cfg.AllowClients, wantAllowClients) {
		t.Errorf("AllowClients = %v, want %v", cfg.AllowClients, wantAllowClients)
	}
	if !cfg.CNAuto || cfg.CNFall {
		t.Errorf("CNAuto=%v CNFall=%v, want true/false", cfg.CNAuto, cfg.CNFall)
	}
	wantCNFallback := []string{"223.5.5.5", "119.29.29.29"}
	if !reflect.DeepEqual(cfg.CNFallbackUpstreams, wantCNFallback) {
		t.Errorf("CNFallbackUpstreams = %v, want %v", cfg.CNFallbackUpstreams, wantCNFallback)
	}
	if cfg.IPv6 != config.IPv6No {
		t.Errorf("IPv6 = %q, want %q", cfg.IPv6, config.IPv6No)
	}
	if !cfg.BlockHTTPS {
		t.Errorf("BlockHTTPS = false, want true")
	}
	if cfg.SOCKS5 != "" {
		t.Errorf("SOCKS5 = %q, want empty", cfg.SOCKS5)
	}
	wantOverseas := []config.UpstreamEndpoint{
		{Addr: "https://cloudflare-dns.com/dns-query", DialAddr: "1.1.1.1"},
		{Addr: "https://dns.google/dns-query", DialAddr: "8.8.8.8"},
		{Addr: "https://unfiltered.adguard-dns.com/dns-query", DialAddr: "94.140.14.140"},
	}
	if !reflect.DeepEqual(cfg.OverseasUpstreams, wantOverseas) {
		t.Errorf("OverseasUpstreams = %+v, want %+v", cfg.OverseasUpstreams, wantOverseas)
	}
	if cfg.CustomForwardUpstreams != nil {
		t.Errorf("CustomForwardUpstreams = %+v, want nil", cfg.CustomForwardUpstreams)
	}
	if cfg.CustomForwardTTL != 0 || cfg.AutoForward || cfg.RulesTTL != 0 {
		t.Errorf("CustomForwardTTL=%d AutoForward=%v RulesTTL=%d, want 0/false/0",
			cfg.CustomForwardTTL, cfg.AutoForward, cfg.RulesTTL)
	}
	if !cfg.WatchCustom {
		t.Errorf("WatchCustom = false, want true")
	}
	if cfg.UseHosts || cfg.DNSSEC || cfg.CachePersist || cfg.APIEnable || cfg.APIWebUI {
		t.Errorf("expected UseHosts/DNSSEC/CachePersist/APIEnable/APIWebUI all false by default")
	}
	if cfg.Update != config.UpdateWeekly {
		t.Errorf("Update = %q, want %q", cfg.Update, config.UpdateWeekly)
	}
	if cfg.GeoIPURL != config.DefaultGeoIPURL {
		t.Errorf("GeoIPURL = %q, want %q", cfg.GeoIPURL, config.DefaultGeoIPURL)
	}
	if cfg.GeoSiteURL != config.DefaultGeoSiteURL {
		t.Errorf("GeoSiteURL = %q, want %q", cfg.GeoSiteURL, config.DefaultGeoSiteURL)
	}
	if cfg.CacheSize != 0 || cfg.LazyCacheTTL != 86400 || cfg.MinTTL != 30 || cfg.NegCacheTTL != 300 {
		t.Errorf("unexpected cache TTL defaults: CacheSize=%d Lazy=%d Min=%d Neg=%d",
			cfg.CacheSize, cfg.LazyCacheTTL, cfg.MinTTL, cfg.NegCacheTTL)
	}
	if cfg.QueryTimeout != 3*time.Second {
		t.Errorf("QueryTimeout = %v, want 3s", cfg.QueryTimeout)
	}
	if cfg.ServeExpiredTTL != 259200 || cfg.ServeExpiredReplyTTL != 30 {
		t.Errorf("ServeExpired=%d Reply=%d, want 259200/30", cfg.ServeExpiredTTL, cfg.ServeExpiredReplyTTL)
	}
	if cfg.APIListen != "127.0.0.1:9199" {
		t.Errorf("APIListen = %q, want 127.0.0.1:9199", cfg.APIListen)
	}
	if cfg.LogLevel != config.LogWarn {
		t.Errorf("LogLevel = %q, want %q", cfg.LogLevel, config.LogWarn)
	}

	wantPaths := config.Paths{
		DataDir:          "/data",
		CustomDir:        "/data/custom",
		RulesDir:         "/data/rules",
		CacheDir:         "/data/cache",
		RunDir:           "/run/sodadns",
		DefaultsDir:      "/usr/share/sodadns/defaults",
		WebUIDir:         "/usr/share/sodadns/webui",
		UnboundBin:       "unbound",
		UnboundCheckBin:  "unbound-checkconf",
		UnboundAnchorBin: "unbound-anchor",
		OxiDNSBin:        "oxidns",
	}
	if cfg.Paths != wantPaths {
		t.Errorf("Paths = %+v, want %+v", cfg.Paths, wantPaths)
	}
}

func TestListenAddressFormatting(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{name: "wildcard default", env: nil, want: ":53"},
		{name: "wildcard custom port", env: map[string]string{"DNSPORT": "5353"}, want: ":5353"},
		{name: "ipv4 loopback", env: map[string]string{"LISTEN_ADDR": "127.0.0.1", "DNSPORT": "5353"}, want: "127.0.0.1:5353"},
		{name: "ipv6 loopback", env: map[string]string{"LISTEN_ADDR": "::1", "DNSPORT": "5353"}, want: "[::1]:5353"},
		{name: "bracketed ipv6", env: map[string]string{"LISTEN_ADDR": "[::1]", "DNSPORT": "5353"}, want: "[::1]:5353"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.LoadFromEnv(envMap(tc.env), defaultLinuxRes)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := cfg.ListenAddress(); got != tc.want {
				t.Errorf("ListenAddress() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLegacyAliasesAndEnums(t *testing.T) {
	ipv6Cases := []struct {
		raw  string
		want config.IPv6Mode
	}{
		{"no", config.IPv6No},
		{"YES", config.IPv6Yes},
		{"cn_only", config.IPv6CNOnly},
		{"cn_prefer_v4", config.IPv6CNPreferV4},
		{"prefer_v4", config.IPv6PreferV4},
		{"only6", config.IPv6PreferV4},
		{"yes_only6", config.IPv6CNPreferV4},
	}
	for _, tc := range ipv6Cases {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{"IPV6": tc.raw}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("IPV6=%q unexpected error: %v", tc.raw, err)
		}
		if cfg.IPv6 != tc.want {
			t.Errorf("IPV6=%q => %q, want %q", tc.raw, cfg.IPv6, tc.want)
		}
	}

	if _, err := config.LoadFromEnv(envMap(map[string]string{"IPV6": "dual"}), defaultLinuxRes); err == nil {
		t.Fatalf("expected error for invalid IPV6")
	} else {
		assertValidationField(t, err, "IPV6")
	}

	socksCases := []struct {
		raw  string
		want string
	}{
		{"@198.51.100.8:6153", "198.51.100.8:6153"},
		{"198.51.100.8:6153", "198.51.100.8:6153"},
		{"socks5://127.0.0.1:1080", "127.0.0.1:1080"},
		{"SOCKS5://alice:secret@198.51.100.8:6153", "alice:secret@198.51.100.8:6153"},
		{"@alice:secret@198.51.100.8:6153", "alice:secret@198.51.100.8:6153"},
		{"alice:secret@proxy.lan:1080", "alice:secret@proxy.lan:1080"},
		{"[::1]:1080", "[::1]:1080"},
		{"IP:PORT", ""},
		{"@IP:PORT", ""},
		{"none", ""},
		{"NONE", ""},
		{"", ""},
	}
	for _, tc := range socksCases {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{"SOCKS5": tc.raw}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("SOCKS5=%q unexpected error: %v", tc.raw, err)
		}
		if cfg.SOCKS5 != tc.want {
			t.Errorf("SOCKS5=%q => %q, want %q", tc.raw, cfg.SOCKS5, tc.want)
		}
	}

	updateCases := []struct {
		raw      string
		want     config.UpdateSchedule
		wantCron string
		wantOK   bool
	}{
		{"no", config.UpdateNo, "", false},
		{"daily", config.UpdateDaily, "15 4 * * *", true},
		{"weekly", config.UpdateWeekly, "15 4 * * 3", true},
		{"monthly", config.UpdateMonthly, "15 4 1 * *", true},
	}
	for _, tc := range updateCases {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{"UPDATE": tc.raw}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("UPDATE=%q unexpected error: %v", tc.raw, err)
		}
		if cfg.Update != tc.want {
			t.Errorf("UPDATE=%q => %q, want %q", tc.raw, cfg.Update, tc.want)
		}
		expr, ok := cfg.Update.CronExpr()
		if expr != tc.wantCron || ok != tc.wantOK {
			t.Errorf("CronExpr(%q) = (%q, %v), want (%q, %v)", tc.raw, expr, ok, tc.wantCron, tc.wantOK)
		}
	}

	if _, err := config.LoadFromEnv(envMap(map[string]string{"UPDATE": "hourly"}), defaultLinuxRes); err == nil {
		t.Fatalf("expected error for invalid UPDATE")
	} else {
		assertValidationField(t, err, "UPDATE")
	}

	for _, raw := range []string{"off", "trace", "debug", "info", "warn", "error"} {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{"LOG_LEVEL": raw}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("LOG_LEVEL=%q unexpected error: %v", raw, err)
		}
		if cfg.LogLevel.String() != raw {
			t.Errorf("LOG_LEVEL=%q => %q", raw, cfg.LogLevel)
		}
	}
	if _, err := config.LoadFromEnv(envMap(map[string]string{"LOG_LEVEL": "verbose"}), defaultLinuxRes); err == nil {
		t.Fatalf("expected error for invalid LOG_LEVEL")
	} else {
		assertValidationField(t, err, "LOG_LEVEL")
	}
}

func TestPortValidationAndCollision(t *testing.T) {
	cases := []struct {
		name      string
		env       map[string]string
		wantField string
	}{
		{name: "dns port zero", env: map[string]string{"DNSPORT": "0"}, wantField: "DNSPORT"},
		{name: "dns port overflow", env: map[string]string{"DNSPORT": "65536"}, wantField: "DNSPORT"},
		{name: "dns port non-numeric", env: map[string]string{"DNSPORT": "dns"}, wantField: "DNSPORT"},
		{name: "unbound port zero", env: map[string]string{"UNBOUND_PORT": "0"}, wantField: "UNBOUND_PORT"},
		{name: "unbound port overflow", env: map[string]string{"UNBOUND_PORT": "70000"}, wantField: "UNBOUND_PORT"},
		{name: "collision with default unbound", env: map[string]string{"DNSPORT": "5301"}, wantField: "UNBOUND_PORT"},
		{name: "explicit collision", env: map[string]string{"DNSPORT": "5353", "UNBOUND_PORT": "5353"}, wantField: "UNBOUND_PORT"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.LoadFromEnv(envMap(tc.env), defaultLinuxRes)
			assertValidationField(t, err, tc.wantField)
		})
	}
}

func TestSOCKS5AndUpstreamValidation(t *testing.T) {
	invalidSOCKS := []string{
		"198.51.100.8",
		":1080",
		"198.51.100.8:0",
		"198.51.100.8:70000",
		"198.51.100.8:abc",
		"http://198.51.100.8:1080",
		"user:@198.51.100.8:1080",
		":pass@198.51.100.8:1080",
		"@@198.51.100.8:1080",
		"198.51.100.8:1080 extra",
	}
	for _, raw := range invalidSOCKS {
		t.Run("invalid_socks5_"+raw, func(t *testing.T) {
			_, err := config.LoadFromEnv(envMap(map[string]string{"SOCKS5": raw}), defaultLinuxRes)
			assertValidationField(t, err, "SOCKS5")
		})
	}

	incompatibleWithSOCKS5 := []string{
		"udp://1.1.1.1",
		"quic://dns.adguard-dns.com@94.140.14.140",
		"doq://dns.adguard-dns.com",
		"h3://dns.google/dns-query@8.8.8.8",
		"1.1.1.1",
		"https://dns.google/dns-query@8.8.8.8,udp://1.1.1.1",
	}
	for _, upstreams := range incompatibleWithSOCKS5 {
		t.Run("socks5_rejects_"+upstreams, func(t *testing.T) {
			_, err := config.LoadFromEnv(envMap(map[string]string{
				"SOCKS5":             "@198.51.100.8:6153",
				"OVERSEAS_UPSTREAMS": upstreams,
			}), defaultLinuxRes)
			assertValidationField(t, err, "OVERSEAS_UPSTREAMS")
		})
	}

	for _, upstreams := range []string{
		"udp://1.1.1.1",
		"quic://dns.adguard-dns.com@94.140.14.140",
		"doq://dns.adguard-dns.com",
		"h3://dns.google/dns-query@[2001:4860:4860::8888]",
	} {
		t.Run("direct_allows_"+upstreams, func(t *testing.T) {
			cfg, err := config.LoadFromEnv(envMap(map[string]string{
				"OVERSEAS_UPSTREAMS": upstreams,
			}), defaultLinuxRes)
			if err != nil {
				t.Fatalf("unexpected error without SOCKS5: %v", err)
			}
			if len(cfg.OverseasUpstreams) != 1 {
				t.Fatalf("len(OverseasUpstreams) = %d, want 1", len(cfg.OverseasUpstreams))
			}
		})
	}

	cfg, err := config.LoadFromEnv(envMap(map[string]string{
		"SOCKS5":             "198.51.100.8:6153",
		"OVERSEAS_UPSTREAMS": "https://dns.google/dns-query@8.8.8.8, tls://dns.quad9.net@9.9.9.9, tcp://1.1.1.1:53",
	}), defaultLinuxRes)
	if err != nil {
		t.Fatalf("unexpected error for TCP upstreams over SOCKS5: %v", err)
	}
	want := []config.UpstreamEndpoint{
		{Addr: "https://dns.google/dns-query", DialAddr: "8.8.8.8"},
		{Addr: "tls://dns.quad9.net", DialAddr: "9.9.9.9"},
		{Addr: "tcp://1.1.1.1:53", DialAddr: ""},
	}
	if !reflect.DeepEqual(cfg.OverseasUpstreams, want) {
		t.Errorf("OverseasUpstreams = %+v, want %+v", cfg.OverseasUpstreams, want)
	}

	for _, bad := range []string{
		"https://dns.google/dns-query@not-an-ip",
		"https://dns.google/dns-query@",
		"@8.8.8.8",
		",,,",
	} {
		t.Run("bad_upstream_"+bad, func(t *testing.T) {
			_, err := config.LoadFromEnv(envMap(map[string]string{"OVERSEAS_UPSTREAMS": bad}), defaultLinuxRes)
			assertValidationField(t, err, "OVERSEAS_UPSTREAMS")
		})
	}
}

func TestAPIAndCacheValidation(t *testing.T) {
	t.Run("partial auth user only", func(t *testing.T) {
		_, err := config.LoadFromEnv(envMap(map[string]string{"API_USER": "admin"}), defaultLinuxRes)
		assertValidationField(t, err, "API_PASS")
	})

	t.Run("partial auth pass only", func(t *testing.T) {
		_, err := config.LoadFromEnv(envMap(map[string]string{"API_PASS": "secret"}), defaultLinuxRes)
		assertValidationField(t, err, "API_USER")
	})

	t.Run("complete auth", func(t *testing.T) {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{
			"API_ENABLE": "yes",
			"API_LISTEN": ":9199",
			"API_WEBUI":  "true",
			"API_USER":   "admin",
			"API_PASS":   "secret",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !cfg.APIEnable || !cfg.APIWebUI || cfg.APIListen != ":9199" || cfg.APIUser != "admin" || cfg.APIPass != "secret" {
			t.Errorf("unexpected API config: %+v", cfg)
		}
	})

	t.Run("invalid API_LISTEN", func(t *testing.T) {
		_, err := config.LoadFromEnv(envMap(map[string]string{"API_LISTEN": "127.0.0.1"}), defaultLinuxRes)
		assertValidationField(t, err, "API_LISTEN")
	})

	t.Run("serve expired reply ttl must be >= 1 when serve expired enabled", func(t *testing.T) {
		_, err := config.LoadFromEnv(envMap(map[string]string{
			"SERVE_EXPIRED_TTL":       "86400",
			"SERVE_EXPIRED_REPLY_TTL": "0",
		}), defaultLinuxRes)
		assertValidationField(t, err, "SERVE_EXPIRED_REPLY_TTL")
	})

	t.Run("serve expired reply ttl may be 0 when serve expired disabled", func(t *testing.T) {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{
			"SERVE_EXPIRED_TTL":       "0",
			"SERVE_EXPIRED_REPLY_TTL": "0",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.ServeExpiredTTL != 0 || cfg.ServeExpiredReplyTTL != 0 {
			t.Errorf("got ServeExpired=%d Reply=%d, want 0/0", cfg.ServeExpiredTTL, cfg.ServeExpiredReplyTTL)
		}
	})

	t.Run("invalid query timeout", func(t *testing.T) {
		for _, bad := range []string{"0s", "-2s", "three"} {
			_, err := config.LoadFromEnv(envMap(map[string]string{"QUERY_TIMEOUT": bad}), defaultLinuxRes)
			assertValidationField(t, err, "QUERY_TIMEOUT")
		}
	})
}

func TestPathsAndSizingOverridesFromEnv(t *testing.T) {
	cfg, err := config.LoadFromEnv(envMap(map[string]string{
		"DATA_DIR":               "/var/lib/sodadns",
		"RUN_DIR":                "/tmp/sodadns-run",
		"DEFAULTS_DIR":           "/opt/sodadns/defaults",
		"WEBUI_DIR":              "/opt/sodadns/webui",
		"UNBOUND_BIN":            "/usr/local/sbin/unbound",
		"UNBOUND_CHECK_BIN":      "/usr/local/sbin/unbound-checkconf",
		"UNBOUND_ANCHOR_BIN":     "/usr/local/sbin/unbound-anchor",
		"OXIDNS_BIN":             "/usr/local/bin/oxidns",
		"CACHE_SIZE":             "750000",
		"UNBOUND_THREADS":        "6",
		"UNBOUND_OUTGOING_RANGE": "2048",
		"UNBOUND_NUM_QUERIES":    "1024",
	}), defaultLinuxRes)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.Paths.CustomDir != filepath.Join("/var/lib/sodadns", "custom") ||
		cfg.Paths.RulesDir != filepath.Join("/var/lib/sodadns", "rules") ||
		cfg.Paths.CacheDir != filepath.Join("/var/lib/sodadns", "cache") {
		t.Errorf("derived paths mismatch: %+v", cfg.Paths)
	}
	if cfg.Paths.RunDir != "/tmp/sodadns-run" ||
		cfg.Paths.UnboundAnchorBin != "/usr/local/sbin/unbound-anchor" ||
		cfg.Paths.OxiDNSBin != "/usr/local/bin/oxidns" {
		t.Errorf("custom paths mismatch: %+v", cfg.Paths)
	}

	if cfg.Sizing.UnboundThreads != 6 || cfg.Sizing.UnboundSlabs != 4 {
		t.Errorf("threads/slabs = %d/%d, want 6/4", cfg.Sizing.UnboundThreads, cfg.Sizing.UnboundSlabs)
	}
	if cfg.Sizing.OutgoingRange != 2048 || cfg.Sizing.NumQueriesPerThread != 1024 {
		t.Errorf("outgoing/queries = %d/%d, want 2048/1024", cfg.Sizing.OutgoingRange, cfg.Sizing.NumQueriesPerThread)
	}
	if cfg.Sizing.OxiDNSCacheEntries != 750000 {
		t.Errorf("OxiDNSCacheEntries = %d, want 750000", cfg.Sizing.OxiDNSCacheEntries)
	}
}

func TestParseCgroupMemoryBytes(t *testing.T) {
	cases := []struct {
		raw    string
		want   int64
		wantOK bool
	}{
		{"max\n", 0, false},
		{"", 0, false},
		{"   ", 0, false},
		{"0", 0, false},
		{"-1", 0, false},
		{"not-a-number", 0, false},
		{"9223372036854771712\n", 0, false},
		{"536870912\n", 536870912, true},
		{"2147483648", 2147483648, true},
	}
	for _, tc := range cases {
		got, ok := config.ParseCgroupMemoryBytes(tc.raw)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("ParseCgroupMemoryBytes(%q) = (%d, %v), want (%d, %v)", tc.raw, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestComputeSizingRegimes(t *testing.T) {
	cases := []struct {
		name      string
		res       config.SystemResources
		overrides config.SizingOverrides
		want      config.Sizing
	}{
		{
			name: "low-FD 1024 soft and hard on 2-core 1GB linux",
			res: config.SystemResources{
				CPUs:       2,
				MemoryMB:   1024,
				NofileSoft: 1024,
				NofileHard: 1024,
				GOOS:       "linux",
			},
			want: config.Sizing{
				UnboundThreads:      2,
				UnboundSlabs:        2,
				OutgoingRange:       328,
				NumQueriesPerThread: 164,
				OutgoingNumTCP:      28,
				IncomingNumTCP:      28,
				MsgCacheMB:          64,
				RRSetCacheMB:        128,
				UnboundStreamWaitMB: 16,
				OxiDNSCacheEntries:  100000,
				OxiDNSWorkerThreads: 2,
				TargetNofile:        1024,
				UnboundSoBufMB:      4,
				UnboundReusePort:    true,
			},
		},
		{
			name: "docker default soft=1024 hard=524288 on 4-core 4GB linux",
			res: config.SystemResources{
				CPUs:       4,
				MemoryMB:   4096,
				NofileSoft: 1024,
				NofileHard: 524288,
				GOOS:       "linux",
			},
			want: config.Sizing{
				UnboundThreads:      4,
				UnboundSlabs:        4,
				OutgoingRange:       4096,
				NumQueriesPerThread: 2048,
				OutgoingNumTCP:      256,
				IncomingNumTCP:      256,
				MsgCacheMB:          128,
				RRSetCacheMB:        256,
				UnboundStreamWaitMB: 32,
				OxiDNSCacheEntries:  250000,
				OxiDNSWorkerThreads: 4,
				TargetNofile:        65536,
				UnboundSoBufMB:      4,
				UnboundReusePort:    true,
			},
		},
		{
			name: "48-core 8GB campus container stays in 8GB tier and caps worker threads",
			res: config.SystemResources{
				CPUs:       48,
				MemoryMB:   8192,
				NofileSoft: 65536,
				NofileHard: 65536,
				GOOS:       "linux",
			},
			want: config.Sizing{
				UnboundThreads:      6,
				UnboundSlabs:        4,
				OutgoingRange:       4096,
				NumQueriesPerThread: 2048,
				OutgoingNumTCP:      256,
				IncomingNumTCP:      256,
				MsgCacheMB:          256,
				RRSetCacheMB:        512,
				UnboundStreamWaitMB: 64,
				OxiDNSCacheEntries:  500000,
				OxiDNSWorkerThreads: 8,
				TargetNofile:        65536,
				UnboundSoBufMB:      4,
				UnboundReusePort:    true,
			},
		},
		{
			name: "12-core 16GB 65536 nofile linux",
			res: config.SystemResources{
				CPUs:       12,
				MemoryMB:   16384,
				NofileSoft: 65536,
				NofileHard: 65536,
				GOOS:       "linux",
			},
			want: config.Sizing{
				UnboundThreads:      8,
				UnboundSlabs:        8,
				OutgoingRange:       4096,
				NumQueriesPerThread: 2048,
				OutgoingNumTCP:      256,
				IncomingNumTCP:      256,
				MsgCacheMB:          512,
				RRSetCacheMB:        1024,
				UnboundStreamWaitMB: 128,
				OxiDNSCacheEntries:  1000000,
				OxiDNSWorkerThreads: 12,
				TargetNofile:        65536,
				UnboundSoBufMB:      4,
				UnboundReusePort:    true,
			},
		},
		{
			name: "low memory 256MB linux disables so-buf",
			res: config.SystemResources{
				CPUs:       4,
				MemoryMB:   256,
				NofileSoft: 1024,
				NofileHard: 1024,
				GOOS:       "linux",
			},
			want: config.Sizing{
				UnboundThreads:      1,
				UnboundSlabs:        1,
				OutgoingRange:       720,
				NumQueriesPerThread: 360,
				OutgoingNumTCP:      56,
				IncomingNumTCP:      56,
				MsgCacheMB:          16,
				RRSetCacheMB:        32,
				UnboundStreamWaitMB: 4,
				OxiDNSCacheEntries:  20000,
				OxiDNSWorkerThreads: 2,
				TargetNofile:        1024,
				UnboundSoBufMB:      0,
				UnboundReusePort:    true,
			},
		},
		{
			name: "darwin disables reuseport and so-buf and avoids overflow on RLIM_INFINITY",
			res: config.SystemResources{
				CPUs:       8,
				MemoryMB:   32768,
				NofileSoft: 131072,
				NofileHard: math.MaxInt64,
				GOOS:       "darwin",
			},
			want: config.Sizing{
				UnboundThreads:      8,
				UnboundSlabs:        8,
				OutgoingRange:       4096,
				NumQueriesPerThread: 2048,
				OutgoingNumTCP:      256,
				IncomingNumTCP:      256,
				MsgCacheMB:          1024,
				RRSetCacheMB:        2048,
				UnboundStreamWaitMB: 128,
				OxiDNSCacheEntries:  2000000,
				OxiDNSWorkerThreads: 8,
				TargetNofile:        131072,
				UnboundSoBufMB:      0,
				UnboundReusePort:    false,
			},
		},
		{
			name: "zero hard limit falls back to soft limit",
			res: config.SystemResources{
				CPUs:       0,
				MemoryMB:   2048,
				NofileSoft: 2048,
				NofileHard: 0,
				GOOS:       "linux",
			},
			want: config.Sizing{
				UnboundThreads:      1,
				UnboundSlabs:        1,
				OutgoingRange:       1616,
				NumQueriesPerThread: 808,
				OutgoingNumTCP:      120,
				IncomingNumTCP:      120,
				MsgCacheMB:          64,
				RRSetCacheMB:        128,
				UnboundStreamWaitMB: 16,
				OxiDNSCacheEntries:  100000,
				OxiDNSWorkerThreads: 1,
				TargetNofile:        2048,
				UnboundSoBufMB:      4,
				UnboundReusePort:    true,
			},
		},
		{
			name: "soft exceeding hard never demands above hard",
			res: config.SystemResources{
				CPUs:       8,
				MemoryMB:   8192,
				NofileSoft: 4096,
				NofileHard: 1024,
				GOOS:       "linux",
			},
			want: config.Sizing{
				UnboundThreads:      3,
				UnboundSlabs:        2,
				OutgoingRange:       200,
				NumQueriesPerThread: 100,
				OutgoingNumTCP:      18,
				IncomingNumTCP:      18,
				MsgCacheMB:          256,
				RRSetCacheMB:        512,
				UnboundStreamWaitMB: 64,
				OxiDNSCacheEntries:  500000,
				OxiDNSWorkerThreads: 8,
				TargetNofile:        1024,
				UnboundSoBufMB:      4,
				UnboundReusePort:    true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := config.ComputeSizing(tc.res, tc.overrides)
			if got != tc.want {
				t.Errorf("ComputeSizing() =\n  %+v\nwant:\n  %+v", got, tc.want)
			}
		})
	}
}

func TestDetectSystemResourcesAndRaiseNofile(t *testing.T) {
	res := config.DetectSystemResources()
	if res.CPUs < 1 {
		t.Errorf("CPUs = %d, want >= 1", res.CPUs)
	}
	if res.GOOS != runtime.GOOS {
		t.Errorf("GOOS = %q, want %q", res.GOOS, runtime.GOOS)
	}
	if (runtime.GOOS == "darwin" || runtime.GOOS == "linux") && res.MemoryMB <= 0 {
		t.Errorf("MemoryMB = %d, want > 0 on %s", res.MemoryMB, runtime.GOOS)
	}
	if res.NofileSoft == 0 {
		t.Errorf("NofileSoft = 0, want > 0")
	}

	got, err := config.RaiseNofile(res.NofileSoft)
	if err != nil {
		t.Fatalf("RaiseNofile(%d) unexpected error: %v", res.NofileSoft, err)
	}
	if got < res.NofileSoft {
		t.Errorf("RaiseNofile(%d) = %d, want >= %d", res.NofileSoft, got, res.NofileSoft)
	}
}

func TestAllowClientsValidation(t *testing.T) {
	t.Run("explicit CIDRs and single IP normalization", func(t *testing.T) {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{
			"ALLOW_CLIENTS": "192.168.1.0/24, 10.0.0.5, ::1, 192.168.2.55/24, fd00::/8",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{
			"192.168.1.0/24",
			"10.0.0.5/32",
			"::1/128",
			"192.168.2.0/24",
			"fd00::/8",
		}
		if !reflect.DeepEqual(cfg.AllowClients, want) {
			t.Errorf("AllowClients = %v, want %v", cfg.AllowClients, want)
		}
	})

	for _, open := range []string{"any", "ANY", " Any ", "all", "ALL"} {
		t.Run("open_"+strings.TrimSpace(open), func(t *testing.T) {
			cfg, err := config.LoadFromEnv(envMap(map[string]string{
				"ALLOW_CLIENTS": open,
			}), defaultLinuxRes)
			if err != nil {
				t.Fatalf("ALLOW_CLIENTS=%q unexpected error: %v", open, err)
			}
			if cfg.AllowClients != nil {
				t.Errorf("ALLOW_CLIENTS=%q => %v, want nil", open, cfg.AllowClients)
			}
		})
	}

	for _, bad := range []string{
		"not-an-ip",
		"10.0.0.0/33",
		"::1/129",
		"fe80::1%eth0",
		"10.0.0.0/8,any",
		"10.0.0.1 /24",
		",,,",
	} {
		t.Run("invalid_"+bad, func(t *testing.T) {
			_, err := config.LoadFromEnv(envMap(map[string]string{
				"ALLOW_CLIENTS": bad,
			}), defaultLinuxRes)
			assertValidationField(t, err, "ALLOW_CLIENTS")
		})
	}
}

func TestAPINonLoopbackAuthGuard(t *testing.T) {
	nonLoopback := []string{
		"0.0.0.0:9199",
		":9199",
		"[::]:9199",
		"10.0.0.5:9199",
	}
	for _, listen := range nonLoopback {
		t.Run("reject_non_loopback_without_auth_"+listen, func(t *testing.T) {
			_, err := config.LoadFromEnv(envMap(map[string]string{
				"API_ENABLE": "true",
				"API_LISTEN": listen,
			}), defaultLinuxRes)
			assertValidationField(t, err, "API_USER")
			var verr *config.ValidationError
			if errors.As(err, &verr) && verr.Message != "API_USER and API_PASS are required when API_LISTEN binds a non-loopback address" {
				t.Errorf("unexpected message %q", verr.Message)
			}
		})

		t.Run("accept_non_loopback_with_auth_"+listen, func(t *testing.T) {
			cfg, err := config.LoadFromEnv(envMap(map[string]string{
				"API_ENABLE": "true",
				"API_LISTEN": listen,
				"API_USER":   "admin",
				"API_PASS":   "secret",
			}), defaultLinuxRes)
			if err != nil {
				t.Fatalf("unexpected error for %s with auth: %v", listen, err)
			}
			if cfg.APIListen != listen {
				t.Errorf("APIListen = %q, want %q", cfg.APIListen, listen)
			}
		})

		t.Run("accept_non_loopback_when_api_disabled_"+listen, func(t *testing.T) {
			if _, err := config.LoadFromEnv(envMap(map[string]string{
				"API_ENABLE": "false",
				"API_LISTEN": listen,
			}), defaultLinuxRes); err != nil {
				t.Fatalf("unexpected error for disabled API on %s: %v", listen, err)
			}
		})
	}

	loopback := []struct {
		in   string
		want string
	}{
		{"127.0.0.1:9199", "127.0.0.1:9199"},
		{"127.0.1.5:9199", "127.0.1.5:9199"},
		{"[::1]:9199", "[::1]:9199"},
		{"localhost:9199", "127.0.0.1:9199"},
		{"LOCALHOST:9199", "127.0.0.1:9199"},
	}
	for _, tc := range loopback {
		t.Run("accept_loopback_without_auth_"+tc.in, func(t *testing.T) {
			cfg, err := config.LoadFromEnv(envMap(map[string]string{
				"API_ENABLE": "true",
				"API_LISTEN": tc.in,
			}), defaultLinuxRes)
			if err != nil {
				t.Fatalf("unexpected error for loopback %s: %v", tc.in, err)
			}
			if !cfg.APIEnable || cfg.APIListen != tc.want {
				t.Errorf("got APIEnable=%v APIListen=%q want %q", cfg.APIEnable, cfg.APIListen, tc.want)
			}
		})
	}
}

func TestCredentialRedactionInValidationErrors(t *testing.T) {
	socksCases := []struct {
		name   string
		raw    string
		secret string
	}{
		{"invalid hostport", "alice:supersecret@badhost", "supersecret"},
		{"invalid port with scheme", "socks5://alice:supersecret@198.51.100.8:70000", "supersecret"},
		{"empty user", ":supersecret@198.51.100.8:1080", "supersecret"},
		{"empty pass", "supersecret:@198.51.100.8:1080", "supersecret"},
		{"trailing whitespace", "alice:supersecret@198.51.100.8:1080 extra", "supersecret"},
		{"at-sign in password", "alice:p@ss:supersecret@badhost", "supersecret"},
		{"scheme-like token in password", "alice:supersecret://x@badhost", "supersecret"},
		{"wrong scheme", "http://alice:supersecret@198.51.100.8:1080", "supersecret"},
	}
	for _, tc := range socksCases {
		t.Run("socks5_"+tc.name, func(t *testing.T) {
			_, err := config.LoadFromEnv(envMap(map[string]string{"SOCKS5": tc.raw}), defaultLinuxRes)
			assertValidationField(t, err, "SOCKS5")
			if strings.Contains(err.Error(), tc.secret) {
				t.Errorf("SOCKS5 error leaked secret %q: %v", tc.secret, err)
			}
			if !strings.Contains(err.Error(), "***@") {
				t.Errorf("SOCKS5 error should show redacted marker '***@': %v", err)
			}
		})
	}

	upstreamCases := []struct {
		name    string
		env     map[string]string
		secrets []string
		wantSub string
	}{
		{
			name:    "non-standard path with bad dial ip",
			env:     map[string]string{"OVERSEAS_UPSTREAMS": "https://dns.nextdns.io/secret-token-xyz@not-an-ip"},
			secrets: []string{"secret-token-xyz"},
			wantSub: "https://dns.nextdns.io/***",
		},
		{
			name:    "non-standard path with trailing whitespace",
			env:     map[string]string{"OVERSEAS_UPSTREAMS": "https://dns.nextdns.io/secret-token-xyz extra"},
			secrets: []string{"secret-token-xyz"},
			wantSub: "https://dns.nextdns.io/***",
		},
		{
			name:    "non-standard path with trailing at-sign",
			env:     map[string]string{"OVERSEAS_UPSTREAMS": "https://dns.nextdns.io/secret-token-xyz@"},
			secrets: []string{"secret-token-xyz"},
			wantSub: "https://dns.nextdns.io/***",
		},
		{
			name:    "userinfo and non-standard path",
			env:     map[string]string{"OVERSEAS_UPSTREAMS": "https://user:supersecret@dns.nextdns.io/secret-token-xyz@not-an-ip"},
			secrets: []string{"supersecret", "secret-token-xyz"},
			wantSub: "https://***@dns.nextdns.io/***",
		},
		{
			name: "h3 non-standard path rejected with socks5",
			env: map[string]string{
				"SOCKS5":             "198.51.100.8:1080",
				"OVERSEAS_UPSTREAMS": "h3://dns.nextdns.io/secret-token-xyz",
			},
			secrets: []string{"secret-token-xyz"},
			wantSub: "h3://dns.nextdns.io/***",
		},
		{
			name:    "query token with bad dial ip",
			env:     map[string]string{"OVERSEAS_UPSTREAMS": "https://dns.google/dns-query?token=secret-token-xyz@not-an-ip"},
			secrets: []string{"secret-token-xyz"},
			wantSub: "https://dns.google/***",
		},
	}
	for _, tc := range upstreamCases {
		t.Run("upstream_"+tc.name, func(t *testing.T) {
			_, err := config.LoadFromEnv(envMap(tc.env), defaultLinuxRes)
			assertValidationField(t, err, "OVERSEAS_UPSTREAMS")
			msg := err.Error()
			for _, sec := range tc.secrets {
				if strings.Contains(msg, sec) {
					t.Errorf("OVERSEAS_UPSTREAMS error leaked secret %q: %v", sec, msg)
				}
			}
			if !strings.Contains(msg, tc.wantSub) {
				t.Errorf("OVERSEAS_UPSTREAMS error %q missing expected redacted form %q", msg, tc.wantSub)
			}
		})
	}

	t.Run("valid tokenized DoH upstream is preserved in config", func(t *testing.T) {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{
			"OVERSEAS_UPSTREAMS": "https://dns.nextdns.io/secret-token-xyz",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(cfg.OverseasUpstreams) != 1 || cfg.OverseasUpstreams[0].Addr != "https://dns.nextdns.io/secret-token-xyz" {
			t.Errorf("OverseasUpstreams = %+v, want preserved NextDNS URL", cfg.OverseasUpstreams)
		}
	})
}

func TestUnboundIPv6Decoupled(t *testing.T) {
	cfg, err := config.LoadFromEnv(envMap(map[string]string{
		"IPV6": "yes",
	}), defaultLinuxRes)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.IPv6 != config.IPv6Yes || cfg.UnboundIPv6 {
		t.Errorf("IPV6=yes => IPv6=%q UnboundIPv6=%v, want yes/false", cfg.IPv6, cfg.UnboundIPv6)
	}

	cfg, err = config.LoadFromEnv(envMap(map[string]string{
		"IPV6":         "no",
		"UNBOUND_IPV6": "yes",
	}), defaultLinuxRes)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.IPv6 != config.IPv6No || !cfg.UnboundIPv6 {
		t.Errorf("UNBOUND_IPV6=yes => IPv6=%q UnboundIPv6=%v, want no/true", cfg.IPv6, cfg.UnboundIPv6)
	}

	_, err = config.LoadFromEnv(envMap(map[string]string{
		"UNBOUND_IPV6": "maybe",
	}), defaultLinuxRes)
	assertValidationField(t, err, "UNBOUND_IPV6")
}

func TestPathInjectionGuard(t *testing.T) {
	pathFields := []string{
		"DATA_DIR",
		"RUN_DIR",
		"DEFAULTS_DIR",
		"WEBUI_DIR",
		"UNBOUND_BIN",
		"UNBOUND_CHECK_BIN",
		"UNBOUND_ANCHOR_BIN",
		"OXIDNS_BIN",
	}
	badValues := []struct {
		name string
		val  string
	}{
		{"quote", `/tmp/bad"path`},
		{"backslash", `/tmp/bad\path`},
		{"newline", "/tmp/bad\npath"},
		{"trailing_newline", "/tmp/bad\n"},
		{"carriage_return", "/tmp/bad\rpath"},
	}

	for _, field := range pathFields {
		for _, bv := range badValues {
			t.Run(field+"_"+bv.name, func(t *testing.T) {
				_, err := config.LoadFromEnv(envMap(map[string]string{
					field: bv.val,
				}), defaultLinuxRes)
				assertValidationField(t, err, field)
			})
		}
	}
}

func TestParseCgroupCPUQuota(t *testing.T) {
	v2Cases := []struct {
		raw    string
		want   int
		wantOK bool
	}{
		{"200000 100000\n", 2, true},
		{"max 100000\n", 0, false},
		{"50000 100000", 1, true},
		{"150000 100000", 2, true},
		{"400000 100000", 4, true},
		{"0 100000", 0, false},
		{"-1 100000", 0, false},
		{"200000 0", 0, false},
		{"", 0, false},
		{"200000", 0, false},
		{"abc 100000", 0, false},
		{"200000 abc", 0, false},
	}
	for _, tc := range v2Cases {
		got, ok := config.ParseCgroupV2CPUQuota(tc.raw)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("ParseCgroupV2CPUQuota(%q) = (%d, %v), want (%d, %v)", tc.raw, got, ok, tc.want, tc.wantOK)
		}
	}

	v1Cases := []struct {
		quota  string
		period string
		want   int
		wantOK bool
	}{
		{"200000\n", "100000\n", 2, true},
		{"-1\n", "100000\n", 0, false},
		{"50000", "100000", 1, true},
		{"150000", "100000", 2, true},
		{"0", "100000", 0, false},
		{"200000", "0", 0, false},
		{"bad", "100000", 0, false},
		{"200000", "bad", 0, false},
	}
	for _, tc := range v1Cases {
		got, ok := config.ParseCgroupV1CPUQuota(tc.quota, tc.period)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("ParseCgroupV1CPUQuota(%q, %q) = (%d, %v), want (%d, %v)", tc.quota, tc.period, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestComputeSizingUnboundThreadsOverrideRecalculatesFDBudget(t *testing.T) {
	cases := []struct {
		name           string
		res            config.SystemResources
		threads        int
		wantSlabs      int
		wantOutgoing   int
		wantNumQueries int
		wantTCP        int
	}{
		{
			name: "16 threads on 8192 nofile stays within TargetNofile",
			res: config.SystemResources{
				CPUs:       4,
				MemoryMB:   4096,
				NofileSoft: 8192,
				NofileHard: 8192,
				GOOS:       "linux",
			},
			threads:        16,
			wantSlabs:      16,
			wantOutgoing:   378,
			wantNumQueries: 189,
			wantTCP:        31,
		},
		{
			name: "32 threads on 65536 nofile recalculates below 4096 cap",
			res: config.SystemResources{
				CPUs:       4,
				MemoryMB:   4096,
				NofileSoft: 65536,
				NofileHard: 65536,
				GOOS:       "linux",
			},
			threads:        32,
			wantSlabs:      32,
			wantOutgoing:   1726,
			wantNumQueries: 863,
			wantTCP:        127,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := config.ComputeSizing(tc.res, config.SizingOverrides{
				UnboundThreads: tc.threads,
			})
			if got.UnboundThreads != tc.threads || got.UnboundSlabs != tc.wantSlabs {
				t.Errorf("threads/slabs = %d/%d, want %d/%d", got.UnboundThreads, got.UnboundSlabs, tc.threads, tc.wantSlabs)
			}
			if got.OutgoingRange != tc.wantOutgoing || got.NumQueriesPerThread != tc.wantNumQueries || got.OutgoingNumTCP != tc.wantTCP || got.IncomingNumTCP != tc.wantTCP {
				t.Errorf("got Outgoing=%d Queries=%d OutTCP=%d InTCP=%d, want %d/%d/%d/%d",
					got.OutgoingRange, got.NumQueriesPerThread, got.OutgoingNumTCP, got.IncomingNumTCP,
					tc.wantOutgoing, tc.wantNumQueries, tc.wantTCP, tc.wantTCP)
			}
			estFDs := uint64(got.UnboundThreads*(got.OutgoingRange+got.OutgoingNumTCP+got.IncomingNumTCP+64)) + 128
			if estFDs > got.TargetNofile {
				t.Errorf("estimated FD usage %d exceeds TargetNofile %d", estFDs, got.TargetNofile)
			}
		})
	}
}

func TestCustomForwardRulesTTLAndWatchCustom(t *testing.T) {
	t.Run("custom_forward_placeholders_disable", func(t *testing.T) {
		for _, raw := range []string{"", "   ", "none", "NONE", "ip:port", "IP:PORT"} {
			cfg, err := config.LoadFromEnv(envMap(map[string]string{
				"CUSTOM_FORWARD": raw,
			}), defaultLinuxRes)
			if err != nil {
				t.Fatalf("CUSTOM_FORWARD=%q unexpected error: %v", raw, err)
			}
			if cfg.CustomForwardUpstreams != nil {
				t.Errorf("CUSTOM_FORWARD=%q => %+v, want nil", raw, cfg.CustomForwardUpstreams)
			}
		}
	})

	t.Run("custom_forward_valid_protocols_and_socks5_independence", func(t *testing.T) {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{
			"SOCKS5": "198.51.100.1:1080",
			"CUSTOM_FORWARD": strings.Join([]string{
				"198.51.100.53:53",
				"udp://203.0.113.53:53",
				"tcp://198.51.100.54:53",
				"tcp+pipeline://203.0.113.54:5353",
				"tls://dns.example@198.51.100.55",
				"https://dns.example/dns-query@[2001:db8::53]",
			}, ", "),
			"CUSTOM_FORWARD_TTL": "120",
			"AUTO_FORWARD":       "yes",
			"RULES_TTL":          "15",
			"WATCH_CUSTOM":       "no",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []config.UpstreamEndpoint{
			{Addr: "198.51.100.53:53"},
			{Addr: "udp://203.0.113.53:53"},
			{Addr: "tcp://198.51.100.54:53"},
			{Addr: "tcp+pipeline://203.0.113.54:5353"},
			{Addr: "tls://dns.example", DialAddr: "198.51.100.55"},
			{Addr: "https://dns.example/dns-query", DialAddr: "2001:db8::53"},
		}
		if !reflect.DeepEqual(cfg.CustomForwardUpstreams, want) {
			t.Errorf("CustomForwardUpstreams = %+v, want %+v", cfg.CustomForwardUpstreams, want)
		}
		if cfg.CustomForwardTTL != 120 || !cfg.AutoForward || cfg.RulesTTL != 15 || cfg.WatchCustom {
			t.Errorf("got TTL=%d Auto=%v RulesTTL=%d Watch=%v, want 120/true/15/false",
				cfg.CustomForwardTTL, cfg.AutoForward, cfg.RulesTTL, cfg.WatchCustom)
		}
	})

	t.Run("custom_forward_invalid_and_redacted", func(t *testing.T) {
		badCases := []struct {
			name    string
			raw     string
			secrets []string
			wantSub string
		}{
			{name: "commas_only", raw: ",,,"},
			{name: "missing_host", raw: "tcp://"},
			{name: "empty_addr", raw: "@198.51.100.53"},
			{name: "empty_dial", raw: "https://dns.example/secret-token-xyz@", secrets: []string{"secret-token-xyz"}, wantSub: "https://dns.example/***"},
			{name: "bad_dial_ip", raw: "https://dns.example/secret-token-xyz@not-an-ip", secrets: []string{"secret-token-xyz"}, wantSub: "https://dns.example/***"},
			{name: "zone_in_dial_ip", raw: "tls://dns.example@fe80::1%eth0"},
			{name: "whitespace_with_secret", raw: "https://user:supersecret@dns.example/secret-token-xyz extra", secrets: []string{"supersecret", "secret-token-xyz"}, wantSub: "https://***@dns.example/***"},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := config.LoadFromEnv(envMap(map[string]string{"CUSTOM_FORWARD": tc.raw}), defaultLinuxRes)
				assertValidationField(t, err, "CUSTOM_FORWARD")
				msg := err.Error()
				for _, sec := range tc.secrets {
					if strings.Contains(msg, sec) {
						t.Errorf("CUSTOM_FORWARD error leaked secret %q: %v", sec, msg)
					}
				}
				if tc.wantSub != "" && !strings.Contains(msg, tc.wantSub) {
					t.Errorf("CUSTOM_FORWARD error %q missing expected redacted form %q", msg, tc.wantSub)
				}
			})
		}
	})

	t.Run("ttl_bounds", func(t *testing.T) {
		for _, field := range []string{"CUSTOM_FORWARD_TTL", "RULES_TTL"} {
			for _, okVal := range []string{"0", "1", "604800"} {
				if _, err := config.LoadFromEnv(envMap(map[string]string{field: okVal}), defaultLinuxRes); err != nil {
					t.Fatalf("%s=%q unexpected error: %v", field, okVal, err)
				}
			}
			for _, badVal := range []string{"-1", "604801", "abc", "10s"} {
				_, err := config.LoadFromEnv(envMap(map[string]string{field: badVal}), defaultLinuxRes)
				assertValidationField(t, err, field)
			}
		}
	})

	t.Run("auto_forward_cross_field_validation", func(t *testing.T) {
		badCases := []struct {
			name string
			env  map[string]string
		}{
			{
				name: "without_custom_forward",
				env:  map[string]string{"AUTO_FORWARD": "yes"},
			},
			{
				name: "with_placeholder_custom_forward",
				env:  map[string]string{"AUTO_FORWARD": "yes", "CUSTOM_FORWARD": "IP:PORT"},
			},
			{
				name: "with_none_custom_forward",
				env:  map[string]string{"AUTO_FORWARD": "yes", "CUSTOM_FORWARD": "none"},
			},
			{
				name: "with_cnauto_disabled",
				env: map[string]string{
					"CNAUTO":         "no",
					"CUSTOM_FORWARD": "198.51.100.53:53",
					"AUTO_FORWARD":   "yes",
				},
			},
			{
				name: "invalid_bool",
				env:  map[string]string{"AUTO_FORWARD": "maybe"},
			},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := config.LoadFromEnv(envMap(tc.env), defaultLinuxRes)
				assertValidationField(t, err, "AUTO_FORWARD")
			})
		}
	})

	t.Run("watch_custom_validation", func(t *testing.T) {
		for _, tc := range []struct {
			raw  string
			want bool
		}{
			{"yes", true},
			{"true", true},
			{"1", true},
			{"no", false},
			{"false", false},
			{"0", false},
		} {
			cfg, err := config.LoadFromEnv(envMap(map[string]string{"WATCH_CUSTOM": tc.raw}), defaultLinuxRes)
			if err != nil {
				t.Fatalf("WATCH_CUSTOM=%q unexpected error: %v", tc.raw, err)
			}
			if cfg.WatchCustom != tc.want {
				t.Errorf("WATCH_CUSTOM=%q => %v, want %v", tc.raw, cfg.WatchCustom, tc.want)
			}
		}
		_, err := config.LoadFromEnv(envMap(map[string]string{"WATCH_CUSTOM": "sometimes"}), defaultLinuxRes)
		assertValidationField(t, err, "WATCH_CUSTOM")
	})
}

func TestDetectLegacyWarnings(t *testing.T) {
	t.Run("clean setup and native vars produce no warnings", func(t *testing.T) {
		dir := t.TempDir()
		if got := config.DetectLegacyWarnings(nil, dir); len(got) != 0 {
			t.Errorf("DetectLegacyWarnings(nil, cleanDir) = %v, want empty", got)
		}
		placeholdersAndNative := envMap(map[string]string{
			"CUSTOM_FORWARD": "198.51.100.53:53",
			"AUTO_FORWARD":   "yes",
			"RULES_TTL":      "15",
			"SERVER_IP":      "none",
			"EXPIRED_FLUSH":  "",
			"SHUFFLE":        "IP:PORT",
		})
		if got := config.DetectLegacyWarnings(placeholdersAndNative, dir); len(got) != 0 {
			t.Errorf("DetectLegacyWarnings(placeholdersAndNative, cleanDir) = %v, want empty", got)
		}
	})

	t.Run("detects all legacy env vars", func(t *testing.T) {
		legacyVars := []string{
			"SERVER_IP",
			"QUERY_TIME",
			"DNS_SERVERNAME",
			"AUTO_FORWARD_CHECK",
			"HTTP_FILE",
			"SAFEMODE",
			"ADDINFO",
			"DEVLOG",
			"EXPIRED_FLUSH",
			"USE_MARK_DATA",
			"CN_TRACKER",
			"SHUFFLE",
		}
		pairs := make(map[string]string, len(legacyVars))
		for _, k := range legacyVars {
			pairs[k] = "yes"
		}
		got := config.DetectLegacyWarnings(envMap(pairs), t.TempDir())
		if len(got) != len(legacyVars) {
			t.Fatalf("len(warnings) = %d, want %d: %v", len(got), len(legacyVars), got)
		}
		for i, k := range legacyVars {
			if !strings.Contains(got[i], k) {
				t.Errorf("warning[%d] = %q, want mention of %s", i, got[i], k)
			}
		}
	})

	t.Run("detects legacy root data files and ignores non-legacy files", func(t *testing.T) {
		dir := t.TempDir()
		legacyFiles := []struct {
			name   string
			target string
		}{
			{"force_cn_list.txt", "force_cn.txt"},
			{"force_nocn_list.txt", "force_nocn.txt"},
			{"force_dnscrypt_list.txt", "force_nocn.txt"},
			{"force_recurse_list.txt", "force_cn.txt"},
			{"force_forward_list.txt", "force_forward.txt"},
			{"force_ttl_rules.txt", "force_ttl_rules.txt"},
			{"hosts.txt", "hosts.txt"},
			{"custom_env.ini", "(container environment variables)"},
			{"mosdns.yaml", "{force_cn.txt,force_nocn.txt,unbound_custom.conf}"},
			{"unbound.conf", "unbound_custom.conf"},
		}
		for _, lf := range legacyFiles {
			if err := os.WriteFile(filepath.Join(dir, lf.name), []byte("# legacy\n"), 0o600); err != nil {
				t.Fatalf("write %s: %v", lf.name, err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "unrelated.txt"), []byte("ok\n"), 0o600); err != nil {
			t.Fatalf("write unrelated.txt: %v", err)
		}

		got := config.DetectLegacyWarnings(nil, dir)
		if len(got) != len(legacyFiles) {
			t.Fatalf("len(warnings) = %d, want %d: %v", len(got), len(legacyFiles), got)
		}
		wantCustomDir := filepath.Join(dir, "custom")
		for i, lf := range legacyFiles {
			if !strings.Contains(got[i], lf.name) {
				t.Errorf("warning[%d] = %q, want mention of %s", i, got[i], lf.name)
			}
			wantTarget := filepath.Join(wantCustomDir, lf.target)
			if !strings.Contains(got[i], wantTarget) {
				t.Errorf("warning[%d] = %q, want migration target %s", i, got[i], wantTarget)
			}
		}
	})
}

func TestRedactionAndHardeningRegressions(t *testing.T) {
	t.Run("cn_fallback_redacts_path_tokens_on_whitespace_error", func(t *testing.T) {
		_, err := config.LoadFromEnv(envMap(map[string]string{
			"CN_FALLBACK_UPSTREAMS": "https://dns.nextdns.io/super-secret-token1,https://dns.nextdns.io/super-secret-token2 bad",
		}), defaultLinuxRes)
		assertValidationField(t, err, "CN_FALLBACK_UPSTREAMS")
		if strings.Contains(err.Error(), "super-secret-token1") || strings.Contains(err.Error(), "super-secret-token2") {
			t.Fatalf("CN_FALLBACK_UPSTREAMS leaked token in error: %v", err)
		}
	})

	t.Run("socks5_udp_userinfo_password_is_redacted", func(t *testing.T) {
		_, err := config.LoadFromEnv(envMap(map[string]string{
			"SOCKS5":             "127.0.0.1:1080",
			"OVERSEAS_UPSTREAMS": "udp://user:SECRETPW@198.51.100.10",
		}), defaultLinuxRes)
		assertValidationField(t, err, "OVERSEAS_UPSTREAMS")
		if strings.Contains(err.Error(), "SECRETPW") {
			t.Fatalf("OVERSEAS_UPSTREAMS leaked password in error: %v", err)
		}
		if !strings.Contains(err.Error(), "udp://***@198.51.100.10") {
			t.Fatalf("expected redacted userinfo in error, got: %v", err)
		}
	})

	t.Run("https_userinfo_without_dial_ip_is_preserved", func(t *testing.T) {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{
			"OVERSEAS_UPSTREAMS": "https://user:pass@dns.example/dns-query",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("unexpected error for DoH URL with userinfo: %v", err)
		}
		if len(cfg.OverseasUpstreams) != 1 || cfg.OverseasUpstreams[0].Addr != "https://user:pass@dns.example/dns-query" || cfg.OverseasUpstreams[0].DialAddr != "" {
			t.Fatalf("unexpected parsed endpoint: %+v", cfg.OverseasUpstreams)
		}
	})

	t.Run("api_listen_normalizes_localhost_and_rejects_other_hostnames", func(t *testing.T) {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{
			"API_ENABLE": "yes",
			"API_LISTEN": "localhost:9199",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("localhost API_LISTEN failed: %v", err)
		}
		if cfg.APIListen != "127.0.0.1:9199" {
			t.Fatalf("APIListen = %q, want 127.0.0.1:9199", cfg.APIListen)
		}

		_, err = config.LoadFromEnv(envMap(map[string]string{
			"API_ENABLE": "yes",
			"API_LISTEN": "api.internal:9199",
			"API_USER":   "u",
			"API_PASS":   "p",
		}), defaultLinuxRes)
		assertValidationField(t, err, "API_LISTEN")
	})

	t.Run("allow_clients_and_listen_addr_unmap_v4_in_v6", func(t *testing.T) {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{
			"LISTEN_ADDR":   "::ffff:127.0.0.1",
			"ALLOW_CLIENTS": "::ffff:192.168.1.0/120,::ffff:10.0.0.5",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("unexpected error for v4-mapped IPv6: %v", err)
		}
		if cfg.ListenAddr != "127.0.0.1" {
			t.Fatalf("ListenAddr = %q, want 127.0.0.1", cfg.ListenAddr)
		}
		want := []string{"192.168.1.0/24", "10.0.0.5/32"}
		if strings.Join(cfg.AllowClients, ",") != strings.Join(want, ",") {
			t.Fatalf("AllowClients = %v, want %v", cfg.AllowClients, want)
		}
	})

	t.Run("safe_path_rejects_control_chars_and_line_separators", func(t *testing.T) {
		for _, bad := range []string{"/tmp/a\tb", "/tmp/a\x00b", "/tmp/a\u2028b"} {
			_, err := config.LoadFromEnv(envMap(map[string]string{
				"DATA_DIR": bad,
			}), defaultLinuxRes)
			assertValidationField(t, err, "DATA_DIR")
		}
	})

	t.Run("socks5_udp_numeric_password_is_redacted", func(t *testing.T) {
		_, err := config.LoadFromEnv(envMap(map[string]string{
			"SOCKS5":             "127.0.0.1:1080",
			"OVERSEAS_UPSTREAMS": "udp://user:12345@198.51.100.10",
		}), defaultLinuxRes)
		assertValidationField(t, err, "OVERSEAS_UPSTREAMS")
		if strings.Contains(err.Error(), "12345") {
			t.Fatalf("OVERSEAS_UPSTREAMS leaked numeric password in error: %v", err)
		}
		if !strings.Contains(err.Error(), "udp://***@198.51.100.10") {
			t.Fatalf("expected redacted numeric userinfo in error, got: %v", err)
		}
	})

	t.Run("max_ttl_validation_and_min_ttl_ordering", func(t *testing.T) {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{
			"MIN_TTL": "30",
			"MAX_TTL": "600",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("unexpected error for valid MAX_TTL: %v", err)
		}
		if cfg.MaxTTL != 600 {
			t.Fatalf("MaxTTL = %d, want 600", cfg.MaxTTL)
		}

		for _, bad := range []string{"59", "86401"} {
			_, err := config.LoadFromEnv(envMap(map[string]string{"MAX_TTL": bad}), defaultLinuxRes)
			assertValidationField(t, err, "MAX_TTL")
		}

		_, err = config.LoadFromEnv(envMap(map[string]string{"MIN_TTL": "900", "MAX_TTL": "600"}), defaultLinuxRes)
		assertValidationField(t, err, "MIN_TTL")
	})

	t.Run("round2_redaction_and_validation_regressions", func(t *testing.T) {
		_, err := config.LoadFromEnv(envMap(map[string]string{
			"CN_FALLBACK_UPSTREAMS": "htps://user:PASS@dns.nextdns.io/SECRETTOKEN",
		}), defaultLinuxRes)
		assertValidationField(t, err, "CN_FALLBACK_UPSTREAMS")
		if strings.Contains(err.Error(), "PASS") || strings.Contains(err.Error(), "SECRETTOKEN") {
			t.Fatalf("CN_FALLBACK_UPSTREAMS leaked secret on scheme error: %v", err)
		}

		_, err = config.LoadFromEnv(envMap(map[string]string{
			"SOCKS5":             "127.0.0.1:1080",
			"OVERSEAS_UPSTREAMS": "udp://john.doe:12345@198.51.100.10",
		}), defaultLinuxRes)
		assertValidationField(t, err, "OVERSEAS_UPSTREAMS")
		if strings.Contains(err.Error(), "12345") || strings.Contains(err.Error(), "john.doe") {
			t.Fatalf("OVERSEAS_UPSTREAMS leaked dotted-user numeric password: %v", err)
		}

		_, err = config.LoadFromEnv(envMap(map[string]string{
			"OVERSEAS_UPSTREAMS": "htps://user:p/a?b#c@dns.example/secret",
		}), defaultLinuxRes)
		assertValidationField(t, err, "OVERSEAS_UPSTREAMS")
		if strings.Contains(err.Error(), "p/a") || strings.Contains(err.Error(), "secret") {
			t.Fatalf("OVERSEAS_UPSTREAMS leaked password containing /?#: %v", err)
		}

		_, err = config.LoadFromEnv(envMap(map[string]string{
			"SOCKS5": "user:MYSECRET",
		}), defaultLinuxRes)
		assertValidationField(t, err, "SOCKS5")
		if strings.Contains(err.Error(), "MYSECRET") {
			t.Fatalf("SOCKS5 without host leaked secret: %v", err)
		}

		gotRedacted := config.RedactSecretsInText(`upstream "https://alice:TOPSECRET@dns.nextdns.io/my-token-99" failed`)
		if strings.Contains(gotRedacted, "TOPSECRET") || strings.Contains(gotRedacted, "my-token-99") {
			t.Fatalf("RedactSecretsInText leaked secrets: %q", gotRedacted)
		}

		_, err = config.LoadFromEnv(envMap(map[string]string{
			"DATA_DIR": "/tmp/same-dir",
			"RUN_DIR":  "/tmp/same-dir",
		}), defaultLinuxRes)
		assertValidationField(t, err, "RUN_DIR")

		_, err = config.LoadFromEnv(envMap(map[string]string{
			"DATA_DIR": "/tmp/same-dir",
			"RUN_DIR":  "/tmp/same-dir/custom",
		}), defaultLinuxRes)
		assertValidationField(t, err, "RUN_DIR")

		tiny := config.ComputeSizing(config.SystemResources{CPUs: 8, MemoryMB: 8192, NofileSoft: 128, NofileHard: 128, GOOS: "linux"}, config.SizingOverrides{})
		if tiny.UnboundThreads != 1 {
			t.Fatalf("nofile=128 should cap UnboundThreads to 1, got %d", tiny.UnboundThreads)
		}
	})

	t.Run("tight_nofile_with_high_threads_override_scales_below_budget", func(t *testing.T) {
		res := config.SystemResources{CPUs: 8, MemoryMB: 8192, NofileSoft: 1024, NofileHard: 1024, GOOS: "linux"}
		got := config.ComputeSizing(res, config.SizingOverrides{UnboundThreads: 8})
		estFDs := uint64(got.UnboundThreads*(got.OutgoingRange+got.OutgoingNumTCP+got.IncomingNumTCP+64)) + 128
		if estFDs > got.TargetNofile {
			t.Fatalf("tight nofile override exceeded budget: est=%d target=%d (%+v)", estFDs, got.TargetNofile, got)
		}
	})

	t.Run("round3_upstream_compat_redaction_and_symlink_overlap", func(t *testing.T) {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{
			"OVERSEAS_UPSTREAMS": "tls://dot.example.com:8853@198.51.100.1,udp://host:5353@198.51.100.2,dns.google",
			"CUSTOM_FORWARD":     "router.lan,router.lan@198.51.100.3",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("expected non-standard port dial_ip and bare hostnames to load, got: %v", err)
		}
		wantOverseas := []config.UpstreamEndpoint{
			{Addr: "tls://dot.example.com:8853", DialAddr: "198.51.100.1"},
			{Addr: "udp://host:5353", DialAddr: "198.51.100.2"},
			{Addr: "dns.google"},
		}
		if !reflect.DeepEqual(cfg.OverseasUpstreams, wantOverseas) {
			t.Fatalf("OverseasUpstreams = %+v, want %+v", cfg.OverseasUpstreams, wantOverseas)
		}
		wantCustom := []config.UpstreamEndpoint{
			{Addr: "router.lan"},
			{Addr: "router.lan", DialAddr: "198.51.100.3"},
		}
		if !reflect.DeepEqual(cfg.CustomForwardUpstreams, wantCustom) {
			t.Fatalf("CustomForwardUpstreams = %+v, want %+v", cfg.CustomForwardUpstreams, wantCustom)
		}

		gotMulti := config.RedactUpstreamValue("https://a:b@c:SEKRIT@198.51.100.4")
		if strings.Contains(gotMulti, "SEKRIT") || gotMulti != "https://***@198.51.100.4" {
			t.Fatalf("RedactUpstreamValue(multi-at) = %q, want https://***@198.51.100.4", gotMulti)
		}
		_, err = config.LoadFromEnv(envMap(map[string]string{
			"OVERSEAS_UPSTREAMS": "htps://a:b@c:SEKRIT@198.51.100.4",
		}), defaultLinuxRes)
		assertValidationField(t, err, "OVERSEAS_UPSTREAMS")
		if strings.Contains(err.Error(), "SEKRIT") {
			t.Fatalf("multi-at upstream leaked secret: %v", err)
		}

		gotText := config.RedactSecretsInText("socks5 connect alice:MYPASS99@198.51.100.8:1080 failed for ops@example.com")
		if strings.Contains(gotText, "MYPASS99") {
			t.Fatalf("RedactSecretsInText leaked schemeless credentials: %q", gotText)
		}
		if !strings.Contains(gotText, "ops@example.com") {
			t.Fatalf("RedactSecretsInText mangled non-credential email: %q", gotText)
		}

		tmp := t.TempDir()
		realData := filepath.Join(tmp, "real-data")
		if err := os.MkdirAll(realData, 0o755); err != nil {
			t.Fatal(err)
		}
		linkData := filepath.Join(tmp, "link-data")
		if err := os.Symlink(realData, linkData); err != nil {
			t.Fatal(err)
		}
		_, err = config.LoadFromEnv(envMap(map[string]string{
			"DATA_DIR": linkData,
			"RUN_DIR":  filepath.Join(realData, "run"),
		}), defaultLinuxRes)
		assertValidationField(t, err, "RUN_DIR")

		cfgUnderscore, err := config.LoadFromEnv(envMap(map[string]string{
			"OVERSEAS_UPSTREAMS":    "my_nas:5353,my_nas.lan:53@198.51.100.1,bad_label.example",
			"CUSTOM_FORWARD":        "adguard_home:53",
			"CN_FALLBACK_UPSTREAMS": "adguard_home:53",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("expected underscore host/host:port upstreams to load, got: %v", err)
		}
		if len(cfgUnderscore.CustomForwardUpstreams) != 1 || cfgUnderscore.CustomForwardUpstreams[0].Addr != "adguard_home:53" {
			t.Fatalf("unexpected CustomForwardUpstreams: %+v", cfgUnderscore.CustomForwardUpstreams)
		}

		_, err = config.LoadFromEnv(envMap(map[string]string{
			"OVERSEAS_UPSTREAMS": "user:SEKRIT@https://dns.example/dns-query",
		}), defaultLinuxRes)
		assertValidationField(t, err, "OVERSEAS_UPSTREAMS")
		if strings.Contains(err.Error(), "SEKRIT") {
			t.Fatalf("malformed scheme error echoed secret: %v", err)
		}

		_, err = config.LoadFromEnv(envMap(map[string]string{
			"SOCKS5": "https://dns.nextdns.io/SECRETTOKEN99",
		}), defaultLinuxRes)
		assertValidationField(t, err, "SOCKS5")
		if strings.Contains(err.Error(), "SECRETTOKEN99") {
			t.Fatalf("SOCKS5 echoed pasted DoH path token: %v", err)
		}

		gotIPv6 := config.RedactSecretsInText("dial [2001:db8::1]:53@198.51.100.1 and fe80::1@eth0 failed")
		if !strings.Contains(gotIPv6, "[2001:db8::1]:53@198.51.100.1") || !strings.Contains(gotIPv6, "fe80::1@eth0") {
			t.Fatalf("RedactSecretsInText over-masked IPv6 tokens: %q", gotIPv6)
		}

		for _, tc := range []struct {
			in     string
			secret string
			want   string
		}{
			{`invalid socks5 proxy 'user:pa:SEKRIT@h..x:1080'`, "SEKRIT", `'***@h..x:1080'`},
			{`proxy u::SEKRIT@host rejected`, "SEKRIT", `***@host`},
			{`proxy 0:SEKRIT0@:@0 rejected`, "SEKRIT0", `***@0`},
		} {
			got := config.RedactSecretsInText(tc.in)
			if strings.Contains(got, tc.secret) {
				t.Fatalf("RedactSecretsInText(%q) leaked %q: %q", tc.in, tc.secret, got)
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("RedactSecretsInText(%q) = %q, want substring %q", tc.in, got, tc.want)
			}
		}

		cfgWarn, err := config.LoadFromEnv(envMap(map[string]string{
			"OVERSEAS_UPSTREAMS": "https://alice:12345@198.51.100.1,tls://router:8853@198.51.100.2,https://dns.google/dns-query@8.8.8.8,udp://host:5353@198.51.100.3",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("unexpected error loading dotless dial-pin test config: %v", err)
		}
		warns := config.DetectConfigWarnings(cfgWarn)
		if len(warns) != 2 {
			t.Fatalf("DetectConfigWarnings() = %v, want 2 warnings (https and tls dotless dial-pins)", warns)
		}
		joinedWarns := strings.Join(warns, "\n")
		if strings.Contains(joinedWarns, "12345") || strings.Contains(joinedWarns, "alice") {
			t.Fatalf("DetectConfigWarnings leaked credentials: %q", joinedWarns)
		}
		if !strings.Contains(joinedWarns, "dial-IP pin for TLS SNI") {
			t.Fatalf("DetectConfigWarnings missing dial-IP pin guidance: %q", joinedWarns)
		}
	})
}

func TestRuleDownloadURLValidationAndRedaction(t *testing.T) {
	t.Run("defaults_and_empty_fallback", func(t *testing.T) {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{
			"GEOIP_URL":   "   ",
			"GEOSITE_URL": "",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("unexpected error on empty rule URLs: %v", err)
		}
		if cfg.GeoIPURL != config.DefaultGeoIPURL {
			t.Errorf("GeoIPURL = %q, want %q", cfg.GeoIPURL, config.DefaultGeoIPURL)
		}
		if cfg.GeoSiteURL != config.DefaultGeoSiteURL {
			t.Errorf("GeoSiteURL = %q, want %q", cfg.GeoSiteURL, config.DefaultGeoSiteURL)
		}
	})

	t.Run("valid_http_and_https_mirrors", func(t *testing.T) {
		cases := []struct {
			name    string
			geoip   string
			geosite string
		}{
			{
				name:    "https_mirror_with_path_and_query",
				geoip:   "https://mirror.example.com/v2ray/geoip.dat?v=1",
				geosite: "https://cdn.example.org:8443/rules/geosite.dat",
			},
			{
				name:    "http_loopback_and_ipv6_literal",
				geoip:   "http://127.0.0.1:8080/geoip.dat",
				geosite: "http://[::1]:9090/geosite.dat",
			},
			{
				name:    "uppercase_scheme_and_localhost",
				geoip:   "HTTPS://localhost/geoip.dat",
				geosite: "HTTP://mirror_1.lan:8000/geosite.dat",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg, err := config.LoadFromEnv(envMap(map[string]string{
					"GEOIP_URL":   tc.geoip,
					"GEOSITE_URL": tc.geosite,
				}), defaultLinuxRes)
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if cfg.GeoIPURL != tc.geoip {
					t.Errorf("GeoIPURL = %q, want %q", cfg.GeoIPURL, tc.geoip)
				}
				if cfg.GeoSiteURL != tc.geosite {
					t.Errorf("GeoSiteURL = %q, want %q", cfg.GeoSiteURL, tc.geosite)
				}
			})
		}
	})

	t.Run("invalid_urls_rejected_and_secrets_redacted", func(t *testing.T) {
		cases := []struct {
			name    string
			field   string
			raw     string
			secrets []string
		}{
			{
				name:    "file_scheme",
				field:   "GEOIP_URL",
				raw:     "file:///etc/passwd",
				secrets: []string{"/etc/passwd"},
			},
			{
				name:    "ftp_scheme_with_userinfo_and_token",
				field:   "GEOIP_URL",
				raw:     "ftp://alice:SUPERSECRET@mirror.example/tok123/geoip.dat?key=QSECRET",
				secrets: []string{"alice", "SUPERSECRET", "tok123", "QSECRET"},
			},
			{
				name:    "socks5_scheme",
				field:   "GEOSITE_URL",
				raw:     "socks5://user:PASS99@127.0.0.1:1080/geosite.dat",
				secrets: []string{"user", "PASS99"},
			},
			{
				name:    "missing_host",
				field:   "GEOIP_URL",
				raw:     "https:///secret-path/geoip.dat",
				secrets: []string{"secret-path"},
			},
			{
				name:    "empty_port_colon",
				field:   "GEOSITE_URL",
				raw:     "https://mirror.example:/secret-token/geosite.dat",
				secrets: []string{"secret-token"},
			},
			{
				name:    "port_out_of_range",
				field:   "GEOIP_URL",
				raw:     "https://mirror.example:70000/secret-token/geoip.dat",
				secrets: []string{"secret-token"},
			},
			{
				name:    "internal_whitespace",
				field:   "GEOSITE_URL",
				raw:     "https://mirror.example/secret-token/geosite.dat extra",
				secrets: []string{"secret-token", "extra"},
			},
			{
				name:    "control_character",
				field:   "GEOIP_URL",
				raw:     "https://bob:PW123@mirror.example/secret\x00path/geoip.dat",
				secrets: []string{"bob", "PW123", "secret"},
			},
			{
				name:    "invalid_hostname_numeric_only",
				field:   "GEOIP_URL",
				raw:     "https://12345/secret-token/geoip.dat",
				secrets: []string{"secret-token"},
			},
			{
				name:    "zoned_ipv6_host",
				field:   "GEOSITE_URL",
				raw:     "http://[fe80::1%25eth0]:8080/secret-token/geosite.dat",
				secrets: []string{"secret-token"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := config.LoadFromEnv(envMap(map[string]string{
					tc.field: tc.raw,
				}), defaultLinuxRes)
				assertValidationField(t, err, tc.field)
				msg := err.Error()
				for _, secret := range tc.secrets {
					if strings.Contains(msg, secret) {
						t.Errorf("%s error leaked %q: %s", tc.field, secret, msg)
					}
				}
			})
		}
	})
}

func TestUpdateScheduleNextRun(t *testing.T) {
	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatalf("load Asia/Shanghai: %v", err)
	}

	t.Run("update_no_returns_false", func(t *testing.T) {
		now := time.Date(2026, 6, 3, 4, 0, 0, 0, shanghai)
		got, ok := config.UpdateNo.NextRun(now)
		if ok || !got.IsZero() {
			t.Fatalf("UpdateNo.NextRun() = (%v, %v), want (zero, false)", got, ok)
		}
	})

	cases := []struct {
		name  string
		sched config.UpdateSchedule
		now   time.Time
		want  time.Time
	}{
		{
			name:  "daily_before_0415",
			sched: config.UpdateDaily,
			now:   time.Date(2026, 6, 3, 4, 14, 59, 0, shanghai),
			want:  time.Date(2026, 6, 3, 4, 15, 0, 0, shanghai),
		},
		{
			name:  "daily_exact_0415_advances_to_next_day",
			sched: config.UpdateDaily,
			now:   time.Date(2026, 6, 3, 4, 15, 0, 0, shanghai),
			want:  time.Date(2026, 6, 4, 4, 15, 0, 0, shanghai),
		},
		{
			name:  "daily_after_0415_year_rollover",
			sched: config.UpdateDaily,
			now:   time.Date(2026, 12, 31, 23, 30, 0, 0, shanghai),
			want:  time.Date(2027, 1, 1, 4, 15, 0, 0, shanghai),
		},
		{
			name:  "weekly_tuesday_hits_next_day_wednesday",
			sched: config.UpdateWeekly,
			now:   time.Date(2026, 6, 2, 23, 59, 0, 0, shanghai),
			want:  time.Date(2026, 6, 3, 4, 15, 0, 0, shanghai),
		},
		{
			name:  "weekly_wednesday_before_0415",
			sched: config.UpdateWeekly,
			now:   time.Date(2026, 6, 3, 4, 14, 59, 0, shanghai),
			want:  time.Date(2026, 6, 3, 4, 15, 0, 0, shanghai),
		},
		{
			name:  "weekly_wednesday_exact_0415_advances_7_days",
			sched: config.UpdateWeekly,
			now:   time.Date(2026, 6, 3, 4, 15, 0, 0, shanghai),
			want:  time.Date(2026, 6, 10, 4, 15, 0, 0, shanghai),
		},
		{
			name:  "weekly_thursday_advances_6_days",
			sched: config.UpdateWeekly,
			now:   time.Date(2026, 6, 4, 0, 0, 0, 0, shanghai),
			want:  time.Date(2026, 6, 10, 4, 15, 0, 0, shanghai),
		},
		{
			name:  "weekly_year_rollover",
			sched: config.UpdateWeekly,
			now:   time.Date(2026, 12, 30, 4, 15, 0, 0, shanghai),
			want:  time.Date(2027, 1, 6, 4, 15, 0, 0, shanghai),
		},
		{
			name:  "monthly_first_before_0415",
			sched: config.UpdateMonthly,
			now:   time.Date(2026, 6, 1, 4, 14, 59, 0, shanghai),
			want:  time.Date(2026, 6, 1, 4, 15, 0, 0, shanghai),
		},
		{
			name:  "monthly_first_exact_0415_advances_month",
			sched: config.UpdateMonthly,
			now:   time.Date(2026, 6, 1, 4, 15, 0, 0, shanghai),
			want:  time.Date(2026, 7, 1, 4, 15, 0, 0, shanghai),
		},
		{
			name:  "monthly_mid_month_advances_month",
			sched: config.UpdateMonthly,
			now:   time.Date(2026, 6, 15, 10, 0, 0, 0, shanghai),
			want:  time.Date(2026, 7, 1, 4, 15, 0, 0, shanghai),
		},
		{
			name:  "monthly_december_year_rollover",
			sched: config.UpdateMonthly,
			now:   time.Date(2026, 12, 1, 4, 15, 0, 0, shanghai),
			want:  time.Date(2027, 1, 1, 4, 15, 0, 0, shanghai),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := tc.sched.NextRun(tc.now)
			if !ok {
				t.Fatalf("%s.NextRun(%v) returned ok=false", tc.sched, tc.now)
			}
			if !got.Equal(tc.want) || got.Location() != tc.want.Location() {
				t.Errorf("%s.NextRun(%v) = %v (%s), want %v (%s)",
					tc.sched, tc.now, got, got.Location(), tc.want, tc.want.Location())
			}
			if !got.After(tc.now) {
				t.Errorf("NextRun %v must be strictly after %v", got, tc.now)
			}
		})
	}
}

func TestParseListenAddrsAndAccessors(t *testing.T) {
	t.Run("valid_cases", func(t *testing.T) {
		cases := []struct {
			name      string
			raw       string
			port      string
			wantIPs   []string
			wantAddrs []string
			wantFirst string
		}{
			{
				name:      "empty_wildcard",
				raw:       "",
				port:      "5353",
				wantIPs:   nil,
				wantAddrs: []string{":5353"},
				wantFirst: ":5353",
			},
			{
				name:      "single_ipv4",
				raw:       "127.0.0.1",
				port:      "5353",
				wantIPs:   []string{"127.0.0.1"},
				wantAddrs: []string{"127.0.0.1:5353"},
				wantFirst: "127.0.0.1:5353",
			},
			{
				name:      "single_ipv6",
				raw:       "::1",
				port:      "5353",
				wantIPs:   []string{"::1"},
				wantAddrs: []string{"[::1]:5353"},
				wantFirst: "[::1]:5353",
			},
			{
				name:      "single_bracketed_ipv6",
				raw:       "[fd00::2]",
				port:      "5353",
				wantIPs:   []string{"fd00::2"},
				wantAddrs: []string{"[fd00::2]:5353"},
				wantFirst: "[fd00::2]:5353",
			},
			{
				name:      "single_v4_mapped_ipv6",
				raw:       "::ffff:127.0.0.1",
				port:      "5353",
				wantIPs:   []string{"127.0.0.1"},
				wantAddrs: []string{"127.0.0.1:5353"},
				wantFirst: "127.0.0.1:5353",
			},
			{
				name:      "multi_ipv4",
				raw:       "127.0.0.1,192.168.1.2",
				port:      "5353",
				wantIPs:   []string{"127.0.0.1", "192.168.1.2"},
				wantAddrs: []string{"127.0.0.1:5353", "192.168.1.2:5353"},
				wantFirst: "127.0.0.1:5353",
			},
			{
				name:      "multi_dual_stack_bracketed_with_spaces",
				raw:       " 192.168.1.2 , [fd00::2] ",
				port:      "53",
				wantIPs:   []string{"192.168.1.2", "fd00::2"},
				wantAddrs: []string{"192.168.1.2:53", "[fd00::2]:53"},
				wantFirst: "192.168.1.2:53",
			},
			{
				name:      "multi_loopback_dual_stack",
				raw:       "127.0.0.1,::1",
				port:      "5353",
				wantIPs:   []string{"127.0.0.1", "::1"},
				wantAddrs: []string{"127.0.0.1:5353", "[::1]:5353"},
				wantFirst: "127.0.0.1:5353",
			},
			{
				name:      "deduplicate_preserving_order",
				raw:       "127.0.0.1,::1,::ffff:127.0.0.1,[::1]",
				port:      "5353",
				wantIPs:   []string{"127.0.0.1", "::1"},
				wantAddrs: []string{"127.0.0.1:5353", "[::1]:5353"},
				wantFirst: "127.0.0.1:5353",
			},
			{
				name:      "duplicate_wildcard_collapses_to_single",
				raw:       "0.0.0.0,0.0.0.0",
				port:      "5353",
				wantIPs:   []string{"0.0.0.0"},
				wantAddrs: []string{"0.0.0.0:5353"},
				wantFirst: "0.0.0.0:5353",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				gotParsed, err := config.ParseListenAddrs(tc.raw)
				if err != nil {
					t.Fatalf("ParseListenAddrs(%q) unexpected error: %v", tc.raw, err)
				}
				if !reflect.DeepEqual(gotParsed, tc.wantIPs) {
					t.Fatalf("ParseListenAddrs(%q) = %v, want %v", tc.raw, gotParsed, tc.wantIPs)
				}

				env := map[string]string{"DNSPORT": tc.port}
				if tc.raw != "" {
					env["LISTEN_ADDR"] = tc.raw
				}
				cfg, err := config.LoadFromEnv(envMap(env), defaultLinuxRes)
				if err != nil {
					t.Fatalf("LoadFromEnv(%q) unexpected error: %v", tc.raw, err)
				}
				if !reflect.DeepEqual(cfg.ListenAddrs, tc.wantIPs) {
					t.Errorf("ListenAddrs = %v, want %v", cfg.ListenAddrs, tc.wantIPs)
				}
				wantPrimary := ""
				if len(tc.wantIPs) > 0 {
					wantPrimary = tc.wantIPs[0]
				}
				if cfg.ListenAddr != wantPrimary {
					t.Errorf("ListenAddr = %q, want %q", cfg.ListenAddr, wantPrimary)
				}
				eff := cfg.EffectiveListenIPs()
				if !reflect.DeepEqual(eff, tc.wantIPs) {
					t.Errorf("EffectiveListenIPs() = %v, want %v", eff, tc.wantIPs)
				}
				if len(eff) > 0 {
					eff[0] = "203.0.113.254"
					if cfg.ListenAddrs[0] == "203.0.113.254" {
						t.Errorf("EffectiveListenIPs() returned aliased slice")
					}
				}
				if got := cfg.ListenAddresses(); !reflect.DeepEqual(got, tc.wantAddrs) {
					t.Errorf("ListenAddresses() = %v, want %v", got, tc.wantAddrs)
				}
				if got := cfg.ListenAddress(); got != tc.wantFirst {
					t.Errorf("ListenAddress() = %q, want %q", got, tc.wantFirst)
				}
			})
		}
	})

	t.Run("legacy_struct_literal_compat", func(t *testing.T) {
		cfg := config.Config{DNSPort: 5353, ListenAddr: "192.168.1.2"}
		if got := cfg.EffectiveListenIPs(); !reflect.DeepEqual(got, []string{"192.168.1.2"}) {
			t.Errorf("EffectiveListenIPs() = %v, want [192.168.1.2]", got)
		}
		if got := cfg.ListenAddresses(); !reflect.DeepEqual(got, []string{"192.168.1.2:5353"}) {
			t.Errorf("ListenAddresses() = %v, want [192.168.1.2:5353]", got)
		}
		if got := cfg.ListenAddress(); got != "192.168.1.2:5353" {
			t.Errorf("ListenAddress() = %q, want 192.168.1.2:5353", got)
		}
	})

	t.Run("invalid_cases", func(t *testing.T) {
		badCases := []struct {
			name string
			raw  string
		}{
			{name: "trailing_comma", raw: "127.0.0.1,"},
			{name: "leading_comma", raw: ",127.0.0.1"},
			{name: "double_comma", raw: "127.0.0.1,,::1"},
			{name: "blank_middle_element", raw: "127.0.0.1, ,::1"},
			{name: "comma_only", raw: ","},
			{name: "wildcard_v4_with_specific", raw: "0.0.0.0,127.0.0.1"},
			{name: "specific_with_wildcard_v4", raw: "127.0.0.1,0.0.0.0"},
			{name: "wildcard_v6_with_specific", raw: "::,::1"},
			{name: "wildcard_v4_and_v6", raw: "0.0.0.0,::"},
			{name: "zoned_ipv6", raw: "fe80::1%eth0"},
			{name: "multi_with_zoned_ipv6", raw: "127.0.0.1,fe80::1%eth0"},
			{name: "multi_with_hostname", raw: "127.0.0.1,localhost"},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := config.ParseListenAddrs(tc.raw)
				assertValidationField(t, err, "LISTEN_ADDR")
				_, err = config.LoadFromEnv(envMap(map[string]string{"LISTEN_ADDR": tc.raw}), defaultLinuxRes)
				assertValidationField(t, err, "LISTEN_ADDR")
			})
		}
	})
}

func TestUpdateJitterAndRulesRequireChecksumConfig(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		cfg, err := config.LoadFromEnv(envMap(nil), defaultLinuxRes)
		if err != nil {
			t.Fatalf("LoadFromEnv defaults failed: %v", err)
		}
		if config.DefaultUpdateJitter != 30*time.Minute {
			t.Errorf("DefaultUpdateJitter = %s, want 30m", config.DefaultUpdateJitter)
		}
		if cfg.UpdateJitter != config.DefaultUpdateJitter {
			t.Errorf("UpdateJitter = %s, want %s", cfg.UpdateJitter, config.DefaultUpdateJitter)
		}
		if cfg.RulesRequireChecksum {
			t.Errorf("RulesRequireChecksum = true, want false")
		}
	})

	t.Run("update_jitter_valid_values", func(t *testing.T) {
		for _, tc := range []struct {
			raw  string
			want time.Duration
		}{
			{raw: "0", want: 0},
			{raw: "0s", want: 0},
			{raw: "15m", want: 15 * time.Minute},
			{raw: "1h30m", want: 90 * time.Minute},
			{raw: "6h", want: config.MaxUpdateJitter},
		} {
			t.Run(tc.raw, func(t *testing.T) {
				cfg, err := config.LoadFromEnv(envMap(map[string]string{
					"UPDATE_JITTER": tc.raw,
				}), defaultLinuxRes)
				if err != nil {
					t.Fatalf("UPDATE_JITTER=%q failed: %v", tc.raw, err)
				}
				if cfg.UpdateJitter != tc.want {
					t.Errorf("UpdateJitter = %s, want %s", cfg.UpdateJitter, tc.want)
				}
			})
		}
	})

	t.Run("update_jitter_invalid_values", func(t *testing.T) {
		for _, raw := range []string{"-1s", "-5m", "6h1s", "7h", "notaduration", "30"} {
			t.Run(raw, func(t *testing.T) {
				_, err := config.LoadFromEnv(envMap(map[string]string{
					"UPDATE_JITTER": raw,
				}), defaultLinuxRes)
				assertValidationField(t, err, "UPDATE_JITTER")
			})
		}
	})

	t.Run("rules_require_checksum_valid_and_invalid", func(t *testing.T) {
		for _, tc := range []struct {
			raw  string
			want bool
		}{
			{raw: "yes", want: true},
			{raw: "true", want: true},
			{raw: "1", want: true},
			{raw: "no", want: false},
			{raw: "false", want: false},
			{raw: "0", want: false},
		} {
			t.Run(tc.raw, func(t *testing.T) {
				cfg, err := config.LoadFromEnv(envMap(map[string]string{
					"RULES_REQUIRE_CHECKSUM": tc.raw,
				}), defaultLinuxRes)
				if err != nil {
					t.Fatalf("RULES_REQUIRE_CHECKSUM=%q failed: %v", tc.raw, err)
				}
				if cfg.RulesRequireChecksum != tc.want {
					t.Errorf("RulesRequireChecksum = %v, want %v", cfg.RulesRequireChecksum, tc.want)
				}
			})
		}
		_, err := config.LoadFromEnv(envMap(map[string]string{
			"RULES_REQUIRE_CHECKSUM": "strict",
		}), defaultLinuxRes)
		assertValidationField(t, err, "RULES_REQUIRE_CHECKSUM")
	})
}

func TestDeterministicJitter(t *testing.T) {
	if got := config.DeterministicJitter("node-a", 0); got != 0 {
		t.Errorf("maxJitter=0: got %s, want 0", got)
	}
	if got := config.DeterministicJitter("node-a", -5*time.Minute); got != 0 {
		t.Errorf("maxJitter<0: got %s, want 0", got)
	}

	maxJ := 30 * time.Minute
	a1 := config.DeterministicJitter("dns-node-1", maxJ)
	a2 := config.DeterministicJitter("dns-node-1", maxJ)
	if a1 != a2 {
		t.Fatalf("DeterministicJitter not stable: %s != %s", a1, a2)
	}

	seen := make(map[time.Duration]struct{})
	hosts := []string{"dns-node-1", "dns-node-2", "dns-node-3", "dns-node-4", "dns-edge-a", "dns-edge-b"}
	for _, h := range hosts {
		d := config.DeterministicJitter(h, maxJ)
		if d < 0 || d >= maxJ {
			t.Errorf("DeterministicJitter(%q, %s) = %s out of [0, %s)", h, maxJ, d, maxJ)
		}
		seen[d] = struct{}{}
	}
	if len(seen) < 2 {
		t.Errorf("expected distinct jitter offsets across distinct hostnames, got %v", seen)
	}
}

func TestUpdateScheduleNextRunWithOffset(t *testing.T) {
	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatalf("load Asia/Shanghai: %v", err)
	}

	if got, ok := config.UpdateNo.NextRunWithOffset(time.Date(2026, 6, 3, 4, 20, 0, 0, shanghai), 20*time.Minute); ok || !got.IsZero() {
		t.Fatalf("UpdateNo.NextRunWithOffset = (%v, %v), want (zero, false)", got, ok)
	}

	cases := []struct {
		name   string
		sched  config.UpdateSchedule
		now    time.Time
		offset time.Duration
		want   time.Time
	}{
		{
			name:   "daily_fires_today_within_jitter_window",
			sched:  config.UpdateDaily,
			now:    time.Date(2026, 6, 3, 4, 20, 0, 0, shanghai),
			offset: 20 * time.Minute,
			want:   time.Date(2026, 6, 3, 4, 35, 0, 0, shanghai),
		},
		{
			name:   "daily_exact_jittered_time_advances_day",
			sched:  config.UpdateDaily,
			now:    time.Date(2026, 6, 3, 4, 35, 0, 0, shanghai),
			offset: 20 * time.Minute,
			want:   time.Date(2026, 6, 4, 4, 35, 0, 0, shanghai),
		},
		{
			name:   "weekly_wednesday_fires_today_within_jitter_window",
			sched:  config.UpdateWeekly,
			now:    time.Date(2026, 6, 3, 4, 20, 0, 0, shanghai),
			offset: 20 * time.Minute,
			want:   time.Date(2026, 6, 3, 4, 35, 0, 0, shanghai),
		},
		{
			name:   "weekly_wednesday_after_jittered_time_advances_7_days",
			sched:  config.UpdateWeekly,
			now:    time.Date(2026, 6, 3, 4, 35, 1, 0, shanghai),
			offset: 20 * time.Minute,
			want:   time.Date(2026, 6, 10, 4, 35, 0, 0, shanghai),
		},
		{
			name:   "monthly_first_fires_today_within_jitter_window",
			sched:  config.UpdateMonthly,
			now:    time.Date(2026, 6, 1, 4, 20, 0, 0, shanghai),
			offset: 20 * time.Minute,
			want:   time.Date(2026, 6, 1, 4, 35, 0, 0, shanghai),
		},
		{
			name:   "monthly_first_after_jittered_time_advances_month",
			sched:  config.UpdateMonthly,
			now:    time.Date(2026, 6, 1, 4, 35, 0, 0, shanghai),
			offset: 20 * time.Minute,
			want:   time.Date(2026, 7, 1, 4, 35, 0, 0, shanghai),
		},
		{
			name:   "negative_offset_clamped_to_zero",
			sched:  config.UpdateDaily,
			now:    time.Date(2026, 6, 3, 4, 10, 0, 0, shanghai),
			offset: -10 * time.Minute,
			want:   time.Date(2026, 6, 3, 4, 15, 0, 0, shanghai),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := tc.sched.NextRunWithOffset(tc.now, tc.offset)
			if !ok {
				t.Fatalf("expected ok=true")
			}
			if !got.Equal(tc.want) || got.Location() != tc.want.Location() {
				t.Errorf("NextRunWithOffset(%v, %s) = %v, want %v", tc.now, tc.offset, got, tc.want)
			}
		})
	}
}

func TestDetectConfigWarningsDNSSECCNFall(t *testing.T) {
	hasDNSSECWarning := func(warnings []string) bool {
		for _, w := range warnings {
			if strings.Contains(w, "DNSSEC=yes") &&
				strings.Contains(w, "waits for Unbound failure/timeout") &&
				strings.Contains(w, "CN_FALLBACK_UPSTREAMS") &&
				strings.Contains(w, "CNFALL=no") {
				return true
			}
		}
		return false
	}

	for _, tc := range []struct {
		name     string
		env      map[string]string
		wantWarn bool
	}{
		{
			name:     "dnssec_cnauto_cnfall_all_yes_warns",
			env:      map[string]string{"DNSSEC": "yes", "CNAUTO": "yes", "CNFALL": "yes"},
			wantWarn: true,
		},
		{
			name:     "dnssec_no_does_not_warn",
			env:      map[string]string{"DNSSEC": "no", "CNAUTO": "yes", "CNFALL": "yes"},
			wantWarn: false,
		},
		{
			name:     "cnfall_no_does_not_warn",
			env:      map[string]string{"DNSSEC": "yes", "CNAUTO": "yes", "CNFALL": "no"},
			wantWarn: false,
		},
		{
			name:     "cnauto_no_does_not_warn",
			env:      map[string]string{"DNSSEC": "yes", "CNAUTO": "no", "CNFALL": "yes"},
			wantWarn: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.LoadFromEnv(envMap(tc.env), defaultLinuxRes)
			if err != nil {
				t.Fatalf("LoadFromEnv failed: %v", err)
			}
			warnings := config.DetectConfigWarnings(cfg)
			if got := hasDNSSECWarning(warnings); got != tc.wantWarn {
				t.Errorf("hasDNSSECWarning = %v, want %v (warnings=%v)", got, tc.wantWarn, warnings)
			}
		})
	}
}

func TestDNSSECFallbackThresholdMs(t *testing.T) {
	for _, tc := range []struct {
		timeout time.Duration
		want    int
	}{
		{0, 3500},
		{-time.Second, 3500},
		{500 * time.Millisecond, 1000},
		{2 * time.Second, 2500},
		{3 * time.Second, 3500},
		{10 * time.Second, 10500},
	} {
		if got := config.DNSSECFallbackThresholdMs(tc.timeout); got != tc.want {
			t.Errorf("DNSSECFallbackThresholdMs(%v) = %d, want %d", tc.timeout, got, tc.want)
		}
	}
}

func TestServeExpiredClientTimeoutAndWarnings(t *testing.T) {
	t.Run("unset_defaults_to_auto_nil", func(t *testing.T) {
		cfg, err := config.LoadFromEnv(envMap(nil), defaultLinuxRes)
		if err != nil {
			t.Fatalf("LoadFromEnv failed: %v", err)
		}
		if cfg.ServeExpiredClientTimeout != nil {
			t.Fatalf("ServeExpiredClientTimeout = %v, want nil", *cfg.ServeExpiredClientTimeout)
		}
	})

	t.Run("auto_keyword_resolves_to_nil", func(t *testing.T) {
		for _, raw := range []string{"auto", "AUTO", " Auto "} {
			cfg, err := config.LoadFromEnv(envMap(map[string]string{
				"SERVE_EXPIRED_CLIENT_TIMEOUT": raw,
			}), defaultLinuxRes)
			if err != nil {
				t.Fatalf("LoadFromEnv(%q) failed: %v", raw, err)
			}
			if cfg.ServeExpiredClientTimeout != nil {
				t.Fatalf("ServeExpiredClientTimeout(%q) = %v, want nil", raw, *cfg.ServeExpiredClientTimeout)
			}
		}
	})

	t.Run("valid_explicit_values", func(t *testing.T) {
		for _, tc := range []struct {
			raw  string
			want int
		}{
			{raw: "0", want: 0},
			{raw: "250", want: 250},
			{raw: "60000", want: 60000},
		} {
			cfg, err := config.LoadFromEnv(envMap(map[string]string{
				"SERVE_EXPIRED_CLIENT_TIMEOUT": tc.raw,
			}), defaultLinuxRes)
			if err != nil {
				t.Fatalf("LoadFromEnv(%q) failed: %v", tc.raw, err)
			}
			if cfg.ServeExpiredClientTimeout == nil || *cfg.ServeExpiredClientTimeout != tc.want {
				t.Fatalf("ServeExpiredClientTimeout(%q) = %v, want %d", tc.raw, cfg.ServeExpiredClientTimeout, tc.want)
			}
		}
	})

	t.Run("invalid_values_rejected", func(t *testing.T) {
		for _, bad := range []string{"-1", "60001", "abc", "1s"} {
			_, err := config.LoadFromEnv(envMap(map[string]string{
				"SERVE_EXPIRED_CLIENT_TIMEOUT": bad,
			}), defaultLinuxRes)
			assertValidationField(t, err, "SERVE_EXPIRED_CLIENT_TIMEOUT")
		}
	})

	t.Run("warnings_for_disabled_ttl_and_fallback_race", func(t *testing.T) {
		cfgDisabled, err := config.LoadFromEnv(envMap(map[string]string{
			"SERVE_EXPIRED_TTL":            "0",
			"SERVE_EXPIRED_CLIENT_TIMEOUT": "0",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("LoadFromEnv failed: %v", err)
		}
		warnsDisabled := strings.Join(config.DetectConfigWarnings(cfgDisabled), "\n")
		if !strings.Contains(warnsDisabled, "SERVE_EXPIRED_CLIENT_TIMEOUT") || !strings.Contains(warnsDisabled, "SERVE_EXPIRED_TTL=0") {
			t.Fatalf("expected no-effect warning when SERVE_EXPIRED_TTL=0, got %q", warnsDisabled)
		}

		cfgRace, err := config.LoadFromEnv(envMap(map[string]string{
			"QUERY_TIMEOUT":                "3s",
			"SERVE_EXPIRED_TTL":            "86400",
			"SERVE_EXPIRED_CLIENT_TIMEOUT": "1500",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("LoadFromEnv failed: %v", err)
		}
		warnsRace := strings.Join(config.DetectConfigWarnings(cfgRace), "\n")
		if !strings.Contains(warnsRace, "SERVE_EXPIRED_CLIENT_TIMEOUT=1500ms") || !strings.Contains(warnsRace, "fallback threshold (1500ms") {
			t.Fatalf("expected fallback-race warning at threshold 1500ms, got %q", warnsRace)
		}

		cfgCNAutoOffOK, err := config.LoadFromEnv(envMap(map[string]string{
			"CNAUTO":                       "no",
			"QUERY_TIMEOUT":                "3s",
			"SERVE_EXPIRED_TTL":            "86400",
			"SERVE_EXPIRED_CLIENT_TIMEOUT": "1800",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("LoadFromEnv failed: %v", err)
		}
		for _, w := range config.DetectConfigWarnings(cfgCNAutoOffOK) {
			if strings.Contains(w, "SERVE_EXPIRED_CLIENT_TIMEOUT") {
				t.Fatalf("unexpected warning when CNAUTO=no and timeout < QUERY_TIMEOUT: %q", w)
			}
		}

		cfgCNAutoOffTooHigh, err := config.LoadFromEnv(envMap(map[string]string{
			"CNAUTO":                       "no",
			"QUERY_TIMEOUT":                "3s",
			"SERVE_EXPIRED_TTL":            "86400",
			"SERVE_EXPIRED_CLIENT_TIMEOUT": "3000",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("LoadFromEnv failed: %v", err)
		}
		warnsQTOff := strings.Join(config.DetectConfigWarnings(cfgCNAutoOffTooHigh), "\n")
		if !strings.Contains(warnsQTOff, "QUERY_TIMEOUT (3s)") {
			t.Fatalf("expected QUERY_TIMEOUT warning when CNAUTO=no and ms >= QUERY_TIMEOUT, got %q", warnsQTOff)
		}

		cfgSubSecondQT, err := config.LoadFromEnv(envMap(map[string]string{
			"CNAUTO":                       "yes",
			"QUERY_TIMEOUT":                "300ms",
			"SERVE_EXPIRED_TTL":            "86400",
			"SERVE_EXPIRED_CLIENT_TIMEOUT": "300",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("LoadFromEnv failed: %v", err)
		}
		warnsSubSec := strings.Join(config.DetectConfigWarnings(cfgSubSecondQT), "\n")
		if !strings.Contains(warnsSubSec, "QUERY_TIMEOUT (300ms)") {
			t.Fatalf("expected QUERY_TIMEOUT warning when QUERY_TIMEOUT < fallback threshold, got %q", warnsSubSec)
		}

		for _, env := range []map[string]string{
			{"SERVE_EXPIRED_TTL": "86400", "SERVE_EXPIRED_CLIENT_TIMEOUT": "0"},
			{"QUERY_TIMEOUT": "3s", "SERVE_EXPIRED_CLIENT_TIMEOUT": "1200"},
			{"QUERY_TIMEOUT": "3s", "SERVE_EXPIRED_CLIENT_TIMEOUT": "auto"},
		} {
			cfgOK, err := config.LoadFromEnv(envMap(env), defaultLinuxRes)
			if err != nil {
				t.Fatalf("LoadFromEnv(%v) failed: %v", env, err)
			}
			for _, w := range config.DetectConfigWarnings(cfgOK) {
				if strings.Contains(w, "SERVE_EXPIRED_CLIENT_TIMEOUT") {
					t.Fatalf("unexpected warning for %v: %q", env, w)
				}
			}
		}
	})
}

func TestPTRLocalOnlyOption(t *testing.T) {
	cfgDef, err := config.LoadFromEnv(envMap(nil), defaultLinuxRes)
	if err != nil {
		t.Fatalf("LoadFromEnv(default) failed: %v", err)
	}
	if cfgDef.PTRLocalOnly {
		t.Fatalf("PTRLocalOnly default = true, want false")
	}

	cfgOn, err := config.LoadFromEnv(envMap(map[string]string{"PTR_LOCAL_ONLY": "yes"}), defaultLinuxRes)
	if err != nil {
		t.Fatalf("LoadFromEnv(yes) failed: %v", err)
	}
	if !cfgOn.PTRLocalOnly {
		t.Fatalf("PTRLocalOnly(yes) = false, want true")
	}

	if _, err := config.LoadFromEnv(envMap(map[string]string{"PTR_LOCAL_ONLY": "maybe"}), defaultLinuxRes); err == nil {
		t.Fatalf("expected error for invalid PTR_LOCAL_ONLY")
	}
}

func TestSOCKS5FallbackConfigAndWarnings(t *testing.T) {
	t.Run("unset_and_placeholder_values", func(t *testing.T) {
		for _, fb := range []string{"", "none", "ip:port", "@", "socks5://"} {
			cfg, err := config.LoadFromEnv(envMap(map[string]string{
				"SOCKS5_FALLBACK": fb,
			}), defaultLinuxRes)
			if err != nil {
				t.Fatalf("SOCKS5_FALLBACK=%q unexpected error: %v", fb, err)
			}
			if cfg.SOCKS5Fallback != "" || cfg.EffectiveSOCKS5Fallback() != "" {
				t.Fatalf("SOCKS5_FALLBACK=%q => (%q, %q), want empty", fb, cfg.SOCKS5Fallback, cfg.EffectiveSOCKS5Fallback())
			}
		}
	})

	t.Run("requires_primary_socks5_after_normalization_and_redacts", func(t *testing.T) {
		for _, primary := range []string{"", "none", "ip:port", "@"} {
			_, err := config.LoadFromEnv(envMap(map[string]string{
				"SOCKS5":          primary,
				"SOCKS5_FALLBACK": "socks5://backup:TOPSECRET,99@198.51.100.2:1080",
			}), defaultLinuxRes)
			assertValidationField(t, err, "SOCKS5_FALLBACK")
			if strings.Contains(err.Error(), "TOPSECRET") {
				t.Fatalf("SOCKS5_FALLBACK error leaked secret: %v", err)
			}
			if !strings.Contains(err.Error(), "***@") {
				t.Fatalf("SOCKS5_FALLBACK error missing redaction marker: %v", err)
			}
		}
	})

	t.Run("invalid_fallback_reports_fallback_field_and_redacts", func(t *testing.T) {
		for _, bad := range []string{
			"user:MYSECRET:bad@198.51.100.2:99999",
			"socks5://u:p/x@MYSECRET@127.0.0.1:99999",
		} {
			_, err := config.LoadFromEnv(envMap(map[string]string{
				"SOCKS5":          "198.51.100.1:1080",
				"SOCKS5_FALLBACK": bad,
			}), defaultLinuxRes)
			assertValidationField(t, err, "SOCKS5_FALLBACK")
			if strings.Contains(err.Error(), "MYSECRET") {
				t.Fatalf("invalid SOCKS5_FALLBACK=%q leaked secret: %v", bad, err)
			}
		}
	})

	t.Run("valid_primary_and_fallback_with_special_password_chars", func(t *testing.T) {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{
			"SOCKS5":          "socks5://u1:p@ss:1,a@198.51.100.1:1080",
			"SOCKS5_FALLBACK": "@u2:b@ck:2,b@198.51.100.2:1081",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("LoadFromEnv failed: %v", err)
		}
		if cfg.SOCKS5 != "u1:p@ss:1,a@198.51.100.1:1080" {
			t.Fatalf("SOCKS5 = %q", cfg.SOCKS5)
		}
		if cfg.SOCKS5Fallback != "u2:b@ck:2,b@198.51.100.2:1081" || cfg.EffectiveSOCKS5Fallback() != "u2:b@ck:2,b@198.51.100.2:1081" {
			t.Fatalf("SOCKS5Fallback = (%q, %q)", cfg.SOCKS5Fallback, cfg.EffectiveSOCKS5Fallback())
		}
		warnings := strings.Join(config.DetectConfigWarnings(cfg), "\n")
		if !strings.Contains(warnings, "API_ENABLE=yes") {
			t.Fatalf("expected API_ENABLE=yes active circuit breaker warning when API_ENABLE=no, got %q", warnings)
		}
		if strings.Contains(warnings, "duplicate") {
			t.Fatalf("unexpected duplicate SOCKS5_FALLBACK warning: %q", warnings)
		}
		if strings.Contains(warnings, "p@ss") || strings.Contains(warnings, "b@ck") || strings.Contains(warnings, "198.51.100.") {
			t.Fatalf("SOCKS5_FALLBACK warning leaked proxy value or secret: %q", warnings)
		}
	})

	t.Run("active_fallback_with_api_enabled_emits_no_socks5_warning", func(t *testing.T) {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{
			"SOCKS5":          "socks5://u1:p@ss:1,a@198.51.100.1:1080",
			"SOCKS5_FALLBACK": "@u2:b@ck:2,b@198.51.100.2:1081",
			"API_ENABLE":      "yes",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("LoadFromEnv failed: %v", err)
		}
		for _, w := range config.DetectConfigWarnings(cfg) {
			if strings.Contains(w, "SOCKS5_FALLBACK") {
				t.Fatalf("unexpected SOCKS5_FALLBACK warning with API_ENABLE=yes: %q", w)
			}
		}
	})

	t.Run("duplicate_fallback_warns_without_leaking_and_effective_returns_empty", func(t *testing.T) {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{
			"SOCKS5":          "alice:DUPSECRET@198.51.100.1:1080",
			"SOCKS5_FALLBACK": "socks5://alice:DUPSECRET@198.51.100.1:1080",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("duplicate SOCKS5_FALLBACK should not fail-fast: %v", err)
		}
		if cfg.EffectiveSOCKS5Fallback() != "" {
			t.Fatalf("EffectiveSOCKS5Fallback() = %q, want empty on duplicate", cfg.EffectiveSOCKS5Fallback())
		}
		warnings := strings.Join(config.DetectConfigWarnings(cfg), "\n")
		if !strings.Contains(warnings, "SOCKS5_FALLBACK") || !strings.Contains(warnings, "duplicate") {
			t.Fatalf("expected duplicate SOCKS5_FALLBACK warning, got %q", warnings)
		}
		if strings.Contains(warnings, "API_ENABLE=yes") {
			t.Fatalf("duplicate SOCKS5_FALLBACK should not emit active-breaker API warning: %q", warnings)
		}
		if strings.Contains(warnings, "DUPSECRET") || strings.Contains(warnings, "198.51.100.1") {
			t.Fatalf("duplicate warning leaked proxy value or secret: %q", warnings)
		}
	})

	t.Run("same_host_different_credentials_is_not_duplicate", func(t *testing.T) {
		cfg, err := config.LoadFromEnv(envMap(map[string]string{
			"SOCKS5":          "egress-a:s1@198.51.100.1:1080",
			"SOCKS5_FALLBACK": "egress-b:s2@198.51.100.1:1080",
			"API_ENABLE":      "yes",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("LoadFromEnv failed: %v", err)
		}
		if cfg.EffectiveSOCKS5Fallback() != "egress-b:s2@198.51.100.1:1080" {
			t.Fatalf("EffectiveSOCKS5Fallback() = %q, want distinct credential backup", cfg.EffectiveSOCKS5Fallback())
		}
		for _, w := range config.DetectConfigWarnings(cfg) {
			if strings.Contains(w, "SOCKS5_FALLBACK") {
				t.Fatalf("unexpected SOCKS5_FALLBACK warning for distinct credentials with API_ENABLE=yes: %q", w)
			}
		}
	})
}

func TestAuditHardeningConfigRegressions(t *testing.T) {
	t.Run("reject_short_ipv4_mapped_ipv6_allow_clients_cidr", func(t *testing.T) {
		for _, bad := range []string{
			"::ffff:10.0.0.0/8",
			"::ffff:0.0.0.0/1",
			"::ffff:192.168.1.0/24",
			"::ffff:10.0.0.0/95",
		} {
			_, err := config.LoadFromEnv(envMap(map[string]string{
				"ALLOW_CLIENTS": bad,
			}), defaultLinuxRes)
			assertValidationField(t, err, "ALLOW_CLIENTS")
		}

		cfg, err := config.LoadFromEnv(envMap(map[string]string{
			"ALLOW_CLIENTS": "::ffff:10.0.0.0/104,::ffff:0.0.0.0/96",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("valid >=96 v4-mapped CIDRs failed: %v", err)
		}
		want := []string{"10.0.0.0/8", "0.0.0.0/0"}
		if !reflect.DeepEqual(cfg.AllowClients, want) {
			t.Fatalf("AllowClients = %v, want %v", cfg.AllowClients, want)
		}
	})

	t.Run("reject_overlong_socks5_credentials_at_load_and_redact", func(t *testing.T) {
		longUser := strings.Repeat("u", 256)
		longPass := "SECRETPASS_" + strings.Repeat("p", 245)
		ok255 := strings.Repeat("a", 255)

		cfg, err := config.LoadFromEnv(envMap(map[string]string{
			"SOCKS5":          ok255 + ":" + ok255 + "@198.51.100.1:1080",
			"SOCKS5_FALLBACK": ok255 + ":" + ok255 + "@198.51.100.2:1080",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("255-byte SOCKS5 credentials should be accepted: %v", err)
		}
		if cfg.SOCKS5 == "" || cfg.SOCKS5Fallback == "" {
			t.Fatalf("expected non-empty parsed SOCKS5 fields")
		}

		cases := []struct {
			name   string
			env    map[string]string
			field  string
			secret string
		}{
			{
				name:   "primary_user_256",
				env:    map[string]string{"SOCKS5": longUser + ":pass@198.51.100.1:1080"},
				field:  "SOCKS5",
				secret: longUser,
			},
			{
				name:   "primary_pass_256",
				env:    map[string]string{"SOCKS5": "alice:" + longPass + "@198.51.100.1:1080"},
				field:  "SOCKS5",
				secret: "SECRETPASS_",
			},
			{
				name: "fallback_pass_256",
				env: map[string]string{
					"SOCKS5":          "198.51.100.1:1080",
					"SOCKS5_FALLBACK": "socks5://bob:" + longPass + "@198.51.100.2:1080",
				},
				field:  "SOCKS5_FALLBACK",
				secret: "SECRETPASS_",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := config.LoadFromEnv(envMap(tc.env), defaultLinuxRes)
				assertValidationField(t, err, tc.field)
				if strings.Contains(err.Error(), tc.secret) {
					t.Fatalf("%s leaked secret in validation error: %v", tc.field, err)
				}
			})
		}
	})

	t.Run("redact_tenant_hostnames_and_percent_encoded_at", func(t *testing.T) {
		cases := []struct {
			in      string
			secrets []string
			wantSub string
		}{
			{
				in:      "https://gw-secret-99.cloudflare-gateway.com/dns-query",
				secrets: []string{"gw-secret-99"},
				wantSub: "https://***.cloudflare-gateway.com/dns-query",
			},
			{
				in:      "tls://gw-secret-99.cloudflare-gateway.com:853",
				secrets: []string{"gw-secret-99"},
				wantSub: "tls://***.cloudflare-gateway.com:853",
			},
			{
				in:      "https://profile123.dns.nextdns.io/dns-query",
				secrets: []string{"profile123"},
				wantSub: "https://***.dns.nextdns.io/dns-query",
			},
			{
				in:      "https://acct77.dns.controld.com/dns-query",
				secrets: []string{"acct77"},
				wantSub: "https://***.dns.controld.com/dns-query",
			},
			{
				in:      "https://dev42.d.adguard-dns.com/dns-query",
				secrets: []string{"dev42"},
				wantSub: "https://***.d.adguard-dns.com/dns-query",
			},
			{
				in:      "https://user:SEKRIT%40dns.example/dns-query",
				secrets: []string{"SEKRIT", "user:"},
				wantSub: "https://***@dns.example/dns-query",
			},
			{
				in:      "socks5://user:SEKRIT%40proxy.example:1080",
				secrets: []string{"SEKRIT", "user:"},
				wantSub: "socks5://***@proxy.example:1080",
			},
		}
		for _, tc := range cases {
			got := config.RedactUpstreamValue(tc.in)
			for _, sec := range tc.secrets {
				if strings.Contains(got, sec) {
					t.Errorf("RedactUpstreamValue(%q) = %q leaked %q", tc.in, got, sec)
				}
			}
			if !strings.Contains(got, tc.wantSub) {
				t.Errorf("RedactUpstreamValue(%q) = %q, want substring %q", tc.in, got, tc.wantSub)
			}
		}

		// Public non-tenant hosts must stay intact.
		for _, pub := range []string{
			"https://cloudflare-dns.com/dns-query",
			"https://dns.google/dns-query",
			"https://unfiltered.adguard-dns.com/dns-query",
		} {
			if got := config.RedactUpstreamValue(pub); got != pub {
				t.Errorf("RedactUpstreamValue(%q) = %q, want unchanged", pub, got)
			}
		}

		// RedactSecretsInText catches percent-encoded %40 and bare tenant hostnames too.
		text := `dial tcp gw-secret-99.cloudflare-gateway.com:443 failed via user:SEKRIT%40proxy.example:1080 and socks5://u:PASS%4010.0.0.1:1080`
		redacted := config.RedactSecretsInText(text)
		for _, sec := range []string{"gw-secret-99", "SEKRIT", "PASS"} {
			if strings.Contains(redacted, sec) {
				t.Errorf("RedactSecretsInText leaked %q in %q", sec, redacted)
			}
		}
		if !strings.Contains(redacted, "***.cloudflare-gateway.com:443") {
			t.Errorf("RedactSecretsInText did not mask bare gateway hostname: %q", redacted)
		}
	})

	t.Run("warn_unauthenticated_loopback_api_enable", func(t *testing.T) {
		cfgNoAuth, err := config.LoadFromEnv(envMap(map[string]string{
			"API_ENABLE": "yes",
			"API_LISTEN": "127.0.0.1:9199",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		warns := strings.Join(config.DetectConfigWarnings(cfgNoAuth), "\n")
		if !strings.Contains(warns, "API_USER") || !strings.Contains(warns, "loopback") {
			t.Fatalf("expected loopback unauthenticated API warning, got %q", warns)
		}

		cfgAuth, err := config.LoadFromEnv(envMap(map[string]string{
			"API_ENABLE": "yes",
			"API_LISTEN": "127.0.0.1:9199",
			"API_USER":   "admin",
			"API_PASS":   "secret",
		}), defaultLinuxRes)
		if err != nil {
			t.Fatalf("unexpected error with auth: %v", err)
		}
		for _, w := range config.DetectConfigWarnings(cfgAuth) {
			if strings.Contains(w, "API_USER") {
				t.Fatalf("unexpected loopback API auth warning when credentials are set: %q", w)
			}
		}
	})
}
