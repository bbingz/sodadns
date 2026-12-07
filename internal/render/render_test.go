package render

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bbingz/sodadns/internal/config"
)

const testDNSSECRootKey = ". 86400 IN DNSKEY 257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=\n"

func baseTestConfig(t *testing.T, env map[string]string, res config.SystemResources) config.Config {
	t.Helper()
	merged := map[string]string{
		"DATA_DIR":     filepath.Join(t.TempDir(), "data"),
		"RUN_DIR":      filepath.Join(t.TempDir(), "run"),
		"DEFAULTS_DIR": filepath.Join(t.TempDir(), "defaults"),
		"WEBUI_DIR":    filepath.Join(t.TempDir(), "webui"),
	}
	for k, v := range env {
		merged[k] = v
	}
	cfg, err := config.LoadFromEnv(func(key string) (string, bool) {
		v, ok := merged[key]
		return v, ok
	}, res)
	if err != nil {
		t.Fatalf("LoadFromEnv failed: %v", err)
	}
	return cfg
}

func TestRenderUnboundConfigMatrix(t *testing.T) {
	linuxRes := config.SystemResources{CPUs: 4, MemoryMB: 4096, NofileSoft: 65536, NofileHard: 65536, GOOS: "linux"}
	darwinRes := config.SystemResources{CPUs: 4, MemoryMB: 4096, NofileSoft: 10240, NofileHard: 65536, GOOS: "darwin"}

	t.Run("linux_default", func(t *testing.T) {
		cfg := baseTestConfig(t, nil, linuxRes)
		got := RenderUnboundConfig(cfg)

		mustContain(t, got,
			"interface: 127.0.0.1",
			"port: 5301",
			"access-control: 127.0.0.0/8 allow",
			"do-ip4: yes",
			"do-ip6: no",
			"prefer-ip4: yes",
			"num-threads: 4",
			"stream-wait-size: 32m",
			"msg-cache-size: 128m",
			"rrset-cache-size: 256m",
			"msg-cache-slabs: 4",
			"rrset-cache-slabs: 4",
			"infra-cache-slabs: 4",
			"key-cache-slabs: 4",
			"so-reuseport: yes",
			"so-rcvbuf: 4m",
			"so-sndbuf: 4m",
			"cache-max-ttl: 3600",
			"cache-max-negative-ttl: 300",
			"serve-expired: yes",
			"serve-expired-ttl: 259200",
			"serve-expired-reply-ttl: 30",
			"serve-expired-client-timeout: 1200",
			"prefetch: yes",
			"qname-minimisation: no",
			"rrset-roundrobin: yes",
			"minimal-responses: yes",
			"harden-glue: yes",
			"fast-server-permil: 1000",
			"fast-server-num: 3",
			`module-config: "iterator"`,
			`chroot: ""`,
			`username: ""`,
			`logfile: ""`,
			"use-syslog: no",
			`identity: "SodaDNS"`,
			"hide-identity: yes",
			"hide-version: yes",
			"verbosity: 0",
			`include-toplevel: "`+filepath.Join(OxiDNSCustomDir(cfg), "unbound_custom.conf")+`"`,
		)
		mustNotContain(t, got,
			"auto-trust-anchor-file:",
			"unblock-lan-zones:",
			"insecure-lan-zones:",
		)
	})

	t.Run("darwin_dnssec_and_unbound_ipv6_enabled", func(t *testing.T) {
		cfg := baseTestConfig(t, map[string]string{
			"DNSSEC":            "yes",
			"UNBOUND_IPV6":      "yes",
			"IPV6":              "no",
			"LOG_LEVEL":         "debug",
			"SERVE_EXPIRED_TTL": "0",
			"NEG_CACHE_TTL":     "0",
		}, darwinRes)
		got := RenderUnboundConfig(cfg)

		mustContain(t, got,
			"verbosity: 2",
			"do-ip6: yes",
			"prefer-ip4: yes",
			"so-reuseport: no",
			`module-config: "validator iterator"`,
			`auto-trust-anchor-file: "`+filepath.Join(cfg.Paths.RulesDir, "root.key")+`"`,
			"cache-max-negative-ttl: 0",
			"serve-expired: no",
		)
		mustNotContain(t, got,
			"so-rcvbuf:",
			"so-sndbuf:",
			"serve-expired-ttl:",
			"serve-expired-reply-ttl:",
			"unblock-lan-zones:",
			"insecure-lan-zones:",
		)
	})

	t.Run("serve_expired_reply_ttl_never_zero", func(t *testing.T) {
		cfg := baseTestConfig(t, nil, darwinRes)
		cfg.ServeExpiredTTL = 3600
		cfg.ServeExpiredReplyTTL = 0
		got := RenderUnboundConfig(cfg)

		mustContain(t, got,
			"serve-expired: yes",
			"serve-expired-ttl: 3600",
			"serve-expired-reply-ttl: 30",
		)
		mustNotContain(t, got, "serve-expired-reply-ttl: 0")
	})

	t.Run("serve_expired_client_timeout_auto_zero_and_explicit", func(t *testing.T) {
		cfgDefault := baseTestConfig(t, nil, darwinRes)
		cfgAuto := baseTestConfig(t, map[string]string{
			"SERVE_EXPIRED_CLIENT_TIMEOUT": "auto",
		}, darwinRes)
		cfgAuto.Paths = cfgDefault.Paths
		gotDefault := RenderUnboundConfig(cfgDefault)
		gotAuto := RenderUnboundConfig(cfgAuto)
		if gotDefault != gotAuto {
			t.Fatalf("auto SERVE_EXPIRED_CLIENT_TIMEOUT differed from unset:\ndefault:\n%s\nauto:\n%s", gotDefault, gotAuto)
		}
		mustContain(t, gotDefault, "serve-expired-client-timeout: 1200")

		cfgZero := baseTestConfig(t, map[string]string{
			"SERVE_EXPIRED_TTL":            "86400",
			"SERVE_EXPIRED_CLIENT_TIMEOUT": "0",
		}, darwinRes)
		gotZero := RenderUnboundConfig(cfgZero)
		mustContain(t, gotZero,
			"serve-expired: yes",
			"serve-expired-ttl: 86400",
			"serve-expired-client-timeout: 0",
		)

		cfgCustom := baseTestConfig(t, map[string]string{
			"SERVE_EXPIRED_CLIENT_TIMEOUT": "450",
		}, darwinRes)
		mustContain(t, RenderUnboundConfig(cfgCustom), "serve-expired-client-timeout: 450")

		cfgDisabled := baseTestConfig(t, map[string]string{
			"SERVE_EXPIRED_TTL":            "0",
			"SERVE_EXPIRED_CLIENT_TIMEOUT": "0",
		}, darwinRes)
		gotDisabled := RenderUnboundConfig(cfgDisabled)
		mustContain(t, gotDisabled, "serve-expired: no")
		mustNotContain(t, gotDisabled, "serve-expired-client-timeout:")

		neg := -5
		cfgNeg := baseTestConfig(t, nil, darwinRes)
		cfgNeg.ServeExpiredClientTimeout = &neg
		mustContain(t, RenderUnboundConfig(cfgNeg), "serve-expired-client-timeout: 1200")
	})

	t.Run("unbound_ipv6_is_decoupled_from_client_ipv6_modes", func(t *testing.T) {
		for _, mode := range []string{"no", "yes", "cn_only", "cn_prefer_v4", "prefer_v4"} {
			cfg := baseTestConfig(t, map[string]string{"IPV6": mode}, darwinRes)
			got := RenderUnboundConfig(cfg)
			mustContain(t, got, "do-ip6: no", "prefer-ip4: yes")
		}
		cfg := baseTestConfig(t, map[string]string{"IPV6": "no", "UNBOUND_IPV6": "yes"}, darwinRes)
		got := RenderUnboundConfig(cfg)
		mustContain(t, got, "do-ip6: yes")
	})
}

func TestFallbackThresholdMs(t *testing.T) {
	cases := []struct {
		in   time.Duration
		want int
	}{
		{in: 0, want: 1500},
		{in: 200 * time.Millisecond, want: 500},
		{in: 1500 * time.Millisecond, want: 750},
		{in: 3 * time.Second, want: 1500},
		{in: 10 * time.Second, want: 2000},
	}
	for _, tc := range cases {
		if got := config.FallbackThresholdMs(tc.in); got != tc.want {
			t.Errorf("FallbackThresholdMs(%s) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestRenderOxiDNSConfigMatrix(t *testing.T) {
	res := config.SystemResources{CPUs: 2, MemoryMB: 2048, NofileSoft: 65536, NofileHard: 65536, GOOS: "linux"}

	t.Run("default_split_horizon_acl_and_ordering", func(t *testing.T) {
		cfg := baseTestConfig(t, nil, res)
		got := RenderOxiDNSConfig(cfg)

		mustContain(t, got,
			`level: "warn"`,
			"tag: allowed_clients",
			"type: ip_set",
			`- "127.0.0.0/8"`,
			`- "192.168.0.0/16"`,
			"tag: geoip_cn",
			"tag: geosite_cn",
			"tag: geosite_nocn",
			"tag: local_domains",
			`- "domain:lan"`,
			`- "domain:home.arpa"`,
			`- "domain:168.192.in-addr.arpa"`,
			`- "domain:31.172.in-addr.arpa"`,
			`- "domain:d.f.ip6.arpa"`,
			"tag: force_cn",
			"tag: force_nocn",
			"tag: empty_nodata",
			"tag: cache_main",
			"short_circuit: true",
			"cache_negative: true",
			"max_negative_ttl: 300",
			"negative_ttl_without_soa: 60",
			"lazy_cache_ttl: 86400",
			"tag: ttl_min_positive",
			"min: 30",
			"tag: forward_unbound",
			`addr: "tcp+pipeline://127.0.0.1:5301"`,
			"max_conns: ",
			"tag: forward_overseas",
			"concurrent: 2",
			"response_selection: balanced",
			"tag: resolve_local",
			"tag: resolve_overseas",
			"tag: resolve_cn",
			"tag: try_non_a_unbound",
			"tag: fallback_non_a_aaaa",
			"threshold: 1500",
			"tag: resolve_non_a_aaaa",
			"tag: try_unclassified_unbound",
			`matches: "rcode NXDOMAIN"`,
			`matches: "resp_ip $geoip_cn"`,
			`- "rcode NOERROR"`,
			`- "!has_wanted_ans"`,
			"tag: fallback_unclassified",
			"primary: try_unclassified_unbound",
			"secondary: resolve_overseas",
			"tag: resolve_unclassified",
			"tag: main_sequence",
			`matches: "!client_ip $allowed_clients"`,
			"exec: reject REFUSED",
			`matches: "qtype 64 65"`,
			`matches: "qtype AAAA"`,
			`exec: "$cache_main"`,
			"tag: udp_server",
			"tag: tcp_server",
			`listen: ":53"`,
		)
		mustNotContain(t, got,
			"\napi:",
			"\nnetwork:",
			"tag: custom_hosts",
			"tag: metrics_main",
			"tag: forward_cn_fallback",
			"tag: fallback_cn",
			"tag: download_rules",
			"tag: reload_rules",
			"tag: rules_cron",
			"dump_file:",
			"outbound: overseas_proxy",
			"prefer_ipv4",
			"min_positive_ttl:",
			"paopaodns",
		)

		mainSection := got[strings.Index(got, "tag: main_sequence"):]
		assertOrdered(t, mainSection,
			`matches: "!client_ip $allowed_clients"`,
			`exec: "$cache_main"`,
			`matches: "qname $local_domains"`,
			`matches: "qname $force_cn"`,
			`matches: "qname $force_nocn"`,
			`matches: "qname $geosite_cn"`,
			`matches: "qname $geosite_nocn"`,
			`matches: "!qtype A AAAA"`,
			`exec: goto resolve_unclassified`,
		)
	})

	t.Run("pure_recursive_cnauto_no_allow_any", func(t *testing.T) {
		cfg := baseTestConfig(t, map[string]string{
			"CNAUTO":         "no",
			"ALLOW_CLIENTS":  "any",
			"BLOCK_HTTPS":    "no",
			"IPV6":           "prefer_v4",
			"NEG_CACHE_TTL":  "0",
			"LAZY_CACHE_TTL": "0",
			"MIN_TTL":        "0",
		}, res)
		got := RenderOxiDNSConfig(cfg)

		mustContain(t, got,
			"tag: cache_main",
			"cache_negative: false",
			"tag: ttl_min_positive",
			"max: 3600",
			"tag: forward_unbound",
			"tag: prefer_ipv4_unbound",
			"probe_executor: forward_unbound",
			"tag: main_sequence",
			`exec: "$cache_main"`,
			`exec: "$prefer_ipv4_unbound"`,
			`exec: "$forward_unbound"`,
		)
		mustNotContain(t, got,
			"tag: allowed_clients",
			"client_ip",
			"tag: geoip_cn",
			"tag: geosite_cn",
			"tag: geosite_nocn",
			"tag: local_domains",
			"tag: force_cn",
			"tag: force_nocn",
			"tag: empty_nodata",
			"tag: forward_overseas",
			"tag: forward_cn_fallback",
			"tag: prefer_ipv4_overseas",
			"tag: download_rules",
			"tag: reload_rules",
			"tag: rules_cron",
			"tag: resolve_overseas",
			"tag: resolve_cn",
			"tag: resolve_non_a_aaaa",
			"tag: resolve_unclassified",
			"exec: prefer_ipv4",
			"max_negative_ttl:",
			"lazy_cache_ttl:",
			"min_positive_ttl:",
			"min: ",
		)
	})

	t.Run("full_features_and_quoting", func(t *testing.T) {
		cfg := baseTestConfig(t, map[string]string{
			"DNSPORT":            "5353",
			"LISTEN_ADDR":        "::1",
			"UNBOUND_PORT":       "5309",
			"CNAUTO":             "yes",
			"CNFALL":             "yes",
			"USE_HOSTS":          "yes",
			"IPV6":               "cn_only",
			"SOCKS5":             "user:p@ss@127.0.0.1:1080",
			"OVERSEAS_UPSTREAMS": "https://dns.google/dns-query@8.8.8.8",
			"UPDATE":             "daily",
			"CACHE_PERSIST":      "yes",
			"NEG_CACHE_TTL":      "25",
			"QUERY_TIMEOUT":      "1500ms",
			"API_ENABLE":         "yes",
			"API_LISTEN":         "127.0.0.1:9199",
			"API_WEBUI":          "yes",
			"API_USER":           "admin",
			"API_PASS":           `sec"ret: #1`,
			"LOG_LEVEL":          "off",
		}, res)
		got := RenderOxiDNSConfig(cfg)

		mustContain(t, got,
			`level: "off"`,
			"api:\n  http:\n",
			`listen: "127.0.0.1:9199"`,
			"type: basic",
			`username: "admin"`,
			`password: "sec\"ret: #1"`,
			"webui:\n      root: ",
			`socks5: "user:p@ss@127.0.0.1:1080"`,
			"tag: custom_hosts",
			"tag: metrics_main",
			"name: sodadns",
			"tag: empty_nodata",
			"tag: forward_cn_fallback",
			"tag: try_cn_only",
			"tag: fallback_cn",
			"primary: try_cn_only",
			"secondary: forward_cn_fallback",
			"threshold: 750",
			`exec: "$fallback_cn"`,
			"negative_ttl_without_soa: 25",
			"dump_file: ",
			"dump_interval: 600",
			`timeout: "1500ms"`,
			"outbound: overseas_proxy",
			`listen: "[::1]:5353"`,
		)
		mustNotContain(t, got,
			"name: paopaodns",
			"tag: download_rules",
			"tag: reload_rules",
			"tag: rules_cron",
		)

		mainSection := got[strings.Index(got, "tag: main_sequence"):]
		assertOrdered(t, mainSection,
			`matches: "!client_ip $allowed_clients"`,
			`exec: "$metrics_main"`,
			`exec: "$custom_hosts"`,
			`exec: "$cache_main"`,
		)
		if !strings.Contains(got, "tag: forward_overseas\n    type: forward\n    args:\n      concurrent: 1\n") {
			t.Fatalf("expected single overseas upstream to set concurrent: 1")
		}
		if RenderOxiDNSConfig(cfg) != got {
			t.Fatalf("RenderOxiDNSConfig is not deterministic")
		}
	})

	t.Run("ipv6_cn_prefer_v4_only_affects_overseas", func(t *testing.T) {
		cfg := baseTestConfig(t, map[string]string{
			"IPV6":        "cn_prefer_v4",
			"BLOCK_HTTPS": "no",
			"UPDATE":      "no",
		}, res)
		got := RenderOxiDNSConfig(cfg)

		mustContain(t, got,
			"tag: prefer_ipv4_overseas",
			"probe_executor: forward_overseas",
			`exec: "$prefer_ipv4_overseas"`,
		)
		mustNotContain(t, got,
			"tag: prefer_ipv4_unbound",
			"tag: prefer_ipv4_unclassified",
			"exec: prefer_ipv4",
			"tag: empty_nodata",
			"tag: download_rules",
			"tag: reload_rules",
			"tag: rules_cron",
		)
	})

	t.Run("ipv6_prefer_v4_uses_named_plugins_everywhere", func(t *testing.T) {
		cfg := baseTestConfig(t, map[string]string{
			"IPV6":        "prefer_v4",
			"CNFALL":      "yes",
			"BLOCK_HTTPS": "no",
			"UPDATE":      "no",
		}, res)
		got := RenderOxiDNSConfig(cfg)

		mustContain(t, got,
			"tag: prefer_ipv4_unbound",
			"probe_executor: forward_unbound",
			"tag: prefer_ipv4_overseas",
			"probe_executor: forward_overseas",
			`exec: "$prefer_ipv4_unbound"`,
			`exec: "$prefer_ipv4_overseas"`,
		)
		mustNotContain(t, got,
			"tag: prefer_ipv4_unclassified",
			"exec: prefer_ipv4\n",
			"tag: empty_nodata",
			"tag: download_rules",
			"tag: reload_rules",
			"tag: rules_cron",
		)
	})

	t.Run("ipv6_cn_only_blocks_aaaa_only_in_resolve_overseas", func(t *testing.T) {
		cfg := baseTestConfig(t, map[string]string{
			"IPV6":        "cn_only",
			"BLOCK_HTTPS": "no",
		}, res)
		got := RenderOxiDNSConfig(cfg)

		mainSection := got[strings.Index(got, "tag: main_sequence"):]
		if strings.Contains(mainSection, `matches: "qtype AAAA"`) {
			t.Fatalf("IPv6CNOnly must not block AAAA globally in main_sequence")
		}
		resOverseasIdx := strings.Index(got, "tag: resolve_overseas")
		resCNIdx := strings.Index(got, "tag: resolve_cn")
		if resOverseasIdx < 0 || resCNIdx < 0 || !strings.Contains(got[resOverseasIdx:resCNIdx], `matches: "qtype AAAA"`) {
			t.Fatalf("IPv6CNOnly must block AAAA inside resolve_overseas")
		}
		mustContain(t, got, "secondary: resolve_overseas")
	})

	t.Run("custom_forward_with_ttl_and_socks5_no_proxy", func(t *testing.T) {
		cfg := baseTestConfig(t, map[string]string{
			"SOCKS5":             "198.51.100.1:1080",
			"CUSTOM_FORWARD":     "198.51.100.53:53, tls://dns.example@203.0.113.53",
			"CUSTOM_FORWARD_TTL": "120",
			"AUTO_FORWARD":       "no",
		}, res)
		got := RenderOxiDNSConfig(cfg)

		mustContain(t, got,
			"tag: force_forward",
			"tag: cache_custom_forward",
			"tag: forward_custom",
			`addr: "198.51.100.53:53"`,
			`addr: "tls://dns.example"`,
			`dial_addr: "203.0.113.53"`,
			"tag: ttl_custom_forward",
			"min: 120",
			"tag: resolve_custom_forward",
			`exec: "$cache_custom_forward"`,
			`exec: "$forward_custom"`,
			`exec: "$ttl_custom_forward"`,
			"primary: try_non_a_unbound\n      secondary: resolve_overseas",
			"primary: try_unclassified_unbound\n      secondary: resolve_overseas",
		)

		fwdCustomIdx := strings.Index(got, "tag: forward_custom")
		ttlCustomIdx := strings.Index(got, "tag: ttl_custom_forward")
		if fwdCustomIdx < 0 || ttlCustomIdx < 0 || strings.Contains(got[fwdCustomIdx:ttlCustomIdx], "outbound: overseas_proxy") {
			t.Fatalf("forward_custom must not use outbound: overseas_proxy")
		}

		mainSection := got[strings.Index(got, "tag: main_sequence"):]
		assertOrdered(t, mainSection,
			`matches: "qname $local_domains"`,
			"matches: \"qname $force_forward\"\n        exec: goto resolve_custom_forward",
			`exec: "$cache_main"`,
			`matches: "qname $force_cn"`,
			"matches: \"qname $force_nocn\"\n        exec: goto resolve_overseas",
			`matches: "qname $geosite_cn"`,
			"matches: \"qname $geosite_nocn\"\n        exec: goto resolve_overseas",
		)
	})

	t.Run("custom_forward_auto_forward_and_ipv6_modes", func(t *testing.T) {
		cfg := baseTestConfig(t, map[string]string{
			"CUSTOM_FORWARD": "198.51.100.53:53",
			"AUTO_FORWARD":   "yes",
			"IPV6":           "cn_prefer_v4",
		}, res)
		got := RenderOxiDNSConfig(cfg)

		mustContain(t, got,
			"tag: cache_custom_forward",
			"tag: cache_unclassified_autoforward",
			"tag: prefer_ipv4_custom_forward",
			"probe_executor: forward_custom",
			`exec: "$prefer_ipv4_custom_forward"`,
			"primary: try_non_a_unbound\n      secondary: resolve_custom_forward_uncached",
			"primary: try_unclassified_unbound\n      secondary: resolve_custom_forward_uncached",
		)
		mustNotContain(t, got, "tag: ttl_custom_forward")

		mainSection := got[strings.Index(got, "tag: main_sequence"):]
		mustContain(t, mainSection,
			"matches: \"qname $force_nocn\"\n        exec: goto resolve_overseas",
			"matches: \"qname $geosite_nocn\"\n        exec: goto resolve_custom_forward",
		)
		if strings.Contains(mainSection, `exec: "$cache_main"`) {
			t.Fatalf("AUTO_FORWARD=yes must not wrap main_sequence with lazy cache_main")
		}

		cfgCNOnly := baseTestConfig(t, map[string]string{
			"CUSTOM_FORWARD": "198.51.100.53:53",
			"IPV6":           "cn_only",
			"BLOCK_HTTPS":    "no",
		}, res)
		gotCNOnly := RenderOxiDNSConfig(cfgCNOnly)
		resCustomIdx := strings.Index(gotCNOnly, "tag: resolve_custom_forward")
		fwdOverseasIdx := strings.Index(gotCNOnly, "tag: forward_overseas")
		if resCustomIdx < 0 || fwdOverseasIdx < 0 || !strings.Contains(gotCNOnly[resCustomIdx:fwdOverseasIdx], `matches: "qtype AAAA"`) {
			t.Fatalf("IPv6CNOnly must block AAAA inside resolve_custom_forward")
		}

		cfgNoCN := baseTestConfig(t, map[string]string{
			"CNAUTO":         "no",
			"CUSTOM_FORWARD": "198.51.100.53:53",
		}, res)
		gotNoCN := RenderOxiDNSConfig(cfgNoCN)
		mainNoCN := gotNoCN[strings.Index(gotNoCN, "tag: main_sequence"):]
		assertOrdered(t, mainNoCN,
			`matches: "qname $force_forward"`,
			`exec: goto resolve_custom_forward`,
			`exec: "$cache_main"`,
			`exec: "$forward_unbound"`,
		)
	})

	t.Run("ttl_rules_all_forms_and_main_sequence_order", func(t *testing.T) {
		cfg := baseTestConfig(t, map[string]string{
			"API_ENABLE":     "yes",
			"USE_HOSTS":      "yes",
			"CUSTOM_FORWARD": "198.51.100.53:53",
			"RULES_TTL":      "15",
		}, res)
		rules := TTLSets{
			HostEntries: []string{
				"domain:app.example 192.0.2.10 2001:db8::10",
				"full:exact.example 192.0.2.20",
			},
			RedirectRules: []string{
				"domain:alias.example target.example",
			},
			ForwardGroups: []TTLForwardGroup{
				{
					Domains:   []string{"domain:corp.example"},
					Upstreams: []string{"198.51.100.53:53", "203.0.113.53:53"},
				},
			},
		}
		got := RenderOxiDNSConfigWithRules(cfg, rules)

		mustContain(t, got,
			"tag: ttl_rules_fix",
			"fix: 15",
			"tag: ttl_rules_hosts",
			"format: oxidns",
			`- "domain:app.example 192.0.2.10 2001:db8::10"`,
			"tag: ttl_rules_redirect",
			`- "domain:alias.example target.example"`,
			"tag: ttl_rules_cache",
			"size: 4096",
			"tag: ttl_rules_domains_0",
			"tag: ttl_rules_forward_0",
			"tag: resolve_ttl_rules_0",
			`exec: "$ttl_rules_cache"`,
			`exec: "$ttl_rules_forward_0"`,
			`exec: "$ttl_rules_fix"`,
		)

		mainSection := got[strings.Index(got, "tag: main_sequence"):]
		assertOrdered(t, mainSection,
			`matches: "!client_ip $allowed_clients"`,
			`exec: "$metrics_main"`,
			`exec: "$custom_hosts"`,
			`exec: "$ttl_rules_hosts"`,
			`exec: "$ttl_rules_fix"`,
			`matches: "qtype 64 65"`,
			`matches: "qtype AAAA"`,
			`exec: "$ttl_rules_redirect"`,
			`matches: "qname $ttl_rules_domains_0"`,
			`exec: goto resolve_ttl_rules_0`,
			`matches: "qname $local_domains"`,
			`matches: "qname $force_forward"`,
			`exec: "$cache_main"`,
			`matches: "qname $force_cn"`,
			`matches: "qname $force_nocn"`,
			`matches: "qname $geosite_cn"`,
			`matches: "qname $geosite_nocn"`,
			`matches: "!qtype A AAAA"`,
			`exec: goto resolve_unclassified`,
		)

		redirectOnly := RenderOxiDNSConfigWithRules(cfg, TTLSets{
			RedirectRules: []string{"domain:alias.example target.example"},
		})
		mustContain(t, redirectOnly, "tag: ttl_rules_redirect")
		mustNotContain(t, redirectOnly, "tag: ttl_rules_fix", "tag: ttl_rules_hosts", "tag: ttl_rules_cache")

		cfgZeroTTL := baseTestConfig(t, map[string]string{"RULES_TTL": "0"}, res)
		zeroTTL := RenderOxiDNSConfigWithRules(cfgZeroTTL, rules)
		mustContain(t, zeroTTL, "tag: ttl_rules_hosts", "tag: ttl_rules_forward_0")
		mustNotContain(t, zeroTTL, "tag: ttl_rules_fix")
	})

	t.Run("dnssec_preserves_servfail", func(t *testing.T) {
		cfgDNSSEC := baseTestConfig(t, map[string]string{
			"DNSSEC":        "yes",
			"CNFALL":        "yes",
			"MAX_TTL":       "600",
			"LISTEN_ADDR":   "192.168.1.2",
			"ALLOW_CLIENTS": "198.51.100.0/24",
		}, res)
		gotDNSSEC := RenderOxiDNSConfigWithOptions(cfgDNSSEC, TTLSets{}, OxiDNSCustomDir(cfgDNSSEC), []string{"domain:corp.example", "full:nas.office.example"})
		mustContain(t, gotDNSSEC,
			"runtime:\n  worker_threads: ",
			`selectors: ["cn"]`,
			"max_conns: 128",
			"tag: healthcheck_clients",
			`- "192.168.1.2/32"`,
			"tag: healthcheck_localhost",
			`- "domain:corp.example"`,
			`- "full:nas.office.example"`,
			"IN SOA ns.sodadns.invalid.",
			"max: 600",
		)
		mustNotContain(t, gotDNSSEC, `"private"`)
		mustContain(t, RenderUnboundConfig(cfgDNSSEC), "cache-max-ttl: 600")
		tryUnclass := gotDNSSEC[strings.Index(gotDNSSEC, "tag: try_unclassified_unbound"):strings.Index(gotDNSSEC, "tag: fallback_unclassified")]
		mustContain(t, tryUnclass, "matches: \"rcode SERVFAIL\"\n        exec: accept")
		tryCN := gotDNSSEC[strings.Index(gotDNSSEC, "tag: try_cn_only"):strings.Index(gotDNSSEC, "tag: fallback_cn")]
		mustNotContain(t, tryCN, `matches: "rcode SERVFAIL"`)
		fbCN := gotDNSSEC[strings.Index(gotDNSSEC, "tag: fallback_cn"):strings.Index(gotDNSSEC, "tag: resolve_cn")]
		mustContain(t, fbCN, "threshold: 3500")
		fbNonA := gotDNSSEC[strings.Index(gotDNSSEC, "tag: fallback_non_a_aaaa"):strings.Index(gotDNSSEC, "tag: resolve_non_a_aaaa")]
		mustContain(t, fbNonA, "threshold: 1500")
		fbUnclass := gotDNSSEC[strings.Index(gotDNSSEC, "tag: fallback_unclassified"):strings.Index(gotDNSSEC, "tag: resolve_unclassified")]
		mustContain(t, fbUnclass, "threshold: 1500")
		tryNonA := gotDNSSEC[strings.Index(gotDNSSEC, "tag: try_non_a_unbound"):strings.Index(gotDNSSEC, "tag: fallback_non_a_aaaa")]
		mustNotContain(t, tryNonA, `matches: "rcode SERVFAIL"`)

		cfgDNSSECShort := baseTestConfig(t, map[string]string{
			"DNSSEC":        "yes",
			"CNFALL":        "yes",
			"QUERY_TIMEOUT": "2s",
		}, res)
		gotDNSSECShort := RenderOxiDNSConfig(cfgDNSSECShort)
		fbCNShort := gotDNSSECShort[strings.Index(gotDNSSECShort, "tag: fallback_cn"):strings.Index(gotDNSSECShort, "tag: resolve_cn")]
		mustContain(t, fbCNShort, "threshold: 2500")
		fbUnclassShort := gotDNSSECShort[strings.Index(gotDNSSECShort, "tag: fallback_unclassified"):strings.Index(gotDNSSECShort, "tag: resolve_unclassified")]
		mustContain(t, fbUnclassShort, "threshold: 1000")
	})

	t.Run("ptr_local_only_routes_ptr_before_non_a_fallback", func(t *testing.T) {
		cfgDefault := baseTestConfig(t, nil, res)
		gotDefault := RenderOxiDNSConfig(cfgDefault)
		mustNotContain(t, gotDefault, `matches: "qtype PTR"`)

		cfgPtrLocal := baseTestConfig(t, map[string]string{
			"PTR_LOCAL_ONLY": "yes",
		}, res)
		gotPtrLocal := RenderOxiDNSConfig(cfgPtrLocal)
		mainSeq := gotPtrLocal[strings.Index(gotPtrLocal, "tag: main_sequence"):]
		idxGeositeNoCN := strings.Index(mainSeq, `matches: "qname $geosite_nocn"`)
		idxPtr := strings.Index(mainSeq, "matches: \"qtype PTR\"\n        exec: goto resolve_local")
		idxNonA := strings.Index(mainSeq, `matches: "!qtype A AAAA"`)
		if idxGeositeNoCN < 0 || idxPtr < 0 || idxNonA < 0 {
			t.Fatalf("missing expected sequence rules in main_sequence:\n%s", mainSeq)
		}
		if !(idxGeositeNoCN < idxPtr && idxPtr < idxNonA) {
			t.Fatalf("expected geosite_nocn (%d) < qtype PTR (%d) < !qtype A AAAA (%d)", idxGeositeNoCN, idxPtr, idxNonA)
		}

		cfgPtrCNAutoOff := baseTestConfig(t, map[string]string{
			"CNAUTO":         "no",
			"PTR_LOCAL_ONLY": "yes",
		}, res)
		mustNotContain(t, RenderOxiDNSConfig(cfgPtrCNAutoOff), `matches: "qtype PTR"`)

		cfgPtrCustomForward := baseTestConfig(t, map[string]string{
			"PTR_LOCAL_ONLY": "yes",
			"CUSTOM_FORWARD": "udp://192.168.1.2:53",
			"AUTO_FORWARD":   "no",
		}, res)
		gotPtrCF := RenderOxiDNSConfig(cfgPtrCustomForward)
		mustContain(t, gotPtrCF, "tag: resolve_local_uncached")
		ptrUncachedSeq := gotPtrCF[strings.Index(gotPtrCF, "tag: resolve_local_uncached"):strings.Index(gotPtrCF, "tag: resolve_overseas")]
		mustNotContain(t, ptrUncachedSeq, "$cache_main")
		mustContain(t, ptrUncachedSeq, "$forward_unbound")
		mainSeqCF := gotPtrCF[strings.Index(gotPtrCF, "tag: main_sequence"):]
		mustContain(t, mainSeqCF, "matches: \"qtype PTR\"\n        exec: goto resolve_local_uncached")

		cfgPtrAutoForward := baseTestConfig(t, map[string]string{
			"PTR_LOCAL_ONLY": "yes",
			"CUSTOM_FORWARD": "udp://192.168.1.2:53",
			"AUTO_FORWARD":   "yes",
		}, res)
		gotPtrAF := RenderOxiDNSConfig(cfgPtrAutoForward)
		mustNotContain(t, gotPtrAF, "tag: resolve_local_uncached")
		mainSeqAF := gotPtrAF[strings.Index(gotPtrAF, "tag: main_sequence"):]
		mustContain(t, mainSeqAF, "matches: \"qtype PTR\"\n        exec: goto resolve_local")
	})

	t.Run("socks5_fallback_renders_backup_profile_fallback_and_prefer_ipv4", func(t *testing.T) {
		cfgDual := baseTestConfig(t, map[string]string{
			"SOCKS5":          "socks5://u1:p@ss:1,a@198.51.100.1:1080",
			"SOCKS5_FALLBACK": "socks5://u2:b@ck:2,b@198.51.100.2:1081",
			"IPV6":            "cn_prefer_v4",
			"QUERY_TIMEOUT":   "2s",
		}, res)
		got := RenderOxiDNSConfig(cfgDual)
		mustContain(t, got,
			"      overseas_proxy:\n        proxy:\n          socks5: \"u1:p@ss:1,a@198.51.100.1:1080\"\n",
			"      overseas_proxy_backup:\n        proxy:\n          socks5: \"u2:b@ck:2,b@198.51.100.2:1081\"\n",
			"tag: forward_overseas\n",
			"tag: forward_overseas_backup\n",
			"outbound: overseas_proxy\n",
			"outbound: overseas_proxy_backup\n",
			"  - tag: fallback_overseas\n    type: fallback\n    args:\n      primary: forward_overseas\n      secondary: forward_overseas_backup\n      threshold: 1000\n",
			"  - tag: prefer_ipv4_overseas\n    type: prefer_ipv4\n    args:\n      probe_executor: fallback_overseas\n",
		)
		resOv := got[strings.Index(got, "tag: resolve_overseas"):strings.Index(got, "tag: resolve_cn")]
		mustContain(t, resOv, `exec: "$prefer_ipv4_overseas"`, `exec: "$fallback_overseas"`)
		mustNotContain(t, resOv, `exec: "$forward_overseas"`, `exec: "$dispatch_overseas"`)
		mustNotContain(t, got, "tag: socks5_use_backup", "tag: fallback_overseas_backup_first", "tag: dispatch_overseas")

		cfgDualAPI := baseTestConfig(t, map[string]string{
			"SOCKS5":          "socks5://u1:p@ss:1,a@198.51.100.1:1080",
			"SOCKS5_FALLBACK": "socks5://u2:b@ck:2,b@198.51.100.2:1081",
			"IPV6":            "cn_prefer_v4",
			"QUERY_TIMEOUT":   "2s",
			"API_ENABLE":      "yes",
			"USE_HOSTS":       "yes",
		}, res)
		gotAPI := RenderOxiDNSConfig(cfgDualAPI)
		mustContain(t, gotAPI,
			"  - tag: socks5_use_backup\n    type: _false\n",
			"  - tag: fallback_overseas\n    type: fallback\n    args:\n      primary: forward_overseas\n      secondary: forward_overseas_backup\n      threshold: 1000\n",
			"  - tag: fallback_overseas_backup_first\n    type: fallback\n    args:\n      primary: forward_overseas_backup\n      secondary: forward_overseas\n      threshold: 1000\n",
			"  - tag: dispatch_overseas\n    type: sequence\n    args:\n      - matches: \"$socks5_use_backup\"\n        exec: \"$fallback_overseas_backup_first\"\n      - matches: \"!has_resp\"\n        exec: \"$fallback_overseas\"\n",
			"  - tag: prefer_ipv4_overseas\n    type: prefer_ipv4\n    args:\n      probe_executor: dispatch_overseas\n",
		)
		resOvAPI := gotAPI[strings.Index(gotAPI, "tag: resolve_overseas"):strings.Index(gotAPI, "tag: resolve_cn")]
		mustContain(t, resOvAPI, `exec: "$prefer_ipv4_overseas"`, `exec: "$dispatch_overseas"`)
		mustNotContain(t, resOvAPI, `exec: "$forward_overseas"`, `exec: "$fallback_overseas"`)

		mainSeq := gotAPI[strings.Index(gotAPI, "tag: main_sequence"):]
		mustContain(t, mainSeq,
			"      - exec: \"$custom_hosts\"\n      - matches: has_resp\n        exec: accept\n",
			"      - exec: \"$cache_main\"\n",
			"      - matches: \"qtype 64 65\"\n        exec: \"$empty_nodata\"\n",
		)
		emptyNoData := gotAPI[strings.Index(gotAPI, "tag: empty_nodata"):strings.Index(gotAPI, "tag: cache_main")]
		mustContain(t, emptyNoData, "type: response\n", "short_circuit: true\n")

		cfgDup := baseTestConfig(t, map[string]string{
			"SOCKS5":          "198.51.100.1:1080",
			"SOCKS5_FALLBACK": "socks5://198.51.100.1:1080",
			"IPV6":            "cn_prefer_v4",
			"API_ENABLE":      "yes",
		}, res)
		gotDup := RenderOxiDNSConfig(cfgDup)
		mustNotContain(t, gotDup, "overseas_proxy_backup", "forward_overseas_backup", "fallback_overseas", "socks5_use_backup", "dispatch_overseas")
		mustContain(t, gotDup, "probe_executor: forward_overseas")
	})
}

func TestMaterializeIdempotencyRefreshAndDNSSEC(t *testing.T) {
	res := config.SystemResources{CPUs: 2, MemoryMB: 1024, NofileSoft: 65536, NofileHard: 65536, GOOS: "darwin"}

	t.Run("idempotent_seeding_preserves_user_edits_and_newer_rules", func(t *testing.T) {
		cfg := baseTestConfig(t, nil, res)
		if err := os.MkdirAll(cfg.Paths.DefaultsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		tOld := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
		tCron := time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC)

		mustWrite(t, filepath.Join(cfg.Paths.DefaultsDir, "force_cn.txt"), "# default force_cn\n")
		mustWrite(t, filepath.Join(cfg.Paths.DefaultsDir, "unbound_custom.conf"), "# default custom\n")
		mustWriteWithTime(t, filepath.Join(cfg.Paths.DefaultsDir, "root.hints"), ". 3600000 NS A.ROOT-SERVERS.NET.\n", tOld)
		mustWriteWithTime(t, filepath.Join(cfg.Paths.DefaultsDir, "geoip.dat"), "geoip-v1", tOld)
		mustWriteWithTime(t, filepath.Join(cfg.Paths.DefaultsDir, "geosite.dat"), "geosite-v1", tOld)

		paths1, err := Materialize(cfg)
		if err != nil {
			t.Fatalf("first Materialize failed: %v", err)
		}

		if got := mustRead(t, filepath.Join(cfg.Paths.CustomDir, "force_cn.txt")); got != "# default force_cn\n" {
			t.Fatalf("unexpected seeded force_cn.txt: %q", got)
		}
		if got := mustRead(t, filepath.Join(cfg.Paths.CustomDir, "hosts.txt")); got != "" {
			t.Fatalf("expected empty seeded hosts.txt, got %q", got)
		}
		if got := mustRead(t, filepath.Join(cfg.Paths.CustomDir, "force_forward.txt")); got != "" {
			t.Fatalf("expected empty seeded force_forward.txt, got %q", got)
		}
		if got := mustRead(t, filepath.Join(cfg.Paths.CustomDir, "force_ttl_rules.txt")); got != "" {
			t.Fatalf("expected empty seeded force_ttl_rules.txt, got %q", got)
		}

		userForceCN := "full:user.cn\n"
		userForceNoCN := "full:user.org\n"
		userForceForward := "domain:corp.example\n"
		userTTLRules := "app.example@@192.0.2.10\n"
		userHosts := "10.0.0.1 mybox.lan\n"
		userUnbound := "server:\n  private-domain: \"lan\"\n"
		mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "force_cn.txt"), userForceCN)
		mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "force_nocn.txt"), userForceNoCN)
		mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "force_forward.txt"), userForceForward)
		mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "force_ttl_rules.txt"), userTTLRules)
		mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "hosts.txt"), userHosts)
		mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "unbound_custom.conf"), userUnbound)
		mustWriteWithTime(t, filepath.Join(cfg.Paths.RulesDir, "geoip.dat"), "geoip-updated-by-cron", tCron)

		paths2, err := Materialize(cfg)
		if err != nil {
			t.Fatalf("second Materialize failed: %v", err)
		}
		if !reflect.DeepEqual(paths1, paths2) {
			t.Fatalf("paths changed across runs: %+v vs %+v", paths1, paths2)
		}

		if got := mustRead(t, filepath.Join(cfg.Paths.CustomDir, "force_cn.txt")); got != userForceCN {
			t.Fatalf("force_cn.txt overwritten: %q", got)
		}
		if got := mustRead(t, filepath.Join(cfg.Paths.CustomDir, "force_nocn.txt")); got != userForceNoCN {
			t.Fatalf("force_nocn.txt overwritten: %q", got)
		}
		if got := mustRead(t, filepath.Join(cfg.Paths.CustomDir, "force_forward.txt")); got != userForceForward {
			t.Fatalf("force_forward.txt overwritten: %q", got)
		}
		if got := mustRead(t, filepath.Join(cfg.Paths.CustomDir, "force_ttl_rules.txt")); got != userTTLRules {
			t.Fatalf("force_ttl_rules.txt overwritten: %q", got)
		}
		if got := mustRead(t, filepath.Join(cfg.Paths.CustomDir, "hosts.txt")); got != userHosts {
			t.Fatalf("hosts.txt overwritten: %q", got)
		}
		if got := mustRead(t, filepath.Join(cfg.Paths.CustomDir, "unbound_custom.conf")); got != userUnbound {
			t.Fatalf("unbound_custom.conf overwritten: %q", got)
		}
		if got := mustRead(t, filepath.Join(cfg.Paths.RulesDir, "geoip.dat")); got != "geoip-updated-by-cron" {
			t.Fatalf("newer cron geoip.dat downgraded: %q", got)
		}

		unbound2 := mustReadBytes(t, paths2.UnboundConf)
		oxidns2 := mustReadBytes(t, paths2.OxiDNSYAML)
		mustContain(t, string(oxidns2), "tag: ttl_rules_hosts", `domain:app.example 192.0.2.10`)

		paths3, err := Materialize(cfg)
		if err != nil {
			t.Fatalf("third Materialize failed: %v", err)
		}
		if !bytes.Equal(unbound2, mustReadBytes(t, paths3.UnboundConf)) {
			t.Fatalf("unbound.conf differs across idempotent runs")
		}
		if !bytes.Equal(oxidns2, mustReadBytes(t, paths3.OxiDNSYAML)) {
			t.Fatalf("oxidns.yaml differs across idempotent runs")
		}

		// Invalid force_ttl_rules.txt fails Materialize with line-numbered error.
		mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "force_ttl_rules.txt"), "invalid-rule-no-separator\n")
		if _, err := Materialize(cfg); err == nil || !strings.Contains(err.Error(), "force_ttl_rules.txt:1:") {
			t.Fatalf("expected Materialize to fail on invalid force_ttl_rules.txt, got: %v", err)
		}

		for _, dir := range []string{cfg.Paths.CustomDir, cfg.Paths.RulesDir, cfg.Paths.RunDir} {
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), ".tmp-") {
					t.Fatalf("leftover temp file in %s: %s", dir, e.Name())
				}
			}
		}
	})

	t.Run("rule_mtime_refresh_upgrades_older_and_restores_empty", func(t *testing.T) {
		cfg := baseTestConfig(t, nil, res)
		if err := os.MkdirAll(cfg.Paths.DefaultsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		tV1 := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
		tV2 := time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC)
		tV3 := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)

		mustWriteWithTime(t, filepath.Join(cfg.Paths.DefaultsDir, "root.hints"), ". 3600000 NS A.ROOT-SERVERS.NET.\n", tV1)
		mustWriteWithTime(t, filepath.Join(cfg.Paths.DefaultsDir, "geoip.dat"), "geoip-v1", tV1)
		mustWriteWithTime(t, filepath.Join(cfg.Paths.DefaultsDir, "geosite.dat"), "geosite-v1", tV1)

		if _, err := Materialize(cfg); err != nil {
			t.Fatalf("initial Materialize failed: %v", err)
		}
		if got := mustRead(t, filepath.Join(cfg.Paths.RulesDir, "geoip.dat")); got != "geoip-v1" {
			t.Fatalf("unexpected initial geoip.dat: %q", got)
		}

		// Newer baked DefaultsDir/geoip.dat refreshes older RulesDir/geoip.dat.
		mustWriteWithTime(t, filepath.Join(cfg.Paths.DefaultsDir, "geoip.dat"), "geoip-v2-image", tV2)
		if _, err := Materialize(cfg); err != nil {
			t.Fatalf("upgrade Materialize failed: %v", err)
		}
		if got := mustRead(t, filepath.Join(cfg.Paths.RulesDir, "geoip.dat")); got != "geoip-v2-image" {
			t.Fatalf("expected newer DefaultsDir/geoip.dat to refresh RulesDir, got %q", got)
		}

		// Newer RulesDir/geoip.dat is NOT downgraded by older DefaultsDir/geoip.dat.
		mustWriteWithTime(t, filepath.Join(cfg.Paths.RulesDir, "geoip.dat"), "geoip-v3-cron", tV3)
		if _, err := Materialize(cfg); err != nil {
			t.Fatalf("preserve Materialize failed: %v", err)
		}
		if got := mustRead(t, filepath.Join(cfg.Paths.RulesDir, "geoip.dat")); got != "geoip-v3-cron" {
			t.Fatalf("expected newer RulesDir/geoip.dat to be preserved, got %q", got)
		}

		// Empty (0-byte) RulesDir/geoip.dat is restored from DefaultsDir even with newer mtime.
		mustWriteWithTime(t, filepath.Join(cfg.Paths.RulesDir, "geoip.dat"), "", tV3.Add(time.Hour))
		if _, err := Materialize(cfg); err != nil {
			t.Fatalf("empty restore Materialize failed: %v", err)
		}
		if got := mustRead(t, filepath.Join(cfg.Paths.RulesDir, "geoip.dat")); got != "geoip-v2-image" {
			t.Fatalf("expected empty geoip.dat to be restored from defaults, got %q", got)
		}
	})

	t.Run("dnssec_root_key_seed_preserve_and_bootstrap", func(t *testing.T) {
		tOld := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
		tNew := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)

		// Seeds from DefaultsDir and does NOT overwrite existing non-empty root.key even if DefaultsDir is newer.
		cfgSeed := baseTestConfig(t, map[string]string{"CNAUTO": "no", "DNSSEC": "yes"}, res)
		if err := os.MkdirAll(cfgSeed.Paths.DefaultsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		mustWriteWithTime(t, filepath.Join(cfgSeed.Paths.DefaultsDir, "root.hints"), ". 3600000 NS A.ROOT-SERVERS.NET.\n", tOld)
		mustWriteWithTime(t, filepath.Join(cfgSeed.Paths.DefaultsDir, "root.key"), ". 86400 IN DNSKEY 257 3 8 v1\n", tOld)

		if _, err := Materialize(cfgSeed); err != nil {
			t.Fatalf("Materialize DNSSEC seed failed: %v", err)
		}
		if got := mustRead(t, filepath.Join(cfgSeed.Paths.RulesDir, "root.key")); got != ". 86400 IN DNSKEY 257 3 8 v1\n" {
			t.Fatalf("unexpected seeded root.key: %q", got)
		}

		// Simulate Unbound RFC 5011 update on root.key; newer DefaultsDir/root.key must NOT overwrite it.
		mustWriteWithTime(t, filepath.Join(cfgSeed.Paths.RulesDir, "root.key"), ". 86400 IN DNSKEY 257 3 8 rfc5011\n", tOld)
		mustWriteWithTime(t, filepath.Join(cfgSeed.Paths.DefaultsDir, "root.key"), ". 86400 IN DNSKEY 257 3 8 v2\n", tNew)
		if _, err := Materialize(cfgSeed); err != nil {
			t.Fatalf("Materialize DNSSEC preserve failed: %v", err)
		}
		if got := mustRead(t, filepath.Join(cfgSeed.Paths.RulesDir, "root.key")); got != ". 86400 IN DNSKEY 257 3 8 rfc5011\n" {
			t.Fatalf("existing root.key must not be overwritten by DefaultsDir, got %q", got)
		}

		// Bootstraps via UNBOUND_ANCHOR_BIN (exit code 1 is valid when file created).
		fakeAnchor := filepath.Join(t.TempDir(), "fake-unbound-anchor.sh")
		script := "#!/bin/sh\nif [ \"$1\" = \"-a\" ]; then\n  printf '%s\\n' '. 86400 IN DNSKEY 257 3 8 bootstrapped' > \"$2\"\n  exit 1\nfi\nexit 2\n"
		if err := os.WriteFile(fakeAnchor, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		cfgAnchor := baseTestConfig(t, map[string]string{
			"CNAUTO":             "no",
			"DNSSEC":             "yes",
			"UNBOUND_ANCHOR_BIN": fakeAnchor,
		}, res)
		if err := os.MkdirAll(cfgAnchor.Paths.RulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, filepath.Join(cfgAnchor.Paths.RulesDir, "root.hints"), ". 3600000 NS A.ROOT-SERVERS.NET.\n")

		if _, err := Materialize(cfgAnchor); err != nil {
			t.Fatalf("Materialize DNSSEC anchor bootstrap failed: %v", err)
		}
		if got := mustRead(t, filepath.Join(cfgAnchor.Paths.RulesDir, "root.key")); got != ". 86400 IN DNSKEY 257 3 8 bootstrapped\n" {
			t.Fatalf("unexpected bootstrapped root.key: %q", got)
		}

		// Fails clearly when root.key cannot be seeded or bootstrapped.
		cfgFail := baseTestConfig(t, map[string]string{
			"CNAUTO":             "no",
			"DNSSEC":             "yes",
			"UNBOUND_ANCHOR_BIN": filepath.Join(t.TempDir(), "nonexistent-unbound-anchor"),
		}, res)
		if err := os.MkdirAll(cfgFail.Paths.RulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, filepath.Join(cfgFail.Paths.RulesDir, "root.hints"), ". 3600000 NS A.ROOT-SERVERS.NET.\n")
		if _, err := Materialize(cfgFail); err == nil || !strings.Contains(err.Error(), "root.key") {
			t.Fatalf("expected root.key bootstrap error, got: %v", err)
		}
	})

	t.Run("missing_required_rules_returns_error", func(t *testing.T) {
		cfg := baseTestConfig(t, nil, res)
		if _, err := Materialize(cfg); err == nil || !strings.Contains(err.Error(), "root.hints") {
			t.Fatalf("expected missing root.hints error, got: %v", err)
		}

		mustWrite(t, filepath.Join(cfg.Paths.RulesDir, "root.hints"), ". 3600000 NS A.ROOT-SERVERS.NET.\n")
		if _, err := Materialize(cfg); err == nil || !strings.Contains(err.Error(), "geoip.dat") {
			t.Fatalf("expected missing geoip.dat error with CNAUTO=yes, got: %v", err)
		}

		cfgNoCN := baseTestConfig(t, map[string]string{"CNAUTO": "no"}, res)
		if err := os.MkdirAll(cfgNoCN.Paths.RulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, filepath.Join(cfgNoCN.Paths.RulesDir, "root.hints"), ". 3600000 NS A.ROOT-SERVERS.NET.\n")
		if _, err := Materialize(cfgNoCN); err != nil {
			t.Fatalf("CNAUTO=no should not require geoip/geosite: %v", err)
		}
	})

	t.Run("dangling_symlink_in_custom_dir_is_never_overwritten", func(t *testing.T) {
		cfg := baseTestConfig(t, map[string]string{"CNAUTO": "no"}, res)
		if err := os.MkdirAll(cfg.Paths.CustomDir, 0o755); err != nil {
			t.Fatal(err)
		}
		dangling := filepath.Join(cfg.Paths.CustomDir, "unbound_custom.conf")
		if err := os.Symlink("/nonexistent/target.conf", dangling); err != nil {
			t.Fatal(err)
		}
		if err := seedFileIfMissing(cfg.Paths.DefaultsDir, "unbound_custom.conf", dangling, true); err != nil {
			t.Fatalf("seedFileIfMissing failed on dangling symlink: %v", err)
		}
		info, err := os.Lstat(dangling)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("expected dangling symlink to remain a symlink, got mode %v", info.Mode())
		}
	})
}

func TestValidateRenderedRealBinaries(t *testing.T) {
	unboundCheck := findTestBinary("UNBOUND_CHECK_TEST_BIN", "unbound-checkconf",
		"/opt/homebrew/sbin/unbound-checkconf",
		"/usr/sbin/unbound-checkconf",
	)
	unboundAnchor := findTestBinary("UNBOUND_ANCHOR_TEST_BIN", "unbound-anchor",
		"/opt/homebrew/sbin/unbound-anchor",
		"/usr/sbin/unbound-anchor",
	)
	oxidnsBin := findTestBinary("OXIDNS_TEST_BIN", "oxidns",
		"/usr/local/bin/oxidns",
	)
	rulesDir := findRulesDir(
		os.Getenv("RULES_TEST_DIR"),
		"/usr/share/sodadns/defaults",
	)

	if unboundCheck == "" || oxidnsBin == "" || rulesDir == "" {
		t.Skipf("real binaries/rules unavailable (unbound-checkconf=%q oxidns=%q rules=%q)", unboundCheck, oxidnsBin, rulesDir)
	}
	t.Logf("validating with unbound-checkconf=%s unbound-anchor=%s oxidns=%s rules=%s", unboundCheck, unboundAnchor, oxidnsBin, rulesDir)

	repoDefaults := filepath.Join("..", "..", "defaults")
	linuxRes := config.SystemResources{CPUs: 4, MemoryMB: 4096, NofileSoft: 65536, NofileHard: 65536, GOOS: "linux"}
	darwinRes := config.SystemResources{CPUs: 2, MemoryMB: 2048, NofileSoft: 10240, NofileHard: 65536, GOOS: "darwin"}

	profiles := []struct {
		name string
		env  map[string]string
		res  config.SystemResources
	}{
		{
			name: "default_cnauto_ipv6_no",
			env:  nil,
			res:  darwinRes,
		},
		{
			name: "pure_recursive_dnssec_prefer_v4_allow_any",
			env: map[string]string{
				"CNAUTO":        "no",
				"DNSSEC":        "yes",
				"IPV6":          "prefer_v4",
				"ALLOW_CLIENTS": "any",
			},
			res: darwinRes,
		},
		{
			name: "full_cnauto_cnfall_socks5_api_loopback_auth_webui_hosts_persist_daily",
			env: map[string]string{
				"DNSPORT":       "15353",
				"LISTEN_ADDR":   "127.0.0.1",
				"UNBOUND_PORT":  "15301",
				"CNAUTO":        "yes",
				"CNFALL":        "yes",
				"USE_HOSTS":     "yes",
				"SOCKS5":        "user:p@ss@127.0.0.1:1080",
				"UPDATE":        "daily",
				"CACHE_PERSIST": "yes",
				"QUERY_TIMEOUT": "1500ms",
				"API_ENABLE":    "yes",
				"API_LISTEN":    "127.0.0.1:19199",
				"API_WEBUI":     "yes",
				"API_USER":      "admin",
				"API_PASS":      `p@ss: "quoted" #1`,
				"LOG_LEVEL":     "off",
			},
			res: darwinRes,
		},
		{
			name: "api_non_loopback_with_auth_and_unbound_ipv6",
			env: map[string]string{
				"API_ENABLE":   "yes",
				"API_LISTEN":   "0.0.0.0:19199",
				"API_USER":     "ops",
				"API_PASS":     "s3cr3t!",
				"UNBOUND_IPV6": "yes",
				"DNSSEC":       "yes",
			},
			res: darwinRes,
		},
		{
			name: "ipv6_cn_only_monthly_neg_zero",
			env: map[string]string{
				"IPV6":          "cn_only",
				"UPDATE":        "monthly",
				"NEG_CACHE_TTL": "0",
			},
			res: darwinRes,
		},
		{
			name: "ipv6_cn_prefer_v4_yes_only6",
			env: map[string]string{
				"IPV6": "yes_only6",
			},
			res: darwinRes,
		},
		{
			name: "socks5_fallback_with_ipv6_cn_prefer_v4",
			env: map[string]string{
				"SOCKS5":          "u1:p@ss:1,a@127.0.0.1:1080",
				"SOCKS5_FALLBACK": "u2:b@ck:2,b@127.0.0.1:1081",
				"IPV6":            "cn_prefer_v4",
				"QUERY_TIMEOUT":   "2s",
			},
			res: darwinRes,
		},
		{
			name: "socks5_fallback_active_breaker_api_enable",
			env: map[string]string{
				"SOCKS5":          "u1:p@ss:1,a@127.0.0.1:1080",
				"SOCKS5_FALLBACK": "u2:b@ck:2,b@127.0.0.1:1081",
				"IPV6":            "cn_prefer_v4",
				"QUERY_TIMEOUT":   "2s",
				"API_ENABLE":      "yes",
			},
			res: darwinRes,
		},
		{
			name: "ipv6_prefer_v4_only6_cnfall_update_no",
			env: map[string]string{
				"IPV6":        "only6",
				"CNFALL":      "yes",
				"BLOCK_HTTPS": "no",
				"UPDATE":      "no",
				"LISTEN_ADDR": "::1",
			},
			res: darwinRes,
		},
		{
			name: "linux_ipv6_yes_serve_expired_off",
			env: map[string]string{
				"SERVE_EXPIRED_TTL": "0",
				"IPV6":              "yes",
				"LOG_LEVEL":         "debug",
			},
			res: linuxRes,
		},
		{
			name: "custom_forward_with_ttl_auto_forward_no",
			env: map[string]string{
				"CUSTOM_FORWARD":     "198.51.100.53:53, tls://dns.example@203.0.113.53",
				"CUSTOM_FORWARD_TTL": "120",
				"AUTO_FORWARD":       "no",
			},
			res: darwinRes,
		},
		{
			name: "custom_forward_auto_forward_yes_ipv6_cn_prefer_v4",
			env: map[string]string{
				"CUSTOM_FORWARD": "198.51.100.53:53",
				"AUTO_FORWARD":   "yes",
				"IPV6":           "cn_prefer_v4",
			},
			res: darwinRes,
		},
		{
			name: "multi_listen_addr_dual_stack",
			env: map[string]string{
				"LISTEN_ADDR": "127.0.0.1,::1",
				"DNSPORT":     "15353",
			},
			res: darwinRes,
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	for _, tc := range profiles {
		t.Run(tc.name, func(t *testing.T) {
			env := map[string]string{
				"UNBOUND_CHECK_BIN": unboundCheck,
				"OXIDNS_BIN":        oxidnsBin,
				"DEFAULTS_DIR":      repoDefaults,
			}
			if unboundAnchor != "" {
				env["UNBOUND_ANCHOR_BIN"] = unboundAnchor
			}
			for k, v := range tc.env {
				env[k] = v
			}
			cfg := baseTestConfig(t, env, tc.res)

			if err := os.MkdirAll(cfg.Paths.RulesDir, 0o755); err != nil {
				t.Fatal(err)
			}
			for _, name := range ruleSeedFiles {
				if err := os.Symlink(filepath.Join(rulesDir, name), filepath.Join(cfg.Paths.RulesDir, name)); err != nil {
					t.Fatal(err)
				}
			}
			if cfg.DNSSEC && unboundAnchor == "" {
				mustWrite(t, filepath.Join(cfg.Paths.RulesDir, "root.key"), testDNSSECRootKey)
			}

			paths, err := Materialize(cfg)
			if err != nil {
				t.Fatalf("Materialize failed: %v", err)
			}
			if err := ValidateRendered(ctx, cfg, paths); err != nil {
				t.Fatalf("ValidateRendered failed: %v", err)
			}
		})
	}

	t.Run("validate_and_heal_restores_corrupt_dat", func(t *testing.T) {
		defaultsDir := filepath.Join(t.TempDir(), "defaults")
		if err := os.MkdirAll(defaultsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, name := range ruleSeedFiles {
			if err := os.Symlink(filepath.Join(rulesDir, name), filepath.Join(defaultsDir, name)); err != nil {
				t.Fatal(err)
			}
		}

		cfg := baseTestConfig(t, map[string]string{
			"UNBOUND_CHECK_BIN": unboundCheck,
			"OXIDNS_BIN":        oxidnsBin,
			"DEFAULTS_DIR":      defaultsDir,
		}, darwinRes)

		paths, err := Materialize(cfg)
		if err != nil {
			t.Fatalf("Materialize failed: %v", err)
		}

		// Corrupt geoip.dat with invalid non-empty payload and newer timestamp.
		corruptPath := filepath.Join(cfg.Paths.RulesDir, "geoip.dat")
		mustWriteWithTime(t, corruptPath, "not-a-valid-protobuf-geoip-file", time.Now().Add(time.Hour))

		if err := ValidateRendered(ctx, cfg, paths); err == nil || !strings.Contains(err.Error(), "geoip.dat") {
			t.Fatalf("expected ValidateRendered to fail on corrupt geoip.dat, got: %v", err)
		}

		var healLog bytes.Buffer
		if err := ValidateAndHeal(ctx, cfg, paths, &healLog); err != nil {
			t.Fatalf("ValidateAndHeal failed to heal corrupt geoip.dat: %v\nlog:\n%s", err, healLog.String())
		}
		if !strings.Contains(healLog.String(), "restoring geoip.dat from") {
			t.Fatalf("expected heal warning log for geoip.dat, got: %q", healLog.String())
		}
		if strings.Contains(healLog.String(), "restoring geosite.dat") {
			t.Fatalf("healthy geosite.dat must not be overwritten when only geoip.dat is corrupt, got: %q", healLog.String())
		}
		if err := ValidateRendered(ctx, cfg, paths); err != nil {
			t.Fatalf("ValidateRendered still fails after heal: %v", err)
		}

		cfgHosts := baseTestConfig(t, map[string]string{
			"UNBOUND_CHECK_BIN": unboundCheck,
			"OXIDNS_BIN":        oxidnsBin,
			"DEFAULTS_DIR":      defaultsDir,
			"USE_HOSTS":         "yes",
		}, darwinRes)
		pathsHosts, err := Materialize(cfgHosts)
		if err != nil {
			t.Fatalf("Materialize hosts failed: %v", err)
		}
		futureTime := time.Now().Add(2 * time.Hour).Truncate(time.Second)
		geoipPath := filepath.Join(cfgHosts.Paths.RulesDir, "geoip.dat")
		if err := os.Chtimes(geoipPath, futureTime, futureTime); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, filepath.Join(pathsHosts.StagedDir, "hosts.txt"), "not-an-ip bad.lan\n")
		var nonDatLog bytes.Buffer
		if err := ValidateAndHeal(ctx, cfgHosts, pathsHosts, &nonDatLog); err == nil {
			t.Fatalf("expected ValidateAndHeal to reject invalid hosts.txt via start probe")
		}
		if strings.Contains(nonDatLog.String(), "restoring geoip.dat") {
			t.Fatalf("ValidateAndHeal must not overwrite healthy geoip.dat on hosts error: %q", nonDatLog.String())
		}
		stAfter, err := os.Stat(geoipPath)
		if err != nil {
			t.Fatal(err)
		}
		if !stAfter.ModTime().Equal(futureTime) {
			t.Fatalf("healthy geoip.dat mtime changed from %v to %v", futureTime, stAfter.ModTime())
		}
	})

	t.Run("rejects_invalid_config_with_stderr", func(t *testing.T) {
		cfg := baseTestConfig(t, map[string]string{
			"UNBOUND_CHECK_BIN": unboundCheck,
			"OXIDNS_BIN":        oxidnsBin,
			"CNAUTO":            "no",
		}, darwinRes)
		if err := os.MkdirAll(cfg.Paths.RulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(rulesDir, "root.hints"), filepath.Join(cfg.Paths.RulesDir, "root.hints")); err != nil {
			t.Fatal(err)
		}
		paths, err := Materialize(cfg)
		if err != nil {
			t.Fatalf("Materialize failed: %v", err)
		}

		mustWrite(t, paths.OxiDNSYAML, "plugins:\n  - tag: broken\n    type: nonexistent_plugin_xyz\n")
		if err := ValidateRendered(ctx, cfg, paths); err == nil || !strings.Contains(err.Error(), "oxidns check") {
			t.Fatalf("expected oxidns check failure, got: %v", err)
		}

		mustWrite(t, paths.UnboundConf, "server:\n  totally-invalid-directive: yes\n")
		if err := ValidateRendered(ctx, cfg, paths); err == nil || !strings.Contains(err.Error(), "unbound-checkconf") {
			t.Fatalf("expected unbound-checkconf failure, got: %v", err)
		}
		if err := ValidateAndHeal(ctx, cfg, paths, nil); err == nil || !strings.Contains(err.Error(), "unbound-checkconf") {
			t.Fatalf("expected ValidateAndHeal to fail immediately on unbound-checkconf error, got: %v", err)
		}
	})

	t.Run("rules_ttl_all_forms_and_stage_validate_hot_reload", func(t *testing.T) {
		cfg := baseTestConfig(t, map[string]string{
			"UNBOUND_CHECK_BIN":  unboundCheck,
			"OXIDNS_BIN":         oxidnsBin,
			"DEFAULTS_DIR":       repoDefaults,
			"CUSTOM_FORWARD":     "198.51.100.53:53",
			"CUSTOM_FORWARD_TTL": "120",
			"RULES_TTL":          "15",
		}, darwinRes)
		if err := os.MkdirAll(cfg.Paths.RulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(cfg.Paths.CustomDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, name := range ruleSeedFiles {
			if err := os.Symlink(filepath.Join(rulesDir, name), filepath.Join(cfg.Paths.RulesDir, name)); err != nil {
				t.Fatal(err)
			}
		}

		ttlRulesContent := strings.Join([]string{
			"# All three rule forms for real oxidns check",
			"corp.example@198.51.100.53:53,203.0.113.53:53",
			"app.example@@192.0.2.10",
			"app.example@@2001:db8::10",
			"exact.example@@@192.0.2.20",
			"k8s.*.example@@192.0.2.30",
			"dl[0-8].example@@192.0.2.40",
			"alias.example@@target.example",
		}, "\n") + "\n"
		mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "force_ttl_rules.txt"), ttlRulesContent)

		paths, err := Materialize(cfg)
		if err != nil {
			t.Fatalf("Materialize with TTL rules failed: %v", err)
		}
		if err := ValidateRendered(ctx, cfg, paths); err != nil {
			t.Fatalf("ValidateRendered with all TTL rule forms failed: %v", err)
		}
		if err := ValidateUnboundFile(ctx, cfg, paths.UnboundConf); err != nil {
			t.Fatalf("ValidateUnboundFile failed on valid unbound.conf: %v", err)
		}

		// StageAndValidateOxiDNS updates oxidns.yaml atomically on valid edit.
		updatedRules := ttlRulesContent + "extra.example@@192.0.2.99\n"
		mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "force_ttl_rules.txt"), updatedRules)
		if err := StageAndValidateOxiDNS(ctx, cfg, paths.OxiDNSYAML); err != nil {
			t.Fatalf("StageAndValidateOxiDNS failed on valid update: %v", err)
		}
		validYAML := mustReadBytes(t, paths.OxiDNSYAML)
		mustContain(t, string(validYAML), "domain:extra.example 192.0.2.99")

		// StageAndValidateOxiDNS rejects syntax error and leaves existing oxidns.yaml untouched.
		mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "force_ttl_rules.txt"), "broken-line-no-at\n")
		if err := StageAndValidateOxiDNS(ctx, cfg, paths.OxiDNSYAML); err == nil || !strings.Contains(err.Error(), "force_ttl_rules.txt:1:") {
			t.Fatalf("expected StageAndValidateOxiDNS syntax error, got: %v", err)
		}
		if !bytes.Equal(validYAML, mustReadBytes(t, paths.OxiDNSYAML)) {
			t.Fatalf("StageAndValidateOxiDNS modified oxidns.yaml despite syntax error")
		}

		// StageAndValidateOxiDNS rejects oxidns check failure and leaves existing oxidns.yaml untouched.
		mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "force_ttl_rules.txt"), updatedRules)
		badCfg := cfg
		badCfg.LogLevel = config.LogLevel("bogus")
		if err := StageAndValidateOxiDNS(ctx, badCfg, paths.OxiDNSYAML); err == nil || !strings.Contains(err.Error(), "oxidns check") {
			t.Fatalf("expected StageAndValidateOxiDNS oxidns check failure, got: %v", err)
		}
		if !bytes.Equal(validYAML, mustReadBytes(t, paths.OxiDNSYAML)) {
			t.Fatalf("StageAndValidateOxiDNS modified oxidns.yaml despite oxidns check failure")
		}

		entries, err := os.ReadDir(filepath.Dir(paths.OxiDNSYAML))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".tmp-") {
				t.Fatalf("leftover staged temp file: %s", e.Name())
			}
		}

		cfgHostsStage := baseTestConfig(t, map[string]string{
			"UNBOUND_CHECK_BIN": unboundCheck,
			"OXIDNS_BIN":        oxidnsBin,
			"DEFAULTS_DIR":      repoDefaults,
			"USE_HOSTS":         "yes",
		}, darwinRes)
		if err := os.MkdirAll(cfgHostsStage.Paths.RulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(cfgHostsStage.Paths.CustomDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, name := range ruleSeedFiles {
			if err := os.Symlink(filepath.Join(rulesDir, name), filepath.Join(cfgHostsStage.Paths.RulesDir, name)); err != nil {
				t.Fatal(err)
			}
		}
		mustWrite(t, filepath.Join(cfgHostsStage.Paths.CustomDir, "hosts.txt"), "192.0.2.10 ok.lan\n")
		mustWrite(t, filepath.Join(cfgHostsStage.Paths.CustomDir, "force_cn.txt"), "domain:ok.cn\n")
		pathsStage, err := Materialize(cfgHostsStage)
		if err != nil {
			t.Fatalf("Materialize staged hosts failed: %v", err)
		}
		goodStageYAML := mustReadBytes(t, pathsStage.OxiDNSYAML)
		goodStagedHosts := mustRead(t, filepath.Join(pathsStage.StagedDir, "hosts.txt"))
		goodStagedForceCN := mustRead(t, filepath.Join(pathsStage.StagedDir, "force_cn.txt"))

		mustWrite(t, filepath.Join(cfgHostsStage.Paths.CustomDir, "hosts.txt"), "not-an-ip bad.lan\n")
		if err := StageAndValidateOxiDNS(ctx, cfgHostsStage, pathsStage.OxiDNSYAML); err == nil || !IsValidationFailure(err) {
			t.Fatalf("expected ValidationFailureError for invalid hosts.txt, got: %v", err)
		}
		if !bytes.Equal(goodStageYAML, mustReadBytes(t, pathsStage.OxiDNSYAML)) {
			t.Fatalf("StageAndValidateOxiDNS mutated oxidns.yaml on bad hosts.txt")
		}
		if got := mustRead(t, filepath.Join(pathsStage.StagedDir, "hosts.txt")); got != goodStagedHosts {
			t.Fatalf("StageAndValidateOxiDNS mutated staged hosts.txt on bad hosts.txt: %q", got)
		}

		mustWrite(t, filepath.Join(cfgHostsStage.Paths.CustomDir, "hosts.txt"), "192.0.2.10 ok.lan\n")
		mustWrite(t, filepath.Join(cfgHostsStage.Paths.CustomDir, "force_cn.txt"), "regexp:([\n")
		if err := StageAndValidateProviderFile(ctx, cfgHostsStage, "force_cn.txt"); err == nil || !IsValidationFailure(err) {
			t.Fatalf("expected ValidationFailureError for bad force_cn.txt regex, got: %v", err)
		}
		if got := mustRead(t, filepath.Join(pathsStage.StagedDir, "force_cn.txt")); got != goodStagedForceCN {
			t.Fatalf("StageAndValidateProviderFile mutated staged force_cn.txt on bad regex: %q", got)
		}

		mustWrite(t, filepath.Join(cfgHostsStage.Paths.CustomDir, "force_cn.txt"), "domain:updated.cn\n")
		if err := StageAndValidateProviderFile(ctx, cfgHostsStage, "force_cn.txt"); err != nil {
			t.Fatalf("StageAndValidateProviderFile failed on valid update: %v", err)
		}
		if got := mustRead(t, filepath.Join(pathsStage.StagedDir, "force_cn.txt")); got != "domain:updated.cn\n" {
			t.Fatalf("expected staged force_cn.txt updated, got: %q", got)
		}
		if err := RollbackProviderFile(cfgHostsStage, "force_cn.txt"); err != nil {
			t.Fatalf("RollbackProviderFile failed: %v", err)
		}
		if got := mustRead(t, filepath.Join(pathsStage.StagedDir, "force_cn.txt")); got != goodStagedForceCN {
			t.Fatalf("RollbackProviderFile did not restore previous force_cn.txt: %q", got)
		}

		mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "unbound_custom.conf"), "server:\n  totally-invalid-option: yes\n")
		if _, err := StageAndValidateUnbound(ctx, cfg, paths.UnboundConf); err == nil || !strings.Contains(err.Error(), "unbound-checkconf") {
			t.Fatalf("expected StageAndValidateUnbound error on invalid unbound_custom.conf, got: %v", err)
		}
		if err := ValidateUnboundFile(ctx, cfg, paths.UnboundConf); err != nil {
			t.Fatalf("expected live staged unbound.conf to remain valid after rejected edit, got: %v", err)
		}
		mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "unbound_custom.conf"), "forward-zone:\n  name: \"corp.internal.\"\n  forward-addr: 192.0.2.53\n")
		changed, err := StageAndValidateUnbound(ctx, cfg, paths.UnboundConf)
		if err != nil {
			t.Fatalf("StageAndValidateUnbound failed on valid forward-zone: %v", err)
		}
		if !changed {
			t.Fatalf("expected localDomainsChanged=true when adding forward-zone")
		}
	})
}

func findTestBinary(envKey, lookName string, fallbacks ...string) string {
	if p := os.Getenv(envKey); p != "" {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath(lookName); err == nil {
		return p
	}
	for _, p := range fallbacks {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func findRulesDir(candidates ...string) string {
	for _, dir := range candidates {
		if dir == "" {
			continue
		}
		ok := true
		for _, f := range ruleSeedFiles {
			if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.IsDir() {
				ok = false
				break
			}
		}
		if ok {
			return dir
		}
	}
	return ""
}

func assertOrdered(t *testing.T, haystack string, needles ...string) {
	t.Helper()
	prev := -1
	prevNeedle := ""
	for _, n := range needles {
		idx := strings.Index(haystack, n)
		if idx < 0 {
			t.Fatalf("expected output to contain %q\n--- output ---\n%s", n, haystack)
		}
		if idx <= prev {
			t.Fatalf("expected %q (pos %d) after %q (pos %d)\n--- output ---\n%s", n, idx, prevNeedle, prev, haystack)
		}
		prev = idx
		prevNeedle = n
	}
}

func mustContain(t *testing.T, haystack string, needles ...string) {
	t.Helper()
	for _, n := range needles {
		if !strings.Contains(haystack, n) {
			t.Errorf("expected output to contain %q\n--- output ---\n%s", n, haystack)
		}
	}
}

func mustNotContain(t *testing.T, haystack string, needles ...string) {
	t.Helper()
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			t.Errorf("expected output NOT to contain %q\n--- output ---\n%s", n, haystack)
		}
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %q: %v", path, err)
	}
}

func mustWriteWithTime(t *testing.T, path, content string, mtime time.Time) {
	t.Helper()
	mustWrite(t, path, content)
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatalf("chtimes %q: %v", path, err)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	return string(mustReadBytes(t, path))
}

func mustReadBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %q: %v", path, err)
	}
	return b
}

func TestParseUnboundCustomLocalDomains(t *testing.T) {
	dir := t.TempDir()
	baseDir := t.TempDir()
	incPath := filepath.Join(baseDir, "rel-extra.conf")
	mustWrite(t, incPath, "auth-zone:\n  name: \"auth.example.\"\n")

	path := filepath.Join(dir, "unbound_custom.conf")
	content := `
server:
  local-zone: "corp.example." static
  local-data: "nas.corp.example. 60 IN A 192.168.1.50"
  local-zone: "ir.example." inform_redirect
  local-data: "ir.example. 60 IN A 10.9.0.1"
  local-zone: "id.example." inform_deny
  local-data: "a.id.example. 60 IN A 10.9.0.2"
  local-zone: "ad.example." always_deny
  local-data: "a.ad.example. 60 IN A 10.9.0.3"
  local-zone: "trans.example." transparent
  local-data: 'priv.trans.example. 60 IN A 192.168.2.50'
  local-data: "pub.trans.example. 60 IN A 203.0.113.9"
  local-data: "txt.trans.example. IN TXT \"v=1\""
  local-zone: "inf.example." inform
  local-data: "priv.inf.example. 60 IN A 192.168.3.50"
  local-data: "bare.office.example. 60 IN A 10.20.30.40"
  local-data: "cgnat.office.example. 60 IN A 100.64.1.2"
  local-data: "ula.office.example. 60 IN AAAA fd12::1"
  local-data: "pub-bare.office.example. IN 60 A 203.0.113.10"
  local-data: "truncated.office.example. 60 IN"
  local-zone: "public-override.example." static
  local-data: "public-override.example. 60 IN A 203.0.113.5"
  local-zone: "empty-static.example." static
  local-zone: "empty-redirect.example." redirect
  include: "rel-extra.conf"
forward-zone:
  name: "intranet.example."
  forward-addr: 192.168.1.53
forward-zone: name: 'inline.example.'
  forward-addr: 192.168.1.54
forward-zone:
  name: "."
  forward-addr: 1.1.1.1
stub-zone:
  name: "campus.example"
  stub-addr: 10.0.0.53
`
	mustWrite(t, path, content)

	got := ParseUnboundCustomLocalDomainsWithBaseDir(path, baseDir)
	want := []string{
		"domain:ad.example",
		"domain:auth.example",
		"domain:campus.example",
		"domain:corp.example",
		"domain:empty-redirect.example",
		"domain:empty-static.example",
		"domain:id.example",
		"domain:inline.example",
		"domain:intranet.example",
		"domain:ir.example",
		"domain:public-override.example",
		"full:bare.office.example",
		"full:cgnat.office.example",
		"full:priv.inf.example",
		"full:priv.trans.example",
		"full:pub-bare.office.example",
		"full:pub.trans.example",
		"full:txt.trans.example",
		"full:ula.office.example",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("ParseUnboundCustomLocalDomainsWithBaseDir() = %v, want %v", got, want)
	}
}

func TestParseUnboundCustomAuthoritativeLocalZones(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unbound_custom.conf")
	content := `
server:
  local-zone: "nx.example." always_nxdomain
  local-zone: "nodata.example." always_nodata
  local-zone: "null.example." always_null
  local-zone: "aref.example." always_refuse
  local-zone: "adeny.example." always_deny
  local-zone: "deny.example." deny
  local-zone: "refuse.example." refuse
  local-zone: "ideny.example." inform_deny
  local-zone: "canceled.example." always_nxdomain
  local-zone: "canceled.example." transparent
  local-zone: "canceled-static.example." static
  local-zone: "canceled-static.example." typetransparent
  local-zone: "." always_nxdomain
  local-zone: "." static
  local-zone: "bare-static.example." static
  local-zone: "bare-redirect.example." redirect
  local-zone: "bare-inform-redirect.example." inform_redirect
  local-zone: "public-override.example." static
  local-data: "public-override.example. 60 IN A 203.0.113.5"
`
	mustWrite(t, path, content)

	got := ParseUnboundCustomLocalDomains(path)
	want := []string{
		"domain:adeny.example",
		"domain:aref.example",
		"domain:bare-inform-redirect.example",
		"domain:bare-redirect.example",
		"domain:bare-static.example",
		"domain:deny.example",
		"domain:ideny.example",
		"domain:nodata.example",
		"domain:null.example",
		"domain:nx.example",
		"domain:public-override.example",
		"domain:refuse.example",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("ParseUnboundCustomLocalDomains() = %v, want %v", got, want)
	}

	if uq := unquoteUnboundString(`"txt.trans.example. IN TXT \"v=1\""`); uq != `txt.trans.example. IN TXT "v=1"` {
		t.Fatalf("unquoteUnboundString escaped quotes = %q, want %q", uq, `txt.trans.example. IN TXT "v=1"`)
	}
}

func TestRenderOxiDNSLocalDomainExps(t *testing.T) {
	res := config.SystemResources{CPUs: 2, MemoryMB: 2048, NofileSoft: 65536, NofileHard: 65536, GOOS: "linux"}
	cfg := baseTestConfig(t, nil, res)
	got := RenderOxiDNSConfig(cfg)

	start := strings.Index(got, "  - tag: local_domains\n")
	if start < 0 {
		t.Fatalf("missing local_domains plugin in rendered config")
	}
	rest := got[start:]
	end := strings.Index(rest, "\n\n")
	if end < 0 {
		t.Fatalf("missing terminator for local_domains block")
	}
	block := rest[:end]

	seen := make(map[string]int)
	for _, line := range strings.Split(block, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, `- "`) || !strings.HasSuffix(trimmed, `"`) {
			continue
		}
		exp := strings.TrimSuffix(strings.TrimPrefix(trimmed, `- "`), `"`)
		seen[exp]++
		if seen[exp] > 1 {
			t.Fatalf("duplicate local_domains entry %q", exp)
		}
	}

	required := []string{
		"domain:lan",
		"domain:local",
		"domain:home.arpa",
		"domain:invalid",
		"domain:internal",
		"domain:localhost",
		"domain:10.in-addr.arpa",
		"domain:127.in-addr.arpa",
		"domain:254.169.in-addr.arpa",
		"domain:168.192.in-addr.arpa",
		"domain:c.f.ip6.arpa",
		"domain:d.f.ip6.arpa",
		"domain:8.e.f.ip6.arpa",
		"domain:9.e.f.ip6.arpa",
		"domain:a.e.f.ip6.arpa",
		"domain:b.e.f.ip6.arpa",
	}
	for i := 16; i <= 31; i++ {
		required = append(required, fmt.Sprintf("domain:%d.172.in-addr.arpa", i))
	}
	for i := 64; i <= 127; i++ {
		required = append(required, fmt.Sprintf("domain:%d.100.in-addr.arpa", i))
	}
	for _, exp := range required {
		if seen[exp] != 1 {
			t.Errorf("expected local_domains to contain %q once, got count %d", exp, seen[exp])
		}
	}

	forbidden := []string{
		"domain:15.172.in-addr.arpa",
		"domain:32.172.in-addr.arpa",
		"domain:63.100.in-addr.arpa",
		"domain:128.100.in-addr.arpa",
	}
	for _, exp := range forbidden {
		if seen[exp] != 0 {
			t.Errorf("expected local_domains NOT to contain out-of-range zone %q", exp)
		}
	}
}

func TestRound2StagingLKGAndLowFDFloor(t *testing.T) {
	lowFD := config.SystemResources{CPUs: 4, MemoryMB: 1024, NofileSoft: 256, NofileHard: 256, GOOS: "linux"}
	cfgLow := baseTestConfig(t, map[string]string{"UNBOUND_THREADS": "4"}, lowFD)
	if cfgLow.Sizing.IncomingNumTCP < 4 {
		gotLow := RenderOxiDNSConfig(cfgLow)
		wantLine := fmt.Sprintf("max_conns: %d", cfgLow.Sizing.IncomingNumTCP)
		mustContain(t, gotLow, wantLine)
	}

	oxidnsBin := os.Getenv("OXIDNS_TEST_BIN")
	rulesDir := os.Getenv("RULES_TEST_DIR")
	unboundCheck := findTestBinary("UNBOUND_CHECK_TEST_BIN", "unbound-checkconf", "/opt/homebrew/sbin/unbound-checkconf", "/usr/sbin/unbound-checkconf")
	if oxidnsBin == "" || rulesDir == "" || unboundCheck == "" {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	res := config.SystemResources{CPUs: 4, MemoryMB: 4096, NofileSoft: 10240, NofileHard: 65536, GOOS: "darwin"}
	cfg := baseTestConfig(t, map[string]string{
		"UNBOUND_CHECK_BIN": unboundCheck,
		"OXIDNS_BIN":        oxidnsBin,
		"DEFAULTS_DIR":      rulesDir,
		"USE_HOSTS":         "yes",
	}, res)
	if err := os.MkdirAll(cfg.Paths.CustomDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "hosts.txt"), "192.0.2.10 ok.lan\n")

	var bootLog bytes.Buffer
	paths, err := PrepareForRun(ctx, cfg, false, &bootLog)
	if err != nil {
		t.Fatalf("initial PrepareForRun failed: %v", err)
	}
	goodStaged := mustRead(t, filepath.Join(paths.StagedDir, "hosts.txt"))

	mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "hosts.txt"), "not-an-ip broken.lan\n")
	if _, err := RenderAndValidateReadOnly(ctx, cfg); err == nil {
		t.Fatalf("expected RenderAndValidateReadOnly to reject bad hosts.txt")
	}
	if got := mustRead(t, filepath.Join(paths.StagedDir, "hosts.txt")); got != goodStaged {
		t.Fatalf("RenderAndValidateReadOnly clobbered live RunDir/custom/hosts.txt: %q", got)
	}

	if err := os.RemoveAll(cfg.Paths.RunDir); err != nil {
		t.Fatal(err)
	}
	var rebootLog bytes.Buffer
	rebootPaths, err := PrepareForRun(ctx, cfg, false, &rebootLog)
	if err != nil {
		t.Fatalf("PrepareForRun reboot should fall back to LKG snapshot, got error: %v\nlog:\n%s", err, rebootLog.String())
	}
	if !strings.Contains(rebootLog.String(), "falling back to persisted last-known-good snapshot") {
		t.Fatalf("expected LKG fallback warning, got:\n%s", rebootLog.String())
	}
	if got := mustRead(t, filepath.Join(rebootPaths.StagedDir, "hosts.txt")); got != goodStaged {
		t.Fatalf("expected LKG hosts.txt restored to RunDir/custom, got %q", got)
	}
}

func TestRound3PlainRenderGuardSweepAndPerFileLKG(t *testing.T) {
	res := config.SystemResources{CPUs: 4, MemoryMB: 4096, NofileSoft: 10240, NofileHard: 65536, GOOS: "darwin"}
	cfg := baseTestConfig(t, map[string]string{
		"CNAUTO":    "no",
		"USE_HOSTS": "yes",
	}, res)
	if err := os.MkdirAll(cfg.Paths.DefaultsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(cfg.Paths.DefaultsDir, "root.hints"), ". 3600000 NS A.ROOT-SERVERS.NET.\n")
	if err := os.MkdirAll(cfg.Paths.CustomDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "hosts.txt"), "192.0.2.10 ok.lan\n")

	paths, err := MaterializeIfNotLive(cfg)
	if err != nil {
		t.Fatalf("initial MaterializeIfNotLive failed: %v", err)
	}
	if err := SaveLastKnownGoodAll(cfg, paths.StagedDir); err != nil {
		t.Fatalf("SaveLastKnownGoodAll failed: %v", err)
	}

	mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "hosts.txt"), "not-an-ip poisoned.lan\n")
	if _, err := MaterializeIfNotLive(cfg); err == nil {
		t.Fatalf("expected MaterializeIfNotLive to refuse overwriting existing live RunDir")
	}
	if got := mustRead(t, filepath.Join(paths.StagedDir, "hosts.txt")); strings.Contains(got, "poisoned.lan") {
		t.Fatalf("MaterializeIfNotLive clobbered live RunDir/custom/hosts.txt: %q", got)
	}

	mustWrite(t, filepath.Join(paths.StagedDir, "hosts.txt"), "not-an-ip polluted-run.lan\n")
	mustWrite(t, filepath.Join(paths.StagedDir, "unbound_custom.conf"), "forward-zone:\n  name: \"corp.lan.\"\n  forward-addr: 192.0.2.53\n")
	if err := SaveLastKnownGoodUnbound(cfg); err != nil {
		t.Fatalf("SaveLastKnownGoodUnbound failed: %v", err)
	}
	lkgHosts := mustRead(t, filepath.Join(LastKnownGoodDir(cfg), "hosts.txt"))
	if strings.Contains(lkgHosts, "polluted-run.lan") {
		t.Fatalf("SaveLastKnownGoodUnbound copied unvalidated hosts.txt into LKG: %q", lkgHosts)
	}
	lkgUnbound := mustRead(t, filepath.Join(LastKnownGoodDir(cfg), "unbound_custom.conf"))
	if !strings.Contains(lkgUnbound, "corp.lan") {
		t.Fatalf("SaveLastKnownGoodUnbound did not persist unbound_custom.conf: %q", lkgUnbound)
	}

	activeTmp := filepath.Join(cfg.Paths.RunDir, ".tmp-stage-live-sentinel")
	if err := os.MkdirAll(activeTmp, 0o755); err != nil {
		t.Fatal(err)
	}
	okBin := filepath.Join(t.TempDir(), "ok.sh")
	if err := os.WriteFile(okBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg.Paths.UnboundCheckBin = okBin
	cfg.Paths.OxiDNSBin = okBin
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = RenderAndValidateReadOnly(ctx, cfg)
	if _, err := os.Stat(activeTmp); err != nil {
		t.Fatalf("RenderAndValidateReadOnly swept active watcher temp dir: %v", err)
	}
}

func TestValidateAndPromoteDatRule(t *testing.T) {
	res := config.SystemResources{CPUs: 2, MemoryMB: 1024, NofileSoft: 65536, NofileHard: 65536, GOOS: "darwin"}
	ctx := context.Background()

	t.Run("unknown_rule_rejected", func(t *testing.T) {
		cfg := baseTestConfig(t, nil, res)
		staged := filepath.Join(t.TempDir(), "unknown.dat")
		mustWrite(t, staged, "payload")
		promoted, err := ValidateAndPromoteDatRule(ctx, cfg, "unknown.dat", staged)
		if err == nil || promoted {
			t.Fatalf("ValidateAndPromoteDatRule(unknown) = (%v, %v), want (false, error)", promoted, err)
		}
	})

	t.Run("unchanged_file_skips_validator_and_preserves_mtime", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "validator-called")
		failIfCalled := filepath.Join(t.TempDir(), "fail-oxidns.sh")
		script := fmt.Sprintf("#!/bin/sh\necho called > %q\nexit 1\n", marker)
		if err := os.WriteFile(failIfCalled, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}

		cfg := baseTestConfig(t, map[string]string{"OXIDNS_BIN": failIfCalled}, res)
		if err := os.MkdirAll(cfg.Paths.RulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		origTime := time.Date(2025, 5, 1, 12, 0, 0, 0, time.UTC)
		target := filepath.Join(cfg.Paths.RulesDir, "geoip.dat")
		mustWriteWithTime(t, target, "identical-geoip-bytes", origTime)

		staged := filepath.Join(t.TempDir(), "geoip.dat")
		mustWrite(t, staged, "identical-geoip-bytes")

		promoted, err := ValidateAndPromoteDatRule(ctx, cfg, "geoip.dat", staged)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if promoted {
			t.Fatalf("promoted = true, want false for identical payload")
		}
		if _, statErr := os.Stat(marker); statErr == nil {
			t.Fatalf("export-dat validator should not be invoked for unchanged file")
		}
		st, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if !st.ModTime().Equal(origTime) {
			t.Fatalf("target mtime changed from %v to %v", origTime, st.ModTime())
		}
	})

	t.Run("failing_validator_rejects_and_preserves_existing_target", func(t *testing.T) {
		badBin := filepath.Join(t.TempDir(), "bad-oxidns.sh")
		if err := os.WriteFile(badBin, []byte("#!/bin/sh\necho 'invalid protobuf' >&2\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}

		cfg := baseTestConfig(t, map[string]string{"OXIDNS_BIN": badBin}, res)
		if err := os.MkdirAll(cfg.Paths.RulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(cfg.Paths.RulesDir, "geosite.dat")
		mustWrite(t, target, "existing-good-geosite")

		staged := filepath.Join(t.TempDir(), "geosite.dat")
		mustWrite(t, staged, "corrupt-geosite-payload")

		promoted, err := ValidateAndPromoteDatRule(ctx, cfg, "geosite.dat", staged)
		if err == nil || promoted {
			t.Fatalf("ValidateAndPromoteDatRule(corrupt) = (%v, %v), want (false, error)", promoted, err)
		}
		if got := mustRead(t, target); got != "existing-good-geosite" {
			t.Fatalf("existing target modified on failed validation: got %q", got)
		}
	})

	t.Run("passing_validator_promotes_atomically", func(t *testing.T) {
		argsLog := filepath.Join(t.TempDir(), "args.txt")
		okBin := filepath.Join(t.TempDir(), "ok-oxidns.sh")
		script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\nexit 0\n", argsLog)
		if err := os.WriteFile(okBin, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}

		cfg := baseTestConfig(t, map[string]string{"OXIDNS_BIN": okBin}, res)
		staged := filepath.Join(t.TempDir(), "geosite.dat")
		mustWrite(t, staged, "new-verified-geosite-payload")

		promoted, err := ValidateAndPromoteDatRule(ctx, cfg, "geosite.dat", staged)
		if err != nil {
			t.Fatalf("ValidateAndPromoteDatRule failed: %v", err)
		}
		if !promoted {
			t.Fatalf("promoted = false, want true")
		}
		target := filepath.Join(cfg.Paths.RulesDir, "geosite.dat")
		if got := mustRead(t, target); got != "new-verified-geosite-payload" {
			t.Fatalf("promoted target = %q, want new-verified-geosite-payload", got)
		}
		args := mustRead(t, argsLog)
		mustContain(t, args,
			"export-dat",
			"--file\n"+staged,
			"--kind\ngeosite",
			"--selector\ncn",
			"--selector\ngeolocation-!cn",
		)
	})
}

func TestRenderMultiListenAddr(t *testing.T) {
	res := config.SystemResources{CPUs: 4, MemoryMB: 4096, NofileSoft: 65536, NofileHard: 65536, GOOS: "linux"}

	t.Run("multi_address_renders_indexed_servers_and_healthcheck_cidrs", func(t *testing.T) {
		cfg := baseTestConfig(t, map[string]string{
			"LISTEN_ADDR": "127.0.0.1,192.168.1.2,fd00::2",
			"DNSPORT":     "53",
		}, res)
		got := RenderOxiDNSConfig(cfg)
		mustContain(t, got,
			"  - tag: udp_server\n    type: udp_server\n    args:\n      entry: main_sequence\n      listen: \"127.0.0.1:53\"\n",
			"  - tag: tcp_server\n    type: tcp_server\n    args:\n      entry: main_sequence\n      listen: \"127.0.0.1:53\"\n",
			"  - tag: udp_server_1\n    type: udp_server\n    args:\n      entry: main_sequence\n      listen: \"192.168.1.2:53\"\n",
			"  - tag: tcp_server_1\n    type: tcp_server\n    args:\n      entry: main_sequence\n      listen: \"192.168.1.2:53\"\n",
			"  - tag: udp_server_2\n    type: udp_server\n    args:\n      entry: main_sequence\n      listen: \"[fd00::2]:53\"\n",
			"  - tag: tcp_server_2\n    type: tcp_server\n    args:\n      entry: main_sequence\n      listen: \"[fd00::2]:53\"\n",
		)
		hcStart := strings.Index(got, "tag: healthcheck_clients")
		hcEnd := strings.Index(got, "tag: allowed_clients")
		if hcStart < 0 || hcEnd <= hcStart {
			t.Fatalf("missing healthcheck_clients section:\n%s", got)
		}
		hcSection := got[hcStart:hcEnd]
		mustContain(t, hcSection,
			`- "127.0.0.0/8"`,
			`- "::1/128"`,
			`- "192.168.1.2/32"`,
			`- "fd00::2/128"`,
		)
	})

	t.Run("single_and_empty_preserve_exact_server_tags", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			env        map[string]string
			wantListen string
		}{
			{name: "empty", env: nil, wantListen: `listen: ":53"`},
			{name: "single", env: map[string]string{"LISTEN_ADDR": "192.168.1.2"}, wantListen: `listen: "192.168.1.2:53"`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := baseTestConfig(t, tc.env, res)
				got := RenderOxiDNSConfig(cfg)
				mustContain(t, got, "tag: udp_server", "tag: tcp_server", tc.wantListen)
				mustNotContain(t, got, "udp_server_1", "tcp_server_1")
			})
		}
	})

	t.Run("probe_start_isolates_multi_listen_addr_to_loopback", func(t *testing.T) {
		capturedPath := filepath.Join(t.TempDir(), "captured-probe.yaml")
		fakeOxi := filepath.Join(t.TempDir(), "fake-oxidns.sh")
		script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "check" ]; then
  while [ $# -gt 0 ]; do
    if [ "$1" = "-c" ]; then
      cp "$2" %q
      break
    fi
    shift
  done
  exit 1
fi
exit 0
`, capturedPath)
		if err := os.WriteFile(fakeOxi, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}

		cfg := baseTestConfig(t, map[string]string{
			"LISTEN_ADDR": "192.0.2.10,2001:db8::10",
			"DNSPORT":     "53",
			"OXIDNS_BIN":  fakeOxi,
		}, res)
		stageDir := t.TempDir()
		customDir := t.TempDir()
		_ = probeOxiDNSStartOnce(context.Background(), cfg, TTLSets{}, nil, customDir, stageDir)

		probeYAML := mustRead(t, capturedPath)
		mustContain(t, probeYAML, "tag: udp_server", "tag: tcp_server", `listen: "127.0.0.1:`)
		mustNotContain(t, probeYAML, "192.0.2.10", "2001:db8::10", "udp_server_1", "tcp_server_1")
	})
}

func TestRenderHelperProcess(t *testing.T) {
	if os.Getenv("SODADNS_RENDER_HELPER") != "1" {
		return
	}
	var cfgPath string
	for i := 1; i < len(os.Args)-1; i++ {
		if os.Args[i] == "-c" {
			cfgPath = os.Args[i+1]
			break
		}
	}
	raw, _ := os.ReadFile(cfgPath)
	listenAddr := extractRenderProbeListen(string(raw))
	if listenAddr == "" {
		os.Exit(1)
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "render helper listen: %v\n", err)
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

func extractRenderProbeListen(raw string) string {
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

func TestPrepareForRunBootModeAndLKGMetadata(t *testing.T) {
	res := config.SystemResources{CPUs: 2, MemoryMB: 1024, NofileSoft: 65536, NofileHard: 65536, GOOS: "darwin"}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	t.Run("skip_validate_sets_normal_boot_mode", func(t *testing.T) {
		cfg := baseTestConfig(t, map[string]string{"CNAUTO": "no"}, res)
		if err := os.MkdirAll(cfg.Paths.DefaultsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, filepath.Join(cfg.Paths.DefaultsDir, "root.hints"), ". 3600000 NS A.ROOT-SERVERS.NET.\n")

		paths, err := PrepareForRun(ctx, cfg, true, nil)
		if err != nil {
			t.Fatalf("PrepareForRun(skipValidate=true) failed: %v", err)
		}
		if paths.BootMode != "normal" {
			t.Fatalf("BootMode = %q, want %q", paths.BootMode, "normal")
		}
		if paths.LKGReason != "" || len(paths.LKGFiles) != 0 {
			t.Fatalf("expected empty LKG metadata on normal skip-validate boot, got reason=%q files=%v", paths.LKGReason, paths.LKGFiles)
		}
	})

	t.Run("validated_normal_and_lkg_fallback_redact_secrets_and_sort_files", func(t *testing.T) {
		binDir := t.TempDir()
		ubCheck := filepath.Join(binDir, "ub-check.sh")
		ubScript := `#!/bin/sh
conf="$1"
dir="$(dirname "$conf")"
if grep -q "BROKEN_UNBOUND" "$dir/custom/unbound_custom.conf" 2>/dev/null; then
  echo "invalid directive with socks5://bob:S3CR3TPASS@198.51.100.8:1080 and https://alice:WEBSECRET@dns.nextdns.io/tok-998877" >&2
  exit 1
fi
exit 0
`
		if err := os.WriteFile(ubCheck, []byte(ubScript), 0o755); err != nil {
			t.Fatal(err)
		}

		oxiBin := filepath.Join(binDir, "fake-oxidns.sh")
		oxiScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "start" ]; then
  shift
  exec %q -test.run=^TestRenderHelperProcess$ -- "$@"
fi
exit 0
`, os.Args[0])
		if err := os.WriteFile(oxiBin, []byte(oxiScript), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SODADNS_RENDER_HELPER", "1")

		cfg := baseTestConfig(t, map[string]string{
			"CNAUTO":            "no",
			"USE_HOSTS":         "yes",
			"UNBOUND_CHECK_BIN": ubCheck,
			"OXIDNS_BIN":        oxiBin,
		}, res)
		if err := os.MkdirAll(cfg.Paths.DefaultsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, filepath.Join(cfg.Paths.DefaultsDir, "root.hints"), ". 3600000 NS A.ROOT-SERVERS.NET.\n")

		var bootLog bytes.Buffer
		paths, err := PrepareForRun(ctx, cfg, false, &bootLog)
		if err != nil {
			t.Fatalf("initial PrepareForRun failed: %v", err)
		}
		if paths.BootMode != "normal" {
			t.Fatalf("initial BootMode = %q, want %q", paths.BootMode, "normal")
		}
		if paths.LKGReason != "" || len(paths.LKGFiles) != 0 {
			t.Fatalf("initial boot should have empty LKG fields, got reason=%q files=%v", paths.LKGReason, paths.LKGFiles)
		}

		mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "unbound_custom.conf"), "BROKEN_UNBOUND\n")
		if err := os.RemoveAll(cfg.Paths.RunDir); err != nil {
			t.Fatal(err)
		}

		var rebootLog bytes.Buffer
		rebootPaths, err := PrepareForRun(ctx, cfg, false, &rebootLog)
		if err != nil {
			t.Fatalf("reboot PrepareForRun LKG fallback failed: %v\nlog:\n%s", err, rebootLog.String())
		}
		if rebootPaths.BootMode != "lkg_fallback" {
			t.Fatalf("reboot BootMode = %q, want %q", rebootPaths.BootMode, "lkg_fallback")
		}
		if rebootPaths.LKGReason == "" {
			t.Fatalf("expected non-empty LKGReason on fallback boot")
		}
		for _, leaked := range []string{"S3CR3TPASS", "bob:S3CR3TPASS", "WEBSECRET", "alice:WEBSECRET", "tok-998877"} {
			if strings.Contains(rebootPaths.LKGReason, leaked) {
				t.Fatalf("LKGReason leaked secret %q: %q", leaked, rebootPaths.LKGReason)
			}
		}
		if len(rebootPaths.LKGFiles) == 0 {
			t.Fatalf("expected non-empty LKGFiles on fallback boot")
		}
		if !slices.IsSorted(rebootPaths.LKGFiles) {
			t.Fatalf("expected sorted LKGFiles, got %v", rebootPaths.LKGFiles)
		}
		for _, wantFile := range []string{"hosts.txt", "unbound_custom.conf", "force_ttl_rules.txt"} {
			if !slices.Contains(rebootPaths.LKGFiles, wantFile) {
				t.Fatalf("LKGFiles %v missing %q", rebootPaths.LKGFiles, wantFile)
			}
		}
	})
}

func TestStagedDatRuleBackupPromoteAndRollback(t *testing.T) {
	res := config.SystemResources{CPUs: 2, MemoryMB: 1024, NofileSoft: 65536, NofileHard: 65536, GOOS: "darwin"}
	ctx := context.Background()

	binDir := t.TempDir()
	outDirCapture := filepath.Join(binDir, "outdir.txt")
	fakeOxi := filepath.Join(binDir, "fake-oxidns.sh")
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "export-dat" ]; then
  file=""
  outdir=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--file" ]; then
      shift
      file="$1"
    elif [ "$1" = "--out-dir" ]; then
      shift
      outdir="$1"
    fi
    shift
  done
  printf '%%s\n' "$outdir" > %q
  if grep -q "CORRUPT" "$file" 2>/dev/null; then
    echo "bad protobuf" >&2
    exit 1
  fi
fi
exit 0
`, outDirCapture)
	if err := os.WriteFile(fakeOxi, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := baseTestConfig(t, map[string]string{
		"OXIDNS_BIN": fakeOxi,
	}, res)
	if err := os.MkdirAll(cfg.Paths.RulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfg.Paths.RunDir, 0o755); err != nil {
		t.Fatal(err)
	}

	liveDat := filepath.Join(cfg.Paths.RulesDir, "geoip.dat")
	mustWrite(t, liveDat, "geoip-v1")

	stagedDir := t.TempDir()
	stagedV2 := filepath.Join(stagedDir, "geoip-v2.dat")
	mustWrite(t, stagedV2, "geoip-v2")

	changed, err := ValidateStagedDatRule(ctx, cfg, "geoip.dat", stagedV2)
	if err != nil || !changed {
		t.Fatalf("ValidateStagedDatRule(v2) = (%v, %v), want (true, nil)", changed, err)
	}
	if outDir := strings.TrimSpace(mustRead(t, outDirCapture)); !strings.HasPrefix(outDir, filepath.Join(cfg.Paths.RunDir, ".tmp-datcheck-")) {
		t.Fatalf("expected export-dat --out-dir under RunDir/.tmp-datcheck-*, got %q", outDir)
	}
	if got := mustRead(t, liveDat); got != "geoip-v1" {
		t.Fatalf("ValidateStagedDatRule mutated RulesDir/geoip.dat: got %q, want geoip-v1", got)
	}
	if _, err := os.Stat(liveDat + ".prev"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ValidateStagedDatRule unexpectedly created .prev: err=%v", err)
	}

	stagedBad := filepath.Join(stagedDir, "geoip-bad.dat")
	mustWrite(t, stagedBad, "CORRUPT-payload")
	changed, err = ValidateStagedDatRule(ctx, cfg, "geoip.dat", stagedBad)
	if err == nil || changed || !IsValidationFailure(err) {
		t.Fatalf("ValidateStagedDatRule(corrupt) = (%v, %v), want (false, ValidationFailureError)", changed, err)
	}

	backedUp, err := BackupAndPromoteDatRule(cfg, "geoip.dat", stagedV2)
	if err != nil || !backedUp {
		t.Fatalf("BackupAndPromoteDatRule(v2) = (%v, %v), want (true, nil)", backedUp, err)
	}
	if got := mustRead(t, liveDat); got != "geoip-v2" {
		t.Fatalf("live geoip.dat after promote = %q, want geoip-v2", got)
	}
	if got := mustRead(t, liveDat+".prev"); got != "geoip-v1" {
		t.Fatalf("backup geoip.dat.prev = %q, want geoip-v1", got)
	}

	changed, err = ValidateStagedDatRule(ctx, cfg, "geoip.dat", stagedV2)
	if err != nil || changed {
		t.Fatalf("ValidateStagedDatRule(unchanged v2) = (%v, %v), want (false, nil)", changed, err)
	}

	if err := RollbackDatRule(cfg, "geoip.dat"); err != nil {
		t.Fatalf("RollbackDatRule failed: %v", err)
	}
	if got := mustRead(t, liveDat); got != "geoip-v1" {
		t.Fatalf("live geoip.dat after rollback = %q, want geoip-v1", got)
	}

	if err := RollbackDatRule(cfg, "geosite.dat"); err == nil {
		t.Fatalf("expected error rolling back geosite.dat without .prev")
	}
}

func TestPrepareStagedOxiDNSDefersPromotionUntilPromote(t *testing.T) {
	res := config.SystemResources{CPUs: 2, MemoryMB: 1024, NofileSoft: 65536, NofileHard: 65536, GOOS: "darwin"}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	binDir := t.TempDir()
	oxiBin := filepath.Join(binDir, "fake-oxidns.sh")
	oxiScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "start" ]; then
  shift
  exec %q -test.run=^TestRenderHelperProcess$ -- "$@"
fi
exit 0
`, os.Args[0])
	if err := os.WriteFile(oxiBin, []byte(oxiScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SODADNS_RENDER_HELPER", "1")

	cfg := baseTestConfig(t, map[string]string{
		"CNAUTO":     "no",
		"USE_HOSTS":  "yes",
		"OXIDNS_BIN": oxiBin,
	}, res)
	if err := os.MkdirAll(cfg.Paths.DefaultsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(cfg.Paths.DefaultsDir, "root.hints"), ". 3600000 NS A.ROOT-SERVERS.NET.\n")
	if err := os.MkdirAll(cfg.Paths.CustomDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "hosts.txt"), "192.0.2.10 v1.lan\n")

	paths, err := Materialize(cfg)
	if err != nil {
		t.Fatalf("Materialize failed: %v", err)
	}
	origYAML := mustRead(t, paths.OxiDNSYAML)

	mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "hosts.txt"), "192.0.2.20 v2.lan\n")
	mustWrite(t, filepath.Join(cfg.Paths.CustomDir, "force_ttl_rules.txt"), "staged.example@@192.0.2.55\n")

	staged, err := PrepareStagedOxiDNS(ctx, cfg, paths.OxiDNSYAML)
	if err != nil {
		t.Fatalf("PrepareStagedOxiDNS failed: %v", err)
	}

	if got := mustRead(t, paths.OxiDNSYAML); got != origYAML {
		t.Fatalf("PrepareStagedOxiDNS modified live oxidns.yaml before Promote")
	}
	if got := mustRead(t, filepath.Join(paths.StagedDir, "hosts.txt")); !strings.Contains(got, "v1.lan") {
		t.Fatalf("PrepareStagedOxiDNS modified active hosts.txt before Promote: %q", got)
	}

	if err := staged.Promote(cfg); err != nil {
		t.Fatalf("Promote failed: %v", err)
	}
	if got := mustRead(t, paths.OxiDNSYAML); !strings.Contains(got, "staged.example") {
		t.Fatalf("live oxidns.yaml missing promoted staged.example")
	}
	if got := mustRead(t, filepath.Join(paths.StagedDir, "hosts.txt")); !strings.Contains(got, "v2.lan") {
		t.Fatalf("active hosts.txt missing promoted v2.lan: %q", got)
	}
	if got := mustRead(t, paths.OxiDNSYAML+".prev"); got != origYAML {
		t.Fatalf("oxidns.yaml.prev does not match original live yaml")
	}

	if err := staged.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if err := staged.Close(); err != nil {
		t.Fatalf("second Close should be idempotent, got: %v", err)
	}
	entries, err := os.ReadDir(cfg.Paths.RunDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".tmp-stage-") {
			t.Fatalf("leftover staging dir after Close: %s", entry.Name())
		}
	}
}

func TestSweepTempStagingDirsSweepsRuleUpdateDatCheckAndOrphanStatus(t *testing.T) {
	runDir := t.TempDir()
	sweepDirs := []string{
		".tmp-datcheck-abc",
		".tmp-ruleupdate-def",
		".tmp-stage-ghi",
	}
	for _, d := range sweepDirs {
		if err := os.MkdirAll(filepath.Join(runDir, d), 0o755); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, filepath.Join(runDir, d, "file"), "tmp")
	}
	orphanStatus := filepath.Join(runDir, ".tmp-status-9999")
	mustWrite(t, orphanStatus, "{partial")

	liveStatus := filepath.Join(runDir, "status.json")
	liveYAML := filepath.Join(runDir, "oxidns.yaml")
	liveCustom := filepath.Join(runDir, "custom")
	mustWrite(t, liveStatus, `{"healthy":true}`)
	mustWrite(t, liveYAML, "log:\n")
	if err := os.MkdirAll(liveCustom, 0o755); err != nil {
		t.Fatal(err)
	}

	sweepTempStagingDirs(runDir)

	for _, d := range sweepDirs {
		if _, err := os.Stat(filepath.Join(runDir, d)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected %s to be swept, stat err=%v", d, err)
		}
	}
	if _, err := os.Stat(orphanStatus); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected orphan .tmp-status-* file to be swept, stat err=%v", err)
	}
	for _, keep := range []string{liveStatus, liveYAML, liveCustom} {
		if _, err := os.Stat(keep); err != nil {
			t.Errorf("expected live entry %s preserved, stat err=%v", keep, err)
		}
	}
}

func TestRenderAndValidateReadOnlyKeepsDatCheckOutsideRunDir(t *testing.T) {
	tmp := t.TempDir()
	runDir := filepath.Join(tmp, "run")
	rulesDir := filepath.Join(tmp, "rules")
	customDir := filepath.Join(tmp, "custom")
	defaultsDir := filepath.Join(tmp, "defaults")
	for _, dir := range []string{runDir, rulesDir, customDir, defaultsDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, filepath.Join(rulesDir, "geoip.dat"), "geoip-ro")
	mustWrite(t, filepath.Join(rulesDir, "geosite.dat"), "geosite-ro")
	mustWrite(t, filepath.Join(rulesDir, "root.hints"), ". 3600000 NS A.ROOT-SERVERS.NET.\n")
	mustWrite(t, filepath.Join(runDir, "oxidns.yaml"), "live-untouched: true\n")

	outDirLog := filepath.Join(tmp, "export-dat-outdirs.log")
	fakeUnboundCheck := filepath.Join(tmp, "fake-ub-check.sh")
	mustWrite(t, fakeUnboundCheck, "#!/bin/sh\nexit 0\n")
	if err := os.Chmod(fakeUnboundCheck, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeOxi := filepath.Join(tmp, "fake-oxi.sh")
	mustWrite(t, fakeOxi, fmt.Sprintf(`#!/bin/sh
if [ "$1" = "export-dat" ]; then
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--out-dir" ]; then
      printf '%%s\n' "$2" >> %q
      shift 2
      continue
    fi
    shift
  done
  exit 0
fi
if [ "$1" = "check" ]; then
  exit 0
fi
if [ "$1" = "start" ]; then
  cfg=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "-c" ]; then
      cfg="$2"
      shift 2
      continue
    fi
    shift
  done
  addr="$(grep -E 'listen:' "$cfg" | head -n 1 | sed -E 's/.*listen:[[:space:]]*"?([^"]+)"?.*/\1/')"
  if [ -n "$addr" ]; then
    python3 -c '
import http.server, sys
host, port = sys.argv[1].rsplit(":", 1)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
http.server.HTTPServer((host, int(port)), H).serve_forever()
' "$addr"
  fi
  sleep 30
fi
`, outDirLog))
	if err := os.Chmod(fakeOxi, 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := config.Config{
		ListenAddr:        "127.0.0.1",
		ListenAddrs:       []string{"127.0.0.1"},
		DNSPort:           5353,
		UnboundPort:       5301,
		CNAuto:            true,
		OverseasUpstreams: []config.UpstreamEndpoint{{Addr: "https://1.1.1.1/dns-query"}},
		AllowClients:      []string{"127.0.0.0/8"},
		APIEnable:         true,
		APIListen:         "127.0.0.1:19199",
		Paths: config.Paths{
			DataDir:         tmp,
			CustomDir:       customDir,
			RulesDir:        rulesDir,
			CacheDir:        filepath.Join(tmp, "cache"),
			RunDir:          runDir,
			DefaultsDir:     defaultsDir,
			UnboundCheckBin: fakeUnboundCheck,
			OxiDNSBin:       fakeOxi,
		},
	}

	if _, err := RenderAndValidateReadOnly(context.Background(), cfg); err != nil {
		t.Fatalf("RenderAndValidateReadOnly failed: %v", err)
	}
	logged := mustRead(t, outDirLog)
	if strings.TrimSpace(logged) == "" {
		t.Fatalf("expected export-dat --out-dir to be recorded")
	}
	for _, line := range strings.Split(strings.TrimSpace(logged), "\n") {
		if strings.HasPrefix(filepath.Clean(line), filepath.Clean(runDir)+string(os.PathSeparator)) {
			t.Fatalf("RenderAndValidateReadOnly wrote export-dat out-dir inside live RunDir: %s", line)
		}
	}
	entries, err := os.ReadDir(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "oxidns.yaml" {
		t.Fatalf("live RunDir was modified during RenderAndValidateReadOnly: %v", entries)
	}
	if got := mustRead(t, filepath.Join(runDir, "oxidns.yaml")); got != "live-untouched: true\n" {
		t.Fatalf("live RunDir/oxidns.yaml was overwritten: %q", got)
	}
}

type treeEntrySnap struct {
	isDir bool
	mode  os.FileMode
	size  int64
	mod   int64
	body  string
}

func snapshotTree(t *testing.T, root string) map[string]treeEntrySnap {
	t.Helper()
	out := make(map[string]treeEntrySnap)
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		snap := treeEntrySnap{
			isDir: info.IsDir(),
			mode:  info.Mode(),
			size:  info.Size(),
			mod:   info.ModTime().UnixNano(),
		}
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			snap.body = string(raw)
		}
		out[rel] = snap
		return nil
	})
	if err != nil {
		t.Fatalf("snapshotTree(%q): %v", root, err)
	}
	return out
}

func writeReadOnlyProbeValidators(t *testing.T, dir, checkLog string) (string, string) {
	t.Helper()
	fakeUnboundCheck := filepath.Join(dir, "fake-ub-check-ro.sh")
	mustWrite(t, fakeUnboundCheck, fmt.Sprintf(`#!/bin/sh
set -eu
conf="$1"
dir_line="$(grep -E '^[[:space:]]*directory:' "$conf" | sed -E 's/.*directory:[[:space:]]*"([^"]+)".*/\1/')"
test -d "$dir_line"
hints_line="$(grep -E '^[[:space:]]*root-hints:' "$conf" | sed -E 's/.*root-hints:[[:space:]]*"([^"]+)".*/\1/')"
test -s "$hints_line"
printf 'hints=%%s\n' "$(cat "$hints_line")" >> %q
anchor_line="$(grep -E '^[[:space:]]*auto-trust-anchor-file:' "$conf" | sed -E 's/.*auto-trust-anchor-file:[[:space:]]*"([^"]+)".*/\1/' || true)"
if [ -n "$anchor_line" ]; then
  grep -q "DNSKEY" "$anchor_line"
  printf 'anchor=ok\n' >> %q
fi
exit 0
`, checkLog, checkLog))
	if err := os.Chmod(fakeUnboundCheck, 0o755); err != nil {
		t.Fatal(err)
	}

	fakeOxi := filepath.Join(dir, "fake-oxi-ro.sh")
	mustWrite(t, fakeOxi, fmt.Sprintf(`#!/bin/sh
set -eu
cmd="$1"
shift
case "$cmd" in
  export-dat)
    file=""
    while [ "$#" -gt 0 ]; do
      if [ "$1" = "--file" ]; then
        file="$2"
        shift 2
        continue
      fi
      shift
    done
    test -s "$file"
    if grep -q "CORRUPT" "$file" 2>/dev/null; then
      echo "corrupt dat: $file" >&2
      exit 1
    fi
    printf 'export-dat=%%s\n' "$(cat "$file")" >> %q
    exit 0
    ;;
  check)
    cfg=""
    while [ "$#" -gt 0 ]; do
      if [ "$1" = "-c" ]; then
        cfg="$2"
        shift 2
        continue
      fi
      shift
    done
    dump_line="$(grep -E '^[[:space:]]*dump_file:' "$cfg" | sed -E 's/.*dump_file:[[:space:]]*"([^"]+)".*/\1/' || true)"
    if [ -n "$dump_line" ]; then
      test -d "$(dirname "$dump_line")"
      printf 'dump_dir=ok\n' >> %q
    fi
    exit 0
    ;;
  start)
    cfg=""
    while [ "$#" -gt 0 ]; do
      if [ "$1" = "-c" ]; then
        cfg="$2"
        shift 2
        continue
      fi
      shift
    done
    addr="$(grep -E 'listen:' "$cfg" | head -n 1 | sed -E 's/.*listen:[[:space:]]*"?([^"]+)"?.*/\1/')"
    python3 -c '
import http.server, sys
host, port = sys.argv[1].rsplit(":", 1)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
http.server.HTTPServer((host, int(port)), H).serve_forever()
' "$addr"
    ;;
  *)
    exit 2
    ;;
esac
`, checkLog, checkLog))
	if err := os.Chmod(fakeOxi, 0o755); err != nil {
		t.Fatal(err)
	}
	return fakeUnboundCheck, fakeOxi
}

func TestRenderAndValidateReadOnlyZeroWritesOnWritableVolumeAndMissingRunDir(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	rulesDir := filepath.Join(dataDir, "rules")
	customDir := filepath.Join(dataDir, "custom")
	cacheDir := filepath.Join(dataDir, "cache")
	runDir := filepath.Join(tmp, "missing-run")
	defaultsDir := filepath.Join(tmp, "defaults")
	for _, dir := range []string{rulesDir, defaultsDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	past := time.Now().Add(-2 * time.Hour)
	future := time.Now().Add(-5 * time.Minute)
	mustWrite(t, filepath.Join(rulesDir, "root.hints"), "OLD_ROOT_HINTS\n")
	mustWrite(t, filepath.Join(rulesDir, "geoip.dat"), "OLD_GEOIP")
	mustWrite(t, filepath.Join(rulesDir, "geosite.dat"), "OLD_GEOSITE")
	for _, name := range []string{"root.hints", "geoip.dat", "geosite.dat"} {
		if err := os.Chtimes(filepath.Join(rulesDir, name), past, past); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, filepath.Join(defaultsDir, "root.hints"), "NEW_ROOT_HINTS\n")
	mustWrite(t, filepath.Join(defaultsDir, "geoip.dat"), "NEW_GEOIP")
	mustWrite(t, filepath.Join(defaultsDir, "geosite.dat"), "NEW_GEOSITE")
	mustWrite(t, filepath.Join(defaultsDir, "root.key"), testDNSSECRootKey)
	for _, name := range []string{"root.hints", "geoip.dat", "geosite.dat", "root.key"} {
		if err := os.Chtimes(filepath.Join(defaultsDir, name), future, future); err != nil {
			t.Fatal(err)
		}
	}

	checkLog := filepath.Join(tmp, "check.log")
	fakeUB, fakeOxi := writeReadOnlyProbeValidators(t, tmp, checkLog)

	before := snapshotTree(t, dataDir)
	cfg := config.Config{
		ListenAddr:        "127.0.0.1",
		ListenAddrs:       []string{"127.0.0.1"},
		DNSPort:           5353,
		UnboundPort:       5301,
		CNAuto:            true,
		DNSSEC:            true,
		CachePersist:      true,
		OverseasUpstreams: []config.UpstreamEndpoint{{Addr: "https://1.1.1.1/dns-query"}},
		AllowClients:      []string{"127.0.0.0/8"},
		Paths: config.Paths{
			DataDir:         dataDir,
			CustomDir:       customDir,
			RulesDir:        rulesDir,
			CacheDir:        cacheDir,
			RunDir:          runDir,
			DefaultsDir:     defaultsDir,
			UnboundCheckBin: fakeUB,
			OxiDNSBin:       fakeOxi,
		},
	}

	if _, err := RenderAndValidateReadOnly(context.Background(), cfg); err != nil {
		t.Fatalf("RenderAndValidateReadOnly failed: %v", err)
	}

	after := snapshotTree(t, dataDir)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("RenderAndValidateReadOnly mutated writable DataDir:\nbefore=%+v\nafter=%+v", before, after)
	}
	if _, err := os.Stat(runDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("RenderAndValidateReadOnly must not create missing RunDir, stat err=%v", err)
	}
	logText := mustRead(t, checkLog)
	for _, want := range []string{"hints=NEW_ROOT_HINTS", "anchor=ok", "export-dat=NEW_GEOIP", "export-dat=NEW_GEOSITE", "dump_dir=ok"} {
		if !strings.Contains(logText, want) {
			t.Fatalf("expected validator log to contain %q, got:\n%s", want, logText)
		}
	}
}

func TestRenderAndValidateReadOnlyOnReadOnlyDataDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod a-w does not restrict root")
	}
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	rulesDir := filepath.Join(dataDir, "rules")
	customDir := filepath.Join(dataDir, "custom")
	defaultsDir := filepath.Join(tmp, "defaults")
	runDir := filepath.Join(tmp, "run")
	for _, dir := range []string{rulesDir, customDir, defaultsDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	past := time.Now().Add(-2 * time.Hour)
	future := time.Now().Add(-5 * time.Minute)
	mustWrite(t, filepath.Join(rulesDir, "root.hints"), "OLD_ROOT_HINTS\n")
	mustWrite(t, filepath.Join(rulesDir, "geoip.dat"), "OLD_GEOIP")
	mustWrite(t, filepath.Join(rulesDir, "geosite.dat"), "OLD_GEOSITE")
	for _, name := range []string{"root.hints", "geoip.dat", "geosite.dat"} {
		if err := os.Chtimes(filepath.Join(rulesDir, name), past, past); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, filepath.Join(defaultsDir, "root.hints"), "NEW_ROOT_HINTS\n")
	mustWrite(t, filepath.Join(defaultsDir, "geoip.dat"), "NEW_GEOIP")
	mustWrite(t, filepath.Join(defaultsDir, "geosite.dat"), "NEW_GEOSITE")
	mustWrite(t, filepath.Join(defaultsDir, "root.key"), testDNSSECRootKey)
	for _, name := range []string{"root.hints", "geoip.dat", "geosite.dat", "root.key"} {
		if err := os.Chtimes(filepath.Join(defaultsDir, name), future, future); err != nil {
			t.Fatal(err)
		}
	}

	t.Cleanup(func() {
		_ = os.Chmod(dataDir, 0o755)
		_ = os.Chmod(rulesDir, 0o755)
		_ = os.Chmod(customDir, 0o755)
	})
	for _, dir := range []string{rulesDir, customDir, dataDir} {
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Fatal(err)
		}
	}

	checkLog := filepath.Join(tmp, "check-ro.log")
	fakeUB, fakeOxi := writeReadOnlyProbeValidators(t, tmp, checkLog)

	cfg := config.Config{
		ListenAddr:        "127.0.0.1",
		ListenAddrs:       []string{"127.0.0.1"},
		DNSPort:           5353,
		UnboundPort:       5301,
		CNAuto:            true,
		DNSSEC:            true,
		CachePersist:      true,
		OverseasUpstreams: []config.UpstreamEndpoint{{Addr: "https://1.1.1.1/dns-query"}},
		AllowClients:      []string{"127.0.0.0/8"},
		Paths: config.Paths{
			DataDir:         dataDir,
			CustomDir:       customDir,
			RulesDir:        rulesDir,
			CacheDir:        filepath.Join(dataDir, "cache"),
			RunDir:          runDir,
			DefaultsDir:     defaultsDir,
			UnboundCheckBin: fakeUB,
			OxiDNSBin:       fakeOxi,
		},
	}

	if _, err := RenderAndValidateReadOnly(context.Background(), cfg); err != nil {
		t.Fatalf("RenderAndValidateReadOnly failed on read-only DataDir: %v", err)
	}
}

func TestRenderAndValidateReadOnlyRejectsNewerCorruptLiveDatAndBootstrapsRootKeyInTemp(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	rulesDir := filepath.Join(dataDir, "rules")
	defaultsDir := filepath.Join(tmp, "defaults")
	runDir := filepath.Join(tmp, "run")
	for _, dir := range []string{rulesDir, defaultsDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	past := time.Now().Add(-2 * time.Hour)
	future := time.Now().Add(time.Minute)
	mustWrite(t, filepath.Join(defaultsDir, "root.hints"), "DEF_HINTS\n")
	mustWrite(t, filepath.Join(defaultsDir, "geoip.dat"), "GOOD_GEOIP")
	mustWrite(t, filepath.Join(defaultsDir, "geosite.dat"), "GOOD_GEOSITE")
	for _, name := range []string{"root.hints", "geoip.dat", "geosite.dat"} {
		if err := os.Chtimes(filepath.Join(defaultsDir, name), past, past); err != nil {
			t.Fatal(err)
		}
	}
	corruptPath := filepath.Join(rulesDir, "geoip.dat")
	mustWrite(t, corruptPath, "CORRUPT_GEOIP")
	if err := os.Chtimes(corruptPath, future, future); err != nil {
		t.Fatal(err)
	}

	fakeAnchor := filepath.Join(tmp, "fake-anchor.sh")
	mustWrite(t, fakeAnchor, fmt.Sprintf(`#!/bin/sh
set -eu
out=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-a" ]; then
    out="$2"
    shift 2
    continue
  fi
  shift
done
printf '%%s' %q > "$out"
exit 0
`, testDNSSECRootKey))
	if err := os.Chmod(fakeAnchor, 0o755); err != nil {
		t.Fatal(err)
	}

	checkLog := filepath.Join(tmp, "check-corrupt.log")
	fakeUB, fakeOxi := writeReadOnlyProbeValidators(t, tmp, checkLog)

	cfg := config.Config{
		ListenAddr:        "127.0.0.1",
		ListenAddrs:       []string{"127.0.0.1"},
		DNSPort:           5353,
		UnboundPort:       5301,
		CNAuto:            true,
		DNSSEC:            true,
		OverseasUpstreams: []config.UpstreamEndpoint{{Addr: "https://1.1.1.1/dns-query"}},
		AllowClients:      []string{"127.0.0.0/8"},
		Paths: config.Paths{
			DataDir:          dataDir,
			CustomDir:        filepath.Join(dataDir, "custom"),
			RulesDir:         rulesDir,
			CacheDir:         filepath.Join(dataDir, "cache"),
			RunDir:           runDir,
			DefaultsDir:      defaultsDir,
			UnboundCheckBin:  fakeUB,
			UnboundAnchorBin: fakeAnchor,
			OxiDNSBin:        fakeOxi,
		},
	}

	if _, err := RenderAndValidateReadOnly(context.Background(), cfg); err == nil {
		t.Fatalf("expected RenderAndValidateReadOnly to reject newer corrupt live geoip.dat")
	}
	if got := mustRead(t, corruptPath); got != "CORRUPT_GEOIP" {
		t.Fatalf("corrupt live geoip.dat was mutated: %q", got)
	}
	if _, err := os.Stat(filepath.Join(rulesDir, "root.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("RenderAndValidateReadOnly must not write root.key into DataDir/rules, stat err=%v", err)
	}
	if !strings.Contains(mustRead(t, checkLog), "anchor=ok") {
		t.Fatalf("expected unbound-anchor temp bootstrap to succeed before export-dat")
	}
}

func TestRenderAndValidateReadOnlyRejectsNonDirRunDirAndCacheDir(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	rulesDir := filepath.Join(dataDir, "rules")
	defaultsDir := filepath.Join(tmp, "defaults")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(defaultsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(rulesDir, "root.hints"), "HINTS\n")

	checkLog := filepath.Join(tmp, "check-nondir.log")
	fakeUB, fakeOxi := writeReadOnlyProbeValidators(t, tmp, checkLog)

	runFile := filepath.Join(tmp, "run-is-file")
	mustWrite(t, runFile, "not a dir")
	cacheFile := filepath.Join(tmp, "cache-is-file")
	mustWrite(t, cacheFile, "not a dir")

	base := config.Config{
		ListenAddr:   "127.0.0.1",
		ListenAddrs:  []string{"127.0.0.1"},
		DNSPort:      5353,
		UnboundPort:  5301,
		CNAuto:       false,
		CachePersist: true,
		AllowClients: []string{"127.0.0.0/8"},
		Paths: config.Paths{
			DataDir:         dataDir,
			CustomDir:       filepath.Join(dataDir, "custom"),
			RulesDir:        rulesDir,
			CacheDir:        filepath.Join(dataDir, "cache"),
			RunDir:          filepath.Join(tmp, "missing-run"),
			DefaultsDir:     defaultsDir,
			UnboundCheckBin: fakeUB,
			OxiDNSBin:       fakeOxi,
		},
	}

	badRun := base
	badRun.Paths.RunDir = runFile
	if _, err := RenderAndValidateReadOnly(context.Background(), badRun); err == nil || !strings.Contains(err.Error(), "found file") {
		t.Fatalf("expected non-dir RunDir error, got %v", err)
	}

	badCache := base
	badCache.Paths.CacheDir = cacheFile
	if _, err := RenderAndValidateReadOnly(context.Background(), badCache); err == nil || !strings.Contains(err.Error(), "found file") {
		t.Fatalf("expected non-dir CacheDir error, got %v", err)
	}
}
