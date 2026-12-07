package render

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/bbingz/sodadns/internal/config"
)

const SOCKS5UseBackupMatcherTag = "socks5_use_backup"

var localDomainExps = buildLocalDomainExps()

func buildLocalDomainExps() []string {
	exps := make([]string, 0, 96)
	exps = append(exps,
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
	)
	for i := 16; i <= 31; i++ {
		exps = append(exps, fmt.Sprintf("domain:%d.172.in-addr.arpa", i))
	}
	for i := 64; i <= 127; i++ {
		exps = append(exps, fmt.Sprintf("domain:%d.100.in-addr.arpa", i))
	}
	exps = append(exps,
		"domain:c.f.ip6.arpa",
		"domain:d.f.ip6.arpa",
		"domain:8.e.f.ip6.arpa",
		"domain:9.e.f.ip6.arpa",
		"domain:a.e.f.ip6.arpa",
		"domain:b.e.f.ip6.arpa",
	)
	return exps
}

func OxiDNSCustomDir(cfg config.Config) string {
	if cfg.Paths.RunDir != "" {
		return filepath.Join(cfg.Paths.RunDir, "custom")
	}
	return cfg.Paths.CustomDir
}

func ActiveCacheTags(cfg config.Config) []string {
	tags := []string{"cache_main"}
	if len(cfg.CustomForwardUpstreams) > 0 {
		tags = append(tags, "cache_custom_forward")
		if cfg.CNAuto && cfg.AutoForward {
			tags = append(tags, "cache_unclassified_autoforward")
		}
	}
	return tags
}

func RenderOxiDNSConfig(cfg config.Config) string {
	return RenderOxiDNSConfigWithRules(cfg, TTLSets{})
}

func RenderOxiDNSConfigWithRules(cfg config.Config, ttlRules TTLSets) string {
	return RenderOxiDNSConfigWithRulesAndCustomDir(cfg, ttlRules, OxiDNSCustomDir(cfg))
}

func RenderOxiDNSConfigWithRulesAndCustomDir(cfg config.Config, ttlRules TTLSets, customDir string) string {
	return RenderOxiDNSConfigWithOptions(cfg, ttlRules, customDir, nil)
}

func RenderOxiDNSConfigWithOptions(cfg config.Config, ttlRules TTLSets, customDir string, extraLocalDomains []string) string {
	if customDir == "" {
		customDir = cfg.Paths.CustomDir
	}

	var b strings.Builder

	level := string(cfg.LogLevel)
	if level == "" {
		level = string(config.LogWarn)
	}
	b.WriteString("log:\n")
	fmt.Fprintf(&b, "  level: %s\n", yamlQuote(level))

	if cfg.Sizing.OxiDNSWorkerThreads > 0 {
		b.WriteString("\nruntime:\n")
		fmt.Fprintf(&b, "  worker_threads: %d\n", cfg.Sizing.OxiDNSWorkerThreads)
	}

	if cfg.APIEnable {
		b.WriteString("\napi:\n")
		b.WriteString("  http:\n")
		fmt.Fprintf(&b, "    listen: %s\n", yamlQuote(cfg.APIListen))
		if cfg.APIUser != "" {
			b.WriteString("    auth:\n")
			b.WriteString("      type: basic\n")
			fmt.Fprintf(&b, "      username: %s\n", yamlQuote(cfg.APIUser))
			fmt.Fprintf(&b, "      password: %s\n", yamlQuote(cfg.APIPass))
		}
		if cfg.APIWebUI {
			b.WriteString("    webui:\n")
			fmt.Fprintf(&b, "      root: %s\n", yamlQuote(cfg.Paths.WebUIDir))
		}
	}

	socks5Fallback := cfg.EffectiveSOCKS5Fallback()
	if cfg.SOCKS5 != "" {
		b.WriteString("\nnetwork:\n")
		b.WriteString("  outbound:\n")
		b.WriteString("    profiles:\n")
		b.WriteString("      overseas_proxy:\n")
		b.WriteString("        proxy:\n")
		fmt.Fprintf(&b, "          socks5: %s\n", yamlQuote(cfg.SOCKS5))
		if socks5Fallback != "" {
			b.WriteString("      overseas_proxy_backup:\n")
			b.WriteString("        proxy:\n")
			fmt.Fprintf(&b, "          socks5: %s\n", yamlQuote(socks5Fallback))
		}
	}

	b.WriteString("\nplugins:\n")

	b.WriteString("  - tag: healthcheck_localhost\n")
	b.WriteString("    type: domain_set\n")
	b.WriteString("    args:\n")
	b.WriteString("      exps:\n")
	b.WriteString("        - \"full:localhost\"\n\n")

	if len(cfg.AllowClients) > 0 {
		b.WriteString("  - tag: healthcheck_clients\n")
		b.WriteString("    type: ip_set\n")
		b.WriteString("    args:\n")
		b.WriteString("      ips:\n")
		for _, cidr := range healthcheckClientCIDRs(cfg.EffectiveListenIPs()) {
			fmt.Fprintf(&b, "        - %s\n", yamlQuote(cidr))
		}
		b.WriteByte('\n')

		b.WriteString("  - tag: allowed_clients\n")
		b.WriteString("    type: ip_set\n")
		b.WriteString("    args:\n")
		b.WriteString("      ips:\n")
		for _, cidr := range cfg.AllowClients {
			fmt.Fprintf(&b, "        - %s\n", yamlQuote(cidr))
		}
		b.WriteByte('\n')
	}

	if cfg.CNAuto {
		geoipPath := filepath.Join(cfg.Paths.RulesDir, "geoip.dat")
		geositePath := filepath.Join(cfg.Paths.RulesDir, "geosite.dat")
		forceCNPath := filepath.Join(customDir, "force_cn.txt")
		forceNoCNPath := filepath.Join(customDir, "force_nocn.txt")

		b.WriteString("  - tag: geoip_cn\n")
		b.WriteString("    type: geoip\n")
		b.WriteString("    args:\n")
		fmt.Fprintf(&b, "      file: %s\n", yamlQuote(geoipPath))
		b.WriteString("      selectors: [\"cn\"]\n\n")

		b.WriteString("  - tag: geosite_cn\n")
		b.WriteString("    type: geosite\n")
		b.WriteString("    args:\n")
		fmt.Fprintf(&b, "      file: %s\n", yamlQuote(geositePath))
		b.WriteString("      selectors: [\"cn\"]\n\n")

		b.WriteString("  - tag: geosite_nocn\n")
		b.WriteString("    type: geosite\n")
		b.WriteString("    args:\n")
		fmt.Fprintf(&b, "      file: %s\n", yamlQuote(geositePath))
		b.WriteString("      selectors: [\"geolocation-!cn\"]\n\n")

		b.WriteString("  - tag: local_domains\n")
		b.WriteString("    type: domain_set\n")
		b.WriteString("    args:\n")
		b.WriteString("      exps:\n")
		seenLocal := make(map[string]struct{}, len(localDomainExps)+len(extraLocalDomains))
		for _, exp := range localDomainExps {
			seenLocal[exp] = struct{}{}
			fmt.Fprintf(&b, "        - %s\n", yamlQuote(exp))
		}
		for _, exp := range extraLocalDomains {
			if _, dup := seenLocal[exp]; dup {
				continue
			}
			seenLocal[exp] = struct{}{}
			fmt.Fprintf(&b, "        - %s\n", yamlQuote(exp))
		}
		b.WriteByte('\n')

		b.WriteString("  - tag: force_cn\n")
		b.WriteString("    type: domain_set\n")
		b.WriteString("    args:\n")
		b.WriteString("      files:\n")
		fmt.Fprintf(&b, "        - %s\n\n", yamlQuote(forceCNPath))

		b.WriteString("  - tag: force_nocn\n")
		b.WriteString("    type: domain_set\n")
		b.WriteString("    args:\n")
		b.WriteString("      files:\n")
		fmt.Fprintf(&b, "        - %s\n\n", yamlQuote(forceNoCNPath))
	}

	if cfg.UseHosts {
		b.WriteString("  - tag: custom_hosts\n")
		b.WriteString("    type: hosts\n")
		b.WriteString("    args:\n")
		b.WriteString("      format: standard\n")
		b.WriteString("      files:\n")
		fmt.Fprintf(&b, "        - %s\n\n", yamlQuote(filepath.Join(customDir, "hosts.txt")))
	}

	if cfg.APIEnable {
		b.WriteString("  - tag: metrics_main\n")
		b.WriteString("    type: metrics_collector\n")
		b.WriteString("    args:\n")
		b.WriteString("      name: sodadns\n\n")
	}

	if cfg.BlockHTTPS || cfg.IPv6 == config.IPv6No || (cfg.CNAuto && cfg.IPv6 == config.IPv6CNOnly) {
		b.WriteString("  - tag: empty_nodata\n")
		b.WriteString("    type: response\n")
		b.WriteString("    args:\n")
		b.WriteString("      rcode: NOERROR\n")
		if cfg.NegCacheTTL > 0 {
			b.WriteString("      authorities:\n")
			fmt.Fprintf(&b, "        - %s\n", yamlQuote(fmt.Sprintf("{qname} %d IN SOA ns.sodadns.invalid. hostmaster.sodadns.invalid. 1 3600 600 86400 %d", cfg.NegCacheTTL, cfg.NegCacheTTL)))
		}
		b.WriteString("      short_circuit: true\n\n")
	}

	b.WriteString("  - tag: cache_main\n")
	b.WriteString("    type: cache\n")
	b.WriteString("    args:\n")
	fmt.Fprintf(&b, "      size: %d\n", cfg.Sizing.OxiDNSCacheEntries)
	b.WriteString("      short_circuit: true\n")
	fmt.Fprintf(&b, "      cache_negative: %t\n", cfg.NegCacheTTL > 0)
	if cfg.NegCacheTTL > 0 {
		fmt.Fprintf(&b, "      max_negative_ttl: %d\n", cfg.NegCacheTTL)
		fmt.Fprintf(&b, "      negative_ttl_without_soa: %d\n", min(60, cfg.NegCacheTTL))
	}
	if cfg.LazyCacheTTL > 0 {
		fmt.Fprintf(&b, "      lazy_cache_ttl: %d\n", cfg.LazyCacheTTL)
	}
	if cfg.CachePersist {
		fmt.Fprintf(&b, "      dump_file: %s\n", yamlQuote(filepath.Join(cfg.Paths.CacheDir, "oxidns_cache.bin")))
		b.WriteString("      dump_interval: 600\n")
	}
	b.WriteByte('\n')

	hasTTLBounds := cfg.MinTTL > 0 || cfg.MaxTTL > 0
	if hasTTLBounds {
		b.WriteString("  - tag: ttl_min_positive\n")
		b.WriteString("    type: ttl\n")
		b.WriteString("    args:\n")
		if cfg.MinTTL > 0 {
			fmt.Fprintf(&b, "      min: %d\n", cfg.MinTTL)
		}
		if cfg.MaxTTL > 0 {
			fmt.Fprintf(&b, "      max: %d\n", cfg.MaxTTL)
		}
		b.WriteByte('\n')
	}

	timeout := formatQueryTimeout(cfg.QueryTimeout)

	b.WriteString("  - tag: forward_unbound\n")
	b.WriteString("    type: forward\n")
	b.WriteString("    args:\n")
	b.WriteString("      concurrent: 1\n")
	b.WriteString("      upstreams:\n")
	fmt.Fprintf(&b, "        - addr: %s\n", yamlQuote(fmt.Sprintf("tcp+pipeline://127.0.0.1:%d", cfg.UnboundPort)))
	fmt.Fprintf(&b, "          max_conns: %d\n", unboundMaxConns(cfg.Sizing))
	fmt.Fprintf(&b, "          timeout: %s\n\n", yamlQuote(timeout))

	if cfg.IPv6 == config.IPv6PreferV4 {
		writePreferIPv4Plugin(&b, "prefer_ipv4_unbound", "forward_unbound")
	}

	hasCustomForward := len(cfg.CustomForwardUpstreams) > 0
	autoForward := cfg.CNAuto && cfg.AutoForward && hasCustomForward

	if hasCustomForward {
		b.WriteString("  - tag: force_forward\n")
		b.WriteString("    type: domain_set\n")
		b.WriteString("    args:\n")
		b.WriteString("      files:\n")
		fmt.Fprintf(&b, "        - %s\n\n", yamlQuote(filepath.Join(customDir, "force_forward.txt")))

		b.WriteString("  - tag: cache_custom_forward\n")
		b.WriteString("    type: cache\n")
		b.WriteString("    args:\n")
		fmt.Fprintf(&b, "      size: %d\n", customForwardCacheSize(cfg.Sizing))
		b.WriteString("      short_circuit: true\n")
		b.WriteString("      cache_negative: false\n\n")

		if autoForward {
			b.WriteString("  - tag: cache_unclassified_autoforward\n")
			b.WriteString("    type: cache\n")
			b.WriteString("    args:\n")
			fmt.Fprintf(&b, "      size: %d\n", customForwardCacheSize(cfg.Sizing))
			b.WriteString("      short_circuit: true\n")
			fmt.Fprintf(&b, "      cache_negative: %t\n", cfg.NegCacheTTL > 0)
			if cfg.NegCacheTTL > 0 {
				fmt.Fprintf(&b, "      max_negative_ttl: %d\n", cfg.NegCacheTTL)
				fmt.Fprintf(&b, "      negative_ttl_without_soa: %d\n", min(60, cfg.NegCacheTTL))
			}
			b.WriteByte('\n')
		}

		b.WriteString("  - tag: forward_custom\n")
		b.WriteString("    type: forward\n")
		b.WriteString("    args:\n")
		fmt.Fprintf(&b, "      concurrent: %d\n", forwardConcurrent(len(cfg.CustomForwardUpstreams)))
		b.WriteString("      response_selection: balanced\n")
		b.WriteString("      upstreams:\n")
		for _, ep := range cfg.CustomForwardUpstreams {
			fmt.Fprintf(&b, "        - addr: %s\n", yamlQuote(ep.Addr))
			if ep.DialAddr != "" {
				fmt.Fprintf(&b, "          dial_addr: %s\n", yamlQuote(ep.DialAddr))
			}
			fmt.Fprintf(&b, "          timeout: %s\n", yamlQuote(timeout))
		}
		b.WriteByte('\n')

		if cfg.CustomForwardTTL > 0 {
			b.WriteString("  - tag: ttl_custom_forward\n")
			b.WriteString("    type: ttl\n")
			b.WriteString("    args:\n")
			fmt.Fprintf(&b, "      min: %d\n\n", cfg.CustomForwardTTL)
		}

		if cfg.IPv6 == config.IPv6CNPreferV4 || cfg.IPv6 == config.IPv6PreferV4 {
			writePreferIPv4Plugin(&b, "prefer_ipv4_custom_forward", "forward_custom")
		}

		writeCustomForwardSequence(&b, "resolve_custom_forward", cfg, true)
		if autoForward {
			writeCustomForwardSequence(&b, "resolve_custom_forward_uncached", cfg, false)
		}
	}

	if cfg.RulesTTL > 0 && (len(ttlRules.HostEntries) > 0 || len(ttlRules.ForwardGroups) > 0) {
		b.WriteString("  - tag: ttl_rules_fix\n")
		b.WriteString("    type: ttl\n")
		b.WriteString("    args:\n")
		fmt.Fprintf(&b, "      fix: %d\n\n", cfg.RulesTTL)
	}

	if len(ttlRules.HostEntries) > 0 {
		b.WriteString("  - tag: ttl_rules_hosts\n")
		b.WriteString("    type: hosts\n")
		b.WriteString("    args:\n")
		b.WriteString("      format: oxidns\n")
		b.WriteString("      entries:\n")
		for _, entry := range ttlRules.HostEntries {
			fmt.Fprintf(&b, "        - %s\n", yamlQuote(entry))
		}
		b.WriteByte('\n')
	}

	if len(ttlRules.RedirectRules) > 0 {
		b.WriteString("  - tag: ttl_rules_redirect\n")
		b.WriteString("    type: redirect\n")
		b.WriteString("    args:\n")
		b.WriteString("      rules:\n")
		for _, rule := range ttlRules.RedirectRules {
			fmt.Fprintf(&b, "        - %s\n", yamlQuote(rule))
		}
		b.WriteByte('\n')
	}

	if len(ttlRules.ForwardGroups) > 0 {
		b.WriteString("  - tag: ttl_rules_cache\n")
		b.WriteString("    type: cache\n")
		b.WriteString("    args:\n")
		b.WriteString("      size: 4096\n")
		b.WriteString("      short_circuit: true\n")
		b.WriteString("      cache_negative: false\n\n")

		for i, group := range ttlRules.ForwardGroups {
			fmt.Fprintf(&b, "  - tag: ttl_rules_domains_%d\n", i)
			b.WriteString("    type: domain_set\n")
			b.WriteString("    args:\n")
			b.WriteString("      exps:\n")
			for _, dom := range group.Domains {
				fmt.Fprintf(&b, "        - %s\n", yamlQuote(dom))
			}
			b.WriteByte('\n')

			fmt.Fprintf(&b, "  - tag: ttl_rules_forward_%d\n", i)
			b.WriteString("    type: forward\n")
			b.WriteString("    args:\n")
			fmt.Fprintf(&b, "      concurrent: %d\n", forwardConcurrent(len(group.Upstreams)))
			b.WriteString("      response_selection: balanced\n")
			b.WriteString("      upstreams:\n")
			for _, addr := range group.Upstreams {
				fmt.Fprintf(&b, "        - addr: %s\n", yamlQuote(addr))
				fmt.Fprintf(&b, "          timeout: %s\n", yamlQuote(timeout))
			}
			b.WriteByte('\n')

			fmt.Fprintf(&b, "  - tag: resolve_ttl_rules_%d\n", i)
			b.WriteString("    type: sequence\n")
			b.WriteString("    args:\n")
			b.WriteString("      - exec: \"$ttl_rules_cache\"\n")
			fmt.Fprintf(&b, "      - exec: \"$ttl_rules_forward_%d\"\n", i)
			if cfg.RulesTTL > 0 {
				b.WriteString("      - exec: \"$ttl_rules_fix\"\n")
			}
			b.WriteString("      - exec: accept\n\n")
		}
	}

	if cfg.CNAuto {
		thresholdMs := config.FallbackThresholdMs(cfg.QueryTimeout)

		primaryOutbound := ""
		if cfg.SOCKS5 != "" {
			primaryOutbound = "overseas_proxy"
		}
		writeOverseasForwardPlugin(&b, "forward_overseas", cfg.OverseasUpstreams, primaryOutbound, timeout)

		overseasExec := "forward_overseas"
		if socks5Fallback != "" {
			writeOverseasForwardPlugin(&b, "forward_overseas_backup", cfg.OverseasUpstreams, "overseas_proxy_backup", timeout)
			writeFallbackPlugin(&b, "fallback_overseas", "forward_overseas", "forward_overseas_backup", thresholdMs)
			if cfg.APIEnable {
				fmt.Fprintf(&b, "  - tag: %s\n", SOCKS5UseBackupMatcherTag)
				b.WriteString("    type: _false\n\n")
				writeFallbackPlugin(&b, "fallback_overseas_backup_first", "forward_overseas_backup", "forward_overseas", thresholdMs)
				// Invariant: callers entering resolve_overseas / dispatch_overseas carry no response yet;
				// "!has_resp" guarantees exactly one fallback runs even if socks5_use_backup flips mid-query
				// without using "return" (which would skip outer writeMinPositiveTTLStep).
				b.WriteString("  - tag: dispatch_overseas\n")
				b.WriteString("    type: sequence\n")
				b.WriteString("    args:\n")
				fmt.Fprintf(&b, "      - matches: \"$%s\"\n", SOCKS5UseBackupMatcherTag)
				b.WriteString("        exec: \"$fallback_overseas_backup_first\"\n")
				b.WriteString("      - matches: \"!has_resp\"\n")
				b.WriteString("        exec: \"$fallback_overseas\"\n\n")
				overseasExec = "dispatch_overseas"
			} else {
				overseasExec = "fallback_overseas"
			}
		}

		if cfg.IPv6 == config.IPv6CNPreferV4 || cfg.IPv6 == config.IPv6PreferV4 {
			writePreferIPv4Plugin(&b, "prefer_ipv4_overseas", overseasExec)
		}

		if cfg.CNFall {
			b.WriteString("  - tag: forward_cn_fallback\n")
			b.WriteString("    type: forward\n")
			b.WriteString("    args:\n")
			fmt.Fprintf(&b, "      concurrent: %d\n", forwardConcurrent(len(cfg.CNFallbackUpstreams)))
			b.WriteString("      response_selection: balanced\n")
			b.WriteString("      upstreams:\n")
			for _, addr := range cfg.CNFallbackUpstreams {
				fmt.Fprintf(&b, "        - addr: %s\n", yamlQuote(addr))
				fmt.Fprintf(&b, "          timeout: %s\n", yamlQuote(timeout))
			}
			b.WriteByte('\n')
		}

		b.WriteString("  - tag: resolve_local\n")
		b.WriteString("    type: sequence\n")
		b.WriteString("    args:\n")
		if autoForward || hasCustomForward {
			b.WriteString("      - exec: \"$cache_main\"\n")
		}
		b.WriteString("      - exec: \"$forward_unbound\"\n")
		writeMinPositiveTTLStep(&b, hasTTLBounds)
		b.WriteString("      - exec: accept\n\n")

		if cfg.PTRLocalOnly && hasCustomForward && !autoForward {
			b.WriteString("  - tag: resolve_local_uncached\n")
			b.WriteString("    type: sequence\n")
			b.WriteString("    args:\n")
			b.WriteString("      - exec: \"$forward_unbound\"\n")
			writeMinPositiveTTLStep(&b, hasTTLBounds)
			b.WriteString("      - exec: accept\n\n")
		}

		b.WriteString("  - tag: resolve_overseas\n")
		b.WriteString("    type: sequence\n")
		b.WriteString("    args:\n")
		if cfg.IPv6 == config.IPv6CNOnly {
			b.WriteString("      - matches: \"qtype AAAA\"\n")
			b.WriteString("        exec: \"$empty_nodata\"\n")
		}
		if autoForward {
			b.WriteString("      - exec: \"$cache_main\"\n")
		}
		if cfg.IPv6 == config.IPv6CNPreferV4 || cfg.IPv6 == config.IPv6PreferV4 {
			b.WriteString("      - exec: \"$prefer_ipv4_overseas\"\n")
		}
		fmt.Fprintf(&b, "      - exec: \"$%s\"\n", overseasExec)
		writeMinPositiveTTLStep(&b, hasTTLBounds)
		b.WriteString("      - exec: accept\n\n")

		if cfg.CNFall {
			b.WriteString("  - tag: try_cn_only\n")
			b.WriteString("    type: sequence\n")
			b.WriteString("    args:\n")
			b.WriteString("      - exec: \"$forward_unbound\"\n")
			if !cfg.DNSSEC {
				b.WriteString("      - matches: \"rcode SERVFAIL\"\n")
				b.WriteString("        exec: drop_resp\n")
			}
			b.WriteString("      - matches: has_resp\n")
			b.WriteString("        exec: accept\n\n")

			cnThresholdMs := thresholdMs
			if cfg.DNSSEC {
				cnThresholdMs = config.DNSSECFallbackThresholdMs(cfg.QueryTimeout)
			}
			writeFallbackPlugin(&b, "fallback_cn", "try_cn_only", "forward_cn_fallback", cnThresholdMs)

			b.WriteString("  - tag: resolve_cn\n")
			b.WriteString("    type: sequence\n")
			b.WriteString("    args:\n")
			if autoForward {
				b.WriteString("      - exec: \"$cache_main\"\n")
			}
			if cfg.IPv6 == config.IPv6PreferV4 {
				b.WriteString("      - exec: \"$prefer_ipv4_unbound\"\n")
			}
			b.WriteString("      - exec: \"$fallback_cn\"\n")
			writeMinPositiveTTLStep(&b, hasTTLBounds)
			b.WriteString("      - exec: accept\n\n")
		} else {
			b.WriteString("  - tag: resolve_cn\n")
			b.WriteString("    type: sequence\n")
			b.WriteString("    args:\n")
			if autoForward {
				b.WriteString("      - exec: \"$cache_main\"\n")
			}
			if cfg.IPv6 == config.IPv6PreferV4 {
				b.WriteString("      - exec: \"$prefer_ipv4_unbound\"\n")
			}
			b.WriteString("      - exec: \"$forward_unbound\"\n")
			writeMinPositiveTTLStep(&b, hasTTLBounds)
			b.WriteString("      - exec: accept\n\n")
		}

		b.WriteString("  - tag: try_non_a_unbound\n")
		b.WriteString("    type: sequence\n")
		b.WriteString("    args:\n")
		b.WriteString("      - exec: \"$forward_unbound\"\n")
		if !cfg.DNSSEC {
			b.WriteString("      - matches: \"rcode SERVFAIL\"\n")
			b.WriteString("        exec: drop_resp\n")
		}
		writeMinPositiveTTLStep(&b, hasTTLBounds)
		b.WriteString("      - matches: has_resp\n")
		b.WriteString("        exec: accept\n\n")

		nonASecondary := "resolve_overseas"
		unclassifiedSecondary := "resolve_overseas"
		if autoForward {
			nonASecondary = "resolve_custom_forward_uncached"
			unclassifiedSecondary = "resolve_custom_forward_uncached"
		}

		writeFallbackPlugin(&b, "fallback_non_a_aaaa", "try_non_a_unbound", nonASecondary, thresholdMs)

		b.WriteString("  - tag: resolve_non_a_aaaa\n")
		b.WriteString("    type: sequence\n")
		b.WriteString("    args:\n")
		if autoForward {
			b.WriteString("      - exec: \"$cache_unclassified_autoforward\"\n")
		}
		b.WriteString("      - exec: \"$fallback_non_a_aaaa\"\n")
		b.WriteString("      - exec: accept\n\n")

		b.WriteString("  - tag: try_unclassified_unbound\n")
		b.WriteString("    type: sequence\n")
		b.WriteString("    args:\n")
		if cfg.IPv6 == config.IPv6PreferV4 {
			b.WriteString("      - exec: \"$prefer_ipv4_unbound\"\n")
		}
		b.WriteString("      - exec: \"$forward_unbound\"\n")
		b.WriteString("      - matches: \"rcode NXDOMAIN\"\n")
		b.WriteString("        exec: accept\n")
		if cfg.DNSSEC {
			b.WriteString("      - matches: \"rcode SERVFAIL\"\n")
			b.WriteString("        exec: accept\n")
		}
		if hasTTLBounds {
			b.WriteString("      - matches:\n")
			b.WriteString("          - \"rcode NOERROR\"\n")
			b.WriteString("          - \"has_wanted_ans\"\n")
			b.WriteString("          - \"resp_ip $geoip_cn\"\n")
			b.WriteString("        exec: \"$ttl_min_positive\"\n")
		}
		b.WriteString("      - matches: \"resp_ip $geoip_cn\"\n")
		b.WriteString("        exec: accept\n")
		b.WriteString("      - matches:\n")
		b.WriteString("          - \"rcode NOERROR\"\n")
		b.WriteString("          - \"!has_wanted_ans\"\n")
		b.WriteString("        exec: accept\n")
		b.WriteString("      - exec: drop_resp\n\n")

		writeFallbackPlugin(&b, "fallback_unclassified", "try_unclassified_unbound", unclassifiedSecondary, thresholdMs)

		b.WriteString("  - tag: resolve_unclassified\n")
		b.WriteString("    type: sequence\n")
		b.WriteString("    args:\n")
		if autoForward {
			b.WriteString("      - exec: \"$cache_unclassified_autoforward\"\n")
		}
		b.WriteString("      - exec: \"$fallback_unclassified\"\n")
		b.WriteString("      - exec: accept\n\n")
	}

	b.WriteString("  - tag: resolve_healthcheck\n")
	b.WriteString("    type: sequence\n")
	b.WriteString("    args:\n")
	b.WriteString("      - exec: \"$forward_unbound\"\n")
	b.WriteString("      - exec: accept\n\n")

	b.WriteString("  - tag: main_sequence\n")
	b.WriteString("    type: sequence\n")
	b.WriteString("    args:\n")
	if len(cfg.AllowClients) > 0 {
		b.WriteString("      - matches:\n")
		b.WriteString("          - \"client_ip $healthcheck_clients\"\n")
		b.WriteString("          - \"qname $healthcheck_localhost\"\n")
		b.WriteString("          - \"qtype A\"\n")
		b.WriteString("        exec: goto resolve_healthcheck\n")
		b.WriteString("      - matches: \"!client_ip $allowed_clients\"\n")
		b.WriteString("        exec: reject REFUSED\n")
	} else {
		b.WriteString("      - matches:\n")
		b.WriteString("          - \"qname $healthcheck_localhost\"\n")
		b.WriteString("          - \"qtype A\"\n")
		b.WriteString("        exec: goto resolve_healthcheck\n")
	}
	if cfg.APIEnable {
		b.WriteString("      - exec: \"$metrics_main\"\n")
	}
	if cfg.UseHosts {
		b.WriteString("      - exec: \"$custom_hosts\"\n")
		b.WriteString("      - matches: has_resp\n")
		b.WriteString("        exec: accept\n")
	}
	if len(ttlRules.HostEntries) > 0 {
		b.WriteString("      - exec: \"$ttl_rules_hosts\"\n")
		if cfg.RulesTTL > 0 {
			b.WriteString("      - matches: has_resp\n")
			b.WriteString("        exec: \"$ttl_rules_fix\"\n")
		}
		b.WriteString("      - matches: has_resp\n")
		b.WriteString("        exec: accept\n")
	}
	if cfg.BlockHTTPS {
		b.WriteString("      - matches: \"qtype 64 65\"\n")
		b.WriteString("        exec: \"$empty_nodata\"\n")
	}
	if cfg.IPv6 == config.IPv6No {
		b.WriteString("      - matches: \"qtype AAAA\"\n")
		b.WriteString("        exec: \"$empty_nodata\"\n")
	}
	if len(ttlRules.RedirectRules) > 0 {
		b.WriteString("      - exec: \"$ttl_rules_redirect\"\n")
	}
	for i := range ttlRules.ForwardGroups {
		fmt.Fprintf(&b, "      - matches: \"qname $ttl_rules_domains_%d\"\n", i)
		fmt.Fprintf(&b, "        exec: goto resolve_ttl_rules_%d\n", i)
	}
	if !cfg.CNAuto {
		if hasCustomForward {
			b.WriteString("      - matches: \"qname $force_forward\"\n")
			b.WriteString("        exec: goto resolve_custom_forward\n")
		}
		b.WriteString("      - exec: \"$cache_main\"\n")
		if cfg.IPv6 == config.IPv6PreferV4 {
			b.WriteString("      - exec: \"$prefer_ipv4_unbound\"\n")
		}
		b.WriteString("      - exec: \"$forward_unbound\"\n")
		writeMinPositiveTTLStep(&b, hasTTLBounds)
		b.WriteString("      - exec: accept\n\n")
	} else {
		if !autoForward && !hasCustomForward {
			b.WriteString("      - exec: \"$cache_main\"\n")
		}
		b.WriteString("      - matches: \"qname $local_domains\"\n")
		b.WriteString("        exec: goto resolve_local\n")
		if hasCustomForward {
			b.WriteString("      - matches: \"qname $force_forward\"\n")
			b.WriteString("        exec: goto resolve_custom_forward\n")
			if !autoForward {
				b.WriteString("      - exec: \"$cache_main\"\n")
			}
		}
		b.WriteString("      - matches: \"qname $force_cn\"\n")
		b.WriteString("        exec: goto resolve_cn\n")
		b.WriteString("      - matches: \"qname $force_nocn\"\n")
		b.WriteString("        exec: goto resolve_overseas\n")
		b.WriteString("      - matches: \"qname $geosite_cn\"\n")
		b.WriteString("        exec: goto resolve_cn\n")
		b.WriteString("      - matches: \"qname $geosite_nocn\"\n")
		if autoForward {
			b.WriteString("        exec: goto resolve_custom_forward\n")
		} else {
			b.WriteString("        exec: goto resolve_overseas\n")
		}
		if cfg.PTRLocalOnly {
			ptrTarget := "resolve_local"
			if hasCustomForward && !autoForward {
				ptrTarget = "resolve_local_uncached"
			}
			b.WriteString("      - matches: \"qtype PTR\"\n")
			fmt.Fprintf(&b, "        exec: goto %s\n", ptrTarget)
		}
		b.WriteString("      - matches: \"!qtype A AAAA\"\n")
		b.WriteString("        exec: goto resolve_non_a_aaaa\n")
		b.WriteString("      - exec: goto resolve_unclassified\n\n")
	}

	for i, addr := range cfg.ListenAddresses() {
		udpTag := "udp_server"
		tcpTag := "tcp_server"
		if i > 0 {
			udpTag = fmt.Sprintf("udp_server_%d", i)
			tcpTag = fmt.Sprintf("tcp_server_%d", i)
			b.WriteByte('\n')
		}
		listen := yamlQuote(addr)
		fmt.Fprintf(&b, "  - tag: %s\n", udpTag)
		b.WriteString("    type: udp_server\n")
		b.WriteString("    args:\n")
		b.WriteString("      entry: main_sequence\n")
		fmt.Fprintf(&b, "      listen: %s\n\n", listen)

		fmt.Fprintf(&b, "  - tag: %s\n", tcpTag)
		b.WriteString("    type: tcp_server\n")
		b.WriteString("    args:\n")
		b.WriteString("      entry: main_sequence\n")
		fmt.Fprintf(&b, "      listen: %s\n", listen)
	}

	return b.String()
}

func writeCustomForwardSequence(b *strings.Builder, tag string, cfg config.Config, useCache bool) {
	fmt.Fprintf(b, "  - tag: %s\n", tag)
	b.WriteString("    type: sequence\n")
	b.WriteString("    args:\n")
	if cfg.CNAuto && cfg.IPv6 == config.IPv6CNOnly {
		b.WriteString("      - matches: \"qtype AAAA\"\n")
		b.WriteString("        exec: \"$empty_nodata\"\n")
	}
	if useCache {
		b.WriteString("      - exec: \"$cache_custom_forward\"\n")
	}
	if cfg.IPv6 == config.IPv6CNPreferV4 || cfg.IPv6 == config.IPv6PreferV4 {
		b.WriteString("      - exec: \"$prefer_ipv4_custom_forward\"\n")
	}
	b.WriteString("      - exec: \"$forward_custom\"\n")
	if cfg.CustomForwardTTL > 0 {
		b.WriteString("      - exec: \"$ttl_custom_forward\"\n")
	}
	b.WriteString("      - exec: accept\n\n")
}

func writeMinPositiveTTLStep(b *strings.Builder, enabled bool) {
	if !enabled {
		return
	}
	b.WriteString("      - matches:\n")
	b.WriteString("          - \"rcode NOERROR\"\n")
	b.WriteString("          - \"has_wanted_ans\"\n")
	b.WriteString("        exec: \"$ttl_min_positive\"\n")
}

func healthcheckClientCIDRs(listenIPs []string) []string {
	out := []string{"127.0.0.0/8", "::1/128"}
	seen := map[string]struct{}{
		"127.0.0.0/8": {},
		"::1/128":     {},
	}
	for _, listenAddr := range listenIPs {
		trimmed := strings.TrimSpace(listenAddr)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			trimmed = trimmed[1 : len(trimmed)-1]
		}
		ip, err := netip.ParseAddr(trimmed)
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		var cidr string
		if ip.Is4() {
			cidr = ip.String() + "/32"
		} else {
			cidr = ip.String() + "/128"
		}
		if _, dup := seen[cidr]; dup {
			continue
		}
		seen[cidr] = struct{}{}
		out = append(out, cidr)
	}
	return out
}

func customForwardCacheSize(sizing config.Sizing) int {
	n := sizing.OxiDNSCacheEntries / 4
	if n < 4096 {
		return 4096
	}
	if n > 65536 {
		return 65536
	}
	return n
}

func writeOverseasForwardPlugin(b *strings.Builder, tag string, upstreams []config.UpstreamEndpoint, outboundProfile, timeout string) {
	fmt.Fprintf(b, "  - tag: %s\n", tag)
	b.WriteString("    type: forward\n")
	b.WriteString("    args:\n")
	fmt.Fprintf(b, "      concurrent: %d\n", forwardConcurrent(len(upstreams)))
	b.WriteString("      response_selection: balanced\n")
	b.WriteString("      upstreams:\n")
	for _, ep := range upstreams {
		fmt.Fprintf(b, "        - addr: %s\n", yamlQuote(ep.Addr))
		if ep.DialAddr != "" {
			fmt.Fprintf(b, "          dial_addr: %s\n", yamlQuote(ep.DialAddr))
		}
		if outboundProfile != "" {
			fmt.Fprintf(b, "          outbound: %s\n", outboundProfile)
		}
		fmt.Fprintf(b, "          timeout: %s\n", yamlQuote(timeout))
	}
	b.WriteByte('\n')
}

func writePreferIPv4Plugin(b *strings.Builder, tag, probeExecutor string) {
	fmt.Fprintf(b, "  - tag: %s\n", tag)
	b.WriteString("    type: prefer_ipv4\n")
	b.WriteString("    args:\n")
	fmt.Fprintf(b, "      probe_executor: %s\n", probeExecutor)
	b.WriteString("      cache: true\n")
	b.WriteString("      cache_ttl: 300\n\n")
}

func writeFallbackPlugin(b *strings.Builder, tag, primary, secondary string, thresholdMs int) {
	fmt.Fprintf(b, "  - tag: %s\n", tag)
	b.WriteString("    type: fallback\n")
	b.WriteString("    args:\n")
	fmt.Fprintf(b, "      primary: %s\n", primary)
	fmt.Fprintf(b, "      secondary: %s\n", secondary)
	fmt.Fprintf(b, "      threshold: %d\n\n", thresholdMs)
}

func yamlQuote(s string) string {
	return strconv.Quote(s)
}

func forwardConcurrent(count int) int {
	if count <= 1 {
		return 1
	}
	return min(2, count)
}

func unboundMaxConns(sizing config.Sizing) int {
	n := sizing.IncomingNumTCP
	if n <= 0 {
		return 16
	}
	if n > 128 {
		return 128
	}
	return n
}

func formatQueryTimeout(d time.Duration) string {
	if d <= 0 {
		return "3s"
	}
	if d%time.Second == 0 {
		return fmt.Sprintf("%ds", d/time.Second)
	}
	ms := d.Milliseconds()
	if ms < 1 {
		ms = 1
	}
	return fmt.Sprintf("%dms", ms)
}
