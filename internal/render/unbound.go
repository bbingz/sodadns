package render

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/bbingz/sodadns/internal/config"
)

func RenderUnboundConfig(cfg config.Config) string {
	return RenderUnboundConfigWithCustomDir(cfg, OxiDNSCustomDir(cfg))
}

func RenderUnboundConfigWithCustomDir(cfg config.Config, customDir string) string {
	if customDir == "" {
		customDir = cfg.Paths.CustomDir
	}

	var b strings.Builder

	b.WriteString("server:\n")
	fmt.Fprintf(&b, "  verbosity: %d\n", unboundVerbosity(cfg.LogLevel))
	fmt.Fprintf(&b, "  num-threads: %d\n", cfg.Sizing.UnboundThreads)
	b.WriteString("  interface: 127.0.0.1\n")
	fmt.Fprintf(&b, "  port: %d\n", cfg.UnboundPort)
	b.WriteString("  access-control: 127.0.0.0/8 allow\n")
	b.WriteString("  do-ip4: yes\n")
	fmt.Fprintf(&b, "  do-ip6: %s\n", yesNo(cfg.UnboundIPv6))
	b.WriteString("  prefer-ip4: yes\n")
	fmt.Fprintf(&b, "  outgoing-range: %d\n", cfg.Sizing.OutgoingRange)
	fmt.Fprintf(&b, "  num-queries-per-thread: %d\n", cfg.Sizing.NumQueriesPerThread)
	fmt.Fprintf(&b, "  outgoing-num-tcp: %d\n", cfg.Sizing.OutgoingNumTCP)
	fmt.Fprintf(&b, "  incoming-num-tcp: %d\n", cfg.Sizing.IncomingNumTCP)
	if cfg.Sizing.UnboundStreamWaitMB > 0 {
		fmt.Fprintf(&b, "  stream-wait-size: %dm\n", cfg.Sizing.UnboundStreamWaitMB)
	}
	fmt.Fprintf(&b, "  so-reuseport: %s\n", yesNo(cfg.Sizing.UnboundReusePort))
	if cfg.Sizing.UnboundSoBufMB > 0 {
		fmt.Fprintf(&b, "  so-rcvbuf: %dm\n", cfg.Sizing.UnboundSoBufMB)
		fmt.Fprintf(&b, "  so-sndbuf: %dm\n", cfg.Sizing.UnboundSoBufMB)
	}
	fmt.Fprintf(&b, "  msg-cache-size: %dm\n", cfg.Sizing.MsgCacheMB)
	fmt.Fprintf(&b, "  msg-cache-slabs: %d\n", cfg.Sizing.UnboundSlabs)
	fmt.Fprintf(&b, "  rrset-cache-size: %dm\n", cfg.Sizing.RRSetCacheMB)
	fmt.Fprintf(&b, "  rrset-cache-slabs: %d\n", cfg.Sizing.UnboundSlabs)
	fmt.Fprintf(&b, "  infra-cache-slabs: %d\n", cfg.Sizing.UnboundSlabs)
	fmt.Fprintf(&b, "  key-cache-slabs: %d\n", cfg.Sizing.UnboundSlabs)
	maxTTL := cfg.MaxTTL
	if maxTTL <= 0 {
		maxTTL = 3600
	}
	fmt.Fprintf(&b, "  cache-max-ttl: %d\n", maxTTL)
	fmt.Fprintf(&b, "  cache-max-negative-ttl: %d\n", cfg.NegCacheTTL)
	b.WriteString("  chroot: \"\"\n")
	b.WriteString("  username: \"\"\n")
	fmt.Fprintf(&b, "  directory: %s\n", strconv.Quote(cfg.Paths.RunDir))
	fmt.Fprintf(&b, "  pidfile: %s\n", strconv.Quote(filepath.Join(cfg.Paths.RunDir, "unbound.pid")))
	b.WriteString("  logfile: \"\"\n")
	b.WriteString("  use-syslog: no\n")
	fmt.Fprintf(&b, "  root-hints: %s\n", strconv.Quote(filepath.Join(cfg.Paths.RulesDir, "root.hints")))
	b.WriteString("  identity: \"SodaDNS\"\n")
	b.WriteString("  hide-identity: yes\n")
	b.WriteString("  hide-version: yes\n")
	b.WriteString("  qname-minimisation: no\n")
	b.WriteString("  prefetch: yes\n")
	b.WriteString("  rrset-roundrobin: yes\n")
	b.WriteString("  minimal-responses: yes\n")
	b.WriteString("  harden-glue: yes\n")
	b.WriteString("  fast-server-permil: 1000\n")
	b.WriteString("  fast-server-num: 3\n")
	if cfg.DNSSEC {
		b.WriteString("  module-config: \"validator iterator\"\n")
		fmt.Fprintf(&b, "  auto-trust-anchor-file: %s\n", strconv.Quote(filepath.Join(cfg.Paths.RulesDir, "root.key")))
	} else {
		b.WriteString("  module-config: \"iterator\"\n")
	}
	if cfg.ServeExpiredTTL > 0 {
		replyTTL := cfg.ServeExpiredReplyTTL
		if replyTTL < 1 {
			replyTTL = 30
		}
		clientTimeoutMs := max(200, fallbackThresholdMs(cfg.QueryTimeout)-300)
		if cfg.ServeExpiredClientTimeout != nil && *cfg.ServeExpiredClientTimeout >= 0 {
			clientTimeoutMs = *cfg.ServeExpiredClientTimeout
		}
		b.WriteString("  serve-expired: yes\n")
		fmt.Fprintf(&b, "  serve-expired-ttl: %d\n", cfg.ServeExpiredTTL)
		fmt.Fprintf(&b, "  serve-expired-reply-ttl: %d\n", replyTTL)
		fmt.Fprintf(&b, "  serve-expired-client-timeout: %d\n", clientTimeoutMs)
	} else {
		b.WriteString("  serve-expired: no\n")
	}
	fmt.Fprintf(&b, "include-toplevel: %s\n", strconv.Quote(filepath.Join(customDir, "unbound_custom.conf")))

	return b.String()
}

func ParseUnboundCustomLocalDomains(path string) []string {
	return ParseUnboundCustomLocalDomainsWithBaseDir(path, "")
}

func ParseUnboundCustomLocalDomainsWithBaseDir(path, baseDir string) []string {
	localZones := make(map[string]string)
	privateOwners := make(map[string]struct{})
	domainRules := make(map[string]struct{})
	visited := make(map[string]struct{})

	parseUnboundCustomFile(path, baseDir, 0, visited, localZones, privateOwners, domainRules)

	outSet := make(map[string]struct{}, len(domainRules)+len(localZones)+len(privateOwners))
	for rule := range domainRules {
		outSet[rule] = struct{}{}
	}
	for zone, zoneType := range localZones {
		if classifyLocalZoneType(zoneType) == localZonePureBlocking {
			outSet["domain:"+zone] = struct{}{}
		}
	}
	for owner := range privateOwners {
		coveredByAuthZone := false
		for zone, zoneType := range localZones {
			if classifyLocalZoneType(zoneType) == localZoneNonAuthoritative {
				continue
			}
			if owner == zone || strings.HasSuffix(owner, "."+zone) {
				outSet["domain:"+zone] = struct{}{}
				coveredByAuthZone = true
			}
		}
		if !coveredByAuthZone {
			outSet["full:"+owner] = struct{}{}
		}
	}

	if len(outSet) == 0 {
		return nil
	}
	out := make([]string, 0, len(outSet))
	for rule := range outSet {
		out = append(out, rule)
	}
	sort.Strings(out)
	return out
}

func parseUnboundCustomFile(
	path string,
	baseDir string,
	depth int,
	visited map[string]struct{},
	localZones map[string]string,
	privateOwners map[string]struct{},
	domainRules map[string]struct{},
) {
	if depth > 4 || path == "" {
		return
	}
	cleanPath := filepath.Clean(path)
	if _, seen := visited[cleanPath]; seen {
		return
	}
	visited[cleanPath] = struct{}{}

	f, err := os.Open(cleanPath)
	if err != nil {
		return
	}
	defer f.Close()

	section := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(stripUnboundComment(sc.Text()))
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		var rem string
		hasSection := false
		for _, sec := range []string{"server", "forward-zone", "stub-zone", "auth-zone"} {
			pfx := sec + ":"
			if strings.HasPrefix(lower, pfx) && (len(lower) == len(pfx) || lower[len(pfx)] == ' ' || lower[len(pfx)] == '\t') {
				section = sec
				rem = strings.TrimSpace(line[len(pfx):])
				hasSection = true
				break
			}
		}
		if hasSection {
			if rem == "" {
				continue
			}
			line = rem
		} else if strings.HasSuffix(lower, ":") && !strings.ContainsAny(lower, " \t") {
			section = strings.TrimSuffix(lower, ":")
			continue
		}

		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:colon]))
		val := strings.TrimSpace(line[colon+1:])

		switch key {
		case "include", "include-toplevel":
			incPattern := unquoteUnboundString(val)
			if incPattern == "" {
				continue
			}
			var candidates []string
			if filepath.IsAbs(incPattern) {
				candidates = []string{incPattern}
			} else {
				if baseDir != "" {
					candidates = append(candidates, filepath.Join(baseDir, incPattern))
				}
				candidates = append(candidates, filepath.Join(filepath.Dir(cleanPath), incPattern))
			}
			for _, pat := range candidates {
				matches, err := filepath.Glob(pat)
				if err == nil && len(matches) > 0 {
					sort.Strings(matches)
					for _, m := range matches {
						parseUnboundCustomFile(m, baseDir, depth+1, visited, localZones, privateOwners, domainRules)
					}
					break
				}
				if _, stErr := os.Stat(pat); stErr == nil {
					parseUnboundCustomFile(pat, baseDir, depth+1, visited, localZones, privateOwners, domainRules)
					break
				}
			}
		case "name":
			if section == "forward-zone" || section == "stub-zone" || section == "auth-zone" {
				if zone := normalizeUnboundZoneName(firstUnboundToken(val)); zone != "" {
					domainRules["domain:"+zone] = struct{}{}
				}
			}
		case "local-zone":
			zoneTok, typeTok := firstTwoUnboundTokens(val)
			if zone := normalizeUnboundZoneName(zoneTok); zone != "" {
				localZones[zone] = strings.ToLower(typeTok)
			}
		case "local-data":
			rr := unquoteUnboundString(val)
			if owner, ok := parsePrivateLocalDataOwner(rr); ok {
				privateOwners[owner] = struct{}{}
			}
		}
	}
}

type localZonePolicy uint8

const (
	localZoneNonAuthoritative localZonePolicy = iota
	localZoneDataBacked
	localZonePureBlocking
)

var localZonePolicies = map[string]localZonePolicy{
	"static":          localZoneDataBacked,
	"redirect":        localZoneDataBacked,
	"inform_redirect": localZoneDataBacked,
	"deny":            localZonePureBlocking,
	"refuse":          localZonePureBlocking,
	"inform_deny":     localZonePureBlocking,
	"always_deny":     localZonePureBlocking,
	"always_refuse":   localZonePureBlocking,
	"always_nxdomain": localZonePureBlocking,
	"always_nodata":   localZonePureBlocking,
	"always_null":     localZonePureBlocking,
}

func classifyLocalZoneType(zoneType string) localZonePolicy {
	return localZonePolicies[strings.ToLower(strings.TrimSpace(zoneType))]
}

func stripUnboundComment(line string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && quote != 0 {
			escaped = true
			continue
		}
		if quote == 0 && (c == '"' || c == '\'') {
			quote = c
			continue
		}
		if quote != 0 && c == quote {
			quote = 0
			continue
		}
		if c == '#' && quote == 0 {
			return line[:i]
		}
	}
	return line
}

func firstUnboundToken(val string) string {
	tok, _ := firstTwoUnboundTokens(val)
	return tok
}

func firstTwoUnboundTokens(val string) (string, string) {
	first, rest := popUnboundToken(val)
	second, _ := popUnboundToken(rest)
	return first, second
}

func popUnboundToken(val string) (string, string) {
	val = strings.TrimSpace(val)
	if val == "" {
		return "", ""
	}
	if val[0] == '"' || val[0] == '\'' {
		q := val[0]
		if end := strings.IndexByte(val[1:], q); end >= 0 {
			return val[1 : 1+end], strings.TrimSpace(val[end+2:])
		}
		return strings.Trim(val, `"'`), ""
	}
	for i := 0; i < len(val); i++ {
		if val[i] == ' ' || val[i] == '\t' {
			return val[:i], strings.TrimSpace(val[i:])
		}
	}
	return val, ""
}

func unquoteUnboundString(val string) string {
	val = strings.TrimSpace(val)
	if len(val) >= 2 && (val[0] == '"' || val[0] == '\'') {
		q := val[0]
		if end := strings.IndexByte(val[1:], q); end >= 0 {
			return val[1 : 1+end]
		}
	}
	return strings.Trim(val, `"'`)
}

func normalizeUnboundZoneName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".")
	if s == "" || s == "*" || strings.ContainsAny(s, " \t/\\\"'") {
		return ""
	}
	return s
}

func parsePrivateLocalDataOwner(rr string) (string, bool) {
	fields := strings.Fields(rr)
	if len(fields) < 3 {
		return "", false
	}
	owner := normalizeUnboundZoneName(fields[0])
	if owner == "" {
		return "", false
	}
	for i := 1; i < len(fields)-1; i++ {
		rrType := strings.ToUpper(fields[i])
		if rrType == "A" || rrType == "AAAA" {
			ip, err := netip.ParseAddr(fields[i+1])
			if err != nil {
				return "", false
			}
			if isPrivateOrLocalIP(ip.Unmap()) {
				return owner, true
			}
			return "", false
		}
	}
	return "", false
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isPrivateOrLocalIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	return ip.IsPrivate() ||
		ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() ||
		cgnatPrefix.Contains(ip)
}

func unboundVerbosity(level config.LogLevel) int {
	switch level {
	case config.LogTrace:
		return 3
	case config.LogDebug:
		return 2
	case config.LogInfo:
		return 1
	default:
		return 0
	}
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
