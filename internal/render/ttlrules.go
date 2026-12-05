package render

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/bbingz/sodadns/internal/config"
)

type TTLForwardGroup struct {
	Domains   []string
	Upstreams []string
}

type TTLSets struct {
	HostEntries   []string
	RedirectRules []string
	ForwardGroups []TTLForwardGroup
}

type hostAccum struct {
	matcher string
	ips     []string
	seen    map[string]struct{}
}

type redirectAccum struct {
	matcher string
	target  string
}

type forwardGroupAccum struct {
	key       string
	upstreams []string
	domains   []string
	seen      map[string]struct{}
}

func ParseTTLRulesFile(path string) (TTLSets, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return TTLSets{}, nil
		}
		return TTLSets{}, fmt.Errorf("open %q: %w", path, err)
	}
	defer f.Close()
	return ParseTTLRules(f)
}

func ParseTTLRules(r io.Reader) (TTLSets, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var (
		hosts       []*hostAccum
		hostIdx     = make(map[string]int)
		redirects   []*redirectAccum
		redirectIdx = make(map[string]int)
		groups      []*forwardGroupAccum
		lineNum     int
	)

	for scanner.Scan() {
		lineNum++
		raw := scanner.Text()
		if lineNum == 1 {
			raw = strings.TrimPrefix(raw, "\uFEFF")
		}
		line := stripRuleComment(raw)
		if line == "" {
			continue
		}

		if idx := strings.Index(line, "@@@"); idx >= 0 {
			left := strings.TrimSpace(line[:idx])
			right := strings.TrimSpace(line[idx+3:])
			if err := parseHostOrRedirectRule(lineNum, left, right, true, &hosts, hostIdx, &redirects, redirectIdx); err != nil {
				return TTLSets{}, err
			}
			continue
		}
		if idx := strings.Index(line, "@@"); idx >= 0 {
			left := strings.TrimSpace(line[:idx])
			right := strings.TrimSpace(line[idx+2:])
			if err := parseHostOrRedirectRule(lineNum, left, right, false, &hosts, hostIdx, &redirects, redirectIdx); err != nil {
				return TTLSets{}, err
			}
			continue
		}
		if idx := strings.Index(line, "@"); idx >= 0 {
			left := strings.TrimSpace(line[:idx])
			right := strings.TrimSpace(line[idx+1:])
			if err := parseForwardRule(lineNum, left, right, &groups); err != nil {
				return TTLSets{}, err
			}
			continue
		}

		return TTLSets{}, fmt.Errorf("force_ttl_rules.txt:%d: missing '@' separator", lineNum)
	}
	if err := scanner.Err(); err != nil {
		return TTLSets{}, fmt.Errorf("force_ttl_rules.txt: read error: %w", err)
	}

	var out TTLSets
	if len(hosts) > 0 {
		out.HostEntries = make([]string, len(hosts))
		for i, h := range hosts {
			out.HostEntries[i] = h.matcher + " " + strings.Join(h.ips, " ")
		}
	}
	if len(redirects) > 0 {
		out.RedirectRules = make([]string, len(redirects))
		for i, rd := range redirects {
			out.RedirectRules[i] = rd.matcher + " " + rd.target
		}
	}
	if len(groups) > 0 {
		out.ForwardGroups = make([]TTLForwardGroup, len(groups))
		for i, g := range groups {
			out.ForwardGroups[i] = TTLForwardGroup{
				Domains:   g.domains,
				Upstreams: g.upstreams,
			}
		}
	}
	return out, nil
}

func stripRuleComment(line string) string {
	trimmed := strings.TrimLeftFunc(line, unicode.IsSpace)
	if trimmed == "" || trimmed[0] == '#' {
		return ""
	}
	prevSpace := false
	for i, r := range trimmed {
		if r == '#' && prevSpace {
			trimmed = trimmed[:i]
			break
		}
		prevSpace = unicode.IsSpace(r)
	}
	return strings.TrimSpace(trimmed)
}

func parseHostOrRedirectRule(
	lineNum int,
	pattern, value string,
	exact bool,
	hosts *[]*hostAccum,
	hostIdx map[string]int,
	redirects *[]*redirectAccum,
	redirectIdx map[string]int,
) error {
	matcher, err := parseRulePattern(pattern, exact)
	if err != nil {
		return fmt.Errorf("force_ttl_rules.txt:%d: invalid pattern %q: %w", lineNum, pattern, err)
	}
	if value == "" || hasForbiddenTokenChars(value) {
		return fmt.Errorf("force_ttl_rules.txt:%d: invalid target value %q", lineNum, value)
	}

	if ip, err := netip.ParseAddr(value); err == nil {
		if ip.Zone() != "" {
			return fmt.Errorf("force_ttl_rules.txt:%d: zoned IP %q is not supported", lineNum, value)
		}
		normIP := ip.String()
		if idx, ok := hostIdx[matcher]; ok {
			acc := (*hosts)[idx]
			if _, dup := acc.seen[normIP]; !dup {
				acc.ips = append(acc.ips, normIP)
				acc.seen[normIP] = struct{}{}
			}
		} else {
			hostIdx[matcher] = len(*hosts)
			*hosts = append(*hosts, &hostAccum{
				matcher: matcher,
				ips:     []string{normIP},
				seen:    map[string]struct{}{normIP: {}},
			})
		}
		return nil
	}

	target, err := normalizeTargetHostname(value)
	if err != nil {
		return fmt.Errorf("force_ttl_rules.txt:%d: invalid IP or redirect target %q: %w", lineNum, value, err)
	}
	if idx, ok := redirectIdx[matcher]; ok {
		(*redirects)[idx].target = target
	} else {
		redirectIdx[matcher] = len(*redirects)
		*redirects = append(*redirects, &redirectAccum{
			matcher: matcher,
			target:  target,
		})
	}
	return nil
}

func parseForwardRule(
	lineNum int,
	pattern, serversRaw string,
	groups *[]*forwardGroupAccum,
) error {
	matcher, err := parseForwardMatcher(pattern)
	if err != nil {
		return fmt.Errorf("force_ttl_rules.txt:%d: invalid domain pattern %q: %w", lineNum, pattern, err)
	}
	if serversRaw == "" {
		return fmt.Errorf("force_ttl_rules.txt:%d: missing upstream server(s)", lineNum)
	}

	parts := strings.Split(serversRaw, ",")
	upstreams := make([]string, 0, len(parts))
	seenUp := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		item := strings.TrimSpace(p)
		if item == "" {
			return fmt.Errorf("force_ttl_rules.txt:%d: empty upstream server in %q", lineNum, config.RedactSecretsInText(serversRaw))
		}
		norm, err := validateTTLUpstream(item)
		if err != nil {
			return fmt.Errorf("force_ttl_rules.txt:%d: invalid upstream %q: %w", lineNum, config.RedactUpstreamValue(item), err)
		}
		if _, dup := seenUp[norm]; !dup {
			upstreams = append(upstreams, norm)
			seenUp[norm] = struct{}{}
		}
	}

	key := strings.Join(upstreams, "\x00")
	if n := len(*groups); n > 0 && (*groups)[n-1].key == key {
		g := (*groups)[n-1]
		if _, dup := g.seen[matcher]; !dup {
			g.domains = append(g.domains, matcher)
			g.seen[matcher] = struct{}{}
		}
	} else {
		*groups = append(*groups, &forwardGroupAccum{
			key:       key,
			upstreams: upstreams,
			domains:   []string{matcher},
			seen:      map[string]struct{}{matcher: {}},
		})
	}
	return nil
}

func parseRulePattern(pattern string, exact bool) (string, error) {
	if pattern == "" {
		return "", errors.New("pattern must not be empty")
	}
	if hasForbiddenTokenChars(pattern) {
		return "", errors.New("pattern must not contain whitespace, quotes, or control characters")
	}
	if containsGlobMeta(pattern) {
		expr, err := globToRegexp(pattern, exact)
		if err != nil {
			return "", err
		}
		return "regexp:" + expr, nil
	}
	dom, err := normalizeDomain(pattern, true)
	if err != nil {
		return "", err
	}
	if exact {
		return "full:" + dom, nil
	}
	return "domain:" + dom, nil
}

func parseForwardMatcher(pattern string) (string, error) {
	if pattern == "" {
		return "", errors.New("pattern must not be empty")
	}
	if hasForbiddenTokenChars(pattern) {
		return "", errors.New("pattern must not contain whitespace, quotes, or control characters")
	}
	if prefix, rest, ok := strings.Cut(pattern, ":"); ok {
		switch strings.ToLower(prefix) {
		case "full":
			dom, err := normalizeDomain(rest, true)
			if err != nil {
				return "", err
			}
			return "full:" + dom, nil
		case "domain":
			dom, err := normalizeDomain(rest, true)
			if err != nil {
				return "", err
			}
			return "domain:" + dom, nil
		case "regexp":
			if rest == "" {
				return "", errors.New("regexp pattern must not be empty")
			}
			if err := validateRustCompatibleRegexp(rest); err != nil {
				return "", err
			}
			if _, err := regexp.Compile(rest); err != nil {
				return "", fmt.Errorf("invalid regexp: %w", err)
			}
			return "regexp:" + rest, nil
		default:
			return "", fmt.Errorf("unsupported matcher prefix %q", prefix)
		}
	}
	if containsGlobMeta(pattern) {
		expr, err := globToRegexp(pattern, false)
		if err != nil {
			return "", err
		}
		return "regexp:" + expr, nil
	}
	dom, err := normalizeDomain(pattern, true)
	if err != nil {
		return "", err
	}
	return "domain:" + dom, nil
}

func containsGlobMeta(s string) bool {
	return strings.ContainsAny(s, "*?[")
}

func globToRegexp(pattern string, exact bool) (string, error) {
	s := strings.Trim(strings.ToLower(pattern), ".")
	if s == "" {
		return "", errors.New("empty glob pattern")
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteByte('.')
		case '[':
			closeIdx := strings.IndexByte(s[i+1:], ']')
			if closeIdx < 0 {
				return "", errors.New("unclosed character class '['")
			}
			body := s[i+1 : i+1+closeIdx]
			if body == "" {
				return "", errors.New("empty character class '[]'")
			}
			if body[0] == '!' {
				body = "^" + body[1:]
			}
			if body == "^" {
				return "", errors.New("empty negated character class")
			}
			if strings.ContainsRune(body, '[') {
				return "", errors.New("nested '[' inside character class")
			}
			b.WriteByte('[')
			b.WriteString(body)
			b.WriteByte(']')
			i += closeIdx + 1
		case ']':
			return "", errors.New("unmatched ']'")
		case '.', '+', '(', ')', '{', '}', '^', '$', '|', '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	expr := "(^|\\.)" + b.String() + "$"
	if exact {
		expr = "^" + b.String() + "$"
	}
	if _, err := regexp.Compile(expr); err != nil {
		return "", fmt.Errorf("invalid glob regex: %w", err)
	}
	return expr, nil
}

func normalizeDomain(raw string, trimLeadingDot bool) (string, error) {
	s := strings.ToLower(raw)
	if trimLeadingDot {
		s = strings.Trim(s, ".")
	} else {
		s = strings.TrimRight(s, ".")
	}
	if s == "" || len(s) > 253 {
		return "", errors.New("invalid DNS name length")
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", errors.New("invalid DNS label length")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("DNS label must not start or end with '-'")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return "", fmt.Errorf("invalid DNS name character %q", c)
			}
		}
	}
	return s, nil
}

func normalizeTargetHostname(raw string) (string, error) {
	dom, err := normalizeDomain(raw, false)
	if err != nil {
		return "", err
	}
	lastDot := strings.LastIndexByte(dom, '.')
	tld := dom[lastDot+1:]
	allDigits := true
	for i := 0; i < len(tld); i++ {
		if tld[i] < '0' || tld[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", errors.New("hostname TLD must not be all numeric")
	}
	return dom, nil
}

func validateTTLUpstream(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("upstream must not be empty")
	}
	if hasForbiddenTokenChars(raw) || strings.ContainsRune(raw, '\\') {
		return "", errors.New("upstream must not contain whitespace, quotes, backslashes, or control characters")
	}

	if idx := strings.Index(raw, "://"); idx >= 0 {
		if !config.IsAllowedUpstreamScheme(raw[:idx]) {
			return "", errors.New("unsupported upstream scheme")
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || u.Hostname() == "" {
			return "", errors.New("upstream URL is missing host")
		}
		if portStr := u.Port(); portStr != "" {
			if err := validatePortString(portStr); err != nil {
				return "", err
			}
		}
		return raw, nil
	}

	if ip, err := netip.ParseAddr(raw); err == nil {
		if ip.Zone() != "" {
			return "", errors.New("zoned IP is not supported")
		}
		if ip.Is6() {
			return net.JoinHostPort(ip.String(), "53"), nil
		}
		return ip.String(), nil
	}

	host, portStr, err := net.SplitHostPort(raw)
	if err != nil || host == "" {
		return "", errors.New("must be IP, IP:port, [IPv6]:port, host:port, or scheme://...")
	}
	if err := validatePortString(portStr); err != nil {
		return "", err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return "", errors.New("zoned IP is not supported")
		}
		return net.JoinHostPort(ip.String(), portStr), nil
	}
	dom, err := normalizeTargetHostname(host)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(dom, portStr), nil
}

func validatePortString(portStr string) error {
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return errors.New("port must be in 1..65535")
	}
	return nil
}

func validateRustCompatibleRegexp(expr string) error {
	escaped := false
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if escaped {
			escaped = false
			if c == 'Q' || c == 'E' || c == 'C' {
				return fmt.Errorf("regex escape \\%c is not supported by OxiDNS", c)
			}
			continue
		}
		if c == '\\' {
			escaped = true
		}
	}
	return nil
}

func hasForbiddenTokenChars(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '"' || r == '\'' {
			return true
		}
	}
	return false
}
