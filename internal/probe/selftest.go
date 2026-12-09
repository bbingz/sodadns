package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	DefaultCNDomain                 = "www.baidu.com"
	DefaultOverseasDomain           = "cloudflare.com"
	DefaultSyntheticBlockedSOAMName = "ns.sodadns.invalid"
	DefaultSelfTestTimeout          = 4 * time.Second
	DefaultNegCacheMaxLatency       = 25 * time.Millisecond
)

type SelfTestOptions struct {
	TargetAddr               string
	UnboundAddr              string
	Quick                    bool
	ExpectIPv6Blocked        bool
	ExpectHTTPSBlocked       bool
	ExpectBlockedSOAMName    string
	ExpectBlockedNoAuthority bool
	CNDomain                 string
	OverseasDomain           string
	NXDomain                 string
	DNSSECBadDomain          string
	Timeout                  time.Duration
	NegCacheMaxLatency       time.Duration
}

func DefaultSelfTestOptions(targetAddr string) SelfTestOptions {
	return SelfTestOptions{
		TargetAddr:         targetAddr,
		CNDomain:           DefaultCNDomain,
		OverseasDomain:     DefaultOverseasDomain,
		Timeout:            DefaultSelfTestTimeout,
		NegCacheMaxLatency: DefaultNegCacheMaxLatency,
	}
}

type CheckResult struct {
	Name    string        `json:"name"`
	Passed  bool          `json:"passed"`
	Latency time.Duration `json:"latency_ns"`
	Detail  string        `json:"detail"`
}

type SelfTestReport struct {
	Passed bool          `json:"passed"`
	Checks []CheckResult `json:"checks"`
}

type selfTestJSONReport struct {
	Passed      bool          `json:"passed"`
	PassedCount int           `json:"passed_count"`
	TotalCount  int           `json:"total_count"`
	Checks      []CheckResult `json:"checks"`
}

func (r SelfTestReport) FormatJSON() ([]byte, error) {
	checks := r.Checks
	if checks == nil {
		checks = []CheckResult{}
	}
	passedCount := 0
	for _, c := range checks {
		if c.Passed {
			passedCount++
		}
	}
	return json.MarshalIndent(selfTestJSONReport{
		Passed:      r.Passed,
		PassedCount: passedCount,
		TotalCount:  len(checks),
		Checks:      checks,
	}, "", "  ")
}

func (r SelfTestReport) FormatText() string {
	var b strings.Builder
	passedCount := 0
	for _, c := range r.Checks {
		if c.Passed {
			passedCount++
		}
	}
	status := "FAIL"
	if r.Passed {
		status = "PASS"
	}
	fmt.Fprintf(&b, "Self-Test: %s (%d/%d checks passed)\n", status, passedCount, len(r.Checks))
	for _, c := range r.Checks {
		mark := "FAIL"
		if c.Passed {
			mark = "PASS"
		}
		fmt.Fprintf(&b, "  [%s] %-24s %9s  %s\n", mark, c.Name, c.Latency.Round(time.Microsecond), c.Detail)
	}
	return b.String()
}

func RunSelfTest(ctx context.Context, opts SelfTestOptions) SelfTestReport {
	targetAddr := strings.TrimSpace(opts.TargetAddr)
	if targetAddr == "" {
		return SelfTestReport{
			Passed: false,
			Checks: []CheckResult{{
				Name:   "config",
				Passed: false,
				Detail: "target address is empty",
			}},
		}
	}

	unboundAddr := strings.TrimSpace(opts.UnboundAddr)
	cnDomain := strings.TrimSpace(opts.CNDomain)
	if cnDomain == "" {
		cnDomain = DefaultCNDomain
	}
	overseasDomain := strings.TrimSpace(opts.OverseasDomain)
	nxDomain := strings.TrimSpace(opts.NXDomain)
	if nxDomain == "" {
		nxDomain = fmt.Sprintf("nx-probe-%d.example.com", time.Now().UnixNano())
	}
	dnssecBadDomain := strings.TrimSpace(opts.DNSSECBadDomain)
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultSelfTestTimeout
	}
	negCacheMax := opts.NegCacheMaxLatency
	if negCacheMax <= 0 {
		negCacheMax = DefaultNegCacheMaxLatency
	}

	var checks []CheckResult
	if opts.Quick {
		if unboundAddr != "" {
			checks = append(checks, checkUnboundAlive(ctx, unboundAddr, timeout))
		}
		checks = append(checks, checkQuickTarget(ctx, targetAddr, cnDomain, timeout))
		return finalizeReport(checks)
	}

	if unboundAddr != "" {
		checks = append(checks, checkUnboundAlive(ctx, unboundAddr, timeout))
	}
	checks = append(checks, checkCNResolution(ctx, targetAddr, cnDomain, timeout))
	if overseasDomain != "" {
		checks = append(checks, checkOverseasResolution(ctx, targetAddr, overseasDomain, timeout))
	}
	checks = append(checks, checkNegativeCacheFastpath(ctx, targetAddr, nxDomain, timeout, negCacheMax))
	if opts.ExpectIPv6Blocked {
		checks = append(checks, checkBlockedQType(ctx, "ipv6_policy", targetAddr, cnDomain, TypeAAAA, timeout, opts.ExpectBlockedSOAMName, opts.ExpectBlockedNoAuthority))
	}
	if opts.ExpectHTTPSBlocked {
		checks = append(checks, checkBlockedQType(ctx, "https_qtype_policy", targetAddr, cnDomain, TypeHTTPS, timeout, opts.ExpectBlockedSOAMName, opts.ExpectBlockedNoAuthority))
	}
	if dnssecBadDomain != "" {
		checks = append(checks, checkDNSSECValidation(ctx, "dnssec_validation", targetAddr, dnssecBadDomain, timeout))
		if unboundAddr != "" && !sameEndpoint(unboundAddr, targetAddr) {
			checks = append(checks, checkDNSSECValidation(ctx, "unbound_dnssec", unboundAddr, dnssecBadDomain, timeout))
		}
	}
	checks = append(checks, checkTCPListener(ctx, targetAddr, cnDomain, timeout))

	return finalizeReport(checks)
}

func finalizeReport(checks []CheckResult) SelfTestReport {
	passed := len(checks) > 0
	for _, c := range checks {
		if !c.Passed {
			passed = false
			break
		}
	}
	return SelfTestReport{
		Passed: passed,
		Checks: checks,
	}
}

func exchangeUDPWithTimeout(ctx context.Context, addr, qname string, qtype QType, timeout time.Duration) (QueryResult, error) {
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return ExchangeUDP(qctx, addr, qname, qtype)
}

func exchangeTCPWithTimeout(ctx context.Context, addr, qname string, qtype QType, timeout time.Duration) (QueryResult, error) {
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return ExchangeTCP(qctx, addr, qname, qtype)
}

func checkUnboundAlive(ctx context.Context, unboundAddr string, timeout time.Duration) CheckResult {
	res, err := exchangeUDPWithTimeout(ctx, unboundAddr, "localhost.", TypeA, timeout)
	if err != nil {
		return CheckResult{
			Name:   "unbound_alive",
			Passed: false,
			Detail: fmt.Sprintf("query localhost. A @ %s failed: %v", unboundAddr, err),
		}
	}
	passed := res.Rcode == RcodeNoError && res.AnswerCount > 0
	return CheckResult{
		Name:    "unbound_alive",
		Passed:  passed,
		Latency: res.Latency,
		Detail:  fmt.Sprintf("addr=%s qname=localhost. rcode=%s answers=%d ips=%s min_ttl=%ds", unboundAddr, res.Rcode, res.AnswerCount, formatIPs(res.IPs), res.MinTTL),
	}
}

func checkQuickTarget(ctx context.Context, targetAddr, cnDomain string, timeout time.Duration) CheckResult {
	res, err := exchangeUDPWithTimeout(ctx, targetAddr, cnDomain, TypeA, timeout)
	if err != nil {
		return CheckResult{
			Name:   "dns_alive",
			Passed: false,
			Detail: fmt.Sprintf("query %s A @ %s failed: %v", cnDomain, targetAddr, err),
		}
	}
	passed := res.Rcode == RcodeNoError && res.AnswerCount > 0
	return CheckResult{
		Name:    "dns_alive",
		Passed:  passed,
		Latency: res.Latency,
		Detail:  fmt.Sprintf("qname=%s rcode=%s answers=%d ips=%s", cnDomain, res.Rcode, res.AnswerCount, formatIPs(res.IPs)),
	}
}

func checkCNResolution(ctx context.Context, targetAddr, cnDomain string, timeout time.Duration) CheckResult {
	res1, err := exchangeUDPWithTimeout(ctx, targetAddr, cnDomain, TypeA, timeout)
	if err != nil {
		return CheckResult{
			Name:   "cn_resolution",
			Passed: false,
			Detail: fmt.Sprintf("1st query %s A failed: %v", cnDomain, err),
		}
	}
	if res1.Rcode != RcodeNoError || len(res1.IPs) == 0 {
		return CheckResult{
			Name:    "cn_resolution",
			Passed:  false,
			Latency: res1.Latency,
			Detail:  fmt.Sprintf("1st query %s A: rcode=%s ips=%d", cnDomain, res1.Rcode, len(res1.IPs)),
		}
	}

	res2, err := exchangeUDPWithTimeout(ctx, targetAddr, cnDomain, TypeA, timeout)
	if err != nil {
		return CheckResult{
			Name:    "cn_resolution",
			Passed:  false,
			Latency: res1.Latency,
			Detail:  fmt.Sprintf("2nd warm query %s A failed: %v", cnDomain, err),
		}
	}
	passed := res2.Rcode == RcodeNoError && len(res2.IPs) > 0
	return CheckResult{
		Name:    "cn_resolution",
		Passed:  passed,
		Latency: res2.Latency,
		Detail: fmt.Sprintf(
			"qname=%s rcode=%s ips=%s cold=%s warm=%s",
			cnDomain,
			res2.Rcode,
			formatIPs(res2.IPs),
			res1.Latency.Round(time.Microsecond),
			res2.Latency.Round(time.Microsecond),
		),
	}
}

func checkOverseasResolution(ctx context.Context, targetAddr, domain string, timeout time.Duration) CheckResult {
	res, err := exchangeUDPWithTimeout(ctx, targetAddr, domain, TypeA, timeout)
	if err != nil {
		return CheckResult{
			Name:   "overseas_resolution",
			Passed: false,
			Detail: fmt.Sprintf("query %s A failed: %v", domain, err),
		}
	}
	passed := res.Rcode == RcodeNoError && len(res.IPs) > 0
	return CheckResult{
		Name:    "overseas_resolution",
		Passed:  passed,
		Latency: res.Latency,
		Detail:  fmt.Sprintf("qname=%s rcode=%s ips=%s", domain, res.Rcode, formatIPs(res.IPs)),
	}
}

func isNegativeAnswer(res QueryResult) bool {
	return res.Rcode == RcodeNXDomain || (res.Rcode == RcodeNoError && res.AnswerCount == 0)
}

func checkNegativeCacheFastpath(ctx context.Context, targetAddr, nxDomain string, timeout, maxLatency time.Duration) CheckResult {
	res1, err := exchangeUDPWithTimeout(ctx, targetAddr, nxDomain, TypeA, timeout)
	if err != nil {
		return CheckResult{
			Name:   "negative_cache_fastpath",
			Passed: false,
			Detail: fmt.Sprintf("1st query %s A failed: %v", nxDomain, err),
		}
	}
	if !isNegativeAnswer(res1) {
		return CheckResult{
			Name:    "negative_cache_fastpath",
			Passed:  false,
			Latency: res1.Latency,
			Detail:  fmt.Sprintf("1st query %s A expected NXDOMAIN or NODATA, got rcode=%s answers=%d", nxDomain, res1.Rcode, res1.AnswerCount),
		}
	}

	res2, err := exchangeUDPWithTimeout(ctx, targetAddr, nxDomain, TypeA, timeout)
	if err != nil {
		return CheckResult{
			Name:    "negative_cache_fastpath",
			Passed:  false,
			Latency: res1.Latency,
			Detail:  fmt.Sprintf("2nd query %s A failed: %v", nxDomain, err),
		}
	}
	if !isNegativeAnswer(res2) {
		return CheckResult{
			Name:    "negative_cache_fastpath",
			Passed:  false,
			Latency: res2.Latency,
			Detail:  fmt.Sprintf("2nd query %s A expected NXDOMAIN or NODATA, got rcode=%s answers=%d", nxDomain, res2.Rcode, res2.AnswerCount),
		}
	}

	passed := res2.Latency <= maxLatency
	detail := fmt.Sprintf(
		"qname=%s rcode=%s cold=%s warm=%s limit=%s",
		nxDomain,
		res2.Rcode,
		res1.Latency.Round(time.Microsecond),
		res2.Latency.Round(time.Microsecond),
		maxLatency,
	)
	if !passed {
		detail += " (negative cache miss: warm latency exceeded limit)"
	}
	return CheckResult{
		Name:    "negative_cache_fastpath",
		Passed:  passed,
		Latency: res2.Latency,
		Detail:  detail,
	}
}

func checkBlockedQType(ctx context.Context, name, targetAddr, domain string, qtype QType, timeout time.Duration, expectSOAMName string, expectNoAuthority bool) CheckResult {
	res, err := exchangeUDPWithTimeout(ctx, targetAddr, domain, qtype, timeout)
	if err != nil {
		return CheckResult{
			Name:   name,
			Passed: false,
			Detail: fmt.Sprintf("query %s %s failed: %v", domain, qtype, err),
		}
	}
	wantSOA := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(expectSOAMName)), ".")
	passed := res.Rcode == RcodeNoError && res.AnswerCount == 0
	var reason string
	if passed && wantSOA != "" {
		if !strings.EqualFold(res.SOAMName, wantSOA) {
			passed = false
			reason = fmt.Sprintf(" (expected synthetic SOA %s)", wantSOA)
		}
	} else if passed && expectNoAuthority {
		if res.AuthorityCount != 0 {
			passed = false
			reason = " (expected 0 authority records for synthetic NODATA)"
		}
	}
	detail := fmt.Sprintf("qname=%s qtype=%s rcode=%s answers=%d authorities=%d ips=%s", domain, qtype, res.Rcode, res.AnswerCount, res.AuthorityCount, formatIPs(res.IPs))
	if res.SOAMName != "" {
		detail += fmt.Sprintf(" soa=%s", res.SOAMName)
	}
	detail += reason
	return CheckResult{
		Name:    name,
		Passed:  passed,
		Latency: res.Latency,
		Detail:  detail,
	}
}

func checkDNSSECValidation(ctx context.Context, name, addr, domain string, timeout time.Duration) CheckResult {
	res, err := exchangeUDPWithTimeout(ctx, addr, domain, TypeA, timeout)
	if err != nil {
		return CheckResult{
			Name:   name,
			Passed: false,
			Detail: fmt.Sprintf("addr=%s query %s A failed: %v", addr, domain, err),
		}
	}
	passed := res.Rcode == RcodeServFail
	detail := fmt.Sprintf("addr=%s qname=%s rcode=%s answers=%d ips=%s", addr, domain, res.Rcode, res.AnswerCount, formatIPs(res.IPs))
	if !passed {
		detail += " (expected SERVFAIL)"
	}
	return CheckResult{
		Name:    name,
		Passed:  passed,
		Latency: res.Latency,
		Detail:  detail,
	}
}

func checkTCPListener(ctx context.Context, targetAddr, cnDomain string, timeout time.Duration) CheckResult {
	res, err := exchangeTCPWithTimeout(ctx, targetAddr, cnDomain, TypeA, timeout)
	if err != nil {
		return CheckResult{
			Name:   "tcp_listener",
			Passed: false,
			Detail: fmt.Sprintf("tcp query %s A failed: %v", cnDomain, err),
		}
	}
	passed := res.Rcode == RcodeNoError
	return CheckResult{
		Name:    "tcp_listener",
		Passed:  passed,
		Latency: res.Latency,
		Detail:  fmt.Sprintf("qname=%s rcode=%s answers=%d ips=%s", cnDomain, res.Rcode, res.AnswerCount, formatIPs(res.IPs)),
	}
}

func sameEndpoint(a, b string) bool {
	return normalizeEndpoint(a) == normalizeEndpoint(b)
}

func normalizeEndpoint(raw string) string {
	s := strings.TrimSpace(raw)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return strings.ToLower(s)
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if ip, err := netip.ParseAddr(host); err == nil {
		return net.JoinHostPort(ip.Unmap().String(), port)
	}
	return net.JoinHostPort(host, port)
}

func formatIPs(ips []netip.Addr) string {
	if len(ips) == 0 {
		return "[]"
	}
	parts := make([]string, len(ips))
	for i, ip := range ips {
		parts[i] = ip.String()
	}
	return "[" + strings.Join(parts, ",") + "]"
}
