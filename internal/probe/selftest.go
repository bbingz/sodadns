package probe

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

const (
	DefaultCNDomain           = "www.baidu.com"
	DefaultOverseasDomain     = "cloudflare.com"
	DefaultSelfTestTimeout    = 4 * time.Second
	DefaultNegCacheMaxLatency = 25 * time.Millisecond
)

type SelfTestOptions struct {
	TargetAddr         string
	UnboundAddr        string
	Quick              bool
	ExpectIPv6Blocked  bool
	ExpectHTTPSBlocked bool
	CNDomain           string
	OverseasDomain     string
	NXDomain           string
	DNSSECBadDomain    string
	Timeout            time.Duration
	NegCacheMaxLatency time.Duration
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
	Name    string
	Passed  bool
	Latency time.Duration
	Detail  string
}

type SelfTestReport struct {
	Passed bool
	Checks []CheckResult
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
		nxDomain = fmt.Sprintf("nx-probe-%d.invalid", time.Now().UnixNano())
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
		checks = append(checks, checkBlockedQType(ctx, "ipv6_policy", targetAddr, cnDomain, TypeAAAA, timeout))
	}
	if opts.ExpectHTTPSBlocked {
		checks = append(checks, checkBlockedQType(ctx, "https_qtype_policy", targetAddr, cnDomain, TypeHTTPS, timeout))
	}
	if dnssecBadDomain != "" {
		dnssecTarget := targetAddr
		if unboundAddr != "" {
			dnssecTarget = unboundAddr
		}
		checks = append(checks, checkDNSSECValidation(ctx, dnssecTarget, dnssecBadDomain, timeout))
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
	passed := res.Rcode == RcodeNoError || res.Rcode == RcodeNXDomain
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

func checkBlockedQType(ctx context.Context, name, targetAddr, domain string, qtype QType, timeout time.Duration) CheckResult {
	res, err := exchangeUDPWithTimeout(ctx, targetAddr, domain, qtype, timeout)
	if err != nil {
		return CheckResult{
			Name:   name,
			Passed: false,
			Detail: fmt.Sprintf("query %s %s failed: %v", domain, qtype, err),
		}
	}
	passed := res.Rcode == RcodeNoError && res.AnswerCount == 0
	return CheckResult{
		Name:    name,
		Passed:  passed,
		Latency: res.Latency,
		Detail:  fmt.Sprintf("qname=%s qtype=%s rcode=%s answers=%d ips=%s", domain, qtype, res.Rcode, res.AnswerCount, formatIPs(res.IPs)),
	}
}

func checkDNSSECValidation(ctx context.Context, targetAddr, domain string, timeout time.Duration) CheckResult {
	res, err := exchangeUDPWithTimeout(ctx, targetAddr, domain, TypeA, timeout)
	if err != nil {
		return CheckResult{
			Name:   "dnssec_validation",
			Passed: false,
			Detail: fmt.Sprintf("query %s A failed: %v", domain, err),
		}
	}
	passed := res.Rcode == RcodeServFail
	detail := fmt.Sprintf("addr=%s qname=%s rcode=%s answers=%d ips=%s", targetAddr, domain, res.Rcode, res.AnswerCount, formatIPs(res.IPs))
	if !passed {
		detail += " (expected SERVFAIL)"
	}
	return CheckResult{
		Name:    "dnssec_validation",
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
