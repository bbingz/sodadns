package probe

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

type WorkloadMode string

const (
	WorkloadWarm     WorkloadMode = "warm"
	WorkloadNXDomain WorkloadMode = "nxdomain"
	WorkloadNoData   WorkloadMode = "nodata"
	WorkloadMixed    WorkloadMode = "mixed"
)

const (
	DefaultBenchConcurrency = 32
	DefaultBenchDuration    = 3 * time.Second
	DefaultBenchRuns        = 3
	DefaultBenchTimeout     = 2 * time.Second

	initialWorkerSampleCap = 1024
	maxSamplesPerWorker    = 65536
	immediateErrorBackoff  = time.Millisecond
)

var dialBenchUDP = func(udpAddr *net.UDPAddr) (net.Conn, error) {
	return net.DialUDP("udp", nil, udpAddr)
}

type BenchQuery struct {
	Name  string `json:"name"`
	QType QType  `json:"qtype"`
}

type BenchOptions struct {
	TargetAddr  string
	Workload    WorkloadMode
	Queries     []BenchQuery
	Concurrency int
	Duration    time.Duration
	Runs        int
	Timeout     time.Duration
	Warmup      bool
}

func DefaultBenchOptions(targetAddr string, workload WorkloadMode) BenchOptions {
	if workload == "" {
		workload = WorkloadWarm
	}
	return BenchOptions{
		TargetAddr:  targetAddr,
		Workload:    workload,
		Concurrency: DefaultBenchConcurrency,
		Duration:    DefaultBenchDuration,
		Runs:        DefaultBenchRuns,
		Timeout:     DefaultBenchTimeout,
		Warmup:      workload == WorkloadWarm || workload == WorkloadNXDomain || workload == WorkloadNoData,
	}
}

type RunMetrics struct {
	RunIndex  int             `json:"run_index"`
	Total     int64           `json:"total"`
	Succeeded int64           `json:"succeeded"`
	Errors    int64           `json:"errors"`
	RCodes    map[Rcode]int64 `json:"rcodes"`
	QPS       float64         `json:"qps"`
	P50       time.Duration   `json:"p50_ns"`
	P90       time.Duration   `json:"p90_ns"`
	P95       time.Duration   `json:"p95_ns"`
	P99       time.Duration   `json:"p99_ns"`
	Max       time.Duration   `json:"max_ns"`
	Elapsed   time.Duration   `json:"elapsed_ns"`
}

type BenchReport struct {
	TargetAddr  string        `json:"target_addr"`
	Workload    WorkloadMode  `json:"workload"`
	Concurrency int           `json:"concurrency"`
	Runs        []RunMetrics  `json:"runs"`
	MedianQPS   float64       `json:"median_qps"`
	MinQPS      float64       `json:"min_qps"`
	MaxQPS      float64       `json:"max_qps"`
	MedianP50   time.Duration `json:"median_p50_ns"`
	MedianP95   time.Duration `json:"median_p95_ns"`
	MedianP99   time.Duration `json:"median_p99_ns"`
	TotalErrors int64         `json:"total_errors"`
}

func (r BenchReport) FormatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "DNS Benchmark: target=%s workload=%s concurrency=%d runs=%d\n", r.TargetAddr, r.Workload, r.Concurrency, len(r.Runs))
	fmt.Fprintf(
		&b,
		"Summary: median_qps=%.1f (range %.1f..%.1f) median_p50=%s median_p95=%s median_p99=%s total_errors=%d\n",
		r.MedianQPS,
		r.MinQPS,
		r.MaxQPS,
		r.MedianP50.Round(time.Microsecond),
		r.MedianP95.Round(time.Microsecond),
		r.MedianP99.Round(time.Microsecond),
		r.TotalErrors,
	)
	for _, run := range r.Runs {
		fmt.Fprintf(
			&b,
			"  Run %d: qps=%.1f total=%d ok=%d err=%d p50=%s p90=%s p95=%s p99=%s max=%s elapsed=%s rcodes=[%s]\n",
			run.RunIndex,
			run.QPS,
			run.Total,
			run.Succeeded,
			run.Errors,
			run.P50.Round(time.Microsecond),
			run.P90.Round(time.Microsecond),
			run.P95.Round(time.Microsecond),
			run.P99.Round(time.Microsecond),
			run.Max.Round(time.Microsecond),
			run.Elapsed.Round(time.Millisecond),
			formatRCodeCounts(run.RCodes),
		)
	}
	return b.String()
}

func (r BenchReport) FormatJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

func DefaultQueriesForWorkload(mode WorkloadMode) ([]BenchQuery, error) {
	switch mode {
	case WorkloadWarm:
		return []BenchQuery{
			{Name: "www.baidu.com", QType: TypeA},
			{Name: "www.qq.com", QType: TypeA},
			{Name: "www.taobao.com", QType: TypeA},
			{Name: "cloudflare.com", QType: TypeA},
			{Name: "github.com", QType: TypeA},
			{Name: "google.com", QType: TypeA},
			{Name: "www.bilibili.com", QType: TypeA},
			{Name: "www.jd.com", QType: TypeA},
		}, nil
	case WorkloadNXDomain:
		return []BenchQuery{
			{Name: "nx-bench-1.invalid", QType: TypeA},
			{Name: "nx-bench-2.invalid", QType: TypeA},
			{Name: "nx-bench-3.invalid", QType: TypeA},
			{Name: "nx-bench-4.invalid", QType: TypeA},
		}, nil
	case WorkloadNoData:
		return []BenchQuery{
			{Name: "www.baidu.com", QType: TypeAAAA},
			{Name: "www.qq.com", QType: TypeAAAA},
			{Name: "www.baidu.com", QType: TypeHTTPS},
			{Name: "cloudflare.com", QType: TypeHTTPS},
		}, nil
	case WorkloadMixed:
		return []BenchQuery{
			{Name: "www.baidu.com", QType: TypeA},
			{Name: "www.qq.com", QType: TypeA},
			{Name: "cloudflare.com", QType: TypeA},
			{Name: "github.com", QType: TypeA},
			{Name: "nx-bench-1.invalid", QType: TypeA},
			{Name: "nx-bench-2.invalid", QType: TypeA},
			{Name: "www.baidu.com", QType: TypeAAAA},
			{Name: "www.baidu.com", QType: TypeHTTPS},
		}, nil
	default:
		return nil, fmt.Errorf("unknown benchmark workload %q", mode)
	}
}

type workerResult struct {
	total       int64
	succeeded   int64
	errors      int64
	rcodes      [16]int64
	extraRCodes map[Rcode]int64
	samples     []time.Duration
	maxLatency  time.Duration
}

func RunBenchmark(ctx context.Context, opts BenchOptions) (BenchReport, error) {
	targetAddr := strings.TrimSpace(opts.TargetAddr)
	if targetAddr == "" {
		return BenchReport{}, errors.New("benchmark target address is empty")
	}

	workload := opts.Workload
	if workload == "" {
		workload = WorkloadWarm
	}

	queries := opts.Queries
	if len(queries) == 0 {
		var err error
		queries, err = DefaultQueriesForWorkload(workload)
		if err != nil {
			return BenchReport{}, err
		}
	}

	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = DefaultBenchConcurrency
	}
	duration := opts.Duration
	if duration <= 0 {
		duration = DefaultBenchDuration
	}
	runs := opts.Runs
	if runs <= 0 {
		runs = DefaultBenchRuns
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultBenchTimeout
	}

	udpAddr, err := net.ResolveUDPAddr("udp", targetAddr)
	if err != nil {
		return BenchReport{}, fmt.Errorf("resolve benchmark target %q: %w", targetAddr, err)
	}

	templates := make([][]byte, len(queries))
	maxTemplateLen := 0
	for i, q := range queries {
		pkt, err := EncodeQuery(0, q.Name, q.QType)
		if err != nil {
			return BenchReport{}, fmt.Errorf("encode query %d (%s %s): %w", i, q.Name, q.QType, err)
		}
		templates[i] = pkt
		if len(pkt) > maxTemplateLen {
			maxTemplateLen = len(pkt)
		}
	}

	if opts.Warmup {
		if err := warmupQueries(ctx, targetAddr, queries, timeout); err != nil {
			return BenchReport{}, err
		}
	}

	runResults := make([]RunMetrics, 0, runs)
	for runIdx := 1; runIdx <= runs; runIdx++ {
		if err := ctx.Err(); err != nil {
			return BenchReport{}, err
		}
		metrics, err := runSingleBench(ctx, udpAddr, templates, maxTemplateLen, concurrency, duration, timeout, runIdx)
		if err != nil {
			return BenchReport{}, err
		}
		runResults = append(runResults, metrics)
	}

	return aggregateBenchReport(targetAddr, workload, concurrency, runResults), nil
}

func warmupQueries(ctx context.Context, targetAddr string, queries []BenchQuery, timeout time.Duration) error {
	for _, q := range queries {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, _ = exchangeUDPWithTimeout(ctx, targetAddr, q.Name, q.QType, timeout)
	}
	return nil
}

func runSingleBench(
	ctx context.Context,
	udpAddr *net.UDPAddr,
	templates [][]byte,
	maxTemplateLen int,
	concurrency int,
	duration time.Duration,
	timeout time.Duration,
	runIndex int,
) (RunMetrics, error) {
	workerResults := make([]workerResult, concurrency)
	startCh := make(chan struct{})
	var readyWG sync.WaitGroup
	var doneWG sync.WaitGroup

	readyWG.Add(concurrency)
	doneWG.Add(concurrency)

	var runDeadline time.Time

	for w := 0; w < concurrency; w++ {
		go func(workerID int) {
			defer doneWG.Done()
			res := &workerResults[workerID]
			res.samples = make([]time.Duration, 0, initialWorkerSampleCap)

			conn, err := dialBenchUDP(udpAddr)
			readyWG.Done()
			<-startCh

			if err != nil {
				res.total++
				res.errors++
				return
			}

			registerCancel := func(c net.Conn) func() bool {
				return context.AfterFunc(ctx, func() {
					_ = c.SetDeadline(time.Now())
				})
			}

			stopCancel := registerCancel(conn)
			defer func() {
				if stopCancel != nil {
					stopCancel()
				}
				if conn != nil {
					_ = conn.Close()
				}
			}()

			txBuf := make([]byte, maxTemplateLen)
			var rxBuf [udpReadBufSize]byte
			id := uint16(workerID*1009 + 1)
			qi := workerID % len(templates)
			rng := uint64(workerID+1)*0x9e3779b97f4a7c15 ^ uint64(time.Now().UnixNano())
			if rng == 0 {
				rng = 1
			}

			for ctx.Err() == nil {
				now := time.Now()
				if !now.Before(runDeadline) {
					break
				}

				tmpl := templates[qi]
				qi++
				if qi == len(templates) {
					qi = 0
				}

				id++
				copy(txBuf, tmpl)
				binary.BigEndian.PutUint16(txBuf[0:2], id)
				req := txBuf[:len(tmpl)]

				if err := conn.SetDeadline(now.Add(timeout)); err != nil {
					if ctx.Err() != nil {
						break
					}
					res.total++
					res.errors++
					if !sleepImmediateErrorBackoff(ctx, runDeadline) {
						break
					}
					continue
				}

				start := time.Now()
				if _, err := conn.Write(req); err != nil {
					if ctx.Err() != nil {
						break
					}
					res.total++
					res.errors++
					if !isTimeoutError(err) && time.Since(start) < immediateErrorBackoff {
						if !sleepImmediateErrorBackoff(ctx, runDeadline) {
							break
						}
					}
					continue
				}

				n, err := conn.Read(rxBuf[:])
				lat := time.Since(start)
				if err != nil {
					if ctx.Err() != nil {
						break
					}
					res.total++
					res.errors++
					if isTimeoutError(err) {
						stopCancel()
						stopCancel = nil
						_ = conn.Close()
						conn = nil
						reopened, dialErr := dialBenchUDP(udpAddr)
						if dialErr != nil {
							return
						}
						conn = reopened
						stopCancel = registerCancel(conn)
					} else if lat < immediateErrorBackoff {
						if !sleepImmediateErrorBackoff(ctx, runDeadline) {
							break
						}
					}
					continue
				}

				res.total++
				decoded, derr := decodeResponse(rxBuf[:n], id, false)
				if derr != nil {
					res.errors++
					continue
				}

				if decoded.Rcode < 16 {
					res.rcodes[decoded.Rcode]++
				} else {
					if res.extraRCodes == nil {
						res.extraRCodes = make(map[Rcode]int64)
					}
					res.extraRCodes[decoded.Rcode]++
				}

				if decoded.Rcode == RcodeNoError || decoded.Rcode == RcodeNXDomain {
					res.succeeded++
					if lat > res.maxLatency {
						res.maxLatency = lat
					}
					if len(res.samples) < maxSamplesPerWorker {
						res.samples = append(res.samples, lat)
					} else {
						rng = xorshift64(rng)
						slot := int64(rng % uint64(res.succeeded))
						if slot < maxSamplesPerWorker {
							res.samples[slot] = lat
						}
					}
				} else {
					res.errors++
				}
			}
		}(w)
	}

	readyWG.Wait()
	runStart := time.Now()
	runDeadline = runStart.Add(duration)
	close(startCh)
	doneWG.Wait()
	elapsed := time.Since(runStart)

	if err := ctx.Err(); err != nil {
		return RunMetrics{}, err
	}

	var total, succeeded, errCount int64
	var maxLat time.Duration
	totalSamples := 0
	rcodes := make(map[Rcode]int64)

	for i := range workerResults {
		wr := &workerResults[i]
		total += wr.total
		succeeded += wr.succeeded
		errCount += wr.errors
		if wr.maxLatency > maxLat {
			maxLat = wr.maxLatency
		}
		totalSamples += len(wr.samples)
		for code, count := range wr.rcodes {
			if count > 0 {
				rcodes[Rcode(code)] += count
			}
		}
		for code, count := range wr.extraRCodes {
			if count > 0 {
				rcodes[code] += count
			}
		}
	}

	allSamples := make([]time.Duration, 0, totalSamples)
	for i := range workerResults {
		allSamples = append(allSamples, workerResults[i].samples...)
	}
	slices.Sort(allSamples)

	var qps float64
	if elapsed > 0 {
		qps = float64(succeeded) / elapsed.Seconds()
	}

	metrics := RunMetrics{
		RunIndex:  runIndex,
		Total:     total,
		Succeeded: succeeded,
		Errors:    errCount,
		RCodes:    rcodes,
		QPS:       qps,
		P50:       percentile(allSamples, 0.50),
		P90:       percentile(allSamples, 0.90),
		P95:       percentile(allSamples, 0.95),
		P99:       percentile(allSamples, 0.99),
		Max:       maxLat,
		Elapsed:   elapsed,
	}
	if len(allSamples) > 0 && allSamples[len(allSamples)-1] > metrics.Max {
		metrics.Max = allSamples[len(allSamples)-1]
	}
	return metrics, nil
}

func aggregateBenchReport(targetAddr string, workload WorkloadMode, concurrency int, runs []RunMetrics) BenchReport {
	report := BenchReport{
		TargetAddr:  targetAddr,
		Workload:    workload,
		Concurrency: concurrency,
		Runs:        runs,
	}
	if len(runs) == 0 {
		return report
	}

	qpsVals := make([]float64, len(runs))
	p50Vals := make([]time.Duration, len(runs))
	p95Vals := make([]time.Duration, len(runs))
	p99Vals := make([]time.Duration, len(runs))

	report.MinQPS = runs[0].QPS
	report.MaxQPS = runs[0].QPS
	for i, r := range runs {
		qpsVals[i] = r.QPS
		p50Vals[i] = r.P50
		p95Vals[i] = r.P95
		p99Vals[i] = r.P99
		if r.QPS < report.MinQPS {
			report.MinQPS = r.QPS
		}
		if r.QPS > report.MaxQPS {
			report.MaxQPS = r.QPS
		}
		report.TotalErrors += r.Errors
	}

	report.MedianQPS = medianFloat64(qpsVals)
	report.MedianP50 = medianDuration(p50Vals)
	report.MedianP95 = medianDuration(p95Vals)
	report.MedianP99 = medianDuration(p99Vals)
	return report
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func medianFloat64(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := slices.Clone(vals)
	slices.Sort(cp)
	mid := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[mid]
	}
	return (cp[mid-1] + cp[mid]) / 2
}

func medianDuration(vals []time.Duration) time.Duration {
	if len(vals) == 0 {
		return 0
	}
	cp := slices.Clone(vals)
	slices.Sort(cp)
	mid := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[mid]
	}
	return (cp[mid-1] + cp[mid]) / 2
}

func isTimeoutError(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func sleepImmediateErrorBackoff(ctx context.Context, runDeadline time.Time) bool {
	wait := immediateErrorBackoff
	if remaining := time.Until(runDeadline); remaining <= 0 {
		return false
	} else if remaining < wait {
		wait = remaining
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return time.Now().Before(runDeadline)
	}
}

func xorshift64(x uint64) uint64 {
	x ^= x << 13
	x ^= x >> 7
	x ^= x << 17
	return x
}

func formatRCodeCounts(rcodes map[Rcode]int64) string {
	if len(rcodes) == 0 {
		return "none"
	}
	keys := make([]Rcode, 0, len(rcodes))
	for k := range rcodes {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%d", k, rcodes[k])
	}
	return strings.Join(parts, " ")
}
