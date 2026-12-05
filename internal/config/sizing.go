package config

import (
	"math"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

const (
	defaultTargetNofile       uint64 = 65536
	unboundProcessFDReserve   uint64 = 128
	tcpBufsPerThreadDivisor          = 16
	perThreadFDOverhead              = 64
	queriesPerOutgoingDivisor        = 2
	cgroupUnlimitedBytes      int64  = 1 << 60
	cgroupV2MemoryMaxPath            = "/sys/fs/cgroup/memory.max"
	cgroupV1MemoryLimitPath          = "/sys/fs/cgroup/memory/memory.limit_in_bytes"
	cgroupV2CPUMaxPath               = "/sys/fs/cgroup/cpu.max"
	cgroupV1CPUQuotaPath             = "/sys/fs/cgroup/cpu/cpu.cfs_quota_us"
	cgroupV1CPUPeriodPath            = "/sys/fs/cgroup/cpu/cpu.cfs_period_us"
	cgroupV1CPUAcctQuotaPath         = "/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_quota_us"
	cgroupV1CPUAcctPeriodPath        = "/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_period_us"
	procMemInfoPath                  = "/proc/meminfo"
)

type SystemResources struct {
	CPUs       int
	MemoryMB   int64
	NofileSoft uint64
	NofileHard uint64
	GOOS       string
}

type SizingOverrides struct {
	UnboundThreads      int
	OutgoingRange       int
	NumQueriesPerThread int
	CacheEntries        int
}

type Sizing struct {
	UnboundThreads      int
	UnboundSlabs        int
	OutgoingRange       int
	NumQueriesPerThread int
	OutgoingNumTCP      int
	IncomingNumTCP      int
	MsgCacheMB          int
	RRSetCacheMB        int
	UnboundStreamWaitMB int
	OxiDNSCacheEntries  int
	OxiDNSWorkerThreads int
	TargetNofile        uint64
	UnboundSoBufMB      int
	UnboundReusePort    bool
}

type memoryTier struct {
	maxInclusiveMB int64
	threadsCap     int
	oxiWorkersCap  int
	msgCacheMB     int
	streamWaitMB   int
	oxiCache       int
}

var memoryTiers = []memoryTier{
	{maxInclusiveMB: 512, threadsCap: 1, oxiWorkersCap: 2, msgCacheMB: 16, streamWaitMB: 4, oxiCache: 20000},
	{maxInclusiveMB: 2048, threadsCap: 2, oxiWorkersCap: 4, msgCacheMB: 64, streamWaitMB: 16, oxiCache: 100000},
	{maxInclusiveMB: 4096, threadsCap: 4, oxiWorkersCap: 6, msgCacheMB: 128, streamWaitMB: 32, oxiCache: 250000},
	{maxInclusiveMB: 8192, threadsCap: 6, oxiWorkersCap: 8, msgCacheMB: 256, streamWaitMB: 64, oxiCache: 500000},
	{maxInclusiveMB: 16384, threadsCap: 8, oxiWorkersCap: 12, msgCacheMB: 512, streamWaitMB: 128, oxiCache: 1000000},
	{maxInclusiveMB: 0, threadsCap: 12, oxiWorkersCap: 16, msgCacheMB: 1024, streamWaitMB: 128, oxiCache: 2000000},
}

func ParseCgroupMemoryBytes(raw string) (int64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "max" {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 || v >= cgroupUnlimitedBytes {
		return 0, false
	}
	return v, true
}

func ParseCgroupV2CPUQuota(raw string) (int, bool) {
	fields := strings.Fields(raw)
	if len(fields) != 2 || fields[0] == "max" {
		return 0, false
	}
	quota, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return 0, false
	}
	period, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return 0, false
	}
	return cpuQuotaToCount(quota, period)
}

func ParseCgroupV1CPUQuota(quotaRaw, periodRaw string) (int, bool) {
	quota, err := strconv.ParseInt(strings.TrimSpace(quotaRaw), 10, 64)
	if err != nil {
		return 0, false
	}
	period, err := strconv.ParseInt(strings.TrimSpace(periodRaw), 10, 64)
	if err != nil {
		return 0, false
	}
	return cpuQuotaToCount(quota, period)
}

func cpuQuotaToCount(quota, period int64) (int, bool) {
	if quota <= 0 || period <= 0 {
		return 0, false
	}
	cpus := (quota + period - 1) / period
	if cpus < 1 {
		cpus = 1
	}
	if cpus > math.MaxInt32 {
		cpus = math.MaxInt32
	}
	return int(cpus), true
}

func DetectSystemResources() SystemResources {
	cpus := runtime.NumCPU()
	if cpus < 1 {
		cpus = 1
	}
	if runtime.GOOS == "linux" {
		if cgroupCPUs, ok := readLinuxCgroupCPUQuota(); ok && cgroupCPUs < cpus {
			cpus = cgroupCPUs
		}
	}

	res := SystemResources{
		CPUs:     cpus,
		MemoryMB: detectMemoryMB(runtime.GOOS),
		GOOS:     runtime.GOOS,
	}

	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err == nil {
		res.NofileSoft = lim.Cur
		res.NofileHard = lim.Max
	}

	return res
}

func RaiseNofile(target uint64) (uint64, error) {
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		return 0, err
	}
	if target == 0 || lim.Cur >= target {
		return lim.Cur, nil
	}

	desired := target
	if lim.Max > 0 && desired > lim.Max {
		desired = lim.Max
	}
	if desired <= lim.Cur {
		return lim.Cur, nil
	}

	next := syscall.Rlimit{Cur: desired, Max: lim.Max}
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &next); err != nil {
		return lim.Cur, err
	}

	var updated syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &updated); err == nil {
		return updated.Cur, nil
	}
	return desired, nil
}

func ComputeSizing(res SystemResources, overrides SizingOverrides) Sizing {
	targetNofile := computeTargetNofile(res.NofileSoft, res.NofileHard)
	tier := selectMemoryTier(res.MemoryMB)

	cpus := res.CPUs
	if cpus < 1 {
		cpus = 1
	}

	var unboundFDBudget uint64
	if targetNofile > unboundProcessFDReserve {
		unboundFDBudget = targetNofile - unboundProcessFDReserve
	}

	const minComfortableFDsPerThread = 200 + 2*10 + perThreadFDOverhead
	threads := clampInt(tier.threadsCap, 1, cpus)
	if overrides.UnboundThreads > 0 {
		threads = overrides.UnboundThreads
	} else if targetNofile > 0 {
		maxThreadsByFD := safeDivToInt(unboundFDBudget, minComfortableFDsPerThread)
		if maxThreadsByFD < 1 {
			maxThreadsByFD = 1
		}
		if threads > maxThreadsByFD {
			threads = maxThreadsByFD
		}
	}
	slabs := floorPow2(threads)

	perThreadFD := safeDivToInt(unboundFDBudget, threads)
	var tcpBufs, outgoingRange, numQueries int
	if perThreadFD >= minComfortableFDsPerThread {
		tcpBufs = clampInt(perThreadFD/tcpBufsPerThreadDivisor, 10, 256)
		outgoingRange = clampInt(perThreadFD-2*tcpBufs-perThreadFDOverhead, 200, 4096)
		numQueries = clampInt(outgoingRange/queriesPerOutgoingDivisor, 100, 2048)
	} else {
		usable := perThreadFD - perThreadFDOverhead
		if usable < 24 {
			usable = 24
		}
		tcpBufs = clampInt(usable/8, 2, 10)
		outgoingRange = clampInt(usable-2*tcpBufs, 16, 200)
		numQueries = clampInt(outgoingRange/queriesPerOutgoingDivisor, 8, 100)
	}

	soBufMB := 0
	if res.GOOS == "linux" && res.MemoryMB >= 512 {
		soBufMB = 4
	}

	oxiWorkers := clampInt(cpus, 1, tier.oxiWorkersCap)

	s := Sizing{
		UnboundThreads:      threads,
		UnboundSlabs:        slabs,
		OutgoingRange:       outgoingRange,
		NumQueriesPerThread: numQueries,
		OutgoingNumTCP:      tcpBufs,
		IncomingNumTCP:      tcpBufs,
		MsgCacheMB:          tier.msgCacheMB,
		RRSetCacheMB:        tier.msgCacheMB * 2,
		UnboundStreamWaitMB: tier.streamWaitMB,
		OxiDNSCacheEntries:  tier.oxiCache,
		OxiDNSWorkerThreads: oxiWorkers,
		TargetNofile:        targetNofile,
		UnboundSoBufMB:      soBufMB,
		UnboundReusePort:    res.GOOS == "linux",
	}

	if overrides.OutgoingRange > 0 {
		s.OutgoingRange = overrides.OutgoingRange
	}
	if overrides.NumQueriesPerThread > 0 {
		s.NumQueriesPerThread = overrides.NumQueriesPerThread
	}
	if overrides.CacheEntries > 0 {
		s.OxiDNSCacheEntries = overrides.CacheEntries
	}

	return s
}

func computeTargetNofile(soft, hard uint64) uint64 {
	if hard == 0 {
		return soft
	}
	desired := min(hard, defaultTargetNofile)
	raised := max(soft, desired)
	return min(raised, hard)
}

func selectMemoryTier(memoryMB int64) memoryTier {
	for _, tier := range memoryTiers {
		if tier.maxInclusiveMB == 0 || memoryMB <= tier.maxInclusiveMB {
			return tier
		}
	}
	return memoryTiers[len(memoryTiers)-1]
}

func floorPow2(n int) int {
	if n <= 1 {
		return 1
	}
	p := 1
	for p <= n/2 {
		p *= 2
	}
	return p
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func safeDivToInt(numerator uint64, divisor int) int {
	if divisor <= 0 {
		return 0
	}
	q := numerator / uint64(divisor)
	if q > math.MaxInt32 {
		return math.MaxInt32
	}
	return int(q)
}

func detectMemoryMB(goos string) int64 {
	var hostBytes int64
	switch goos {
	case "linux":
		if data, err := os.ReadFile(procMemInfoPath); err == nil {
			if b, ok := parseProcMemInfoBytes(string(data)); ok {
				hostBytes = b
			}
		}
		if cgroupBytes, ok := readLinuxCgroupMemoryBytes(); ok {
			if hostBytes == 0 || cgroupBytes < hostBytes {
				hostBytes = cgroupBytes
			}
		}
	case "darwin":
		if out, err := exec.Command("sysctl", "-n", "hw.memsize").Output(); err == nil {
			if b, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64); err == nil && b > 0 {
				hostBytes = b
			}
		}
	}
	if hostBytes <= 0 {
		return 0
	}
	return hostBytes / (1024 * 1024)
}

func readLinuxCgroupMemoryBytes() (int64, bool) {
	for _, p := range []string{cgroupV2MemoryMaxPath, cgroupV1MemoryLimitPath} {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if b, ok := ParseCgroupMemoryBytes(string(data)); ok {
			return b, true
		}
	}
	return 0, false
}

func readLinuxCgroupCPUQuota() (int, bool) {
	if data, err := os.ReadFile(cgroupV2CPUMaxPath); err == nil {
		if n, ok := ParseCgroupV2CPUQuota(string(data)); ok {
			return n, true
		}
	}
	for _, pair := range [][2]string{
		{cgroupV1CPUQuotaPath, cgroupV1CPUPeriodPath},
		{cgroupV1CPUAcctQuotaPath, cgroupV1CPUAcctPeriodPath},
	} {
		qData, qErr := os.ReadFile(pair[0])
		pData, pErr := os.ReadFile(pair[1])
		if qErr != nil || pErr != nil {
			continue
		}
		if n, ok := ParseCgroupV1CPUQuota(string(qData), string(pData)); ok {
			return n, true
		}
	}
	return 0, false
}

func parseProcMemInfoBytes(raw string) (int64, bool) {
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0, false
		}
		kb, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || kb <= 0 {
			return 0, false
		}
		return kb * 1024, true
	}
	return 0, false
}
