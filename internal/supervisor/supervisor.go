package supervisor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/bbingz/sodadns/internal/config"
	"github.com/bbingz/sodadns/internal/probe"
	"github.com/bbingz/sodadns/internal/render"
)

const (
	defaultReadyTimeout    = 10 * time.Second
	defaultReadyInterval   = 50 * time.Millisecond
	defaultShutdownTimeout = 8 * time.Second
	defaultReloadSettle    = 250 * time.Millisecond
	maxPrefixLineBytes     = 64 * 1024
)

type ProcessExitError struct {
	Name string
	Err  error
}

func (e *ProcessExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("process %s exited unexpectedly (exit status 0)", e.Name)
	}
	return fmt.Sprintf("process %s exited unexpectedly: %v", e.Name, e.Err)
}

func (e *ProcessExitError) Unwrap() error {
	return e.Err
}

type Supervisor struct {
	cfg                 config.Config
	paths               render.RenderedPaths
	log                 io.Writer
	ReadyCheck          func(ctx context.Context, addr string) error
	OxiDNSReadyCheck    func(ctx context.Context, addr string) error
	ReadyTimeout        time.Duration
	ReadyInterval       time.Duration
	ShutdownTimeout     time.Duration
	WatchInterval       time.Duration
	WatchDebounce       time.Duration
	ReloadTimeout       time.Duration
	ReloadSettle        time.Duration
	SOCKS5ProbeInterval time.Duration
	SOCKS5ProbeTimeout  time.Duration
	SOCKS5ConfirmDelay  time.Duration
	ReloadTrigger       <-chan struct{}
	RuleUpdateTrigger   <-chan struct{}
	CustomSigCh         <-chan os.Signal
	RuleSigCh           <-chan os.Signal
}

func New(cfg config.Config, paths render.RenderedPaths, log io.Writer) *Supervisor {
	if log == nil {
		log = os.Stderr
	}
	return &Supervisor{
		cfg:             cfg,
		paths:           paths,
		log:             log,
		ReadyTimeout:    defaultReadyTimeout,
		ReadyInterval:   defaultReadyInterval,
		ShutdownTimeout: defaultShutdownTimeout,
		WatchInterval:   defaultWatchInterval,
		WatchDebounce:   defaultWatchDebounce,
		ReloadTimeout:   defaultReloadTimeout,
		ReloadSettle:    defaultReloadSettle,
	}
}

func (s *Supervisor) Run(ctx context.Context) error {
	logOut := &lockedWriter{w: s.logWriter()}
	logf := func(format string, args ...any) {
		fmt.Fprintf(logOut, "[supervisor] "+format+"\n", args...)
	}

	if ctx.Err() != nil {
		return nil
	}

	if s.cfg.Sizing.TargetNofile > 0 {
		actual, err := config.RaiseNofile(s.cfg.Sizing.TargetNofile)
		if err != nil {
			logf("warning: failed to raise RLIMIT_NOFILE to %d (current %d): %v", s.cfg.Sizing.TargetNofile, actual, err)
		} else {
			logf("RLIMIT_NOFILE ready: %d (target %d)", actual, s.cfg.Sizing.TargetNofile)
		}
	}

	shutdownTimeout := s.shutdownTimeout()

	unbound, err := startChild("unbound", logOut, s.cfg.Paths.UnboundBin, "-d", "-p", "-c", s.paths.UnboundConf)
	if err != nil {
		return fmt.Errorf("supervisor: start unbound: %w", err)
	}
	logf("started unbound (pid=%d)", unbound.pid())

	unboundAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(s.cfg.UnboundPort))
	if err := s.waitChildReady(ctx, unbound, unboundAddr, s.unboundReadyCheck(), "unbound"); err != nil {
		if ctx.Err() != nil {
			logf("shutdown requested during unbound startup; stopping unbound")
			unbound.stop(shutdownTimeout)
			return nil
		}
		unbound.stop(shutdownTimeout)
		return err
	}
	logf("unbound ready on %s", unboundAddr)

	if ctx.Err() != nil {
		logf("shutdown requested before starting oxidns; stopping unbound")
		unbound.stop(shutdownTimeout)
		return nil
	}

	var (
		apiMu            sync.Mutex
		rulesGen         atomic.Uint64
		status           *statusStore
		watcher          *customWatcher
		updater          *ruleUpdater
		socks5Mon        *socks5Monitor
		bgCancel         context.CancelFunc
		watchDone        chan struct{}
		ruleDone         chan struct{}
		socks5Done       chan struct{}
		localCustomSigCh chan os.Signal
		localRuleSigCh   chan os.Signal
		sighupUnboundCh  chan controlReq
		restartOxiCh     chan controlReq
		checkOxiAliveCh  chan controlReq
	)
	if s.cfg.Paths.RunDir != "" {
		_ = os.Remove(StatusFilePath(s.cfg.Paths.RunDir))
		status = newStatusStore(s.cfg.Paths.RunDir, s.paths, os.Getpid(), s.cfg.WatchCustom, logOut)
	}
	hasWatcher := s.cfg.Paths.CustomDir != ""
	hasRuleUpdater := s.cfg.CNAuto && s.cfg.Paths.RulesDir != ""
	hasSOCKS5Monitor := s.cfg.CNAuto && s.cfg.EffectiveSOCKS5Fallback() != "" && s.cfg.APIEnable
	if hasWatcher || hasRuleUpdater {
		restartOxiCh = make(chan controlReq)
		checkOxiAliveCh = make(chan controlReq)
	}
	if hasSOCKS5Monitor {
		socks5Mon = newSOCKS5Monitor(s.cfg, logOut, &apiMu, status)
		if s.SOCKS5ProbeInterval > 0 {
			socks5Mon.probeInterval = s.SOCKS5ProbeInterval
		}
		if s.SOCKS5ProbeTimeout > 0 {
			socks5Mon.probeTimeout = s.SOCKS5ProbeTimeout
		}
		if s.SOCKS5ConfirmDelay > 0 {
			socks5Mon.confirmDelay = s.SOCKS5ConfirmDelay
		}
		status.SetInitialSOCKS5Active(SOCKS5ActivePrimary)
	}
	if hasWatcher {
		sighupUnboundCh = make(chan controlReq)
		customSigRecv := s.CustomSigCh
		if customSigRecv == nil {
			localCustomSigCh = make(chan os.Signal, 1)
			signal.Notify(localCustomSigCh, syscall.SIGHUP)
			defer signal.Stop(localCustomSigCh)
			customSigRecv = localCustomSigCh
		}
		watcher = newCustomWatcher(s, logOut, &apiMu, unboundAddr, sighupUnboundCh, restartOxiCh, checkOxiAliveCh, s.cfg.WatchCustom, customSigRecv, s.ReloadTrigger, status)
		watcher.rulesGen = &rulesGen
		if socks5Mon != nil {
			watcher.onOxiDNSReload = socks5Mon.Kick
		}
	}
	if hasRuleUpdater {
		ruleSigRecv := s.RuleSigCh
		if ruleSigRecv == nil {
			localRuleSigCh = make(chan os.Signal, 1)
			signal.Notify(localRuleSigCh, syscall.SIGUSR1)
			defer signal.Stop(localRuleSigCh)
			ruleSigRecv = localRuleSigCh
		}
		updater = newRuleUpdater(s.cfg, logOut, &apiMu, s.reloadTimeout(), restartOxiCh, ruleSigRecv, s.RuleUpdateTrigger)
		updater.rulesGen = &rulesGen
		updater.status = status
		if socks5Mon != nil {
			updater.preferBackup = socks5Mon.PreferBackup
		}
	}

	oxidns, err := s.startAndVerifyOxiDNS(ctx, logOut)
	if err != nil {
		if ctx.Err() != nil {
			logf("shutdown requested during oxidns startup; stopping unbound")
			unbound.stop(shutdownTimeout)
			return nil
		}
		unbound.stop(shutdownTimeout)
		var exitErr *ProcessExitError
		if errors.As(err, &exitErr) {
			return err
		}
		return fmt.Errorf("supervisor: start oxidns: %w", err)
	}
	logf("started oxidns (pid=%d)", oxidns.pid())
	bootNow := time.Now().UTC()
	var initCustomFiles map[string]FileReloadStatus
	if watcher != nil {
		initCustomFiles = watcher.initialFileStates(bootNow)
	}
	_ = status.InitAndWriteWithFiles(bootNow, unbound.pid(), oxidns.pid(), initCustomFiles)

	if watcher != nil || updater != nil || socks5Mon != nil {
		var bgCtx context.Context
		bgCtx, bgCancel = context.WithCancel(ctx)
		if watcher != nil {
			watchDone = make(chan struct{})
			go func() {
				defer close(watchDone)
				watcher.run(bgCtx)
			}()
			if s.cfg.WatchCustom {
				logf("watching custom rules in %s (interval=%s, trigger=SIGHUP)", s.cfg.Paths.CustomDir, s.watchInterval())
			} else {
				logf("custom rule polling disabled (trigger=SIGHUP) for %s", s.cfg.Paths.CustomDir)
			}
		}
		if updater != nil {
			ruleDone = make(chan struct{})
			go func() {
				defer close(ruleDone)
				updater.run(bgCtx)
			}()
			logf("rule updater active (schedule=%s, jitter=%s, trigger=SIGUSR1)", s.cfg.Update, updater.jitterOffset)
		}
		if socks5Mon != nil {
			socks5Done = make(chan struct{})
			go func() {
				defer close(socks5Done)
				socks5Mon.run(bgCtx)
			}()
			logf("active SOCKS5 failover monitor enabled (primary=%s, backup=%s, interval=%s)",
				socks5DisplayAddr(s.cfg.SOCKS5), socks5DisplayAddr(s.cfg.EffectiveSOCKS5Fallback()), socks5Mon.effectiveProbeInterval())
		}
	}

	stopBackground := func() {
		if localCustomSigCh != nil {
			signal.Stop(localCustomSigCh)
		}
		if localRuleSigCh != nil {
			signal.Stop(localRuleSigCh)
		}
		if bgCancel != nil {
			bgCancel()
			if watchDone != nil {
				<-watchDone
				watchDone = nil
			}
			if ruleDone != nil {
				<-ruleDone
				ruleDone = nil
			}
			if socks5Done != nil {
				<-socks5Done
				socks5Done = nil
			}
			bgCancel = nil
		}
	}
	defer stopBackground()

	for {
		select {
		case <-ctx.Done():
			logf("shutdown signal received; stopping oxidns then unbound")
			stopBackground()
			oxidns.stop(shutdownTimeout)
			unbound.stop(shutdownTimeout)
			return nil

		case <-oxidns.done:
			stopBackground()
			if ctx.Err() != nil {
				unbound.stop(shutdownTimeout)
				return nil
			}
			logf("oxidns exited unexpectedly (%v); stopping unbound", oxidns.exitErr)
			unbound.stop(shutdownTimeout)
			return &ProcessExitError{Name: "oxidns", Err: oxidns.exitErr}

		case <-unbound.done:
			stopBackground()
			if ctx.Err() != nil {
				oxidns.stop(shutdownTimeout)
				return nil
			}
			logf("unbound exited unexpectedly (%v); stopping oxidns", unbound.exitErr)
			oxidns.stop(shutdownTimeout)
			return &ProcessExitError{Name: "unbound", Err: unbound.exitErr}

		case req := <-sighupUnboundCh:
			if ctx.Err() != nil {
				req.reply <- ctx.Err()
				continue
			}
			req.reply <- unbound.signal(syscall.SIGHUP)

		case req := <-checkOxiAliveCh:
			if ctx.Err() != nil {
				req.reply <- ctx.Err()
				continue
			}
			select {
			case <-oxidns.done:
				req.reply <- fmt.Errorf("oxidns exited (%v)", oxidns.exitErr)
			default:
				req.reply <- nil
			}

		case req := <-restartOxiCh:
			if ctx.Err() != nil {
				req.reply <- ctx.Err()
				continue
			}
			select {
			case <-unbound.done:
				req.reply <- errors.New("unbound already exited")
				continue
			default:
			}
			logf("restarting oxidns with updated custom config")
			oxidns.stop(shutdownTimeout)
			if ctx.Err() != nil {
				req.reply <- ctx.Err()
				stopBackground()
				unbound.stop(shutdownTimeout)
				return nil
			}
			select {
			case <-unbound.done:
				req.reply <- errors.New("unbound exited during oxidns restart")
				stopBackground()
				logf("unbound exited unexpectedly (%v) during oxidns restart", unbound.exitErr)
				return &ProcessExitError{Name: "unbound", Err: unbound.exitErr}
			default:
			}
			next, startErr := s.startAndVerifyOxiDNS(ctx, logOut)
			if startErr == nil {
				oxidns = next
				logf("restarted oxidns (pid=%d)", oxidns.pid())
				_ = status.SetOxiDNSPID(time.Now().UTC(), oxidns.pid())
				req.reply <- nil
				continue
			}
			if ctx.Err() != nil {
				req.reply <- ctx.Err()
				stopBackground()
				unbound.stop(shutdownTimeout)
				return nil
			}

			if !req.rollback && req.rollbackFn == nil {
				logf("restarted oxidns failed readiness (%v); retrying current config without rollback", startErr)
				retried, retryErr := s.startAndVerifyOxiDNS(ctx, logOut)
				if retryErr == nil {
					oxidns = retried
					logf("restarted oxidns on retry (pid=%d)", oxidns.pid())
					_ = status.SetOxiDNSPID(time.Now().UTC(), oxidns.pid())
					req.reply <- nil
					continue
				}
				if ctx.Err() != nil {
					req.reply <- ctx.Err()
					stopBackground()
					unbound.stop(shutdownTimeout)
					return nil
				}
				req.reply <- fmt.Errorf("restart failed (%v) and retry failed (%v)", startErr, retryErr)
				stopBackground()
				unbound.stop(shutdownTimeout)
				return fmt.Errorf("supervisor: restart oxidns without rollback: %w", retryErr)
			}

			rb := req.rollbackFn
			if rb == nil {
				rb = func() error { return render.RollbackOxiDNS(s.cfg, s.paths.OxiDNSYAML) }
			}
			logf("restarted oxidns failed readiness (%v); rolling back to previous config", startErr)
			if rbErr := rb(); rbErr != nil {
				req.reply <- fmt.Errorf("restart failed (%v) and rollback failed (%v)", startErr, rbErr)
				stopBackground()
				unbound.stop(shutdownTimeout)
				return fmt.Errorf("supervisor: restart oxidns rollback: %w", rbErr)
			}
			recovered, recErr := s.startAndVerifyOxiDNS(ctx, logOut)
			if recErr != nil {
				if ctx.Err() != nil {
					req.reply <- ctx.Err()
					stopBackground()
					unbound.stop(shutdownTimeout)
					return nil
				}
				req.reply <- fmt.Errorf("restart failed (%v) and recovery failed (%v)", startErr, recErr)
				stopBackground()
				unbound.stop(shutdownTimeout)
				return fmt.Errorf("supervisor: recover oxidns after rollback: %w", recErr)
			}
			oxidns = recovered
			logf("rolled back oxidns (pid=%d) to previous config", oxidns.pid())
			_ = status.SetOxiDNSPID(time.Now().UTC(), oxidns.pid())
			req.reply <- &render.ValidationFailureError{Err: startErr}
		}
	}
}

func (s *Supervisor) startAndVerifyOxiDNS(ctx context.Context, logOut io.Writer) (*childProcess, error) {
	next, err := startChild("oxidns", logOut, s.cfg.Paths.OxiDNSBin, "start", "-c", s.paths.OxiDNSYAML, "-d", s.cfg.Paths.RunDir)
	if err != nil {
		return nil, err
	}
	checkFn := s.oxidnsReadyCheck()
	if checkFn == nil {
		return next, nil
	}
	addrs := oxiDNSProbeAddrs(s.cfg)
	if err := s.waitChildReadyAddrs(ctx, next, addrs, checkFn, "oxidns"); err != nil {
		next.stop(s.shutdownTimeout())
		return nil, err
	}
	return next, nil
}

func (s *Supervisor) waitChildReady(
	ctx context.Context,
	child *childProcess,
	addr string,
	readyCheck func(ctx context.Context, addr string) error,
	name string,
) error {
	return s.waitChildReadyAddrs(ctx, child, []string{addr}, readyCheck, name)
}

func (s *Supervisor) waitChildReadyAddrs(
	ctx context.Context,
	child *childProcess,
	addrs []string,
	readyCheck func(ctx context.Context, addr string) error,
	name string,
) error {
	timeout := s.readyTimeout()
	deadline := time.Now().Add(timeout)
	for _, addr := range addrs {
		if err := s.waitChildAddrReady(ctx, child, addr, readyCheck, name, timeout, deadline); err != nil {
			return err
		}
	}
	return nil
}

func (s *Supervisor) waitChildAddrReady(
	ctx context.Context,
	child *childProcess,
	addr string,
	readyCheck func(ctx context.Context, addr string) error,
	name string,
	timeout time.Duration,
	deadline time.Time,
) error {
	interval := s.readyInterval()
	timer := time.NewTimer(interval)
	defer timer.Stop()

	var lastErr error
	for {
		select {
		case <-child.done:
			return &ProcessExitError{Name: name, Err: child.exitErr}
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return readinessTimeoutError(name, addr, timeout, lastErr)
		}

		attemptTimeout := min(500*time.Millisecond, remaining)
		attemptCtx, cancelAttempt := context.WithTimeout(ctx, attemptTimeout)
		stopWatch := make(chan struct{})
		go func() {
			select {
			case <-child.done:
				cancelAttempt()
			case <-stopWatch:
			}
		}()

		err := readyCheck(attemptCtx, addr)
		close(stopWatch)
		cancelAttempt()

		if err == nil {
			select {
			case <-child.done:
				return &ProcessExitError{Name: name, Err: child.exitErr}
			default:
				return nil
			}
		}
		lastErr = err

		select {
		case <-child.done:
			return &ProcessExitError{Name: name, Err: child.exitErr}
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		remaining = time.Until(deadline)
		if remaining <= 0 {
			return readinessTimeoutError(name, addr, timeout, lastErr)
		}

		waitFor := min(interval, remaining)
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(waitFor)

		select {
		case <-child.done:
			return &ProcessExitError{Name: name, Err: child.exitErr}
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func readinessTimeoutError(name, addr string, timeout time.Duration, lastErr error) error {
	if lastErr != nil {
		return fmt.Errorf("supervisor: %s failed readiness on %s within %s: %w", name, addr, timeout, lastErr)
	}
	return fmt.Errorf("supervisor: %s failed readiness on %s within %s", name, addr, timeout)
}

func DefaultReadyCheck(ctx context.Context, addr string) error {
	probeCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		probeCtx, cancel = context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
	}
	_, err := probe.ExchangeUDP(probeCtx, addr, "localhost.", probe.TypeA)
	return err
}

func DefaultOxiDNSReadyCheck(ctx context.Context, addr string) error {
	return DefaultReadyCheck(ctx, addr)
}

func oxiDNSProbeAddrs(cfg config.Config) []string {
	port := cfg.DNSPort
	if port <= 0 {
		port = 53
	}
	portStr := strconv.Itoa(port)
	ips := cfg.EffectiveListenIPs()
	if len(ips) == 0 {
		return []string{net.JoinHostPort("127.0.0.1", portStr)}
	}
	addrs := make([]string, 0, len(ips))
	for _, host := range ips {
		if ip, err := netip.ParseAddr(host); err == nil && ip.IsUnspecified() {
			if ip.Is6() {
				host = "::1"
			} else {
				host = "127.0.0.1"
			}
		}
		addrs = append(addrs, net.JoinHostPort(host, portStr))
	}
	return addrs
}

func (s *Supervisor) unboundReadyCheck() func(ctx context.Context, addr string) error {
	if s.ReadyCheck != nil {
		return s.ReadyCheck
	}
	return DefaultReadyCheck
}

func (s *Supervisor) oxidnsReadyCheck() func(ctx context.Context, addr string) error {
	if s.OxiDNSReadyCheck != nil {
		return s.OxiDNSReadyCheck
	}
	if s.cfg.DNSPort > 0 {
		return DefaultOxiDNSReadyCheck
	}
	return nil
}

func (s *Supervisor) logWriter() io.Writer {
	if s.log == nil {
		return os.Stderr
	}
	return s.log
}

func (s *Supervisor) readyTimeout() time.Duration {
	if s.ReadyTimeout <= 0 {
		return defaultReadyTimeout
	}
	return s.ReadyTimeout
}

func (s *Supervisor) readyInterval() time.Duration {
	if s.ReadyInterval <= 0 {
		return defaultReadyInterval
	}
	return s.ReadyInterval
}

func (s *Supervisor) shutdownTimeout() time.Duration {
	if s.ShutdownTimeout <= 0 {
		return defaultShutdownTimeout
	}
	return s.ShutdownTimeout
}

func (s *Supervisor) watchInterval() time.Duration {
	if s.WatchInterval <= 0 {
		return defaultWatchInterval
	}
	return s.WatchInterval
}

func (s *Supervisor) watchDebounce() time.Duration {
	if s.WatchDebounce <= 0 {
		return defaultWatchDebounce
	}
	return s.WatchDebounce
}

func (s *Supervisor) reloadTimeout() time.Duration {
	if s.ReloadTimeout <= 0 {
		return defaultReloadTimeout
	}
	return s.ReloadTimeout
}

func (s *Supervisor) reloadSettle() time.Duration {
	if s.ReloadSettle <= 0 {
		return defaultReloadSettle
	}
	return s.ReloadSettle
}

type childProcess struct {
	name    string
	cmd     *exec.Cmd
	output  *prefixWriter
	done    chan struct{}
	exitErr error
}

func startChild(name string, logOut io.Writer, bin string, args ...string) (*childProcess, error) {
	cmd := exec.Command(bin, args...)
	cmd.SysProcAttr = childSysProcAttr()

	pw := newPrefixWriter(logOut, "["+name+"] ")
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		return nil, err
	}

	cp := &childProcess{
		name:   name,
		cmd:    cmd,
		output: pw,
		done:   make(chan struct{}),
	}

	go func() {
		err := cmd.Wait()
		pw.Flush()
		cp.exitErr = err
		close(cp.done)
	}()

	return cp, nil
}

func (p *childProcess) pid() int {
	if p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

func (p *childProcess) stop(timeout time.Duration) {
	select {
	case <-p.done:
		return
	default:
	}

	p.signalGroup(syscall.SIGTERM)

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-p.done:
		return
	case <-timer.C:
	}

	select {
	case <-p.done:
		return
	default:
	}

	p.signalGroup(syscall.SIGKILL)
	<-p.done
}

func (p *childProcess) signal(sig syscall.Signal) error {
	select {
	case <-p.done:
		return errors.New("process already exited")
	default:
	}
	if p.cmd == nil || p.cmd.Process == nil {
		return errors.New("process not started")
	}
	return p.cmd.Process.Signal(sig)
}

func (p *childProcess) signalGroup(sig syscall.Signal) {
	pid := p.pid()
	if pid <= 0 {
		return
	}
	if err := syscall.Kill(-pid, sig); err != nil && !errors.Is(err, syscall.ESRCH) {
		_ = p.cmd.Process.Signal(sig)
	}
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

type prefixWriter struct {
	mu     sync.Mutex
	dst    io.Writer
	prefix []byte
	buf    []byte
}

func newPrefixWriter(dst io.Writer, prefix string) *prefixWriter {
	return &prefixWriter{
		dst:    dst,
		prefix: []byte(prefix),
	}
}

func (pw *prefixWriter) Write(p []byte) (int, error) {
	pw.mu.Lock()
	defer pw.mu.Unlock()

	pw.buf = append(pw.buf, p...)
	for {
		idx := bytes.IndexByte(pw.buf, '\n')
		if idx < 0 {
			break
		}
		line := pw.buf[:idx+1]
		if err := pw.writePrefixed(line); err != nil {
			return len(p), err
		}
		pw.buf = pw.buf[idx+1:]
	}
	if len(pw.buf) >= maxPrefixLineBytes {
		line := append(pw.buf, '\n')
		pw.buf = nil
		if err := pw.writePrefixed(line); err != nil {
			return len(p), err
		}
	}
	return len(p), nil
}

func (pw *prefixWriter) Flush() {
	pw.mu.Lock()
	defer pw.mu.Unlock()

	if len(pw.buf) == 0 {
		return
	}
	line := append(pw.buf, '\n')
	pw.buf = nil
	_ = pw.writePrefixed(line)
}

func (pw *prefixWriter) writePrefixed(line []byte) error {
	out := make([]byte, 0, len(pw.prefix)+len(line))
	out = append(out, pw.prefix...)
	out = append(out, line...)
	_, err := pw.dst.Write(out)
	return err
}
