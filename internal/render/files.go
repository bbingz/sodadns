package render

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bbingz/sodadns/internal/config"
)

const (
	anchorBootstrapTimeout = 15 * time.Second
	bootValidateTimeout    = 30 * time.Second
	startProbeMaxTimeout   = 20 * time.Second
	startProbePollInterval = 20 * time.Millisecond
)

// ValidationFailureError marks deterministic config or rule-content errors
// (as opposed to transient runtime errors such as timeouts or IO contention).
type ValidationFailureError struct {
	Err error
}

func (e *ValidationFailureError) Error() string {
	if e == nil || e.Err == nil {
		return "validation failed"
	}
	return e.Err.Error()
}

func (e *ValidationFailureError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func IsValidationFailure(err error) bool {
	var target *ValidationFailureError
	return errors.As(err, &target)
}

type RenderedPaths struct {
	UnboundConf string
	OxiDNSYAML  string
	StagedDir   string
	BootMode    string
	LKGReason   string
	LKGFiles    []string
}

var customSeedFiles = []string{
	"force_cn.txt",
	"force_nocn.txt",
	"force_forward.txt",
	"force_ttl_rules.txt",
	"hosts.txt",
	"unbound_custom.conf",
}

var stagedOxiDNSFullOnlyFiles = []string{
	"force_ttl_rules.txt",
	"hosts.txt",
}

var stagedOxiDNSFiles = []string{
	"force_cn.txt",
	"force_nocn.txt",
	"force_forward.txt",
	"force_ttl_rules.txt",
	"hosts.txt",
}

func oxiDNSCandidateFiles(cfg config.Config) []string {
	if cfg.APIEnable {
		return stagedOxiDNSFullOnlyFiles
	}
	return stagedOxiDNSFiles
}

var stagedAllCustomFiles = []string{
	"force_cn.txt",
	"force_nocn.txt",
	"force_forward.txt",
	"force_ttl_rules.txt",
	"hosts.txt",
	"unbound_custom.conf",
}

const lkgCompleteMarker = ".complete"

func LastKnownGoodDir(cfg config.Config) string {
	if cfg.Paths.DataDir == "" {
		return ""
	}
	return filepath.Join(cfg.Paths.DataDir, ".sodadns-lkg", "custom")
}

var ruleSeedFiles = []string{
	"root.hints",
	"geoip.dat",
	"geosite.dat",
}

type datRuleSpec struct {
	name      string
	kind      string
	selectors []string
}

var datRuleSpecs = []datRuleSpec{
	{name: "geoip.dat", kind: "geoip", selectors: []string{"cn"}},
	{name: "geosite.dat", kind: "geosite", selectors: []string{"cn", "geolocation-!cn"}},
}

func Materialize(cfg config.Config) (RenderedPaths, error) {
	if err := prepareDataAndRules(cfg); err != nil {
		return RenderedPaths{}, err
	}

	tmpDir, err := os.MkdirTemp("", "sodadns-materialize-*")
	if err != nil {
		return RenderedPaths{}, fmt.Errorf("render: create materialize staging dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	stageCustom := filepath.Join(tmpDir, "custom")
	_, ttlRules, extraLocal, err := renderIntoDir(cfg, cfg.Paths.CustomDir, tmpDir, stageCustom)
	if err != nil {
		return RenderedPaths{}, err
	}
	return promoteStagedRun(cfg, stageCustom, ttlRules, extraLocal)
}

func MaterializeIfNotLive(cfg config.Config) (RenderedPaths, error) {
	liveYAML := filepath.Join(cfg.Paths.RunDir, "oxidns.yaml")
	if _, err := os.Stat(liveYAML); err == nil {
		return RenderedPaths{}, fmt.Errorf("render: refusing to overwrite existing live configs in %s without validation (use \"sodadns render --validate\" or a separate RUN_DIR)", cfg.Paths.RunDir)
	}
	return Materialize(cfg)
}

func RenderAndValidateReadOnly(ctx context.Context, cfg config.Config) (RenderedPaths, error) {
	for _, dir := range []string{
		cfg.Paths.DataDir,
		cfg.Paths.CustomDir,
		cfg.Paths.RulesDir,
		cfg.Paths.CacheDir,
		cfg.Paths.RunDir,
	} {
		if dir == "" {
			return RenderedPaths{}, errors.New("render: required directory path is empty")
		}
	}

	tmpDir, err := os.MkdirTemp("", "sodadns-render-*")
	if err != nil {
		return RenderedPaths{}, fmt.Errorf("render: create render staging dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	customSrc := filepath.Join(tmpDir, "custom-src")
	if err := stageReadOnlyCustomSource(cfg, customSrc); err != nil {
		return RenderedPaths{}, err
	}

	stageRules := filepath.Join(tmpDir, "rules")
	if err := stageReadOnlyRules(ctx, cfg, stageRules); err != nil {
		return RenderedPaths{}, err
	}

	stageCfg := cfg
	stageCfg.Paths.RulesDir = stageRules
	if info, statErr := os.Stat(cfg.Paths.RunDir); statErr != nil {
		if !errors.Is(statErr, os.ErrNotExist) {
			return RenderedPaths{}, fmt.Errorf("render: stat run dir %q: %w", cfg.Paths.RunDir, statErr)
		}
		stageCfg.Paths.RunDir = tmpDir
	} else if !info.IsDir() {
		return RenderedPaths{}, fmt.Errorf("render: expected directory at %q, found file", cfg.Paths.RunDir)
	}
	if cfg.CachePersist {
		if info, statErr := os.Stat(cfg.Paths.CacheDir); statErr != nil {
			if !errors.Is(statErr, os.ErrNotExist) {
				return RenderedPaths{}, fmt.Errorf("render: stat cache dir %q: %w", cfg.Paths.CacheDir, statErr)
			}
		} else if !info.IsDir() {
			return RenderedPaths{}, fmt.Errorf("render: expected directory at %q, found file", cfg.Paths.CacheDir)
		}
		tmpCache := filepath.Join(tmpDir, "cache")
		if err := os.MkdirAll(tmpCache, 0o755); err != nil {
			return RenderedPaths{}, fmt.Errorf("render: create temp cache dir: %w", err)
		}
		stageCfg.Paths.CacheDir = tmpCache
	}

	stageCustom := filepath.Join(tmpDir, "custom")
	tmpPaths, _, _, err := renderIntoDir(stageCfg, customSrc, tmpDir, stageCustom)
	if err != nil {
		return RenderedPaths{}, err
	}
	if err := validateRenderedInTempDir(ctx, stageCfg, tmpPaths, tmpDir); err != nil {
		return RenderedPaths{}, err
	}

	return RenderedPaths{
		UnboundConf: filepath.Join(cfg.Paths.RunDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(cfg.Paths.RunDir, "oxidns.yaml"),
		StagedDir:   OxiDNSCustomDir(cfg),
	}, nil
}

func stageReadOnlyCustomSource(cfg config.Config, dstDir string) error {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return fmt.Errorf("render: create read-only custom staging dir %q: %w", dstDir, err)
	}
	for _, name := range stagedAllCustomFiles {
		dst := filepath.Join(dstDir, name)
		src := filepath.Join(cfg.Paths.CustomDir, name)
		info, err := os.Lstat(src)
		if err == nil {
			if info.IsDir() {
				return fmt.Errorf("render: expected file at %q, found directory", src)
			}
			if err := copyOptionalFileAtomic(src, dst, 0o644); err != nil {
				return err
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("render: stat %q: %w", src, err)
		}

		if cfg.Paths.DefaultsDir != "" {
			defSrc := filepath.Join(cfg.Paths.DefaultsDir, name)
			defInfo, defErr := os.Stat(defSrc)
			if defErr == nil && !defInfo.IsDir() {
				if err := copyFileAtomic(defSrc, dst, 0o644); err != nil {
					return fmt.Errorf("render: stage default %q: %w", defSrc, err)
				}
				continue
			}
			if defErr != nil && !errors.Is(defErr, os.ErrNotExist) {
				return fmt.Errorf("render: stat default %q: %w", defSrc, defErr)
			}
		}

		if err := writeFileAtomic(dst, nil, 0o644); err != nil {
			return fmt.Errorf("render: create empty staged custom file %q: %w", dst, err)
		}
	}
	return nil
}

func stageReadOnlyRules(ctx context.Context, cfg config.Config, dstDir string) error {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return fmt.Errorf("render: create read-only rules staging dir %q: %w", dstDir, err)
	}

	requiredRules := []string{"root.hints"}
	if cfg.CNAuto {
		requiredRules = append(requiredRules, "geoip.dat", "geosite.dat")
	}
	for _, name := range requiredRules {
		liveDst := filepath.Join(cfg.Paths.RulesDir, name)
		src, _, err := effectiveRuleSource(cfg.Paths.DefaultsDir, name, liveDst)
		if err != nil {
			return err
		}
		if src == "" {
			return fmt.Errorf("render: required rule file missing: %q (defaults dir: %q)", liveDst, cfg.Paths.DefaultsDir)
		}
		info, err := os.Stat(src)
		if err != nil {
			return fmt.Errorf("render: stat rule file %q: %w", src, err)
		}
		if info.IsDir() {
			return fmt.Errorf("render: required rule file %q is a directory", src)
		}
		if info.Size() == 0 {
			return fmt.Errorf("render: required rule file %q is empty", src)
		}

		stagePath := filepath.Join(dstDir, name)
		if strings.HasSuffix(name, ".dat") {
			if err := symlinkOrCopyReadOnly(src, stagePath); err != nil {
				return fmt.Errorf("render: stage rule %q: %w", name, err)
			}
		} else {
			if err := copyFileAtomic(src, stagePath, 0o644); err != nil {
				return fmt.Errorf("render: stage rule %q: %w", name, err)
			}
		}
	}

	if cfg.DNSSEC {
		src, _, err := resolveRootKeySource(cfg)
		if err != nil {
			return err
		}
		stageKey := filepath.Join(dstDir, "root.key")
		if src != "" {
			if err := copyFileAtomic(src, stageKey, 0o644); err != nil {
				return fmt.Errorf("render: stage root.key from %q: %w", src, err)
			}
		} else {
			if err := bootstrapRootKeyTo(ctx, cfg, stageKey); err != nil {
				return err
			}
		}
	}

	return nil
}

func symlinkOrCopyReadOnly(src, dst string) error {
	absSrc, err := filepath.Abs(src)
	if err == nil {
		if err := os.Symlink(absSrc, dst); err == nil {
			return nil
		}
	}
	return copyFileAtomic(src, dst, 0o644)
}

func PrepareForRun(ctx context.Context, cfg config.Config, skipValidate bool, log io.Writer) (RenderedPaths, error) {
	if cfg.Paths.RunDir != "" {
		sweepTempStagingDirs(cfg.Paths.RunDir)
		_ = os.Remove(filepath.Join(cfg.Paths.RunDir, "status.json"))
	}
	if skipValidate {
		paths, err := Materialize(cfg)
		if err != nil {
			return RenderedPaths{}, err
		}
		paths.BootMode = "normal"
		return paths, nil
	}
	if err := prepareDataAndRules(cfg); err != nil {
		return RenderedPaths{}, err
	}

	primaryCtx, primaryCancel := context.WithTimeout(ctx, bootValidateTimeout)
	defer primaryCancel()

	if cfg.CNAuto {
		if err := healDatRules(primaryCtx, cfg, log); err != nil {
			return RenderedPaths{}, err
		}
	}

	tmpDir, err := os.MkdirTemp(cfg.Paths.RunDir, ".tmp-materialize-*")
	if err != nil {
		return RenderedPaths{}, fmt.Errorf("render: create boot staging dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	stageCustom := filepath.Join(tmpDir, "custom")
	tmpPaths, ttlRules, extraLocal, renderErr := renderIntoDir(cfg, cfg.Paths.CustomDir, tmpDir, stageCustom)
	var valErr error
	if renderErr != nil {
		valErr = renderErr
	} else {
		valErr = validateUnboundAndOxiDNS(primaryCtx, cfg, tmpPaths)
	}
	if valErr == nil {
		paths, err := promoteStagedRun(cfg, stageCustom, ttlRules, extraLocal)
		if err != nil {
			return RenderedPaths{}, err
		}
		paths.BootMode = "normal"
		if err := SaveLastKnownGoodAll(cfg, paths.StagedDir); err != nil && log != nil {
			fmt.Fprintf(log, "[render] warning: failed to save last-known-good snapshot: %v\n", err)
		}
		return paths, nil
	}

	if ctx.Err() == nil && hasLastKnownGood(cfg) {
		lkgDir := LastKnownGoodDir(cfg)
		redactedReason := config.RedactSecretsInText(valErr.Error())
		if log != nil {
			fmt.Fprintf(log, "[render] WARNING: custom config validation failed (%s); falling back to persisted last-known-good snapshot in %s (fix files in %s to apply new edits)\n", redactedReason, lkgDir, cfg.Paths.CustomDir)
		}
		lkgCtx, lkgCancel := context.WithTimeout(ctx, bootValidateTimeout)
		defer lkgCancel()

		lkgTmp, mkErr := os.MkdirTemp(cfg.Paths.RunDir, ".tmp-lkg-*")
		if mkErr == nil {
			defer os.RemoveAll(lkgTmp)
			lkgCustom := filepath.Join(lkgTmp, "custom")
			lkgPaths, lkgTTL, lkgLocal, lkgRenderErr := renderIntoDir(cfg, lkgDir, lkgTmp, lkgCustom)
			if lkgRenderErr == nil {
				if lkgValErr := validateUnboundAndOxiDNS(lkgCtx, cfg, lkgPaths); lkgValErr == nil {
					paths, err := promoteStagedRun(cfg, lkgCustom, lkgTTL, lkgLocal)
					if err != nil {
						return RenderedPaths{}, err
					}
					paths.BootMode = "lkg_fallback"
					paths.LKGReason = redactedReason
					paths.LKGFiles = listPresentCustomFiles(lkgDir)
					return paths, nil
				} else {
					return RenderedPaths{}, fmt.Errorf("%w (last-known-good fallback also failed: %v)", valErr, lkgValErr)
				}
			}
			return RenderedPaths{}, fmt.Errorf("%w (last-known-good fallback render failed: %v)", valErr, lkgRenderErr)
		}
	}

	return RenderedPaths{}, valErr
}

func prepareDataAndRules(cfg config.Config) error {
	dirs := []string{
		cfg.Paths.DataDir,
		cfg.Paths.CustomDir,
		cfg.Paths.RulesDir,
		cfg.Paths.CacheDir,
		cfg.Paths.RunDir,
	}
	for _, dir := range dirs {
		if dir == "" {
			return errors.New("render: required directory path is empty")
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("render: create directory %q: %w", dir, err)
		}
	}

	for _, name := range customSeedFiles {
		dst := filepath.Join(cfg.Paths.CustomDir, name)
		if err := seedFileIfMissing(cfg.Paths.DefaultsDir, name, dst, true); err != nil {
			return err
		}
	}

	for _, name := range ruleSeedFiles {
		dst := filepath.Join(cfg.Paths.RulesDir, name)
		if err := seedOrRefreshRuleFile(cfg.Paths.DefaultsDir, name, dst); err != nil {
			return err
		}
	}

	if cfg.DNSSEC {
		if err := ensureRootKey(cfg); err != nil {
			return err
		}
	}

	requiredRules := []string{"root.hints"}
	if cfg.CNAuto {
		requiredRules = append(requiredRules, "geoip.dat", "geosite.dat")
	}
	if cfg.DNSSEC {
		requiredRules = append(requiredRules, "root.key")
	}
	for _, name := range requiredRules {
		path := filepath.Join(cfg.Paths.RulesDir, name)
		info, err := os.Stat(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("render: required rule file missing: %q (defaults dir: %q)", path, cfg.Paths.DefaultsDir)
			}
			return fmt.Errorf("render: stat rule file %q: %w", path, err)
		}
		if info.IsDir() {
			return fmt.Errorf("render: required rule file %q is a directory", path)
		}
		if info.Size() == 0 {
			return fmt.Errorf("render: required rule file %q is empty", path)
		}
	}
	return nil
}

func renderIntoDir(cfg config.Config, srcCustomDir, targetDir, targetCustomDir string) (RenderedPaths, TTLSets, []string, error) {
	if err := syncCustomFileSet(srcCustomDir, targetCustomDir, stagedAllCustomFiles); err != nil {
		return RenderedPaths{}, TTLSets{}, nil, err
	}
	ttlRules, err := ParseTTLRulesFile(filepath.Join(targetCustomDir, "force_ttl_rules.txt"))
	if err != nil {
		return RenderedPaths{}, TTLSets{}, nil, &ValidationFailureError{Err: fmt.Errorf("render: parse force_ttl_rules.txt: %w", err)}
	}
	extraLocal := ParseUnboundCustomLocalDomainsWithBaseDir(filepath.Join(targetCustomDir, "unbound_custom.conf"), cfg.Paths.RunDir)

	paths := RenderedPaths{
		UnboundConf: filepath.Join(targetDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(targetDir, "oxidns.yaml"),
		StagedDir:   targetCustomDir,
	}
	if err := writeFileAtomic(paths.UnboundConf, []byte(RenderUnboundConfigWithCustomDir(cfg, targetCustomDir)), 0o644); err != nil {
		return RenderedPaths{}, TTLSets{}, nil, fmt.Errorf("render: write unbound config: %w", err)
	}
	if err := writeFileAtomic(paths.OxiDNSYAML, []byte(RenderOxiDNSConfigWithOptions(cfg, ttlRules, targetCustomDir, extraLocal)), 0o600); err != nil {
		return RenderedPaths{}, TTLSets{}, nil, fmt.Errorf("render: write oxidns config: %w", err)
	}
	return paths, ttlRules, extraLocal, nil
}

func promoteStagedRun(cfg config.Config, stageCustomDir string, ttlRules TTLSets, extraLocal []string) (RenderedPaths, error) {
	activeCustom := OxiDNSCustomDir(cfg)
	if err := syncCustomFileSet(stageCustomDir, activeCustom, stagedAllCustomFiles); err != nil {
		return RenderedPaths{}, fmt.Errorf("render: promote staged custom files: %w", err)
	}
	paths := RenderedPaths{
		UnboundConf: filepath.Join(cfg.Paths.RunDir, "unbound.conf"),
		OxiDNSYAML:  filepath.Join(cfg.Paths.RunDir, "oxidns.yaml"),
		StagedDir:   activeCustom,
	}
	if err := writeFileAtomic(paths.UnboundConf, []byte(RenderUnboundConfigWithCustomDir(cfg, activeCustom)), 0o644); err != nil {
		return RenderedPaths{}, fmt.Errorf("render: write unbound config: %w", err)
	}
	if err := writeFileAtomic(paths.OxiDNSYAML, []byte(RenderOxiDNSConfigWithOptions(cfg, ttlRules, activeCustom, extraLocal)), 0o600); err != nil {
		return RenderedPaths{}, fmt.Errorf("render: write oxidns config: %w", err)
	}
	return paths, nil
}

func SaveLastKnownGoodAll(cfg config.Config, srcCustomDir string) error {
	return saveLastKnownGoodFiles(cfg, srcCustomDir, stagedAllCustomFiles, true)
}

func SaveLastKnownGoodUnbound(cfg config.Config) error {
	return saveLastKnownGoodFiles(cfg, OxiDNSCustomDir(cfg), []string{"unbound_custom.conf"}, false)
}

func SaveLastKnownGoodOxiDNS(cfg config.Config) error {
	return saveLastKnownGoodFiles(cfg, OxiDNSCustomDir(cfg), oxiDNSCandidateFiles(cfg), false)
}

func SaveLastKnownGoodProvider(cfg config.Config, fileName string) error {
	if fileName == "" {
		return nil
	}
	return saveLastKnownGoodFiles(cfg, OxiDNSCustomDir(cfg), []string{fileName}, false)
}

func saveLastKnownGoodFiles(cfg config.Config, srcCustomDir string, files []string, allowCreate bool) error {
	lkgDir := LastKnownGoodDir(cfg)
	if lkgDir == "" || len(files) == 0 {
		return nil
	}
	if !allowCreate && !hasLastKnownGood(cfg) {
		return nil
	}
	marker := filepath.Join(lkgDir, lkgCompleteMarker)
	if err := os.Remove(marker); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("render: clear lkg marker: %w", err)
	}
	if err := syncCustomFileSet(srcCustomDir, lkgDir, files); err != nil {
		return err
	}
	return writeFileAtomic(marker, []byte("ok\n"), 0o644)
}

func hasLastKnownGood(cfg config.Config) bool {
	lkgDir := LastKnownGoodDir(cfg)
	if lkgDir == "" {
		return false
	}
	st, err := os.Stat(filepath.Join(lkgDir, lkgCompleteMarker))
	return err == nil && !st.IsDir()
}

func listPresentCustomFiles(dir string) []string {
	var files []string
	for _, name := range stagedAllCustomFiles {
		info, err := os.Stat(filepath.Join(dir, name))
		if err == nil && !info.IsDir() {
			files = append(files, name)
		}
	}
	slices.Sort(files)
	return files
}

func sweepTempStagingDirs(runDir string) {
	entries, err := os.ReadDir(runDir)
	if err != nil {
		return
	}
	prefixes := []string{
		".tmp-probe-",
		".tmp-stage-",
		".tmp-provider-",
		".tmp-materialize-",
		".tmp-render-",
		".tmp-unbound-",
		".tmp-lkg-",
		".tmp-datcheck-",
		".tmp-ruleupdate-",
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".tmp-status-") {
			_ = os.RemoveAll(filepath.Join(runDir, name))
			continue
		}
		if !entry.IsDir() {
			continue
		}
		for _, pfx := range prefixes {
			if strings.HasPrefix(name, pfx) {
				_ = os.RemoveAll(filepath.Join(runDir, name))
				break
			}
		}
	}
}

func ValidateRendered(ctx context.Context, cfg config.Config, paths RenderedPaths) error {
	return validateRenderedInTempDir(ctx, cfg, paths, cfg.Paths.RunDir)
}

func validateRenderedInTempDir(ctx context.Context, cfg config.Config, paths RenderedPaths, datTempParent string) error {
	if err := validateUnbound(ctx, cfg, paths); err != nil {
		return err
	}
	if cfg.CNAuto {
		if err := validateDatRulesInDir(ctx, cfg, datTempParent); err != nil {
			return err
		}
	}
	return validateOxiDNSConfigAndLoad(ctx, cfg, paths)
}

func validateUnboundAndOxiDNS(ctx context.Context, cfg config.Config, paths RenderedPaths) error {
	if err := validateUnbound(ctx, cfg, paths); err != nil {
		return err
	}
	return validateOxiDNSConfigAndLoad(ctx, cfg, paths)
}

func healDatRules(ctx context.Context, cfg config.Config, log io.Writer) error {
	for _, spec := range datRuleSpecs {
		if err := validateOneDatRule(ctx, cfg, spec); err != nil {
			if ctx.Err() != nil || !hasDefaultFile(cfg.Paths.DefaultsDir, spec.name) {
				return err
			}
			if log != nil {
				fmt.Fprintf(log, "[render] warning: %s validation failed (%v); restoring %s from %s and retrying\n", spec.name, err, spec.name, cfg.Paths.DefaultsDir)
			}
			src := filepath.Join(cfg.Paths.DefaultsDir, spec.name)
			dst := filepath.Join(cfg.Paths.RulesDir, spec.name)
			if copyErr := copyFileAtomic(src, dst, 0o644); copyErr != nil {
				return fmt.Errorf("%w (heal restore %s failed: %v)", err, spec.name, copyErr)
			}
			if retryErr := validateOneDatRule(ctx, cfg, spec); retryErr != nil {
				return retryErr
			}
			if log != nil {
				fmt.Fprintf(log, "[render] healed %s from %s; export-dat passed\n", spec.name, cfg.Paths.DefaultsDir)
			}
		}
	}
	return nil
}

func ValidateAndHeal(ctx context.Context, cfg config.Config, paths RenderedPaths, log io.Writer) error {
	if err := validateUnbound(ctx, cfg, paths); err != nil {
		return err
	}
	if cfg.CNAuto {
		if err := healDatRules(ctx, cfg, log); err != nil {
			return err
		}
	}
	return validateOxiDNSConfigAndLoad(ctx, cfg, paths)
}

type StagedOxiDNS struct {
	stageDir          string
	stageCustom       string
	stageYAML         string
	dstPath           string
	runDir            string
	activeCustom      string
	candidateFiles    []string
	syncFromCustomDir bool
	promoted          bool
}

func (s *StagedOxiDNS) Promote(cfg config.Config) error {
	if s == nil || s.stageYAML == "" {
		return errors.New("render: staged oxidns config is nil")
	}
	if s.promoted {
		return errors.New("render: staged oxidns config already promoted")
	}
	if err := backupActiveOxiDNS(cfg, s.dstPath); err != nil {
		return fmt.Errorf("render: backup active oxidns config: %w", err)
	}
	if s.syncFromCustomDir {
		if err := syncCustomFileSet(s.stageCustom, s.activeCustom, s.candidateFiles); err != nil {
			_ = RollbackOxiDNS(cfg, s.dstPath)
			return fmt.Errorf("render: promote staged custom files: %w", err)
		}
	}
	if err := os.Rename(s.stageYAML, s.dstPath); err != nil {
		_ = RollbackOxiDNS(cfg, s.dstPath)
		return fmt.Errorf("render: install validated oxidns config: %w", err)
	}
	s.promoted = true
	return nil
}

func (s *StagedOxiDNS) Close() error {
	if s == nil || s.stageDir == "" {
		return nil
	}
	dir := s.stageDir
	s.stageDir = ""
	return os.RemoveAll(dir)
}

func PrepareStagedOxiDNS(ctx context.Context, cfg config.Config, dstPath string) (*StagedOxiDNS, error) {
	return prepareStagedOxiDNS(ctx, cfg, dstPath, true)
}

func PrepareStagedOxiDNSFromActive(ctx context.Context, cfg config.Config, dstPath string) (*StagedOxiDNS, error) {
	return prepareStagedOxiDNS(ctx, cfg, dstPath, false)
}

func prepareStagedOxiDNS(ctx context.Context, cfg config.Config, dstPath string, syncFromCustomDir bool) (*StagedOxiDNS, error) {
	if dstPath == "" {
		return nil, errors.New("render: oxidns destination path is empty")
	}
	runDir := cfg.Paths.RunDir
	if runDir == "" {
		runDir = filepath.Dir(dstPath)
	}
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return nil, fmt.Errorf("render: create run dir: %w", err)
	}

	stageDir, err := os.MkdirTemp(runDir, ".tmp-stage-*")
	if err != nil {
		return nil, fmt.Errorf("render: create staging dir: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(stageDir)
		}
	}()

	activeCustom := OxiDNSCustomDir(cfg)
	if err := os.MkdirAll(activeCustom, 0o755); err != nil {
		return nil, fmt.Errorf("render: create active custom dir: %w", err)
	}

	stageCustom := filepath.Join(stageDir, "custom")
	if err := os.MkdirAll(stageCustom, 0o755); err != nil {
		return nil, fmt.Errorf("render: create staged custom dir: %w", err)
	}
	for _, name := range stagedAllCustomFiles {
		src := filepath.Join(activeCustom, name)
		if _, err := os.Stat(src); errors.Is(err, os.ErrNotExist) {
			src = filepath.Join(cfg.Paths.CustomDir, name)
		}
		if err := copyOptionalFileAtomic(src, filepath.Join(stageCustom, name), 0o644); err != nil {
			return nil, err
		}
	}
	candidateFiles := oxiDNSCandidateFiles(cfg)
	if syncFromCustomDir {
		if err := syncCustomFileSet(cfg.Paths.CustomDir, stageCustom, candidateFiles); err != nil {
			return nil, err
		}
	}

	ttlRules, err := ParseTTLRulesFile(filepath.Join(stageCustom, "force_ttl_rules.txt"))
	if err != nil {
		return nil, &ValidationFailureError{Err: fmt.Errorf("render: parse force_ttl_rules.txt: %w", err)}
	}
	extraLocal := ParseUnboundCustomLocalDomainsWithBaseDir(filepath.Join(stageCustom, "unbound_custom.conf"), runDir)

	stageYAML := filepath.Join(stageDir, "oxidns.yaml")
	rendered := RenderOxiDNSConfigWithOptions(cfg, ttlRules, activeCustom, extraLocal)
	if err := writeFileAtomic(stageYAML, []byte(rendered), 0o600); err != nil {
		return nil, fmt.Errorf("render: write staged oxidns config: %w", err)
	}

	if err := runValidator(ctx, "oxidns check", cfg.Paths.OxiDNSBin, "check", "-c", stageYAML, "-d", runDir); err != nil {
		return nil, wrapValidationErr(ctx, err)
	}
	if err := probeOxiDNSStart(ctx, cfg, ttlRules, extraLocal, stageCustom, stageDir); err != nil {
		return nil, err
	}

	cleanup = false
	return &StagedOxiDNS{
		stageDir:          stageDir,
		stageCustom:       stageCustom,
		stageYAML:         stageYAML,
		dstPath:           dstPath,
		runDir:            runDir,
		activeCustom:      activeCustom,
		candidateFiles:    candidateFiles,
		syncFromCustomDir: syncFromCustomDir,
	}, nil
}

func StageAndValidateOxiDNS(ctx context.Context, cfg config.Config, dstPath string) error {
	staged, err := PrepareStagedOxiDNS(ctx, cfg, dstPath)
	if err != nil {
		return err
	}
	defer staged.Close()
	return staged.Promote(cfg)
}

func StageAndValidateOxiDNSFromActive(ctx context.Context, cfg config.Config, dstPath string) error {
	staged, err := PrepareStagedOxiDNSFromActive(ctx, cfg, dstPath)
	if err != nil {
		return err
	}
	defer staged.Close()
	return staged.Promote(cfg)
}

func StageAndValidateProviderFile(ctx context.Context, cfg config.Config, fileName string) error {
	if fileName == "" {
		return errors.New("render: provider file name is empty")
	}
	runDir := cfg.Paths.RunDir
	if runDir == "" {
		return errors.New("render: RUN_DIR is empty")
	}
	activeCustom := OxiDNSCustomDir(cfg)
	if err := os.MkdirAll(activeCustom, 0o755); err != nil {
		return fmt.Errorf("render: create active custom dir: %w", err)
	}

	stageDir, err := os.MkdirTemp(runDir, ".tmp-provider-*")
	if err != nil {
		return fmt.Errorf("render: create provider staging dir: %w", err)
	}
	defer os.RemoveAll(stageDir)

	stageCustom := filepath.Join(stageDir, "custom")
	if err := os.MkdirAll(stageCustom, 0o755); err != nil {
		return fmt.Errorf("render: create provider staged custom dir: %w", err)
	}
	for _, name := range stagedAllCustomFiles {
		src := filepath.Join(activeCustom, name)
		if _, err := os.Stat(src); errors.Is(err, os.ErrNotExist) {
			src = filepath.Join(cfg.Paths.CustomDir, name)
		}
		if err := copyOptionalFileAtomic(src, filepath.Join(stageCustom, name), 0o644); err != nil {
			return err
		}
	}

	candidateSrc := filepath.Join(cfg.Paths.CustomDir, fileName)
	candidateDst := filepath.Join(stageCustom, fileName)
	if err := copyOptionalFileAtomic(candidateSrc, candidateDst, 0o644); err != nil {
		return err
	}

	ttlRules, err := ParseTTLRulesFile(filepath.Join(stageCustom, "force_ttl_rules.txt"))
	if err != nil {
		return &ValidationFailureError{Err: fmt.Errorf("render: parse active force_ttl_rules.txt: %w", err)}
	}
	extraLocal := ParseUnboundCustomLocalDomainsWithBaseDir(filepath.Join(stageCustom, "unbound_custom.conf"), runDir)
	if err := probeOxiDNSStart(ctx, cfg, ttlRules, extraLocal, stageCustom, stageDir); err != nil {
		return err
	}

	prevDir := activeCustom + ".prev"
	if err := os.MkdirAll(prevDir, 0o755); err != nil {
		return fmt.Errorf("render: create provider backup dir: %w", err)
	}
	if err := copyOptionalFileAtomic(filepath.Join(activeCustom, fileName), filepath.Join(prevDir, fileName), 0o644); err != nil {
		return fmt.Errorf("render: backup active %s: %w", fileName, err)
	}
	if err := copyOptionalFileAtomic(candidateDst, filepath.Join(activeCustom, fileName), 0o644); err != nil {
		return fmt.Errorf("render: promote validated %s: %w", fileName, err)
	}
	return nil
}

func StageAndValidateUnbound(ctx context.Context, cfg config.Config, dstConfPath string) (localDomainsChanged bool, err error) {
	if dstConfPath == "" {
		return false, errors.New("render: unbound destination path is empty")
	}
	runDir := cfg.Paths.RunDir
	if runDir == "" {
		runDir = filepath.Dir(dstConfPath)
	}
	activeCustom := OxiDNSCustomDir(cfg)
	if err := os.MkdirAll(activeCustom, 0o755); err != nil {
		return false, fmt.Errorf("render: create active custom dir: %w", err)
	}

	stageDir, err := os.MkdirTemp(runDir, ".tmp-unbound-*")
	if err != nil {
		return false, fmt.Errorf("render: create unbound staging dir: %w", err)
	}
	defer os.RemoveAll(stageDir)

	stageCustom := filepath.Join(stageDir, "custom")
	if err := os.MkdirAll(stageCustom, 0o755); err != nil {
		return false, fmt.Errorf("render: create staged custom dir: %w", err)
	}
	candidateFile := filepath.Join(stageCustom, "unbound_custom.conf")
	if err := copyOptionalFileAtomic(filepath.Join(cfg.Paths.CustomDir, "unbound_custom.conf"), candidateFile, 0o644); err != nil {
		return false, err
	}

	stageConf := filepath.Join(stageDir, "unbound.conf")
	if err := writeFileAtomic(stageConf, []byte(RenderUnboundConfigWithCustomDir(cfg, stageCustom)), 0o644); err != nil {
		return false, fmt.Errorf("render: write staged unbound config: %w", err)
	}
	if err := ValidateUnboundFile(ctx, cfg, stageConf); err != nil {
		return false, err
	}

	oldLocal := ParseUnboundCustomLocalDomainsWithBaseDir(filepath.Join(activeCustom, "unbound_custom.conf"), runDir)
	newLocal := ParseUnboundCustomLocalDomainsWithBaseDir(candidateFile, runDir)
	localDomainsChanged = !reflect.DeepEqual(oldLocal, newLocal)

	if err := copyOptionalFileAtomic(candidateFile, filepath.Join(activeCustom, "unbound_custom.conf"), 0o644); err != nil {
		return false, fmt.Errorf("render: promote staged unbound_custom.conf: %w", err)
	}
	if err := writeFileAtomic(dstConfPath, []byte(RenderUnboundConfigWithCustomDir(cfg, activeCustom)), 0o644); err != nil {
		return false, fmt.Errorf("render: write active unbound config: %w", err)
	}
	return localDomainsChanged, nil
}

func RollbackOxiDNS(cfg config.Config, dstPath string) error {
	activeCustom := OxiDNSCustomDir(cfg)
	prevCustom := activeCustom + ".prev"
	if info, err := os.Stat(prevCustom); err == nil && info.IsDir() {
		if err := syncCustomFileSet(prevCustom, activeCustom, oxiDNSCandidateFiles(cfg)); err != nil {
			return fmt.Errorf("render: restore previous custom files: %w", err)
		}
	}
	prevYAML := dstPath + ".prev"
	if info, err := os.Stat(prevYAML); err == nil && !info.IsDir() {
		if err := copyFileAtomic(prevYAML, dstPath, 0o600); err != nil {
			return fmt.Errorf("render: restore previous oxidns.yaml: %w", err)
		}
		return nil
	}
	return errors.New("render: no previous oxidns snapshot available for rollback")
}

func RollbackProviderFile(cfg config.Config, fileName string) error {
	activeCustom := OxiDNSCustomDir(cfg)
	prevFile := filepath.Join(activeCustom+".prev", fileName)
	if info, err := os.Stat(prevFile); err != nil || info.IsDir() {
		return fmt.Errorf("render: no previous snapshot for %s", fileName)
	}
	return copyFileAtomic(prevFile, filepath.Join(activeCustom, fileName), 0o644)
}

func ValidateUnboundFile(ctx context.Context, cfg config.Config, confPath string) error {
	err := runValidator(ctx, "unbound-checkconf", cfg.Paths.UnboundCheckBin, confPath)
	if err != nil {
		return wrapValidationErr(ctx, err)
	}
	return nil
}

func validateUnbound(ctx context.Context, cfg config.Config, paths RenderedPaths) error {
	return ValidateUnboundFile(ctx, cfg, paths.UnboundConf)
}

func validateOxiDNSConfigAndLoad(ctx context.Context, cfg config.Config, paths RenderedPaths) error {
	workDir := filepath.Dir(paths.OxiDNSYAML)
	if workDir == "" || workDir == "." {
		workDir = cfg.Paths.RunDir
	}
	if err := runValidator(ctx, "oxidns check", cfg.Paths.OxiDNSBin, "check", "-c", paths.OxiDNSYAML, "-d", workDir); err != nil {
		return wrapValidationErr(ctx, err)
	}
	stagedDir := paths.StagedDir
	if stagedDir == "" {
		stagedDir = OxiDNSCustomDir(cfg)
	}
	ttlRules, err := ParseTTLRulesFile(filepath.Join(stagedDir, "force_ttl_rules.txt"))
	if err != nil {
		return &ValidationFailureError{Err: fmt.Errorf("render: parse force_ttl_rules.txt: %w", err)}
	}
	extraLocal := ParseUnboundCustomLocalDomainsWithBaseDir(filepath.Join(stagedDir, "unbound_custom.conf"), cfg.Paths.RunDir)
	probeDir, err := os.MkdirTemp(workDir, ".tmp-probe-*")
	if err != nil {
		return fmt.Errorf("render: create oxidns probe dir: %w", err)
	}
	defer os.RemoveAll(probeDir)

	return probeOxiDNSStart(ctx, cfg, ttlRules, extraLocal, stagedDir, probeDir)
}

func probeOxiDNSStart(ctx context.Context, cfg config.Config, ttlRules TTLSets, extraLocal []string, candidateCustomDir, stageDir string) error {
	for attempt := range 2 {
		err := probeOxiDNSStartOnce(ctx, cfg, ttlRules, extraLocal, candidateCustomDir, stageDir)
		if err == nil {
			return nil
		}
		if attempt == 0 && !IsValidationFailure(err) && ctx.Err() == nil {
			continue
		}
		return err
	}
	return nil
}

func probeOxiDNSStartOnce(ctx context.Context, cfg config.Config, ttlRules TTLSets, extraLocal []string, candidateCustomDir, stageDir string) error {
	dnsPort, err := reserveLoopbackDualPort()
	if err != nil {
		return fmt.Errorf("render: allocate probe dns port: %w", err)
	}
	apiPort, err := reserveLoopbackTCPPort()
	if err != nil {
		return fmt.Errorf("render: allocate probe api port: %w", err)
	}

	probeCfg := cfg
	probeCfg.ListenAddr = "127.0.0.1"
	probeCfg.ListenAddrs = []string{"127.0.0.1"}
	probeCfg.DNSPort = dnsPort
	probeCfg.APIEnable = true
	probeCfg.APIListen = net.JoinHostPort("127.0.0.1", strconv.Itoa(apiPort))
	probeCfg.CachePersist = false
	probeCfg.Update = config.UpdateNo
	probeCfg.LogLevel = config.LogError
	if !cfg.APIEnable {
		probeCfg.APIUser = ""
		probeCfg.APIPass = ""
		probeCfg.APIWebUI = false
	}

	probeYAMLPath := filepath.Join(stageDir, "probe.yaml")
	probeYAML := RenderOxiDNSConfigWithOptions(probeCfg, ttlRules, candidateCustomDir, extraLocal)
	if err := writeFileAtomic(probeYAMLPath, []byte(probeYAML), 0o600); err != nil {
		return fmt.Errorf("render: write probe oxidns config: %w", err)
	}
	if err := runValidator(ctx, "oxidns check", cfg.Paths.OxiDNSBin, "check", "-c", probeYAMLPath, "-d", stageDir); err != nil {
		return wrapValidationErr(ctx, err)
	}

	probeCtx, cancel := context.WithTimeout(ctx, startProbeMaxTimeout)
	defer cancel()

	cmd := exec.Command(cfg.Paths.OxiDNSBin, "start", "-c", probeYAMLPath, "-d", stageDir)
	attr := &syscall.SysProcAttr{Setpgid: true}
	setProbePdeathsig(attr)
	cmd.SysProcAttr = attr
	var outBuf lockedBuffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("oxidns start probe: %w", err)
	}

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- cmd.Wait()
	}()

	stopChild := func() {
		pid := cmd.Process.Pid
		if pid > 0 {
			_ = syscall.Kill(-pid, syscall.SIGTERM)
		}
		select {
		case <-doneCh:
			return
		case <-time.After(1 * time.Second):
		}
		if pid > 0 {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
		}
		<-doneCh
	}

	client := newLoopbackHTTPClient()
	if tr, ok := client.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}
	readyURL := fmt.Sprintf("http://127.0.0.1:%d/api/readyz", apiPort)

	ticker := time.NewTicker(startProbePollInterval)
	defer ticker.Stop()

	for {
		select {
		case waitErr := <-doneCh:
			return formatProbeExitError(waitErr, outBuf.String())
		case <-probeCtx.Done():
			stopChild()
			return formatProbeTimeoutError(probeCtx.Err(), outBuf.String())
		default:
		}

		reqCtx, reqCancel := context.WithTimeout(probeCtx, 150*time.Millisecond)
		req, reqErr := http.NewRequestWithContext(reqCtx, http.MethodGet, readyURL, nil)
		if reqErr == nil {
			if probeCfg.APIUser != "" {
				req.SetBasicAuth(probeCfg.APIUser, probeCfg.APIPass)
			}
			resp, err := client.Do(req)
			reqCancel()
			if err == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					stopChild()
					return nil
				}
			}
		} else {
			reqCancel()
		}

		select {
		case waitErr := <-doneCh:
			return formatProbeExitError(waitErr, outBuf.String())
		case <-probeCtx.Done():
			stopChild()
			return formatProbeTimeoutError(probeCtx.Err(), outBuf.String())
		case <-ticker.C:
		}
	}
}

func formatProbeExitError(waitErr error, output string) error {
	detail := sanitizeProbeOutput(output)
	if isTransientProbeExit(waitErr, detail) {
		if detail != "" {
			return fmt.Errorf("oxidns start probe transient exit: %w: %s", waitErr, detail)
		}
		return fmt.Errorf("oxidns start probe transient exit: %w", waitErr)
	}
	if waitErr == nil {
		if detail != "" {
			return &ValidationFailureError{Err: fmt.Errorf("oxidns start probe exited before ready: %s", detail)}
		}
		return &ValidationFailureError{Err: errors.New("oxidns start probe exited before ready")}
	}
	if detail != "" {
		return &ValidationFailureError{Err: fmt.Errorf("oxidns start probe: %w: %s", waitErr, detail)}
	}
	return &ValidationFailureError{Err: fmt.Errorf("oxidns start probe: %w", waitErr)}
}

func isTransientProbeExit(waitErr error, detail string) bool {
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) && exitErr.ExitCode() < 0 {
			return true
		}
	}
	lower := strings.ToLower(detail)
	for _, needle := range []string{
		"address already in use",
		"eaddrinuse",
		"cannot assign requested address",
		"too many open files",
		"emfile",
		"enfile",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func formatProbeTimeoutError(ctxErr error, output string) error {
	detail := sanitizeProbeOutput(output)
	if detail != "" {
		return fmt.Errorf("oxidns start probe timed out: %w: %s", ctxErr, detail)
	}
	return fmt.Errorf("oxidns start probe timed out: %w", ctxErr)
}

func wrapValidationErr(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return err
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() > 0 {
		return &ValidationFailureError{Err: err}
	}
	return err
}

func validateDatRulesInDir(ctx context.Context, cfg config.Config, tempParent string) error {
	for _, spec := range datRuleSpecs {
		if err := validateDatFilePathInDir(ctx, cfg, spec, filepath.Join(cfg.Paths.RulesDir, spec.name), tempParent); err != nil {
			return err
		}
	}
	return nil
}

func lookupDatRuleSpec(ruleName string) (datRuleSpec, bool) {
	for _, spec := range datRuleSpecs {
		if spec.name == ruleName {
			return spec, true
		}
	}
	return datRuleSpec{}, false
}

func validateOneDatRule(ctx context.Context, cfg config.Config, spec datRuleSpec) error {
	return validateDatFilePath(ctx, cfg, spec, filepath.Join(cfg.Paths.RulesDir, spec.name))
}

func validateDatFilePath(ctx context.Context, cfg config.Config, spec datRuleSpec, datPath string) error {
	return validateDatFilePathInDir(ctx, cfg, spec, datPath, cfg.Paths.RunDir)
}

func validateDatFilePathInDir(ctx context.Context, cfg config.Config, spec datRuleSpec, datPath, tempParent string) error {
	var (
		tmpDir string
		err    error
	)
	if tempParent != "" && os.MkdirAll(tempParent, 0o755) == nil {
		tmpDir, err = os.MkdirTemp(tempParent, ".tmp-datcheck-*")
	} else {
		tmpDir, err = os.MkdirTemp("", "sodadns-datcheck-*")
	}
	if err != nil {
		return fmt.Errorf("render: create dat check temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	outDir := filepath.Join(tmpDir, spec.kind)
	args := []string{
		"export-dat",
		"--file", datPath,
		"--kind", spec.kind,
		"--out-dir", outDir,
	}
	for _, sel := range spec.selectors {
		args = append(args, "--selector", sel)
	}
	return runValidator(ctx, "oxidns export-dat "+spec.name, cfg.Paths.OxiDNSBin, args...)
}

func ValidateStagedDatRule(ctx context.Context, cfg config.Config, ruleName, stagedPath string) (bool, error) {
	spec, ok := lookupDatRuleSpec(ruleName)
	if !ok {
		return false, fmt.Errorf("render: unsupported rule file %q", ruleName)
	}
	if cfg.Paths.RulesDir == "" {
		return false, errors.New("render: RULES_DIR is empty")
	}
	if stagedPath == "" {
		return false, fmt.Errorf("render: staged path for %s is empty", spec.name)
	}

	stagedSum, err := fileSHA256(stagedPath)
	if err != nil {
		return false, fmt.Errorf("render: hash staged %s: %w", spec.name, err)
	}

	dst := filepath.Join(cfg.Paths.RulesDir, spec.name)
	if curSum, err := fileSHA256(dst); err == nil && curSum == stagedSum {
		return false, nil
	}

	if err := validateDatFilePath(ctx, cfg, spec, stagedPath); err != nil {
		return false, wrapValidationErr(ctx, err)
	}
	return true, nil
}

func BackupAndPromoteDatRule(cfg config.Config, ruleName, stagedPath string) (bool, error) {
	spec, ok := lookupDatRuleSpec(ruleName)
	if !ok {
		return false, fmt.Errorf("render: unsupported rule file %q", ruleName)
	}
	if cfg.Paths.RulesDir == "" {
		return false, errors.New("render: RULES_DIR is empty")
	}
	if stagedPath == "" {
		return false, fmt.Errorf("render: staged path for %s is empty", spec.name)
	}
	if err := os.MkdirAll(cfg.Paths.RulesDir, 0o755); err != nil {
		return false, fmt.Errorf("render: create rules dir %q: %w", cfg.Paths.RulesDir, err)
	}

	dst := filepath.Join(cfg.Paths.RulesDir, spec.name)
	backedUp := false
	if info, err := os.Stat(dst); err == nil {
		if info.IsDir() {
			return false, fmt.Errorf("render: expected file at %q, found directory", dst)
		}
		if err := copyFileAtomic(dst, dst+".prev", 0o644); err != nil {
			return false, fmt.Errorf("render: backup %s: %w", spec.name, err)
		}
		backedUp = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("render: stat %q: %w", dst, err)
	}

	if err := copyFileAtomic(stagedPath, dst, 0o644); err != nil {
		return backedUp, fmt.Errorf("render: promote %s: %w", spec.name, err)
	}
	return backedUp, nil
}

func RollbackDatRule(cfg config.Config, ruleName string) error {
	spec, ok := lookupDatRuleSpec(ruleName)
	if !ok {
		return fmt.Errorf("render: unsupported rule file %q", ruleName)
	}
	if cfg.Paths.RulesDir == "" {
		return errors.New("render: RULES_DIR is empty")
	}
	dst := filepath.Join(cfg.Paths.RulesDir, spec.name)
	prev := dst + ".prev"
	info, err := os.Stat(prev)
	if err != nil || info.IsDir() {
		return fmt.Errorf("render: no previous %s snapshot available for rollback", spec.name)
	}
	if err := copyFileAtomic(prev, dst, 0o644); err != nil {
		return fmt.Errorf("render: restore previous %s: %w", spec.name, err)
	}
	return nil
}

func ValidateAndPromoteDatRule(ctx context.Context, cfg config.Config, ruleName, stagedPath string) (bool, error) {
	changed, err := ValidateStagedDatRule(ctx, cfg, ruleName, stagedPath)
	if err != nil || !changed {
		return changed, err
	}
	if _, err := BackupAndPromoteDatRule(cfg, ruleName, stagedPath); err != nil {
		return false, err
	}
	return true, nil
}

func fileSHA256(path string) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	f, err := os.Open(path)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return zero, err
	}
	if info.IsDir() {
		return zero, fmt.Errorf("%q is a directory", path)
	}
	if info.Size() == 0 {
		return zero, fmt.Errorf("%q is empty", path)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return zero, err
	}
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func hasDefaultFile(defaultsDir, name string) bool {
	if defaultsDir == "" {
		return false
	}
	st, err := os.Stat(filepath.Join(defaultsDir, name))
	return err == nil && !st.IsDir() && st.Size() > 0
}

func resolveRootKeySource(cfg config.Config) (src string, fromDefaults bool, err error) {
	dst := filepath.Join(cfg.Paths.RulesDir, "root.key")
	if isValidRootKeyFile(dst) {
		return dst, false, nil
	}
	if info, statErr := os.Stat(dst); statErr == nil && info.IsDir() {
		return "", false, fmt.Errorf("render: expected file at %q, found directory", dst)
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return "", false, fmt.Errorf("render: stat %q: %w", dst, statErr)
	}

	if cfg.Paths.DefaultsDir != "" {
		def := filepath.Join(cfg.Paths.DefaultsDir, "root.key")
		if isValidRootKeyFile(def) {
			return def, true, nil
		}
		if _, statErr := os.Stat(def); statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return "", false, fmt.Errorf("render: stat default %q: %w", def, statErr)
		}
	}

	return "", false, nil
}

func bootstrapRootKeyTo(parentCtx context.Context, cfg config.Config, dst string) error {
	anchorBin := cfg.Paths.UnboundAnchorBin
	if anchorBin == "" {
		return fmt.Errorf("render: DNSSEC enabled but root.key is missing at %q and UNBOUND_ANCHOR_BIN is empty", dst)
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}

	ctx, cancel := context.WithTimeout(parentCtx, anchorBootstrapTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, anchorBin, "-a", dst)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	okExit := runErr == nil
	if !okExit {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) && exitErr.ExitCode() == 1 {
			okExit = true
		}
	}
	if okExit && isValidRootKeyFile(dst) {
		return nil
	}

	detail := strings.TrimSpace(stderr.String())
	if detail == "" {
		detail = strings.TrimSpace(stdout.String())
	}
	if runErr != nil {
		if detail != "" {
			return fmt.Errorf("render: bootstrap root.key via %q: %w: %s", anchorBin, runErr, detail)
		}
		return fmt.Errorf("render: bootstrap root.key via %q: %w", anchorBin, runErr)
	}
	return fmt.Errorf("render: %q completed without creating valid DNSKEY %q", anchorBin, dst)
}

func ensureRootKey(cfg config.Config) error {
	dst := filepath.Join(cfg.Paths.RulesDir, "root.key")
	src, fromDefaults, err := resolveRootKeySource(cfg)
	if err != nil {
		return err
	}
	if src != "" {
		if !fromDefaults {
			return nil
		}
		if err := copyFileAtomic(src, dst, 0o644); err != nil {
			return fmt.Errorf("render: seed %q from %q: %w", dst, src, err)
		}
		return nil
	}
	return bootstrapRootKeyTo(context.Background(), cfg, dst)
}

func isValidRootKeyFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() == 0 {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return bytes.Contains(data, []byte("DNSKEY"))
}

func runValidator(ctx context.Context, label, bin string, args ...string) error {
	cmd := exec.CommandContext(ctx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = strings.TrimSpace(stdout.String())
		}
		detail = config.RedactSecretsInText(detail)
		if detail != "" {
			return fmt.Errorf("%s: %w: %s", label, err, detail)
		}
		return fmt.Errorf("%s: %w", label, err)
	}
	return nil
}

func backupActiveOxiDNS(cfg config.Config, dstPath string) error {
	activeCustom := OxiDNSCustomDir(cfg)
	prevCustom := activeCustom + ".prev"
	if info, err := os.Stat(activeCustom); err == nil && info.IsDir() {
		if err := os.MkdirAll(prevCustom, 0o755); err != nil {
			return err
		}
		if err := syncCustomFileSet(activeCustom, prevCustom, oxiDNSCandidateFiles(cfg)); err != nil {
			return err
		}
	}
	if info, err := os.Stat(dstPath); err == nil && !info.IsDir() {
		if err := copyFileAtomic(dstPath, dstPath+".prev", 0o600); err != nil {
			return err
		}
	}
	return nil
}

func syncCustomFileSet(srcDir, dstDir string, files []string) error {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return fmt.Errorf("render: create staged dir %q: %w", dstDir, err)
	}
	for _, name := range files {
		src := filepath.Join(srcDir, name)
		dst := filepath.Join(dstDir, name)
		if err := copyOptionalFileAtomic(src, dst, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func copyOptionalFileAtomic(src, dst string, perm os.FileMode) error {
	info, err := os.Stat(src)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return writeFileAtomic(dst, nil, perm)
		}
		return fmt.Errorf("render: stat %q: %w", src, err)
	}
	if info.IsDir() {
		return fmt.Errorf("render: expected file at %q, found directory", src)
	}
	if err := copyFileAtomic(src, dst, perm); err != nil {
		return fmt.Errorf("render: copy %q to %q: %w", src, dst, err)
	}
	return nil
}

func effectiveRuleSource(defaultsDir, name, dst string) (src string, fromDefaults bool, err error) {
	var dstInfo os.FileInfo
	dstExists := false
	info, statErr := os.Stat(dst)
	if statErr == nil {
		if info.IsDir() {
			return "", false, fmt.Errorf("render: expected file at %q, found directory", dst)
		}
		dstInfo = info
		dstExists = true
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return "", false, fmt.Errorf("render: stat %q: %w", dst, statErr)
	}

	if defaultsDir != "" {
		defPath := filepath.Join(defaultsDir, name)
		defInfo, defErr := os.Stat(defPath)
		if defErr != nil {
			if !errors.Is(defErr, os.ErrNotExist) {
				return "", false, fmt.Errorf("render: stat default %q: %w", defPath, defErr)
			}
		} else if !defInfo.IsDir() && defInfo.Size() > 0 {
			if !dstExists || dstInfo.Size() == 0 || defInfo.ModTime().After(dstInfo.ModTime()) {
				return defPath, true, nil
			}
		}
	}

	if dstExists {
		return dst, false, nil
	}
	return "", false, nil
}

func seedOrRefreshRuleFile(defaultsDir, name, dst string) error {
	src, fromDefaults, err := effectiveRuleSource(defaultsDir, name, dst)
	if err != nil {
		return err
	}
	if !fromDefaults {
		return nil
	}
	if err := copyFileAtomic(src, dst, 0o644); err != nil {
		return fmt.Errorf("render: seed %q from %q: %w", dst, src, err)
	}
	return nil
}

func seedFileIfMissing(defaultsDir, name, dst string, createEmpty bool) error {
	info, err := os.Lstat(dst)
	if err == nil {
		if info.IsDir() {
			return fmt.Errorf("render: expected file at %q, found directory", dst)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("render: stat %q: %w", dst, err)
	}

	if defaultsDir != "" {
		src := filepath.Join(defaultsDir, name)
		srcInfo, err := os.Stat(src)
		if err == nil && !srcInfo.IsDir() {
			if err := copyFileAtomic(src, dst, 0o644); err != nil {
				return fmt.Errorf("render: seed %q from %q: %w", dst, src, err)
			}
			return nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("render: stat default %q: %w", src, err)
		}
	}

	if createEmpty {
		if err := writeFileAtomic(dst, nil, 0o644); err != nil {
			return fmt.Errorf("render: create empty %q: %w", dst, err)
		}
	}
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if len(data) > 0 {
		if _, err := tmp.Write(data); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func copyFileAtomic(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	srcInfo, err := in.Stat()
	if err != nil {
		return err
	}

	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".tmp-"+filepath.Base(dst)+"-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	mtime := srcInfo.ModTime()
	if err := os.Chtimes(tmpPath, mtime, mtime); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func reserveLoopbackTCPPort() (int, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func reserveLoopbackDualPort() (int, error) {
	for range 8 {
		tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		port := tcpLn.Addr().(*net.TCPAddr).Port
		udpConn, err := net.ListenPacket("udp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		_ = tcpLn.Close()
		if err == nil {
			_ = udpConn.Close()
			return port, nil
		}
	}
	return 0, errors.New("could not reserve a free loopback TCP+UDP port")
}

func newLoopbackHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return &http.Client{Transport: tr}
}

func sanitizeProbeOutput(raw string) string {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	var kept []string
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "+===") || strings.HasPrefix(t, "|") {
			continue
		}
		kept = append(kept, t)
	}
	joined := config.RedactSecretsInText(strings.TrimSpace(strings.Join(kept, " | ")))
	if len(joined) > 600 {
		return joined[len(joined)-600:]
	}
	return joined
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	const maxCaptureBytes = 64 * 1024
	if b.buf.Len() < maxCaptureBytes {
		rem := maxCaptureBytes - b.buf.Len()
		if len(p) > rem {
			_, _ = b.buf.Write(p[:rem])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
