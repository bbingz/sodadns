package config

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
)

type ValidationError struct {
	Field   string
	Value   string
	Message string
}

func (e *ValidationError) Error() string {
	if e.Value == "" {
		return fmt.Sprintf("config %s: %s", e.Field, e.Message)
	}
	return fmt.Sprintf("config %s=%q: %s", e.Field, e.Value, e.Message)
}

type IPv6Mode string

const (
	IPv6No         IPv6Mode = "no"
	IPv6Yes        IPv6Mode = "yes"
	IPv6CNOnly     IPv6Mode = "cn_only"
	IPv6CNPreferV4 IPv6Mode = "cn_prefer_v4"
	IPv6PreferV4   IPv6Mode = "prefer_v4"
)

func (m IPv6Mode) String() string {
	return string(m)
}

func ParseIPv6Mode(raw string) (IPv6Mode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "no":
		return IPv6No, nil
	case "yes":
		return IPv6Yes, nil
	case "cn_only":
		return IPv6CNOnly, nil
	case "cn_prefer_v4", "yes_only6":
		return IPv6CNPreferV4, nil
	case "prefer_v4", "only6":
		return IPv6PreferV4, nil
	default:
		return "", &ValidationError{
			Field:   "IPV6",
			Value:   raw,
			Message: "must be one of no, yes, cn_only, cn_prefer_v4, prefer_v4 (or legacy aliases only6, yes_only6)",
		}
	}
}

const (
	DefaultGeoIPURL     = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"
	DefaultGeoSiteURL   = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"
	DefaultUpdateJitter = 30 * time.Minute
	MaxUpdateJitter     = 6 * time.Hour
)

type UpdateSchedule string

const (
	UpdateNo      UpdateSchedule = "no"
	UpdateDaily   UpdateSchedule = "daily"
	UpdateWeekly  UpdateSchedule = "weekly"
	UpdateMonthly UpdateSchedule = "monthly"
)

func (u UpdateSchedule) String() string {
	return string(u)
}

func (u UpdateSchedule) CronExpr() (string, bool) {
	switch u {
	case UpdateDaily:
		return "15 4 * * *", true
	case UpdateWeekly:
		return "15 4 * * 3", true
	case UpdateMonthly:
		return "15 4 1 * *", true
	default:
		return "", false
	}
}

func DeterministicJitter(seed string, maxJitter time.Duration) time.Duration {
	if maxJitter <= 0 {
		return 0
	}
	sum := sha256.Sum256([]byte(seed))
	v := binary.BigEndian.Uint64(sum[:8])
	return time.Duration(v % uint64(maxJitter))
}

func (u UpdateSchedule) NextRun(now time.Time) (time.Time, bool) {
	return u.NextRunWithOffset(now, 0)
}

func (u UpdateSchedule) NextRunWithOffset(now time.Time, offset time.Duration) (time.Time, bool) {
	if offset < 0 {
		offset = 0
	}
	loc := now.Location()
	switch u {
	case UpdateDaily:
		next := time.Date(now.Year(), now.Month(), now.Day(), 4, 15, 0, 0, loc).Add(offset)
		if !next.After(now) {
			next = time.Date(now.Year(), now.Month(), now.Day()+1, 4, 15, 0, 0, loc).Add(offset)
		}
		return next, true
	case UpdateWeekly:
		daysUntilWed := (int(time.Wednesday) - int(now.Weekday()) + 7) % 7
		next := time.Date(now.Year(), now.Month(), now.Day()+daysUntilWed, 4, 15, 0, 0, loc).Add(offset)
		if !next.After(now) {
			next = time.Date(now.Year(), now.Month(), now.Day()+daysUntilWed+7, 4, 15, 0, 0, loc).Add(offset)
		}
		return next, true
	case UpdateMonthly:
		next := time.Date(now.Year(), now.Month(), 1, 4, 15, 0, 0, loc).Add(offset)
		if !next.After(now) {
			next = time.Date(now.Year(), now.Month()+1, 1, 4, 15, 0, 0, loc).Add(offset)
		}
		return next, true
	default:
		return time.Time{}, false
	}
}

func ParseUpdateSchedule(raw string) (UpdateSchedule, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "no":
		return UpdateNo, nil
	case "daily":
		return UpdateDaily, nil
	case "weekly":
		return UpdateWeekly, nil
	case "monthly":
		return UpdateMonthly, nil
	default:
		return "", &ValidationError{
			Field:   "UPDATE",
			Value:   raw,
			Message: "must be one of no, daily, weekly, monthly",
		}
	}
}

type LogLevel string

const (
	LogOff   LogLevel = "off"
	LogTrace LogLevel = "trace"
	LogDebug LogLevel = "debug"
	LogInfo  LogLevel = "info"
	LogWarn  LogLevel = "warn"
	LogError LogLevel = "error"
)

func (l LogLevel) String() string {
	return string(l)
}

func ParseLogLevel(raw string) (LogLevel, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "off":
		return LogOff, nil
	case "trace":
		return LogTrace, nil
	case "debug":
		return LogDebug, nil
	case "info":
		return LogInfo, nil
	case "warn":
		return LogWarn, nil
	case "error":
		return LogError, nil
	default:
		return "", &ValidationError{
			Field:   "LOG_LEVEL",
			Value:   raw,
			Message: "must be one of off, trace, debug, info, warn, error",
		}
	}
}

type Paths struct {
	DataDir          string
	CustomDir        string
	RulesDir         string
	CacheDir         string
	RunDir           string
	DefaultsDir      string
	WebUIDir         string
	UnboundBin       string
	UnboundCheckBin  string
	UnboundAnchorBin string
	OxiDNSBin        string
}

type UpstreamEndpoint struct {
	Addr     string
	DialAddr string
}

type Config struct {
	TZ                        string
	DNSPort                   int
	ListenAddr                string
	ListenAddrs               []string
	AllowClients              []string
	UnboundPort               int
	UnboundIPv6               bool
	CNAuto                    bool
	CNFall                    bool
	CNFallbackUpstreams       []string
	IPv6                      IPv6Mode
	BlockHTTPS                bool
	PTRLocalOnly              bool
	SOCKS5                    string
	SOCKS5Fallback            string
	OverseasUpstreams         []UpstreamEndpoint
	CustomForwardUpstreams    []UpstreamEndpoint
	CustomForwardTTL          int
	AutoForward               bool
	RulesTTL                  int
	WatchCustom               bool
	UseHosts                  bool
	DNSSEC                    bool
	Update                    UpdateSchedule
	UpdateJitter              time.Duration
	RulesRequireChecksum      bool
	GeoIPURL                  string
	GeoSiteURL                string
	CacheSize                 int
	LazyCacheTTL              int
	MinTTL                    int
	MaxTTL                    int
	NegCacheTTL               int
	CachePersist              bool
	QueryTimeout              time.Duration
	ServeExpiredTTL           int
	ServeExpiredReplyTTL      int
	ServeExpiredClientTimeout *int
	APIEnable                 bool
	APIListen                 string
	APIWebUI                  bool
	APIUser                   string
	APIPass                   string
	LogLevel                  LogLevel
	Paths                     Paths
	Sizing                    Sizing
}

func (c Config) EffectiveSOCKS5Fallback() string {
	if c.SOCKS5 == "" || c.SOCKS5Fallback == "" || c.SOCKS5Fallback == c.SOCKS5 {
		return ""
	}
	return c.SOCKS5Fallback
}

func (c Config) EffectiveListenIPs() []string {
	if len(c.ListenAddrs) > 0 {
		out := make([]string, len(c.ListenAddrs))
		copy(out, c.ListenAddrs)
		return out
	}
	if c.ListenAddr != "" {
		return []string{c.ListenAddr}
	}
	return nil
}

func (c Config) ListenAddresses() []string {
	port := strconv.Itoa(c.DNSPort)
	ips := c.EffectiveListenIPs()
	if len(ips) == 0 {
		return []string{":" + port}
	}
	addrs := make([]string, len(ips))
	for i, ip := range ips {
		addrs[i] = net.JoinHostPort(ip, port)
	}
	return addrs
}

func (c Config) ListenAddress() string {
	return c.ListenAddresses()[0]
}

func Load(res SystemResources) (Config, error) {
	return LoadFromEnv(os.LookupEnv, res)
}

func LoadFromEnv(lookup func(string) (string, bool), res SystemResources) (Config, error) {
	if lookup == nil {
		lookup = func(string) (string, bool) { return "", false }
	}
	env := envReader{lookup: lookup}

	var err error
	cfg := Config{
		TZ:                   env.stringOr("TZ", "Asia/Shanghai"),
		DNSPort:              53,
		AllowClients:         defaultAllowClients(),
		UnboundPort:          5301,
		UnboundIPv6:          false,
		CNAuto:               true,
		CNFall:               false,
		CNFallbackUpstreams:  []string{"223.5.5.5", "119.29.29.29"},
		IPv6:                 IPv6No,
		BlockHTTPS:           true,
		OverseasUpstreams:    defaultOverseasUpstreams(),
		CustomForwardTTL:     0,
		AutoForward:          false,
		RulesTTL:             0,
		WatchCustom:          true,
		UseHosts:             false,
		DNSSEC:               false,
		Update:               UpdateWeekly,
		UpdateJitter:         DefaultUpdateJitter,
		RulesRequireChecksum: false,
		GeoIPURL:             DefaultGeoIPURL,
		GeoSiteURL:           DefaultGeoSiteURL,
		CacheSize:            0,
		LazyCacheTTL:         86400,
		MinTTL:               30,
		MaxTTL:               3600,
		NegCacheTTL:          300,
		CachePersist:         false,
		QueryTimeout:         3 * time.Second,
		ServeExpiredTTL:      259200,
		ServeExpiredReplyTTL: 30,
		APIEnable:            false,
		APIListen:            "127.0.0.1:9199",
		APIWebUI:             false,
		LogLevel:             LogWarn,
	}

	if cfg.DNSPort, err = env.portOr("DNSPORT", cfg.DNSPort); err != nil {
		return Config{}, err
	}
	if raw, ok := env.get("LISTEN_ADDR"); ok {
		addrs, err := ParseListenAddrs(raw)
		if err != nil {
			return Config{}, err
		}
		if len(addrs) > 0 {
			cfg.ListenAddrs = addrs
			cfg.ListenAddr = addrs[0]
		}
	}
	if raw, ok := env.get("ALLOW_CLIENTS"); ok {
		clients, err := parseAllowClients(raw)
		if err != nil {
			return Config{}, err
		}
		cfg.AllowClients = clients
	}
	if cfg.UnboundPort, err = env.portOr("UNBOUND_PORT", cfg.UnboundPort); err != nil {
		return Config{}, err
	}
	if cfg.UnboundPort == cfg.DNSPort {
		return Config{}, &ValidationError{
			Field:   "UNBOUND_PORT",
			Value:   strconv.Itoa(cfg.UnboundPort),
			Message: fmt.Sprintf("must differ from DNSPORT (%d)", cfg.DNSPort),
		}
	}
	if cfg.UnboundIPv6, err = env.boolOr("UNBOUND_IPV6", cfg.UnboundIPv6); err != nil {
		return Config{}, err
	}

	if cfg.CNAuto, err = env.boolOr("CNAUTO", cfg.CNAuto); err != nil {
		return Config{}, err
	}
	if cfg.CNFall, err = env.boolOr("CNFALL", cfg.CNFall); err != nil {
		return Config{}, err
	}
	if raw, ok := env.get("CN_FALLBACK_UPSTREAMS"); ok {
		upstreams, err := parseCNFallbackUpstreams(raw)
		if err != nil {
			return Config{}, err
		}
		cfg.CNFallbackUpstreams = upstreams
	}
	if raw, ok := env.get("IPV6"); ok {
		mode, err := ParseIPv6Mode(raw)
		if err != nil {
			return Config{}, err
		}
		cfg.IPv6 = mode
	}
	if cfg.BlockHTTPS, err = env.boolOr("BLOCK_HTTPS", cfg.BlockHTTPS); err != nil {
		return Config{}, err
	}
	if cfg.PTRLocalOnly, err = env.boolOr("PTR_LOCAL_ONLY", cfg.PTRLocalOnly); err != nil {
		return Config{}, err
	}
	if raw, ok := env.get("SOCKS5"); ok {
		socks5, err := parseSOCKS5Field("SOCKS5", raw)
		if err != nil {
			return Config{}, err
		}
		cfg.SOCKS5 = socks5
	}
	if raw, ok := env.get("SOCKS5_FALLBACK"); ok {
		fallback, err := parseSOCKS5Field("SOCKS5_FALLBACK", raw)
		if err != nil {
			return Config{}, err
		}
		if fallback != "" && cfg.SOCKS5 == "" {
			return Config{}, &ValidationError{
				Field:   "SOCKS5_FALLBACK",
				Value:   redactSOCKS5(raw),
				Message: "requires SOCKS5 to be configured",
			}
		}
		cfg.SOCKS5Fallback = fallback
	}
	if raw, ok := env.get("OVERSEAS_UPSTREAMS"); ok {
		upstreams, err := parseOverseasUpstreams(raw)
		if err != nil {
			return Config{}, err
		}
		cfg.OverseasUpstreams = upstreams
	}
	if cfg.SOCKS5 != "" {
		if err := validateUpstreamsForSOCKS5(cfg.OverseasUpstreams); err != nil {
			return Config{}, err
		}
	}
	if raw, ok := env.get("CUSTOM_FORWARD"); ok {
		upstreams, err := parseCustomForwardUpstreams(raw)
		if err != nil {
			return Config{}, err
		}
		cfg.CustomForwardUpstreams = upstreams
	}
	if cfg.CustomForwardTTL, err = env.intRangeOr("CUSTOM_FORWARD_TTL", cfg.CustomForwardTTL, 0, maxRuleTTL); err != nil {
		return Config{}, err
	}
	if cfg.AutoForward, err = env.boolOr("AUTO_FORWARD", cfg.AutoForward); err != nil {
		return Config{}, err
	}
	if cfg.AutoForward {
		if !cfg.CNAuto {
			return Config{}, &ValidationError{
				Field:   "AUTO_FORWARD",
				Value:   "true",
				Message: "cannot be enabled when CNAUTO=no",
			}
		}
		if len(cfg.CustomForwardUpstreams) == 0 {
			return Config{}, &ValidationError{
				Field:   "AUTO_FORWARD",
				Value:   "true",
				Message: "requires CUSTOM_FORWARD to be configured",
			}
		}
	}
	if cfg.RulesTTL, err = env.intRangeOr("RULES_TTL", cfg.RulesTTL, 0, maxRuleTTL); err != nil {
		return Config{}, err
	}
	if cfg.WatchCustom, err = env.boolOr("WATCH_CUSTOM", cfg.WatchCustom); err != nil {
		return Config{}, err
	}

	if cfg.UseHosts, err = env.boolOr("USE_HOSTS", cfg.UseHosts); err != nil {
		return Config{}, err
	}
	if cfg.DNSSEC, err = env.boolOr("DNSSEC", cfg.DNSSEC); err != nil {
		return Config{}, err
	}
	if raw, ok := env.get("UPDATE"); ok {
		sched, err := ParseUpdateSchedule(raw)
		if err != nil {
			return Config{}, err
		}
		cfg.Update = sched
	}
	if raw, ok := env.get("UPDATE_JITTER"); ok {
		d, err := time.ParseDuration(raw)
		if err != nil || d < 0 || d > MaxUpdateJitter {
			return Config{}, &ValidationError{
				Field:   "UPDATE_JITTER",
				Value:   raw,
				Message: fmt.Sprintf("must be a non-negative Go duration up to %s (or 0 to disable)", MaxUpdateJitter),
			}
		}
		cfg.UpdateJitter = d
	}
	if cfg.RulesRequireChecksum, err = env.boolOr("RULES_REQUIRE_CHECKSUM", cfg.RulesRequireChecksum); err != nil {
		return Config{}, err
	}
	if raw, ok := env.get("GEOIP_URL"); ok {
		u, err := parseRuleDownloadURL("GEOIP_URL", raw)
		if err != nil {
			return Config{}, err
		}
		cfg.GeoIPURL = u
	}
	if raw, ok := env.get("GEOSITE_URL"); ok {
		u, err := parseRuleDownloadURL("GEOSITE_URL", raw)
		if err != nil {
			return Config{}, err
		}
		cfg.GeoSiteURL = u
	}

	if cfg.CacheSize, err = env.nonNegIntOr("CACHE_SIZE", cfg.CacheSize); err != nil {
		return Config{}, err
	}
	if cfg.LazyCacheTTL, err = env.nonNegIntOr("LAZY_CACHE_TTL", cfg.LazyCacheTTL); err != nil {
		return Config{}, err
	}
	if cfg.MinTTL, err = env.nonNegIntOr("MIN_TTL", cfg.MinTTL); err != nil {
		return Config{}, err
	}
	if cfg.MaxTTL, err = env.intRangeOr("MAX_TTL", cfg.MaxTTL, 60, 86400); err != nil {
		return Config{}, err
	}
	if cfg.MinTTL > cfg.MaxTTL {
		return Config{}, &ValidationError{
			Field:   "MIN_TTL",
			Value:   strconv.Itoa(cfg.MinTTL),
			Message: fmt.Sprintf("must not exceed MAX_TTL (%d)", cfg.MaxTTL),
		}
	}
	if cfg.NegCacheTTL, err = env.nonNegIntOr("NEG_CACHE_TTL", cfg.NegCacheTTL); err != nil {
		return Config{}, err
	}
	if cfg.CachePersist, err = env.boolOr("CACHE_PERSIST", cfg.CachePersist); err != nil {
		return Config{}, err
	}
	if raw, ok := env.get("QUERY_TIMEOUT"); ok {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return Config{}, &ValidationError{
				Field:   "QUERY_TIMEOUT",
				Value:   raw,
				Message: "must be a positive Go duration (e.g. 3s, 1500ms)",
			}
		}
		cfg.QueryTimeout = d
	}
	if cfg.ServeExpiredTTL, err = env.nonNegIntOr("SERVE_EXPIRED_TTL", cfg.ServeExpiredTTL); err != nil {
		return Config{}, err
	}
	if cfg.ServeExpiredReplyTTL, err = env.nonNegIntOr("SERVE_EXPIRED_REPLY_TTL", cfg.ServeExpiredReplyTTL); err != nil {
		return Config{}, err
	}
	if cfg.ServeExpiredTTL > 0 && cfg.ServeExpiredReplyTTL < 1 {
		return Config{}, &ValidationError{
			Field:   "SERVE_EXPIRED_REPLY_TTL",
			Value:   strconv.Itoa(cfg.ServeExpiredReplyTTL),
			Message: "must be >= 1 when SERVE_EXPIRED_TTL > 0",
		}
	}
	if raw, ok := env.get("SERVE_EXPIRED_CLIENT_TIMEOUT"); ok {
		if !strings.EqualFold(raw, "auto") {
			v, parseErr := strconv.Atoi(raw)
			if parseErr != nil || v < 0 || v > MaxServeExpiredClientTimeout {
				return Config{}, &ValidationError{
					Field:   "SERVE_EXPIRED_CLIENT_TIMEOUT",
					Value:   raw,
					Message: fmt.Sprintf("must be \"auto\" or an integer in 0..%d (milliseconds)", MaxServeExpiredClientTimeout),
				}
			}
			cfg.ServeExpiredClientTimeout = &v
		}
	}

	if cfg.APIEnable, err = env.boolOr("API_ENABLE", cfg.APIEnable); err != nil {
		return Config{}, err
	}
	if raw, ok := env.get("API_LISTEN"); ok {
		normalized, err := normalizeListenHostPort("API_LISTEN", raw)
		if err != nil {
			return Config{}, err
		}
		cfg.APIListen = normalized
	}
	if cfg.APIWebUI, err = env.boolOr("API_WEBUI", cfg.APIWebUI); err != nil {
		return Config{}, err
	}
	cfg.APIUser = env.stringOr("API_USER", "")
	cfg.APIPass = env.stringOr("API_PASS", "")
	if cfg.APIUser != "" && cfg.APIPass == "" {
		return Config{}, &ValidationError{
			Field:   "API_PASS",
			Message: "must be set when API_USER is set",
		}
	}
	if cfg.APIUser == "" && cfg.APIPass != "" {
		return Config{}, &ValidationError{
			Field:   "API_USER",
			Message: "must be set when API_PASS is set",
		}
	}
	if cfg.APIEnable && !isLoopbackListen(cfg.APIListen) && (cfg.APIUser == "" || cfg.APIPass == "") {
		return Config{}, &ValidationError{
			Field:   "API_USER",
			Message: "API_USER and API_PASS are required when API_LISTEN binds a non-loopback address",
		}
	}

	if raw, ok := env.get("LOG_LEVEL"); ok {
		lvl, err := ParseLogLevel(raw)
		if err != nil {
			return Config{}, err
		}
		cfg.LogLevel = lvl
	}

	dataDir, err := env.pathOr("DATA_DIR", "/data")
	if err != nil {
		return Config{}, err
	}
	runDir, err := env.pathOr("RUN_DIR", "/run/sodadns")
	if err != nil {
		return Config{}, err
	}
	defaultsDir, err := env.pathOr("DEFAULTS_DIR", "/usr/share/sodadns/defaults")
	if err != nil {
		return Config{}, err
	}
	webUIDir, err := env.pathOr("WEBUI_DIR", "/usr/share/sodadns/webui")
	if err != nil {
		return Config{}, err
	}
	unboundBin, err := env.pathOr("UNBOUND_BIN", "unbound")
	if err != nil {
		return Config{}, err
	}
	unboundCheckBin, err := env.pathOr("UNBOUND_CHECK_BIN", "unbound-checkconf")
	if err != nil {
		return Config{}, err
	}
	unboundAnchorBin, err := env.pathOr("UNBOUND_ANCHOR_BIN", "unbound-anchor")
	if err != nil {
		return Config{}, err
	}
	oxiDNSBin, err := env.pathOr("OXIDNS_BIN", "oxidns")
	if err != nil {
		return Config{}, err
	}
	if pathsOverlap(dataDir, runDir) {
		return Config{}, &ValidationError{
			Field:   "RUN_DIR",
			Value:   runDir,
			Message: fmt.Sprintf("must be disjoint from DATA_DIR (%q)", dataDir),
		}
	}
	cfg.Paths = Paths{
		DataDir:          dataDir,
		CustomDir:        filepath.Join(dataDir, "custom"),
		RulesDir:         filepath.Join(dataDir, "rules"),
		CacheDir:         filepath.Join(dataDir, "cache"),
		RunDir:           runDir,
		DefaultsDir:      defaultsDir,
		WebUIDir:         webUIDir,
		UnboundBin:       unboundBin,
		UnboundCheckBin:  unboundCheckBin,
		UnboundAnchorBin: unboundAnchorBin,
		OxiDNSBin:        oxiDNSBin,
	}

	var overrides SizingOverrides
	overrides.CacheEntries = cfg.CacheSize
	if overrides.UnboundThreads, err = env.nonNegIntOr("UNBOUND_THREADS", 0); err != nil {
		return Config{}, err
	}
	if overrides.OutgoingRange, err = env.nonNegIntOr("UNBOUND_OUTGOING_RANGE", 0); err != nil {
		return Config{}, err
	}
	if overrides.NumQueriesPerThread, err = env.nonNegIntOr("UNBOUND_NUM_QUERIES", 0); err != nil {
		return Config{}, err
	}
	cfg.Sizing = ComputeSizing(res, overrides)

	return cfg, nil
}

func defaultAllowClients() []string {
	return []string{
		"127.0.0.0/8",
		"::1/128",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"100.64.0.0/10",
		"fc00::/7",
		"fe80::/10",
	}
}

func defaultOverseasUpstreams() []UpstreamEndpoint {
	return []UpstreamEndpoint{
		{Addr: "https://cloudflare-dns.com/dns-query", DialAddr: "1.1.1.1"},
		{Addr: "https://dns.google/dns-query", DialAddr: "8.8.8.8"},
		{Addr: "https://unfiltered.adguard-dns.com/dns-query", DialAddr: "94.140.14.140"},
	}
}

type envReader struct {
	lookup func(string) (string, bool)
}

func (e envReader) get(key string) (string, bool) {
	v, ok := e.lookup(key)
	if !ok {
		return "", false
	}
	v = strings.TrimSpace(v)
	if v == "" {
		return "", false
	}
	return v, true
}

func (e envReader) stringOr(key, def string) string {
	if v, ok := e.get(key); ok {
		return v
	}
	return def
}

func (e envReader) pathOr(key, def string) (string, error) {
	raw, ok := e.lookup(key)
	if !ok {
		return def, nil
	}
	if err := validateSafePath(key, raw); err != nil {
		return "", err
	}
	v := strings.TrimSpace(raw)
	if v == "" {
		return def, nil
	}
	return v, nil
}

func validateSafePath(field, raw string) error {
	for _, r := range raw {
		if r == '"' || r == '\\' || r == '\u2028' || r == '\u2029' || unicode.IsControl(r) {
			return &ValidationError{
				Field:   field,
				Value:   raw,
				Message: "path must not contain quotes, backslashes, or control characters",
			}
		}
	}
	return nil
}

func (e envReader) boolOr(key string, def bool) (bool, error) {
	raw, ok := e.get(key)
	if !ok {
		return def, nil
	}
	switch strings.ToLower(raw) {
	case "yes", "true", "1", "on":
		return true, nil
	case "no", "false", "0", "off":
		return false, nil
	default:
		return false, &ValidationError{
			Field:   key,
			Value:   raw,
			Message: "must be a boolean (yes/no, true/false, 1/0, on/off)",
		}
	}
}

func (e envReader) portOr(key string, def int) (int, error) {
	raw, ok := e.get(key)
	if !ok {
		return def, nil
	}
	p, err := parsePort(raw)
	if err != nil {
		return 0, &ValidationError{
			Field:   key,
			Value:   raw,
			Message: "must be a valid TCP/UDP port in 1..65535",
		}
	}
	return p, nil
}

const (
	maxRuleTTL                   = 604800
	MaxServeExpiredClientTimeout = 60000
)

func FallbackThresholdMs(d time.Duration) int {
	if d <= 0 {
		d = 3 * time.Second
	}
	ms := int(d.Milliseconds() / 2)
	if ms < 500 {
		return 500
	}
	if ms > 2000 {
		return 2000
	}
	return ms
}

func DNSSECFallbackThresholdMs(d time.Duration) int {
	if d <= 0 {
		d = 3 * time.Second
	}
	return int(d.Milliseconds()) + 500
}

func (e envReader) nonNegIntOr(key string, def int) (int, error) {
	raw, ok := e.get(key)
	if !ok {
		return def, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return 0, &ValidationError{
			Field:   key,
			Value:   raw,
			Message: "must be a non-negative integer",
		}
	}
	return v, nil
}

func (e envReader) intRangeOr(key string, def, minVal, maxVal int) (int, error) {
	raw, ok := e.get(key)
	if !ok {
		return def, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < minVal || v > maxVal {
		return 0, &ValidationError{
			Field:   key,
			Value:   raw,
			Message: fmt.Sprintf("must be an integer in %d..%d", minVal, maxVal),
		}
	}
	return v, nil
}

func parsePort(raw string) (int, error) {
	p, err := strconv.Atoi(raw)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q", raw)
	}
	return p, nil
}

func ParseListenAddrs(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	hasUnspecified := false
	for _, part := range parts {
		item := strings.TrimSpace(part)
		if item == "" {
			return nil, &ValidationError{
				Field:   "LISTEN_ADDR",
				Value:   raw,
				Message: "must not contain empty address elements",
			}
		}
		addr, err := parseListenIP("LISTEN_ADDR", item)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		if ip, err := netip.ParseAddr(addr); err == nil && ip.IsUnspecified() {
			hasUnspecified = true
		}
		out = append(out, addr)
	}
	if len(out) > 1 && hasUnspecified {
		return nil, &ValidationError{
			Field:   "LISTEN_ADDR",
			Value:   raw,
			Message: "cannot combine wildcard address with additional listen addresses",
		}
	}
	return out, nil
}

func parseListenIP(field, raw string) (string, error) {
	trimmed := raw
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		trimmed = trimmed[1 : len(trimmed)-1]
	}
	ip, err := netip.ParseAddr(trimmed)
	if err != nil || ip.Zone() != "" {
		return "", &ValidationError{
			Field:   field,
			Value:   raw,
			Message: "must be a valid IP literal",
		}
	}
	return ip.Unmap().String(), nil
}

func normalizeListenHostPort(field, raw string) (string, error) {
	if containsWhitespace(raw) {
		return "", &ValidationError{Field: field, Value: raw, Message: "must not contain whitespace"}
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return "", &ValidationError{Field: field, Value: raw, Message: "must be host:port"}
	}
	if _, err := parsePort(portStr); err != nil {
		return "", &ValidationError{Field: field, Value: raw, Message: "port must be in 1..65535"}
	}
	if host == "" {
		return ":" + portStr, nil
	}
	if strings.EqualFold(host, "localhost") {
		return net.JoinHostPort("127.0.0.1", portStr), nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" {
		return "", &ValidationError{
			Field:   field,
			Value:   raw,
			Message: "host must be an IP literal, localhost, or empty",
		}
	}
	return net.JoinHostPort(ip.Unmap().String(), portStr), nil
}

func isLoopbackListen(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return ip.Zone() == "" && ip.IsLoopback()
}

func parseAllowClients(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.EqualFold(trimmed, "any") || strings.EqualFold(trimmed, "all") {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		item := strings.TrimSpace(p)
		if item == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(item); err == nil {
			if prefix.Addr().Is4In6() {
				if prefix.Bits() < 96 {
					return nil, &ValidationError{
						Field:   "ALLOW_CLIENTS",
						Value:   item,
						Message: "IPv4-mapped IPv6 CIDR must have prefix length >= 96 (or use plain IPv4 CIDR)",
					}
				}
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
			}
			out = append(out, prefix.Masked().String())
			continue
		}
		if addr, err := netip.ParseAddr(item); err == nil && addr.Zone() == "" {
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()).String())
			continue
		}
		return nil, &ValidationError{
			Field:   "ALLOW_CLIENTS",
			Value:   item,
			Message: "must be a valid IP literal, CIDR, or any/all",
		}
	}
	if len(out) == 0 {
		return nil, &ValidationError{
			Field:   "ALLOW_CLIENTS",
			Value:   raw,
			Message: "must contain at least one IP/CIDR, or any/all",
		}
	}
	return out, nil
}

const (
	legacySOCKS5Prefix      = "@"
	legacySOCKS5Placeholder = "ip:port"
	socks5SchemePrefix      = "socks5://"
)

func parseSOCKS5Field(field, raw string) (string, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, legacySOCKS5Prefix)
	if len(s) >= len(socks5SchemePrefix) && strings.EqualFold(s[:len(socks5SchemePrefix)], socks5SchemePrefix) {
		s = s[len(socks5SchemePrefix):]
	}
	if s == "" || strings.EqualFold(s, "none") || strings.EqualFold(s, legacySOCKS5Placeholder) {
		return "", nil
	}
	if containsWhitespace(s) || strings.Contains(s, "://") {
		return "", &ValidationError{
			Field:   field,
			Value:   redactSOCKS5(raw),
			Message: "must be host:port, user:pass@host:port, or socks5://host:port",
		}
	}

	hostPort := s
	if at := strings.LastIndex(s, "@"); at >= 0 {
		userInfo := s[:at]
		hostPort = s[at+1:]
		colon := strings.Index(userInfo, ":")
		if colon <= 0 || colon == len(userInfo)-1 {
			return "", &ValidationError{
				Field:   field,
				Value:   redactSOCKS5(raw),
				Message: "credentials must be non-empty user:pass",
			}
		}
		if colon > 255 || len(userInfo)-colon-1 > 255 {
			return "", &ValidationError{
				Field:   field,
				Value:   redactSOCKS5(raw),
				Message: "credentials username and password must each be at most 255 bytes",
			}
		}
	}

	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil || host == "" || strings.Contains(host, "/") {
		return "", &ValidationError{
			Field:   field,
			Value:   redactSOCKS5(raw),
			Message: "must be host:port or user:pass@host:port",
		}
	}
	if _, err := parsePort(portStr); err != nil {
		return "", &ValidationError{
			Field:   field,
			Value:   redactSOCKS5(raw),
			Message: "port must be in 1..65535",
		}
	}
	return s, nil
}

func parseCNFallbackUpstreams(raw string) ([]string, error) {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		item := strings.TrimSpace(p)
		if item == "" {
			continue
		}
		if containsWhitespace(item) {
			return nil, &ValidationError{
				Field:   "CN_FALLBACK_UPSTREAMS",
				Value:   redactUpstream(item),
				Message: "upstream entry must not contain whitespace",
			}
		}
		if err := validateUpstreamAddr("CN_FALLBACK_UPSTREAMS", item, item); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	if len(out) == 0 {
		return nil, &ValidationError{
			Field:   "CN_FALLBACK_UPSTREAMS",
			Value:   raw,
			Message: "must contain at least one upstream",
		}
	}
	return out, nil
}

func parseOverseasUpstreams(raw string) ([]UpstreamEndpoint, error) {
	return parseUpstreamEndpoints("OVERSEAS_UPSTREAMS", raw)
}

func parseCustomForwardUpstreams(raw string) ([]UpstreamEndpoint, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "none") || strings.EqualFold(trimmed, legacySOCKS5Placeholder) {
		return nil, nil
	}
	return parseUpstreamEndpoints("CUSTOM_FORWARD", trimmed)
}

func parseUpstreamEndpoints(field, raw string) ([]UpstreamEndpoint, error) {
	parts := strings.Split(raw, ",")
	out := make([]UpstreamEndpoint, 0, len(parts))
	for _, p := range parts {
		item := strings.TrimSpace(p)
		if item == "" {
			continue
		}
		if containsWhitespace(item) {
			return nil, &ValidationError{
				Field:   field,
				Value:   redactUpstream(item),
				Message: "upstream entry must not contain whitespace",
			}
		}

		ep := UpstreamEndpoint{Addr: item}
		if addr, dialRaw, hasDial := splitUpstreamDialAddr(item); hasDial {
			if addr == "" || dialRaw == "" {
				return nil, &ValidationError{
					Field:   field,
					Value:   redactUpstream(item),
					Message: "must be addr or addr@dial_ip",
				}
			}
			dialTrimmed := strings.TrimPrefix(strings.TrimSuffix(dialRaw, "]"), "[")
			ip, err := netip.ParseAddr(dialTrimmed)
			if err != nil || ip.Zone() != "" {
				return nil, &ValidationError{
					Field:   field,
					Value:   redactUpstream(item),
					Message: "dial address must be a valid IP literal",
				}
			}
			ep.Addr = addr
			ep.DialAddr = ip.Unmap().String()
		}

		if err := validateUpstreamAddr(field, ep.Addr, item); err != nil {
			return nil, err
		}
		out = append(out, ep)
	}
	if len(out) == 0 {
		return nil, &ValidationError{
			Field:   field,
			Value:   raw,
			Message: "must contain at least one upstream",
		}
	}
	return out, nil
}

func validateUpstreamAddr(field, addr, rawItem string) error {
	if idx := strings.Index(addr, "://"); idx >= 0 {
		scheme := addr[:idx]
		if !IsAllowedUpstreamScheme(scheme) {
			msg := "unsupported upstream scheme"
			if isValidURLScheme(scheme) {
				msg = fmt.Sprintf("unsupported upstream scheme %q", scheme)
			}
			return &ValidationError{
				Field:   field,
				Value:   redactUpstream(rawItem),
				Message: msg,
			}
		}
		u, err := url.Parse(addr)
		if err != nil {
			return &ValidationError{
				Field:   field,
				Value:   redactUpstream(rawItem),
				Message: "invalid upstream URL",
			}
		}
		if u.Host == "" || u.Hostname() == "" {
			return &ValidationError{
				Field:   field,
				Value:   redactUpstream(rawItem),
				Message: "upstream URL is missing host",
			}
		}
		if portStr := u.Port(); portStr != "" {
			if _, err := parsePort(portStr); err != nil {
				return &ValidationError{
					Field:   field,
					Value:   redactUpstream(rawItem),
					Message: "upstream port must be in 1..65535",
				}
			}
		}
		return nil
	}
	if ip, err := netip.ParseAddr(addr); err == nil {
		if ip.Zone() != "" {
			return &ValidationError{
				Field:   field,
				Value:   redactUpstream(rawItem),
				Message: "zoned IP is not supported",
			}
		}
		return nil
	}
	if host, portStr, err := net.SplitHostPort(addr); err == nil {
		if host == "" || containsWhitespace(host) || strings.ContainsAny(host, "/?#[]@\\") {
			return &ValidationError{
				Field:   field,
				Value:   redactUpstream(rawItem),
				Message: "must be IP, IP:port, [IPv6]:port, host, host:port, or scheme://...",
			}
		}
		if ip, ipErr := netip.ParseAddr(host); ipErr == nil && ip.Zone() != "" {
			return &ValidationError{
				Field:   field,
				Value:   redactUpstream(rawItem),
				Message: "zoned IP is not supported",
			}
		}
		if _, err := parsePort(portStr); err != nil {
			return &ValidationError{
				Field:   field,
				Value:   redactUpstream(rawItem),
				Message: "upstream port must be in 1..65535",
			}
		}
		return nil
	}
	if isValidBareHostname(addr) {
		return nil
	}
	return &ValidationError{
		Field:   field,
		Value:   redactUpstream(rawItem),
		Message: "must be IP, IP:port, [IPv6]:port, host, host:port, or scheme://...",
	}
}

func parseRuleDownloadURL(field, raw string) (string, error) {
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", &ValidationError{
				Field:   field,
				Value:   RedactUpstreamValue(raw),
				Message: "must not contain whitespace or control characters",
			}
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", &ValidationError{
			Field:   field,
			Value:   RedactUpstreamValue(raw),
			Message: "must be a valid http:// or https:// URL",
		}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", &ValidationError{
			Field:   field,
			Value:   RedactUpstreamValue(raw),
			Message: "scheme must be http or https",
		}
	}
	host := u.Hostname()
	if u.Host == "" || host == "" {
		return "", &ValidationError{
			Field:   field,
			Value:   RedactUpstreamValue(raw),
			Message: "URL is missing host",
		}
	}
	if strings.HasSuffix(u.Host, ":") {
		return "", &ValidationError{
			Field:   field,
			Value:   RedactUpstreamValue(raw),
			Message: "port must be in 1..65535",
		}
	}
	if portStr := u.Port(); portStr != "" {
		if _, err := parsePort(portStr); err != nil {
			return "", &ValidationError{
				Field:   field,
				Value:   RedactUpstreamValue(raw),
				Message: "port must be in 1..65535",
			}
		}
	}
	if ip, ipErr := netip.ParseAddr(host); ipErr == nil {
		if ip.Zone() != "" {
			return "", &ValidationError{
				Field:   field,
				Value:   RedactUpstreamValue(raw),
				Message: "zoned IP host is not supported",
			}
		}
		return raw, nil
	}
	if !isValidBareHostname(host) {
		return "", &ValidationError{
			Field:   field,
			Value:   RedactUpstreamValue(raw),
			Message: "host must be a valid hostname or IP literal",
		}
	}
	return raw, nil
}

func isValidBareHostname(raw string) bool {
	s := strings.TrimSuffix(raw, ".")
	if s == "" || len(s) > 253 {
		return false
	}
	if strings.ContainsAny(s, ":/?#[]@\\") || containsWhitespace(s) {
		return false
	}
	hasAlpha := false
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
				hasAlpha = true
			case (c >= '0' && c <= '9') || c == '-' || c == '_':
			default:
				return false
			}
		}
	}
	return hasAlpha
}

func validateUpstreamsForSOCKS5(upstreams []UpstreamEndpoint) error {
	for _, ep := range upstreams {
		scheme := upstreamScheme(ep.Addr)
		switch scheme {
		case "", "udp", "quic", "doq", "h3":
			raw := ep.Addr
			if ep.DialAddr != "" {
				raw += "@" + ep.DialAddr
			}
			return &ValidationError{
				Field:   "OVERSEAS_UPSTREAMS",
				Value:   redactUpstream(raw),
				Message: "UDP/QUIC/DoQ/H3 and schemeless upstreams cannot be used with SOCKS5",
			}
		}
	}
	return nil
}

func redactSOCKS5(raw string) string {
	s := strings.TrimSpace(raw)
	prefix := ""
	if strings.HasPrefix(s, legacySOCKS5Prefix) {
		prefix = legacySOCKS5Prefix
		s = s[len(legacySOCKS5Prefix):]
	}
	if idx := strings.Index(s, "://"); idx > 0 && isValidURLScheme(s[:idx]) {
		if strings.ContainsAny(s[idx+3:], "/?#") {
			return prefix + redactUpstream(s)
		}
		prefix += s[:idx+3]
		s = s[idx+3:]
	}
	if at := strings.LastIndex(s, "@"); at >= 0 {
		return prefix + "***@" + maskSensitiveHostPort(s[at+1:])
	}
	if pctAt := strings.LastIndex(s, "%40"); pctAt >= 0 {
		return prefix + "***@" + maskSensitiveHostPort(s[pctAt+3:])
	}
	if strings.ContainsAny(s, "/?#") {
		return prefix + redactUpstream(s)
	}
	if colon := strings.Index(s, ":"); colon >= 0 && !strings.HasPrefix(s, "[") {
		if _, err := parsePort(s[colon+1:]); err != nil {
			return prefix + s[:colon] + ":***"
		}
	}
	return raw
}

func RedactUpstreamValue(raw string) string {
	return redactUpstream(raw)
}

func RedactSecretsInText(s string) string {
	if !containsRedactionCandidate(s) {
		return s
	}
	fields := strings.Fields(s)
	changed := false
	for i, f := range fields {
		leadTrim := ""
		trailTrim := ""
		core := f
		for len(core) > 0 && strings.ContainsRune(`"'([{<`, rune(core[0])) {
			leadTrim += core[:1]
			core = core[1:]
		}
		for len(core) > 0 && strings.ContainsRune(`"'.,;:)]}>`, rune(core[len(core)-1])) {
			trailTrim = core[len(core)-1:] + trailTrim
			core = core[:len(core)-1]
		}
		if strings.Contains(core, "://") {
			redacted := redactUpstream(core)
			if redacted != core {
				fields[i] = leadTrim + redacted + trailTrim
				changed = true
			}
		} else if at := strings.LastIndex(core, "@"); at > 0 && strings.Contains(core[:at], ":") && !isIPOrBracketedIPPort(leadTrim, core[:at]) {
			redacted := redactSOCKS5(core)
			if redacted != core {
				fields[i] = leadTrim + redacted + trailTrim
				changed = true
			}
		} else if pctAt := strings.LastIndex(core, "%40"); pctAt > 0 && strings.Contains(core[:pctAt], ":") && !isIPOrBracketedIPPort(leadTrim, core[:pctAt]) {
			redacted := redactSOCKS5(core)
			if redacted != core {
				fields[i] = leadTrim + redacted + trailTrim
				changed = true
			}
		} else if masked := maskSensitiveHostPort(core); masked != core {
			fields[i] = leadTrim + masked + trailTrim
			changed = true
		}
	}
	if !changed {
		return s
	}
	return strings.Join(fields, " ")
}

func isIPOrBracketedIPPort(leadTrim, left string) bool {
	if ip, err := netip.ParseAddr(left); err == nil && ip.Zone() == "" {
		return true
	}
	candidate := left
	if strings.HasSuffix(leadTrim, "[") && !strings.HasPrefix(candidate, "[") {
		candidate = "[" + candidate
	}
	if strings.HasPrefix(candidate, "[") {
		if host, port, err := net.SplitHostPort(candidate); err == nil {
			if ip, ipErr := netip.ParseAddr(host); ipErr == nil && ip.Zone() == "" {
				if _, pErr := parsePort(port); pErr == nil {
					return true
				}
			}
		}
		trimmed := strings.TrimPrefix(strings.TrimSuffix(candidate, "]"), "[")
		if ip, err := netip.ParseAddr(trimmed); err == nil && ip.Zone() == "" {
			return true
		}
	}
	return false
}

func redactUpstream(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	prefix := ""
	rest := s
	if idx := strings.Index(rest, "://"); idx > 0 && isValidURLScheme(rest[:idx]) {
		prefix = rest[:idx+3]
		rest = rest[idx+3:]
	}

	dialSuffix := ""
	if at := strings.LastIndex(rest, "@"); at >= 0 {
		right := strings.TrimPrefix(strings.TrimSuffix(rest[at+1:], "]"), "[")
		if ip, err := netip.ParseAddr(right); err == nil && ip.Zone() == "" {
			left := rest[:at]
			firstDelim := firstTailDelim(left)
			if strings.Contains(left, "@") {
				afterPrevAt := left[strings.LastIndex(left, "@")+1:]
				hostSeg := afterPrevAt[:firstTailDelim(afterPrevAt)]
				if isDialAddressAuthority(hostSeg) {
					dialSuffix = "@" + rest[at+1:]
					rest = left
				}
			} else if firstDelim < len(left) {
				beforeDelim := left[:firstDelim]
				if !strings.Contains(beforeDelim, ":") || isDialAddressAuthority(beforeDelim) {
					dialSuffix = "@" + rest[at+1:]
					rest = left
				}
			} else if isDialAddressAuthority(left) {
				dialSuffix = "@" + rest[at+1:]
				rest = left
			}
		}
	}

	firstDelim := firstTailDelim(rest)
	beforeDelim := rest[:firstDelim]
	if at := strings.LastIndex(beforeDelim, "@"); at >= 0 {
		hostPart := maskSensitiveHostPort(beforeDelim[at+1:])
		tail := maskPathTail(rest[firstDelim:])
		return prefix + "***@" + hostPart + tail + dialSuffix
	}
	if firstDelim < len(rest) && strings.Contains(beforeDelim, ":") && !isDialAddressAuthority(beforeDelim) {
		if at := strings.LastIndex(rest, "@"); at >= 0 {
			hostAndTail := rest[at+1:]
			splitIdx := firstTailDelim(hostAndTail)
			hostPart := maskSensitiveHostPort(hostAndTail[:splitIdx])
			tail := maskPathTail(hostAndTail[splitIdx:])
			return prefix + "***@" + hostPart + tail + dialSuffix
		}
		if pctAt := strings.LastIndex(rest, "%40"); pctAt >= 0 {
			hostAndTail := rest[pctAt+3:]
			splitIdx := firstTailDelim(hostAndTail)
			hostPart := maskSensitiveHostPort(hostAndTail[:splitIdx])
			tail := maskPathTail(hostAndTail[splitIdx:])
			return prefix + "***@" + hostPart + tail + dialSuffix
		}
	}
	if pctAt := strings.LastIndex(beforeDelim, "%40"); pctAt >= 0 {
		hostPart := maskSensitiveHostPort(beforeDelim[pctAt+3:])
		tail := maskPathTail(rest[firstDelim:])
		return prefix + "***@" + hostPart + tail + dialSuffix
	}
	if !strings.HasPrefix(beforeDelim, "[") {
		if colon := strings.Index(beforeDelim, ":"); colon >= 0 {
			if _, ipErr := netip.ParseAddr(beforeDelim); ipErr != nil {
				afterColon := beforeDelim[colon+1:]
				if _, portErr := parsePort(afterColon); portErr != nil && !(strings.Contains(beforeDelim[:colon], ".") && isAllASCIIDigits(afterColon)) {
					tail := maskPathTail(rest[firstDelim:])
					return prefix + beforeDelim[:colon] + ":***" + tail + dialSuffix
				}
			}
		}
	}

	tail := maskPathTail(rest[firstDelim:])
	return prefix + maskSensitiveHostPort(beforeDelim) + tail + dialSuffix
}

var sensitiveHostSuffixes = []string{
	".cloudflare-gateway.com",
	".dns.nextdns.io",
	".dns.controld.com",
	".d.adguard-dns.com",
}

func containsRedactionCandidate(s string) bool {
	if strings.Contains(s, "://") || strings.Contains(s, "@") || strings.Contains(s, "%40") {
		return true
	}
	if !strings.Contains(s, ".") {
		return false
	}
	lower := strings.ToLower(s)
	for _, suffix := range sensitiveHostSuffixes {
		if strings.Contains(lower, suffix) {
			return true
		}
	}
	return false
}

func maskSensitiveHostPort(hostPort string) string {
	if hostPort == "" || strings.HasPrefix(hostPort, "[") {
		return hostPort
	}
	host := hostPort
	portSuffix := ""
	if h, p, err := net.SplitHostPort(hostPort); err == nil {
		host = h
		portSuffix = ":" + p
	}
	trailingDot := ""
	if strings.HasSuffix(host, ".") {
		trailingDot = "."
		host = host[:len(host)-1]
	}
	lower := strings.ToLower(host)
	for _, suffix := range sensitiveHostSuffixes {
		if len(lower) > len(suffix) && strings.HasSuffix(lower, suffix) {
			return "***" + suffix + trailingDot + portSuffix
		}
	}
	return hostPort
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isDialAddressAuthority(left string) bool {
	if strings.HasPrefix(left, "[") {
		return true
	}
	colon := strings.LastIndex(left, ":")
	if colon < 0 {
		return strings.Contains(left, ".")
	}
	hostPart := left[:colon]
	portPart := left[colon+1:]
	return strings.Contains(hostPart, ".") && isStandardDNSPort(portPart)
}

func firstTailDelim(s string) int {
	for i, r := range s {
		if r == '/' || r == '?' || r == '#' || unicode.IsSpace(r) {
			return i
		}
	}
	return len(s)
}

func maskPathTail(tail string) string {
	if tail != "" && tail != "/" && tail != "/dns-query" {
		return "/***"
	}
	return tail
}

func pathsOverlap(a, b string) bool {
	if cleanPathsOverlap(a, b) {
		return true
	}
	return cleanPathsOverlap(canonicalizePath(a), canonicalizePath(b))
}

func cleanPathsOverlap(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if ca == cb {
		return true
	}
	sep := string(filepath.Separator)
	if !strings.HasSuffix(ca, sep) {
		ca += sep
	}
	if !strings.HasSuffix(cb, sep) {
		cb += sep
	}
	return strings.HasPrefix(cb, ca) || strings.HasPrefix(ca, cb)
}

func canonicalizePath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved)
	}
	var tail []string
	cur := abs
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(abs)
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
	}
}

func isStandardDNSPort(portStr string) bool {
	switch portStr {
	case "53", "443", "853":
		return true
	default:
		return false
	}
}

func isValidURLScheme(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 {
			if !isLetter {
				return false
			}
			continue
		}
		if !isLetter && !isDigit && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

type legacyEnvSpec struct {
	name   string
	advice string
}

var legacyEnvVars = []legacyEnvSpec{
	{name: "SERVER_IP", advice: "use LISTEN_ADDR to bind a specific local IP"},
	{name: "QUERY_TIME", advice: "use QUERY_TIMEOUT (Go duration, e.g. 3s) instead"},
	{name: "DNS_SERVERNAME", advice: "set OVERSEAS_UPSTREAMS with pinned DoH/DoT URLs instead"},
	{name: "AUTO_FORWARD_CHECK", advice: "health checks are managed automatically by OxiDNS"},
	{name: "HTTP_FILE", advice: "external rule downloads are managed by UPDATE and /data/custom/"},
	{name: "SAFEMODE", advice: "safe defaults (non-root, ALLOW_CLIENTS, staged hot-reload) are always enabled"},
	{name: "ADDINFO", advice: "extended upstream info headers are no longer used"},
	{name: "DEVLOG", advice: "use LOG_LEVEL=debug or trace instead"},
	{name: "EXPIRED_FLUSH", advice: "tune SERVE_EXPIRED_TTL and LAZY_CACHE_TTL instead"},
	{name: "USE_MARK_DATA", advice: "rule data is managed automatically under rules/"},
	{name: "CN_TRACKER", advice: "tracker rules are no longer bundled"},
	{name: "SHUFFLE", advice: "upstream load balancing is handled by OxiDNS"},
}

type legacyFileSpec struct {
	name   string
	target string
}

var legacyDataFiles = []legacyFileSpec{
	{name: "force_cn_list.txt", target: "force_cn.txt"},
	{name: "force_nocn_list.txt", target: "force_nocn.txt"},
	{name: "force_dnscrypt_list.txt", target: "force_nocn.txt"},
	{name: "force_recurse_list.txt", target: "force_cn.txt"},
	{name: "force_forward_list.txt", target: "force_forward.txt"},
	{name: "force_ttl_rules.txt", target: "force_ttl_rules.txt"},
	{name: "hosts.txt", target: "hosts.txt"},
	{name: "custom_env.ini", target: "(container environment variables)"},
	{name: "mosdns.yaml", target: "{force_cn.txt,force_nocn.txt,unbound_custom.conf}"},
	{name: "unbound.conf", target: "unbound_custom.conf"},
}

func DetectLegacyWarnings(lookup func(string) (string, bool), dataDir string) []string {
	var warnings []string
	if lookup != nil {
		for _, spec := range legacyEnvVars {
			raw, ok := lookup(spec.name)
			if !ok {
				continue
			}
			val := strings.TrimSpace(raw)
			if val == "" || strings.EqualFold(val, legacySOCKS5Placeholder) || strings.EqualFold(val, "none") {
				continue
			}
			warnings = append(warnings, fmt.Sprintf("legacy PaoPaoDNS env %s is ignored by SodaDNS: %s", spec.name, spec.advice))
		}
	}

	dir := strings.TrimSpace(dataDir)
	if dir != "" {
		customDir := filepath.Join(dir, "custom")
		for _, spec := range legacyDataFiles {
			legacyPath := filepath.Join(dir, spec.name)
			info, err := os.Stat(legacyPath)
			if err != nil || info.IsDir() {
				continue
			}
			warnings = append(warnings, fmt.Sprintf(
				"legacy PaoPaoDNS file %s is ignored by SodaDNS: migrate custom entries into %s",
				legacyPath,
				filepath.Join(customDir, spec.target),
			))
		}
	}

	return warnings
}

func DetectConfigWarnings(cfg Config) []string {
	var warnings []string
	check := func(field string, endpoints []UpstreamEndpoint) {
		for _, ep := range endpoints {
			if ep.DialAddr == "" {
				continue
			}
			scheme := upstreamScheme(ep.Addr)
			if scheme != "https" && scheme != "doh" && scheme != "tls" {
				continue
			}
			u, err := url.Parse(ep.Addr)
			if err != nil {
				continue
			}
			host := strings.TrimSuffix(u.Hostname(), ".")
			if host == "" || strings.Contains(host, ".") {
				continue
			}
			if _, err := netip.ParseAddr(host); err == nil {
				continue
			}
			raw := ep.Addr + "@" + ep.DialAddr
			warnings = append(warnings, fmt.Sprintf(
				"%s entry %s has a dotless host before @%s (treated as a dial-IP pin for TLS SNI, not URL userinfo auth)",
				field,
				redactUpstream(raw),
				ep.DialAddr,
			))
		}
	}
	check("OVERSEAS_UPSTREAMS", cfg.OverseasUpstreams)
	check("CUSTOM_FORWARD", cfg.CustomForwardUpstreams)
	if cfg.SOCKS5 != "" && cfg.SOCKS5Fallback != "" && cfg.EffectiveSOCKS5Fallback() == "" {
		warnings = append(warnings,
			"SOCKS5_FALLBACK matches SOCKS5; ignoring duplicate backup proxy",
		)
	}
	if cfg.CNAuto && cfg.EffectiveSOCKS5Fallback() != "" && !cfg.APIEnable {
		warnings = append(warnings,
			"SOCKS5_FALLBACK active circuit breaker requires API_ENABLE=yes; falling back to threshold hedging",
		)
	}
	if cfg.APIEnable && isLoopbackListen(cfg.APIListen) && cfg.APIUser == "" {
		warnings = append(warnings,
			"API_ENABLE=yes on loopback without API_USER/API_PASS; set API_USER and API_PASS on shared or network_mode: host servers",
		)
	}
	if cfg.DNSSEC && cfg.CNAuto && cfg.CNFall {
		warnings = append(warnings,
			"DNSSEC=yes validates the Unbound path only; with CNFALL=yes, fallback_cn waits for Unbound failure/timeout before querying unvalidated CN_FALLBACK_UPSTREAMS (set CNFALL=no when strict DNSSEC is required)",
		)
	}
	if cfg.ServeExpiredClientTimeout != nil {
		ms := *cfg.ServeExpiredClientTimeout
		if cfg.ServeExpiredTTL == 0 {
			warnings = append(warnings, fmt.Sprintf(
				"SERVE_EXPIRED_CLIENT_TIMEOUT=%dms has no effect when SERVE_EXPIRED_TTL=0",
				ms,
			))
		} else {
			qt := cfg.QueryTimeout
			if qt <= 0 {
				qt = 3 * time.Second
			}
			qtMs := int(qt.Milliseconds())
			if cfg.CNAuto {
				threshold := FallbackThresholdMs(qt)
				if ms >= min(threshold, qtMs) {
					if ms >= qtMs && qtMs < threshold {
						warnings = append(warnings, fmt.Sprintf(
							"SERVE_EXPIRED_CLIENT_TIMEOUT=%dms is >= QUERY_TIMEOUT (%s); forward_unbound may time out before Unbound serves an expired reply",
							ms,
							qt,
						))
					} else {
						warnings = append(warnings, fmt.Sprintf(
							"SERVE_EXPIRED_CLIENT_TIMEOUT=%dms is >= OxiDNS fallback threshold (%dms from QUERY_TIMEOUT=%s); expired replies may lose the race to fallback upstreams",
							ms,
							threshold,
							qt,
						))
					}
				}
			} else if ms >= qtMs {
				warnings = append(warnings, fmt.Sprintf(
					"SERVE_EXPIRED_CLIENT_TIMEOUT=%dms is >= QUERY_TIMEOUT (%s); forward_unbound may time out before Unbound serves an expired reply",
					ms,
					qt,
				))
			}
		}
	}
	return warnings
}

func splitUpstreamDialAddr(item string) (addr, dialRaw string, hasDial bool) {
	at := strings.LastIndex(item, "@")
	if at < 0 {
		return item, "", false
	}
	if schemeIdx := strings.Index(item, "://"); schemeIdx >= 0 {
		afterScheme := item[schemeIdx+3:]
		relAt := at - (schemeIdx + 3)
		if relAt < 0 {
			return item, "", false
		}
		right := afterScheme[relAt+1:]
		if strings.ContainsAny(right, "/?#") {
			return item, "", false
		}
		beforeAt := afterScheme[:relAt]
		if prevAt := strings.LastIndex(beforeAt, "@"); prevAt >= 0 {
			between := beforeAt[prevAt+1:]
			if !strings.Contains(between, "/") && !strings.HasPrefix(between, "[") {
				if colon := strings.LastIndex(between, ":"); colon >= 0 {
					if _, err := parsePort(between[colon+1:]); err != nil {
						return item, "", false
					}
				}
			}
		} else if !strings.Contains(beforeAt, "/") && !strings.HasPrefix(beforeAt, "[") {
			if colon := strings.LastIndex(beforeAt, ":"); colon >= 0 {
				if _, err := parsePort(beforeAt[colon+1:]); err != nil {
					return item, "", false
				}
			}
		}
	}
	return strings.TrimSpace(item[:at]), strings.TrimSpace(item[at+1:]), true
}

func IsAllowedUpstreamScheme(s string) bool {
	switch strings.ToLower(s) {
	case "udp", "tcp", "tcp+pipeline", "tls", "https", "quic", "doq", "h3", "doh":
		return true
	default:
		return false
	}
}

func upstreamScheme(addr string) string {
	idx := strings.Index(addr, "://")
	if idx < 0 {
		return ""
	}
	return strings.ToLower(addr[:idx])
}

func containsWhitespace(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) {
			return true
		}
	}
	return false
}
