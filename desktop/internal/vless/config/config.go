package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/relux-works/wave-tun/desktop/internal/anyconnect/openconnectcfg"
	"github.com/relux-works/wave-tun/desktop/internal/core/failclosed"
	"github.com/relux-works/wave-tun/desktop/internal/vless/dsl"
)

const legacyRepoConfigPath = "configs/local.json"

const (
	SourceModeProxy            = "proxy"
	SourceModeDirect           = "direct"
	SourceModeAmnezia          = "amnezia"
	SourceModeOpenConnect      = "openconnect"
	CanonicalConfigDirName     = "wave-tun"
	LegacyTunWaveConfigDirName = "tun-wave"
	LegacyConfigDirName        = "vless-tun"
	EnvConfigPath              = "WAVE_TUN_CONFIG"
	LegacyTunWaveEnvConfigPath = "TUN_WAVE_CONFIG"
	LegacyEnvConfigPath        = "VLESS_TUN_CONFIG"

	RenderModeTun = "tun"

	EngineSingbox      = "sing-box"
	EngineXray         = "xray"
	EngineAWG          = "amnezia-awg"
	EngineOpenConnect  = "openconnect"
	EngineVLESS        = "vless"
	EngineVLESSReality = "vless-reality"

	LaunchModeAuto    = "auto"
	LaunchModeSudo    = "sudo"
	LaunchModeDirect  = "direct"
	LaunchModeHelper  = "helper"
	LaunchModeLaunchd = "launchd"

	defaultLaunchdLabel     = "works.relux.vless-tun"
	defaultLaunchdPlistPath = "/Library/LaunchDaemons/works.relux.vless-tun.plist"
	DefaultLogLevel         = "warn"
	DefaultLogMaxLines      = 1000
)

var allowedLogLevels = []string{"trace", "debug", "info", "warn", "error", "fatal", "panic"}

var iso3166Alpha2 = func() map[string]struct{} {
	codes := strings.Fields("AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW")
	result := make(map[string]struct{}, len(codes))
	for _, code := range codes {
		result[code] = struct{}{}
	}
	return result
}()

type ProjectConfig struct {
	Stack                     []string                   `json:"stack,omitempty"`
	OpenConnectConfigPath     string                     `json:"openconnect_config_path,omitempty"`
	OpenConnect               *OpenConnectServerConfig   `json:"-"`
	Current                   *CurrentConfig             `json:"current,omitempty"`
	Servers                   map[string]ServerConfig    `json:"servers,omitempty"`
	CacheDir                  string                     `json:"cache_dir,omitempty"`
	Source                    SourceConfig               `json:"source,omitempty"`
	Default                   *DefaultConfig             `json:"default,omitempty"`
	Network                   NetworkConfig              `json:"network,omitempty"`
	Launch                    *LaunchConfig              `json:"launch,omitempty"`
	Catalog                   map[string]CatalogEntry    `json:"catalog,omitempty"`
	Routing                   RoutingConfig              `json:"routing,omitempty"`
	Engine                    *EngineConfig              `json:"engine,omitempty"`
	Singbox                   *SingboxConfig             `json:"singbox,omitempty"`
	DNS                       DNSConfig                  `json:"dns,omitempty"`
	Logging                   LoggingConfig              `json:"logging,omitempty"`
	AutoReconnect             *bool                      `json:"auto_reconnect,omitempty"`
	AutoReconnectPolicyConfig *AutoReconnectPolicyConfig `json:"auto_reconnect_policy,omitempty"`
	// FailClosed lists services that must never leave by the direct route while
	// the personal tunnel is down. Absent means enabled with the default list.
	FailClosed *FailClosedConfig `json:"fail_closed,omitempty"`
	Artifacts  ArtifactsConfig   `json:"artifacts,omitempty"`

	SubscriptionURL string        `json:"subscription_url,omitempty"`
	SelectedProfile string        `json:"selected_profile,omitempty"`
	Render          *RenderConfig `json:"render,omitempty"`

	// knownTunnels retains the server/profile tunnel inventory across Effective()
	// projections (which clear Servers) so subsequent Validate() calls preserve
	// accurate inTunnel(...) validation.
	knownTunnels []string
}

type SetupOptions struct {
	SourceURL       string
	SourceMode      string
	ProfileSelector string
	ServerName      string
	ConfigProfile   string
}

type SelectionOptions struct {
	Server              string
	Profile             string
	Selector            string
	Transport           string
	AllowMissingProfile bool
}

type EffectiveSelection struct {
	Server          string
	Profile         string
	Selector        string
	Transport       string
	Match           *ProfileMatch
	Pick            string
	UsesServerModel bool
}

type CurrentConfig struct {
	Server  string `json:"server,omitempty"`
	Profile string `json:"profile,omitempty"`
}

type ServerConfig struct {
	OpenConnect   *OpenConnectServerConfig `json:"openconnect,omitempty"`
	Source        SourceConfig             `json:"source,omitempty"`
	CacheDir      string                   `json:"cache_dir,omitempty"`
	Artifacts     *ArtifactsConfig         `json:"artifacts,omitempty"`
	Routing       *RoutingConfig           `json:"routing,omitempty"`
	Engine        *EngineConfig            `json:"engine,omitempty"`
	Singbox       *SingboxConfig           `json:"singbox,omitempty"`
	DNS           *DNSConfig               `json:"dns,omitempty"`
	AutoReconnect *bool                    `json:"auto_reconnect,omitempty"`
	Profiles      map[string]ProfileConfig `json:"profiles,omitempty"`
}

type OpenConnectServerConfig struct {
	ServerURL     string                              `json:"server_url,omitempty"`
	Mode          string                              `json:"mode,omitempty"`
	AuthMode      string                              `json:"auth_mode,omitempty"`
	Auth          *openconnectcfg.AuthConfig          `json:"auth,omitempty"`
	ClientMimicry *openconnectcfg.ClientMimicryConfig `json:"client_mimicry,omitempty"`
	SplitInclude  *openconnectcfg.SplitIncludeConfig  `json:"split_include,omitempty"`
	PAC           *openconnectcfg.PACConfig           `json:"pac,omitempty"`
	CacheDir      string                              `json:"cache_dir,omitempty"`
}
type OpenConnectProfileConfig = openconnectcfg.ProfileConfig

type ProfileConfig struct {
	OpenConnect        *OpenConnectProfileConfig `json:"openconnect,omitempty"`
	Selector           string                    `json:"selector,omitempty"`
	ProfileSelector    string                    `json:"profile_selector,omitempty"`
	Transport          string                    `json:"transport,omitempty"`
	PreferredTransport string                    `json:"preferred_transport,omitempty"`
	Match              *ProfileMatch             `json:"match,omitempty"`
	Pick               string                    `json:"pick,omitempty"`
	Routing            *RoutingConfig            `json:"routing,omitempty"`
	Engine             *EngineConfig             `json:"engine,omitempty"`
	Singbox            *SingboxConfig            `json:"singbox,omitempty"`
	DNS                *DNSConfig                `json:"dns,omitempty"`
	AutoReconnect      *bool                     `json:"auto_reconnect,omitempty"`
}

type ProfileMatch struct {
	Country     string   `json:"country,omitempty"`
	NamePattern string   `json:"name_pattern,omitempty"`
	Exclude     []string `json:"exclude,omitempty"`
	Transport   string   `json:"transport,omitempty"`
}

type SourceConfig struct {
	Mode      string                `json:"mode,omitempty"`
	URL       string                `json:"url,omitempty"`
	UserAgent string                `json:"user_agent,omitempty"`
	Headers   map[string]string     `json:"headers,omitempty"`
	Keychain  *SourceKeychainConfig `json:"keychain,omitempty"`
	Auth      *SourceAuthConfig     `json:"auth,omitempty"`
}

// SourceAuthConfig selects how a server's subscription URL or key is stored:
// mode="keychain" (with record) or mode="file" (with path to a 0600 key file).
type SourceAuthConfig struct {
	Mode            string `json:"mode,omitempty"`
	Record          string `json:"record,omitempty"`
	Service         string `json:"service,omitempty"`
	FallbackService string `json:"fallback_service,omitempty"`
	Path            string `json:"path,omitempty"`
}

// SourceKeychainConfig names an existing credential; it never contains the key.
type SourceKeychainConfig struct {
	Service         string `json:"service,omitempty"`
	FallbackService string `json:"fallback_service,omitempty"`
	Account         string `json:"account,omitempty"`
}

func (c *SourceKeychainConfig) UnmarshalJSON(data []byte) error {
	type plain SourceKeychainConfig
	var value plain
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&value); err != nil {
		return err
	}
	*c = SourceKeychainConfig(value)
	return nil
}

type DefaultConfig struct {
	ProfileSelector string `json:"profile_selector,omitempty"`
	Transport       string `json:"transport,omitempty"`
}

type NetworkConfig struct {
	Mode string    `json:"mode,omitempty"`
	TUN  TUNConfig `json:"tun,omitempty"`
}

type TUNConfig struct {
	InterfaceName string   `json:"interface_name,omitempty"`
	Addresses     []string `json:"addresses,omitempty"`
	// Stack selects the sing-box TUN stack: "system", "gvisor" or "mixed".
	// Empty keeps sing-box's own default, which depends on its version: up to
	// 1.14 it is mixed in builds with gVisor (system otherwise); from 1.15 it is
	// sing-tun's own stack, and the field is deprecated (removal planned for
	// 1.17, where it must stay empty). The vpn-core helper bundles 1.13.3.
	Stack               string   `json:"stack,omitempty"`
	MTU                 int      `json:"mtu,omitempty"`
	RouteExcludeAddress []string `json:"route_exclude_address,omitempty"`
	FallbackAddress     string   `json:"fallback_address,omitempty"`
}

// tunStacks lists the accepted network.tun.stack values.
var tunStacks = []string{"system", "gvisor", "mixed"}

type RoutingConfig struct {
	BypassSuffixes     []string          `json:"bypass_suffixes,omitempty"`
	BypassExcludes     []string          `json:"bypass_exclude_suffixes,omitempty"`
	Routes             []string          `json:"routes,omitempty"`
	RouteDescriptions  map[string]string `json:"route_descriptions,omitempty"`
	Rules              []RoutingRule     `json:"rules,omitempty"`
	DirectProcessNames []string          `json:"direct_process_names,omitempty"`
}

type EngineConfig struct {
	Type string            `json:"type,omitempty"`
	Xray *XrayEngineConfig `json:"xray,omitempty"`
	AWG  *AWGEngineConfig  `json:"awg,omitempty"`
}

type AWGEngineConfig struct {
	SocksListen  string   `json:"socks_listen,omitempty"`
	SocksPort    int      `json:"socks_port,omitempty"`
	ProcessNames []string `json:"process_names,omitempty"`
	MTU          int      `json:"mtu,omitempty"`
}

type XrayEngineConfig struct {
	Executable   string   `json:"executable,omitempty"`
	SocksListen  string   `json:"socks_listen,omitempty"`
	SocksPort    int      `json:"socks_port,omitempty"`
	ProcessNames []string `json:"process_names,omitempty"`
}

type SingboxConfig struct {
	Sniff *SniffConfig    `json:"sniff,omitempty"`
	TLS   TLSClientConfig `json:"tls,omitempty"`
}

type SniffConfig struct {
	Enabled  *bool    `json:"enabled,omitempty"`
	Sniffers []string `json:"sniffers,omitempty"`
	Timeout  string   `json:"timeout,omitempty"`
}

type TLSClientConfig struct {
	Fragment              *bool    `json:"fragment,omitempty"`
	FragmentFallbackDelay string   `json:"fragment_fallback_delay,omitempty"`
	RecordFragment        *bool    `json:"record_fragment,omitempty"`
	CurvePreferences      []string `json:"curve_preferences,omitempty"`
}

type DNSConfig struct {
	ProxyResolver         ProxyDNSConfig  `json:"proxy_resolver,omitempty"`
	DirectResolver        DirectDNSConfig `json:"direct_resolver,omitempty"`
	Strategy              string          `json:"strategy,omitempty"`
	FlushWebKitNetworking *bool           `json:"flush_webkit_networking,omitempty"`
}

type LoggingConfig struct {
	Level    string `json:"level,omitempty"`
	MaxLines int    `json:"max_lines,omitempty"`
}

type ArtifactsConfig struct {
	SingboxConfigPath string `json:"singbox_config_path,omitempty"`
	XrayConfigPath    string `json:"xray_config_path,omitempty"`
	AWGConfigPath     string `json:"awg_config_path,omitempty"`
}

type LaunchConfig struct {
	Mode      string `json:"mode,omitempty"`
	Label     string `json:"label,omitempty"`
	PlistPath string `json:"plist_path,omitempty"`
}

type RenderConfig struct {
	Mode             string                  `json:"mode,omitempty"`
	OutputPath       string                  `json:"output_path,omitempty"`
	InterfaceName    string                  `json:"interface_name,omitempty"`
	TunAddresses     []string                `json:"tun_addresses,omitempty"`
	LogLevel         string                  `json:"log_level,omitempty"`
	BypassSuffixes   []string                `json:"bypass_suffixes,omitempty"`
	BypassExcludes   []string                `json:"bypass_exclude_suffixes,omitempty"`
	ProxyDNS         ProxyDNSConfig          `json:"proxy_dns,omitempty"`
	PrivilegedLaunch *PrivilegedLaunchConfig `json:"privileged_launch,omitempty"`
}

type ProxyDNSConfig struct {
	Type          string `json:"type,omitempty"`
	Address       string `json:"address,omitempty"`
	Port          int    `json:"port,omitempty"`
	TLSServerName string `json:"tls_server_name,omitempty"`
}

type PrivilegedLaunchConfig struct {
	Mode      string `json:"mode,omitempty"`
	Label     string `json:"label,omitempty"`
	PlistPath string `json:"plist_path,omitempty"`
}

func DefaultPath() string {
	if dir := userConfigRoot(); dir != "" {
		return filepath.Join(dir, CanonicalConfigDirName, "config.json")
	}
	return legacyRepoConfigPath
}

func LegacyTunWaveGlobalConfigPath() string {
	if dir := userConfigRoot(); dir != "" {
		return filepath.Join(dir, LegacyTunWaveConfigDirName, "config.json")
	}
	return legacyRepoConfigPath
}

func LegacyGlobalConfigPath() string {
	if dir := userConfigRoot(); dir != "" {
		return filepath.Join(dir, LegacyConfigDirName, "config.json")
	}
	return legacyRepoConfigPath
}

func DefaultAmneziaUSProfile() ProfileConfig {
	return ProfileConfig{Match: &ProfileMatch{Country: "US"}, Pick: "probe"}
}

func LegacyRepoConfigPath() string {
	return legacyRepoConfigPath
}

func DefaultForPath(path string) ProjectConfig {
	cfg := ProjectConfig{
		CacheDir: ".cache/vpn-config",
		Source: SourceConfig{
			Mode: SourceModeProxy,
			URL:  "https://key.vpn.dance/connect?key=REPLACE_ME",
		},
		Network: NetworkConfig{
			Mode: defaultRenderMode(),
			TUN: TUNConfig{
				InterfaceName: "utun233",
				Addresses: []string{
					"172.19.0.1/30",
					"fdfe:dcba:9876::1/126",
				},
			},
		},
		Routing: RoutingConfig{
			BypassSuffixes: []string{
				".ru",
				".рф",
			},
			BypassExcludes: []string{
				".telegram.org",
				"t.me",
				".telegram.me",
				".telegra.ph",
				".telesco.pe",
			},
		},
		DNS: DNSConfig{
			ProxyResolver: ProxyDNSConfig{
				Address:       "1.1.1.1",
				Port:          853,
				TLSServerName: "cloudflare-dns.com",
			},
		},
		Logging: LoggingConfig{
			Level:    DefaultLogLevel,
			MaxLines: DefaultLogMaxLines,
		},
		Artifacts: ArtifactsConfig{
			SingboxConfigPath: "configs/generated/sing-box.json",
		},
	}

	if absPath, err := filepath.Abs(path); err == nil {
		var dirName string
		switch absPath {
		case defaultPathAbs():
			dirName = CanonicalConfigDirName
		case legacyTunWaveGlobalConfigPathAbs():
			dirName = LegacyTunWaveConfigDirName
		case legacyGlobalConfigPathAbs():
			dirName = LegacyConfigDirName
		}
		if dirName != "" {
			if cacheDir := userCacheRoot(); cacheDir != "" {
				cfg.CacheDir = filepath.Join(cacheDir, dirName)
			}
			cfg.Artifacts.SingboxConfigPath = filepath.Join(filepath.Dir(absPath), "generated", "sing-box.json")
		}
	}

	return cfg
}

func Default() ProjectConfig {
	return DefaultForPath(legacyRepoConfigPath)
}

func Load(path string) (ProjectConfig, error) {
	resolvedPath, err := ResolveLoadPath(path)
	if err != nil {
		return ProjectConfig{}, err
	}

	raw, err := os.ReadFile(resolvedPath)
	if err != nil {
		return ProjectConfig{}, err
	}

	cfg := DefaultForPath(resolvedPath)
	// Amnezia sources must not inherit the template subscription URL. Explicit
	// URLs in the document are still decoded below and rejected by validation.
	var modes struct {
		Source struct {
			Mode string `json:"mode"`
		} `json:"source"`
		DNS struct {
			ProxyResolver json.RawMessage `json:"proxy_resolver"`
		} `json:"dns"`
		Servers map[string]struct {
			Source struct {
				Mode string `json:"mode"`
			} `json:"source"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(raw, &modes); err != nil {
		return ProjectConfig{}, err
	}
	if hasRawJSONObject(modes.DNS.ProxyResolver) {
		cfg.DNS.ProxyResolver = ProxyDNSConfig{}
	}
	if strings.EqualFold(strings.TrimSpace(modes.Source.Mode), SourceModeAmnezia) {
		cfg.Source.URL = ""
	}
	for _, server := range modes.Servers {
		if strings.EqualFold(strings.TrimSpace(server.Source.Mode), SourceModeAmnezia) {
			cfg.Source.URL = ""
			break
		}
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return ProjectConfig{}, err
	}
	if err := cfg.Validate(); err != nil {
		return ProjectConfig{}, err
	}
	cfg.resolveRelativePaths(filepath.Dir(resolvedPath))
	return cfg, nil
}

func Init(path, subscriptionURL string, force bool) (ProjectConfig, error) {
	return Setup(path, SetupOptions{SourceURL: subscriptionURL}, force)
}

func Setup(path string, options SetupOptions, force bool) (ProjectConfig, error) {
	path = ResolveInitPath(path)
	if !force {
		if _, err := os.Stat(path); err == nil {
			return ProjectConfig{}, errors.New("config already exists")
		} else if !errors.Is(err, os.ErrNotExist) {
			return ProjectConfig{}, err
		}
	}

	cfg := DefaultForPath(path)
	if strings.EqualFold(strings.TrimSpace(options.SourceMode), SourceModeAmnezia) {
		cfg.Source.URL = ""
	}
	if options.SourceURL != "" {
		cfg.Source.URL = strings.TrimSpace(options.SourceURL)
		if strings.TrimSpace(options.SourceMode) != "" {
			cfg.Source.Mode = strings.TrimSpace(options.SourceMode)
		} else {
			cfg.Source.Mode = inferSourceMode(options.SourceURL)
		}
	} else if strings.TrimSpace(options.SourceMode) != "" {
		cfg.Source.Mode = strings.TrimSpace(options.SourceMode)
	}
	if selector := strings.TrimSpace(options.ProfileSelector); selector != "" {
		cfg.Default = &DefaultConfig{ProfileSelector: selector}
	}
	cfg = cfg.withDefaultServerProfile(options)
	if err := cfg.Validate(); err != nil {
		return ProjectConfig{}, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return ProjectConfig{}, err
	}
	if err := writeJSON(path, cfg); err != nil {
		return ProjectConfig{}, err
	}
	return cfg, nil
}

func SetCurrent(path string, options SelectionOptions) (ProjectConfig, EffectiveSelection, string, error) {
	resolvedPath, err := ResolveLoadPath(path)
	if err != nil {
		return ProjectConfig{}, EffectiveSelection{}, "", err
	}

	cfg, err := Load(resolvedPath)
	if err != nil {
		return ProjectConfig{}, EffectiveSelection{}, "", err
	}
	serverName, profileName, err := cfg.resolveCurrentUpdate(options)
	if err != nil {
		return ProjectConfig{}, EffectiveSelection{}, "", err
	}

	cfg.Current = &CurrentConfig{
		Server:  serverName,
		Profile: profileName,
	}
	effective, selection, err := cfg.Effective(SelectionOptions{})
	if err != nil {
		return ProjectConfig{}, EffectiveSelection{}, "", err
	}
	if err := writeJSON(resolvedPath, cfg); err != nil {
		return ProjectConfig{}, EffectiveSelection{}, "", err
	}
	return effective, selection, resolvedPath, nil
}

func SetFailClosedEnabled(path string, enabled bool) (ProjectConfig, string, error) {
	resolvedPath, err := ResolveLoadPath(path)
	if err != nil {
		return ProjectConfig{}, "", err
	}
	cfg, err := Load(resolvedPath)
	if err != nil {
		return ProjectConfig{}, "", err
	}
	if cfg.FailClosed == nil {
		cfg.FailClosed = &FailClosedConfig{}
	}
	if len(cfg.FailClosed.Services) == 0 && len(cfg.FailClosed.Rules) == 0 {
		cfg.FailClosed.Services = []FailClosedServiceRef{
			{Name: "antigravity"},
			{Name: "codex"},
			{Name: "claude"},
		}
		if _, hasGoogle := cfg.FailClosed.Catalog["google"]; hasGoogle {
			cfg.FailClosed.Services = append(cfg.FailClosed.Services, FailClosedServiceRef{Name: "google"})
		}
	}
	val := enabled
	cfg.FailClosed.Enabled = &val
	if err := writeJSON(resolvedPath, cfg); err != nil {
		return ProjectConfig{}, "", err
	}
	return cfg, resolvedPath, nil
}

func SaveConfig(path string, cfg ProjectConfig) (string, error) {
	resolvedPath, err := ResolveLoadPath(path)
	if err != nil {
		return "", err
	}
	if err := writeJSON(resolvedPath, cfg); err != nil {
		return "", err
	}
	return resolvedPath, nil
}

func (c ProjectConfig) withDefaultServerProfile(options SetupOptions) ProjectConfig {
	serverName := firstNonEmpty(options.ServerName, "default")
	profileName := firstNonEmpty(options.ConfigProfile, "default")
	if c.SourceMode() == SourceModeAmnezia {
		serverName = firstNonEmpty(options.ServerName, "amnezia")
		profileName = firstNonEmpty(options.ConfigProfile, "us")
	}
	selector := c.legacyDefaultProfileSelector()

	artifacts := c.Artifacts
	routing := c.Routing
	engine := cloneEngineConfig(c.Engine)
	if engine == nil || strings.TrimSpace(engine.Type) == "" {
		engine = &EngineConfig{Type: EngineSingbox}
	}
	singbox := cloneSingboxConfig(c.Singbox)
	profile := ProfileConfig{
		Selector: selector,
	}
	if c.SourceMode() == SourceModeAmnezia && strings.TrimSpace(options.ProfileSelector) == "" {
		profile = DefaultAmneziaUSProfile()
	}

	c.Current = &CurrentConfig{
		Server:  serverName,
		Profile: profileName,
	}
	c.Servers = map[string]ServerConfig{
		serverName: {
			Source:    c.Source,
			CacheDir:  c.CacheDir,
			Artifacts: &artifacts,
			Routing:   &routing,
			Engine:    engine,
			Singbox:   singbox,
			Profiles: map[string]ProfileConfig{
				profileName: profile,
			},
		},
	}
	c.CacheDir = ""
	c.Source = SourceConfig{}
	c.Default = nil
	c.Routing = RoutingConfig{}
	c.Engine = nil
	c.Singbox = nil
	c.Artifacts = ArtifactsConfig{}
	c.SubscriptionURL = ""
	c.SelectedProfile = ""
	c.Render = nil
	return c
}

func ResolveLoadPath(path string) (string, error) {
	if trimmed := strings.TrimSpace(path); trimmed != "" {
		return filepath.Abs(expandUserHome(trimmed))
	}

	for _, name := range []string{EnvConfigPath, LegacyTunWaveEnvConfigPath, LegacyEnvConfigPath} {
		if envPath := strings.TrimSpace(os.Getenv(name)); envPath != "" {
			return filepath.Abs(expandUserHome(envPath))
		}
	}

	globalPath := ResolveInitPath("")
	if _, err := os.Stat(globalPath); err == nil {
		return globalPath, nil
	}
	for _, legacyPath := range []string{legacyTunWaveGlobalConfigPathAbs(), legacyGlobalConfigPathAbs()} {
		if legacyPath != globalPath {
			if _, err := os.Stat(legacyPath); err == nil {
				return legacyPath, nil
			}
		}
	}

	if legacyPath, ok := findUpward(legacyRepoConfigPath); ok {
		return legacyPath, nil
	}

	return globalPath, nil
}

func expandUserHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func ResolveInitPath(path string) string {
	if path != "" {
		if abs, err := filepath.Abs(path); err == nil {
			return abs
		}
		return path
	}
	return defaultPathAbs()
}

func (c ProjectConfig) Validate() error {
	seen := map[string]bool{}
	for _, selector := range c.Stack {
		if strings.TrimSpace(selector) != selector || selector == "" || strings.ContainsFunc(selector, unicode.IsSpace) || strings.ContainsFunc(selector, unicode.IsControl) {
			return errors.New("stack: invalid empty or whitespace selector")
		}
		parts := strings.Split(selector, "/")
		if len(parts) > 2 || parts[0] == "" || (len(parts) == 2 && parts[1] == "") {
			return errors.New("stack: invalid selector")
		}
		server, ok := c.Servers[parts[0]]
		if !ok {
			return fmt.Errorf("stack: unknown server %q", parts[0])
		}
		if seen[parts[0]] {
			return fmt.Errorf("stack: duplicate server %q", parts[0])
		}
		seen[parts[0]] = true
		if len(parts) == 2 {
			if _, ok := server.Profiles[parts[1]]; !ok {
				return fmt.Errorf("stack: unknown profile %q", selector)
			}
		}
	}

	if err := c.validateExplicitServerEngines(); err != nil {
		return err
	}
	if err := c.validateConfiguredTransports(); err != nil {
		return err
	}
	if err := c.validateProfileMatches(); err != nil {
		return err
	}
	if err := c.ValidateDSL(false); err != nil {
		return err
	}
	if err := c.validateDirectDNSAndTUN(); err != nil {
		return err
	}
	if err := c.validateAllScopedDNSAndProcesses(); err != nil {
		return err
	}
	if err := c.validateAutoReconnectPolicy(); err != nil {
		return err
	}
	effective, _, err := c.Effective(SelectionOptions{AllowMissingProfile: true})
	if err != nil {
		return err
	}
	if err := effective.validateFlat(); err != nil {
		return err
	}
	for name, server := range c.Servers {
		effective, _, err := c.Effective(SelectionOptions{Server: name, AllowMissingProfile: true})
		if err != nil {
			return fmt.Errorf("servers.%s: %w", name, err)
		}
		if err := effective.validateFlat(); err != nil {
			return fmt.Errorf("servers.%s: %w", name, err)
		}
		for profile := range server.Profiles {
			effective, _, err := c.Effective(SelectionOptions{Server: name, Profile: profile})
			if err != nil {
				return err
			}
			if err := effective.validateFlat(); err != nil {
				return fmt.Errorf("servers.%s.profiles.%s: %w", name, profile, err)
			}
		}
	}
	return nil
}

func (c ProjectConfig) validateProfileMatches() error {
	for serverName, server := range c.Servers {
		for profileName, profile := range server.Profiles {
			path := "servers." + serverName + ".profiles." + profileName
			selector := firstNonEmpty(profile.Selector, profile.ProfileSelector)
			if profile.Match != nil && selector != "" {
				return fmt.Errorf("%s.match and %s.selector cannot be used together", path, path)
			}
			if profile.Match == nil {
				if strings.TrimSpace(profile.Pick) != "" {
					return fmt.Errorf("%s.pick requires %s.match", path, path)
				}
				continue
			}

			match := profile.Match
			if strings.TrimSpace(match.Country) == "" && strings.TrimSpace(match.NamePattern) == "" && len(nonEmptyStrings(match.Exclude)) == 0 && strings.TrimSpace(match.Transport) == "" {
				return fmt.Errorf("%s.match must set at least one of: country, name_pattern, exclude, transport", path)
			}
			country := strings.TrimSpace(match.Country)
			if country != "" {
				if !regexp.MustCompile(`^[A-Za-z]{2}$`).MatchString(country) {
					return fmt.Errorf("%s.match.country must be an ISO 3166-1 alpha-2 code", path)
				}
				if _, ok := iso3166Alpha2[strings.ToUpper(country)]; !ok {
					return fmt.Errorf("%s.match.country must be an assigned ISO 3166-1 alpha-2 code", path)
				}
			}
			if pattern := strings.TrimSpace(match.NamePattern); pattern != "" {
				if _, err := regexp.Compile(pattern); err != nil {
					return fmt.Errorf("%s.match.name_pattern is invalid: %w", path, err)
				}
			}
			if err := validateTransportValue(path+".match.transport", match.Transport); err != nil {
				return err
			}
			switch strings.ToLower(strings.TrimSpace(profile.Pick)) {
			case "", "only", "first", "probe":
			default:
				return fmt.Errorf("%s.pick must be one of: only, first, probe", path)
			}
		}
	}
	return nil
}

func nonEmptyStrings(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			result = append(result, value)
		}
	}
	return result
}

func (c ProjectConfig) validateExplicitServerEngines() error {
	if c.Engine != nil {
		if err := validateAWGEngineConfig(c.Engine.AWG); err != nil {
			return err
		}
	}

	if len(c.Servers) == 0 {
		return nil
	}

	for name, server := range c.Servers {
		for _, profile := range server.Profiles {
			if profile.Engine != nil {
				if err := validateAWGEngineConfig(profile.Engine.AWG); err != nil {
					return err
				}
			}
		}
		if server.Engine != nil {
			if err := validateAWGEngineConfig(server.Engine.AWG); err != nil {
				return err
			}
		}
		if server.Engine == nil || strings.TrimSpace(server.Engine.Type) == "" {
			return fmt.Errorf("servers.%s.engine.type is required; set it to one of: %s, %s, %s. Example: \"servers\": { %q: { \"engine\": { \"type\": %q } } }. Use %q for the Xray sidecar engine", name, EngineSingbox, EngineXray, EngineAWG, name, EngineSingbox, EngineXray)
		}
		switch normalizeEngineType(server.Engine.Type) {
		case EngineSingbox, EngineXray, EngineAWG, EngineOpenConnect:
		default:
			return fmt.Errorf("servers.%s.engine.type must be one of: %s, %s, %s, %s, %s, %s", name, EngineSingbox, EngineXray, EngineAWG, EngineOpenConnect, EngineVLESS, EngineVLESSReality)
		}
	}
	return nil
}

func (c ProjectConfig) validateConfiguredTransports() error {
	if err := validateTransportValue("default.transport", c.legacyDefaultProfileTransport()); err != nil {
		return err
	}
	for serverName, server := range c.Servers {
		for profileName, profile := range server.Profiles {
			if err := validateTransportValue("servers."+serverName+".profiles."+profileName+".transport", profile.profileTransport()); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateTransportValue(path, value string) error {
	switch normalizeTransport(value) {
	case "", "tcp", "grpc":
		return nil
	default:
		return fmt.Errorf("%s must be one of: tcp, grpc", path)
	}
}

func (c ProjectConfig) validateFlat() error {
	switch c.SourceMode() {
	case SourceModeProxy, SourceModeDirect, SourceModeAmnezia, SourceModeOpenConnect:
	default:
		return errors.New("source.mode must be one of: proxy, direct, amnezia, openconnect")
	}
	if c.Source.Auth != nil {
		for _, value := range []string{c.Source.Auth.Mode, c.Source.Auth.Record, c.Source.Auth.Service, c.Source.Auth.FallbackService, c.Source.Auth.Path} {
			if strings.ContainsFunc(value, unicode.IsControl) {
				return errors.New("source.auth fields must not contain control characters")
			}
		}
		switch strings.ToLower(strings.TrimSpace(c.Source.Auth.Mode)) {
		case "keychain":
			if strings.TrimSpace(c.Source.Auth.Record) == "" {
				return errors.New("source.auth.record is required when source.auth.mode is keychain")
			}
		case "file":
			if strings.TrimSpace(c.Source.Auth.Path) == "" {
				return errors.New("source.auth.path is required when source.auth.mode is file")
			}
		default:
			return errors.New("source.auth.mode must be one of: keychain, file")
		}
	}
	if c.SourceMode() == SourceModeAmnezia {
		if c.SourceURL() != "" {
			return errors.New("Amnezia keys must be stored in macOS Keychain, not plaintext source.url")
		}
		if c.Source.Keychain != nil {
			for _, value := range []string{c.Source.Keychain.Service, c.Source.Keychain.FallbackService, c.Source.Keychain.Account} {
				if strings.ContainsFunc(value, unicode.IsControl) {
					return errors.New("source.keychain fields must not contain control characters")
				}
			}
		}
	} else if c.SourceMode() != SourceModeOpenConnect {
		if c.Source.Keychain != nil {
			return errors.New("source.keychain is only supported when source.mode is amnezia")
		}
		if c.SourceURL() == "" && c.Source.Auth == nil {
			return errors.New("source.url is required")
		}
	}
	if c.CacheDir == "" {
		return errors.New("cache_dir is required")
	}
	if c.SourceMode() == SourceModeDirect && c.Source.Auth == nil && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.SourceURL())), "vless://") {
		return errors.New("source.url must be a vless:// URI in direct mode")
	}
	if err := c.validateDirectDNSAndTUN(); err != nil {
		return err
	}
	if c.EngineType() == EngineOpenConnect || c.SourceMode() == SourceModeOpenConnect {
		if c.EngineType() != EngineOpenConnect || c.SourceMode() != SourceModeOpenConnect {
			return errors.New("openconnect requires matching engine and source mode")
		}
		if c.OpenConnect == nil {
			return errors.New("openconnect configuration is required")
		}
		rawURL := firstNonEmpty(c.OpenConnect.ServerURL, c.SourceURL())
		if rawURL == "" {
			return errors.New("openconnect.server_url is required")
		}
		if strings.ContainsFunc(rawURL, unicode.IsControl) {
			return errors.New("openconnect.server_url contains control characters")
		}
		if c.OpenConnect.PAC != nil {
			if err := c.OpenConnect.PAC.Validate(); err != nil {
				return err
			}
		}
		return nil
	}
	if c.SingboxConfigPath() == "" {
		return errors.New("artifacts.singbox_config_path is required")
	}
	switch c.EngineType() {
	case EngineSingbox, EngineXray, EngineAWG, EngineOpenConnect:
	default:
		return errors.New("engine.type must be one of: sing-box, xray, amnezia-awg, openconnect, vless, vless-reality")
	}
	if err := validateAWGEngineConfig(c.EngineConfig().AWG); err != nil {
		return err
	}
	if c.EngineType() == EngineXray && c.XraySocksPort() <= 0 {
		return errors.New("engine.xray.socks_port must be positive")
	}
	switch c.NetworkMode() {
	case RenderModeTun:
		if c.TunInterfaceName() == "" {
			return errors.New("network.tun.interface_name is required in tun mode")
		}
		if len(c.TunAddresses()) == 0 {
			return errors.New("network.tun.addresses is required in tun mode")
		}
		if stack := strings.TrimSpace(c.Network.TUN.Stack); stack != "" && !slices.Contains(tunStacks, stack) {
			return dsl.WithPath(dsl.NewRefusal(dsl.RefusalInvalidDSL,
				fmt.Sprintf("network.tun.stack %q is not supported; use one of %s or leave it empty for the sing-box default", stack, strings.Join(tunStacks, ", "))),
				"network.tun.stack")
		}
	default:
		return errors.New("network.mode must be tun")
	}

	switch c.LaunchOrDefault().Mode {
	case LaunchModeAuto, LaunchModeSudo, LaunchModeDirect, LaunchModeHelper, LaunchModeLaunchd:
	default:
		return errors.New("launch.mode must be one of: auto, sudo, direct, helper, launchd")
	}
	if err := validateLogLevel(c.LogLevel()); err != nil {
		return err
	}
	if c.LogMaxLines() < 0 {
		return errors.New("logging.max_lines must be >= 0; set 0 to disable bounded tail logs or a positive line count such as 1000")
	}
	if _, err := c.FailClosedPolicy(); err != nil {
		return err
	}
	return nil
}

// FailClosedConfig is the fail_closed section of the project config.
type FailClosedConfig struct {
	Enabled         *bool                         `json:"enabled,omitempty"`
	TunnelInterface string                        `json:"tunnel_interface,omitempty"`
	AllowedTunnels  []string                      `json:"allowed_tunnels,omitempty"`
	Catalog         map[string]failclosed.Service `json:"catalog,omitempty"`
	Rules           []failclosed.Service          `json:"rules,omitempty"`
	Services        []FailClosedServiceRef        `json:"services,omitempty"`
}

// FailClosedServiceRef is a catalog service name ("codex") or a full service object.
type FailClosedServiceRef struct {
	Name    string
	Service *failclosed.Service
}

func (r *FailClosedServiceRef) UnmarshalJSON(data []byte) error {
	var name string
	if err := json.Unmarshal(data, &name); err == nil {
		r.Name, r.Service = name, nil
		return nil
	}
	var svc failclosed.Service
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&svc); err != nil {
		return fmt.Errorf("fail_closed.services entry must be a catalog name or an object with name, domains and cidrs: %w", err)
	}
	r.Name, r.Service = svc.Name, &svc
	return nil
}

func (r FailClosedServiceRef) MarshalJSON() ([]byte, error) {
	if r.Service != nil {
		return json.Marshal(r.Service)
	}
	return json.Marshal(r.Name)
}

// FailClosedPolicy resolves the fail_closed section. A missing section or a
// missing services list yields the default list; the tunnel interface
// defaults to network.tun.interface_name.
func (c ProjectConfig) FailClosedPolicy() (failclosed.Policy, error) {
	var (
		enabled        *bool
		iface          string
		allowedTunnels []string
		customCatalog  map[string]failclosed.Service
		entries        []failclosed.Entry
	)
	if fc := c.FailClosed; fc != nil {
		enabled, iface, allowedTunnels, customCatalog = fc.Enabled, fc.TunnelInterface, fc.AllowedTunnels, fc.Catalog
		if fc.Services != nil || len(fc.Rules) > 0 {
			entries = make([]failclosed.Entry, 0, len(fc.Services)+len(fc.Rules))
			for _, ref := range fc.Services {
				entries = append(entries, failclosed.Entry{Name: ref.Name, Service: ref.Service})
			}
			for i := range fc.Rules {
				svc := fc.Rules[i]
				entries = append(entries, failclosed.Entry{Name: svc.Name, Service: &svc})
			}
		}
	}
	if strings.TrimSpace(iface) == "" {
		iface = c.TunInterfaceName()
	}
	return failclosed.ResolveWithConfig(enabled, iface, allowedTunnels, customCatalog, entries)
}

func (c ProjectConfig) Effective(options SelectionOptions) (ProjectConfig, EffectiveSelection, error) {
	if len(c.Servers) == 0 {
		effective := c
		selector := firstNonEmpty(options.Selector, options.Profile, c.legacyDefaultProfileSelector())
		transport := firstNonEmpty(options.Transport, c.legacyDefaultProfileTransport())
		effective.setDefaultProfileSelector(selector)
		effective.setDefaultProfileTransport(transport)
		return effective, EffectiveSelection{
			Selector:  selector,
			Transport: transport,
		}, nil
	}

	if strings.TrimSpace(options.Server) == "" && currentServerName(c.Current) == "" && len(c.Stack) > 0 {
		server, profile, _ := strings.Cut(c.Stack[0], "/")
		options.Server = server
		if options.Profile == "" {
			options.Profile = profile
		}
	}
	serverOverride := strings.TrimSpace(options.Server)
	serverName, serverCfg, err := c.resolveServerConfig(serverOverride)
	if err != nil {
		return ProjectConfig{}, EffectiveSelection{}, err
	}
	useCurrentProfile := serverOverride == "" || serverOverride == currentServerName(c.Current)
	profileName, profileCfg, hasProfile, err := c.resolveProfileConfig(serverCfg, options.Profile, useCurrentProfile, options.AllowMissingProfile)
	if err != nil {
		return ProjectConfig{}, EffectiveSelection{}, err
	}

	effective := c
	effective.knownTunnels = c.KnownTunnels()
	effective.Catalog = cloneCatalog(c.Catalog)
	effective.Current = nil
	effective.Servers = nil
	effective.Stack = nil
	effective.OpenConnect = serverCfg.OpenConnect
	if effective.OpenConnect != nil {
		cp := *effective.OpenConnect
		effective.OpenConnect = &cp
	}
	effective.Source = mergeSourceConfig(c.Source, serverCfg.Source)
	effective.CacheDir = firstNonEmpty(serverCfg.CacheDir, c.CacheDir)
	effective.Artifacts = mergeArtifactsConfig(c.Artifacts, serverCfg.Artifacts)
	effective.Routing = mergeRoutingConfig(c.Routing, serverCfg.Routing)
	effective.Engine = mergeEngineConfig(c.Engine, serverCfg.Engine)
	effective.Singbox = mergeSingboxConfig(c.Singbox, serverCfg.Singbox)
	effective.DNS = mergeDNSConfig(c.DNS, serverCfg.DNS)
	effective.AutoReconnect = cloneBoolPtr(c.AutoReconnect)
	effective.AutoReconnectPolicyConfig = cloneAutoReconnectPolicyConfig(c.AutoReconnectPolicyConfig)
	if serverCfg.AutoReconnect != nil {
		effective.AutoReconnect = cloneBoolPtr(serverCfg.AutoReconnect)
	}
	if (serverCfg.Engine != nil && normalizeEngineType(serverCfg.Engine.Type) == EngineOpenConnect) || strings.EqualFold(serverCfg.Source.Mode, SourceModeOpenConnect) {
		effective.Engine = &EngineConfig{Type: EngineOpenConnect}
		effective.Source = serverCfg.Source
		effective.Source.Mode = SourceModeOpenConnect
		if effective.OpenConnect == nil {
			effective.OpenConnect = &OpenConnectServerConfig{ServerURL: serverCfg.Source.URL}
		}
		if effective.OpenConnect != nil {
			effective.CacheDir = firstNonEmpty(effective.OpenConnect.CacheDir, effective.CacheDir)
		}
	}

	selector := firstNonEmpty(options.Selector, c.legacyDefaultProfileSelector())
	transport := firstNonEmpty(options.Transport, c.legacyDefaultProfileTransport())
	var match *ProfileMatch
	var pick string
	if hasProfile {
		if profileCfg.OpenConnect != nil && effective.OpenConnect != nil {
			if profileCfg.OpenConnect.PAC != nil {
				effective.OpenConnect.PAC = profileCfg.OpenConnect.PAC
			}
			if profileCfg.OpenConnect.SplitInclude != nil {
				effective.OpenConnect.SplitInclude = profileCfg.OpenConnect.SplitInclude
			}
		}
		effective.Routing = mergeRoutingConfig(effective.Routing, profileCfg.Routing)
		effective.Engine = mergeEngineConfig(effective.Engine, profileCfg.Engine)
		effective.Singbox = mergeSingboxConfig(effective.Singbox, profileCfg.Singbox)
		effective.DNS = mergeDNSConfig(effective.DNS, profileCfg.DNS)
		if profileCfg.AutoReconnect != nil {
			effective.AutoReconnect = cloneBoolPtr(profileCfg.AutoReconnect)
		}
		selector = firstNonEmpty(options.Selector, profileCfg.Selector, profileCfg.ProfileSelector, c.legacyDefaultProfileSelector())
		transport = firstNonEmpty(options.Transport, profileCfg.profileTransport(), c.legacyDefaultProfileTransport())
		match = cloneProfileMatch(profileCfg.Match)
		pick = strings.ToLower(strings.TrimSpace(profileCfg.Pick))
		if strings.TrimSpace(options.Selector) != "" {
			match = nil
			pick = ""
		} else if match != nil {
			selector = ""
		}
	}
	effective.OpenConnect = cloneOpenConnectServerConfig(effective.OpenConnect)
	effective.setDefaultProfileSelector(selector)
	effective.setDefaultProfileTransport(transport)

	return effective, EffectiveSelection{
		Server:          serverName,
		Profile:         profileName,
		Selector:        selector,
		Transport:       transport,
		Match:           match,
		Pick:            pick,
		UsesServerModel: true,
	}, nil
}

func cloneProfileMatch(value *ProfileMatch) *ProfileMatch {
	if value == nil {
		return nil
	}
	result := *value
	result.Exclude = append([]string(nil), value.Exclude...)
	return &result
}

func (c ProjectConfig) resolveServerConfig(override string) (string, ServerConfig, error) {
	name := firstNonEmpty(override, currentServerName(c.Current))
	if name != "" {
		server, ok := c.Servers[name]
		if !ok {
			return "", ServerConfig{}, errors.New("selected server " + name + " is not configured")
		}
		return name, server, nil
	}
	if len(c.Servers) == 1 {
		for onlyName, server := range c.Servers {
			return onlyName, server, nil
		}
	}
	return "", ServerConfig{}, errors.New("current.server is required when multiple vless servers are configured")
}

func (c ProjectConfig) resolveCurrentUpdate(options SelectionOptions) (string, string, error) {
	if len(c.Servers) == 0 {
		return "", "", errors.New("set-current requires a config with servers")
	}

	serverName := strings.TrimSpace(options.Server)
	if serverName == "" {
		serverName = currentServerName(c.Current)
	}
	if serverName == "" {
		if len(c.Servers) == 1 {
			for onlyName := range c.Servers {
				serverName = onlyName
			}
		}
	}
	if serverName == "" {
		return "", "", errors.New("server is required")
	}

	serverCfg, ok := c.Servers[serverName]
	if !ok {
		return "", "", errors.New("selected server " + serverName + " is not configured")
	}
	if len(serverCfg.Profiles) == 0 {
		if strings.TrimSpace(options.Profile) != "" {
			return "", "", errors.New("selected server " + serverName + " has no configured profiles")
		}
		return serverName, "", nil
	}

	profileName := strings.TrimSpace(options.Profile)
	if profileName == "" {
		if _, ok := serverCfg.Profiles["default"]; ok {
			profileName = "default"
		} else if len(serverCfg.Profiles) == 1 {
			for onlyName := range serverCfg.Profiles {
				profileName = onlyName
			}
		}
	}
	if profileName == "" {
		return "", "", errors.New("profile is required when selected vless server has multiple profiles and no default profile")
	}
	if _, ok := serverCfg.Profiles[profileName]; !ok {
		return "", "", errors.New("selected profile " + profileName + " is not configured for selected server")
	}
	return serverName, profileName, nil
}

func (c ProjectConfig) resolveProfileConfig(server ServerConfig, override string, useCurrent bool, allowMissing bool) (string, ProfileConfig, bool, error) {
	if len(server.Profiles) == 0 {
		return "", ProfileConfig{}, false, nil
	}

	name := strings.TrimSpace(override)
	if name == "" && useCurrent {
		name = currentProfileName(c.Current)
	}
	if name != "" {
		profile, ok := server.Profiles[name]
		if !ok {
			return "", ProfileConfig{}, false, errors.New("selected profile " + name + " is not configured for selected server")
		}
		return name, profile, true, nil
	}
	if len(server.Profiles) == 1 {
		for onlyName, profile := range server.Profiles {
			return onlyName, profile, true, nil
		}
	}
	if allowMissing {
		return "", ProfileConfig{}, false, nil
	}
	return "", ProfileConfig{}, false, errors.New("current.profile is required when selected vless server has multiple profiles")
}

func currentServerName(current *CurrentConfig) string {
	if current == nil {
		return ""
	}
	return strings.TrimSpace(current.Server)
}

func currentProfileName(current *CurrentConfig) string {
	if current == nil {
		return ""
	}
	return strings.TrimSpace(current.Profile)
}

func mergeSourceConfig(base SourceConfig, override SourceConfig) SourceConfig {
	result := base
	if base.Keychain != nil {
		value := *base.Keychain
		result.Keychain = &value
	}
	if override.Keychain != nil {
		if result.Keychain == nil {
			result.Keychain = &SourceKeychainConfig{}
		}
		if override.Keychain.Service != "" {
			result.Keychain.Service = override.Keychain.Service
		}
		if override.Keychain.FallbackService != "" {
			result.Keychain.FallbackService = override.Keychain.FallbackService
		}
		if override.Keychain.Account != "" {
			result.Keychain.Account = override.Keychain.Account
		}
	}
	if base.Auth != nil {
		value := *base.Auth
		result.Auth = &value
	}
	if override.Auth != nil {
		if result.Auth == nil {
			result.Auth = &SourceAuthConfig{}
		}
		if override.Auth.Mode != "" {
			result.Auth.Mode = override.Auth.Mode
		}
		if override.Auth.Record != "" {
			result.Auth.Record = override.Auth.Record
		}
		if override.Auth.Service != "" {
			result.Auth.Service = override.Auth.Service
		}
		if override.Auth.FallbackService != "" {
			result.Auth.FallbackService = override.Auth.FallbackService
		}
		if override.Auth.Path != "" {
			result.Auth.Path = override.Auth.Path
		}
		if strings.TrimSpace(override.URL) == "" {
			result.URL = ""
		}
	}
	if mode := strings.TrimSpace(override.Mode); mode != "" {
		result.Mode = mode
		if (strings.EqualFold(mode, SourceModeAmnezia) || override.Auth != nil) && strings.TrimSpace(override.URL) == "" {
			result.URL = ""
		}
		if !strings.EqualFold(mode, SourceModeAmnezia) && override.Keychain == nil {
			result.Keychain = nil
		}
	}
	if url := strings.TrimSpace(override.URL); url != "" {
		result.URL = url
	}
	if userAgent := strings.TrimSpace(override.UserAgent); userAgent != "" {
		result.UserAgent = userAgent
	}
	if len(override.Headers) > 0 {
		merged := make(map[string]string, len(base.Headers)+len(override.Headers))
		for name, value := range base.Headers {
			merged[name] = value
		}
		for name, value := range override.Headers {
			merged[name] = value
		}
		result.Headers = merged
	}
	return result
}

func mergeArtifactsConfig(base ArtifactsConfig, override *ArtifactsConfig) ArtifactsConfig {
	if override == nil {
		return base
	}
	result := base
	if path := strings.TrimSpace(override.AWGConfigPath); path != "" {
		result.AWGConfigPath = path
	}
	if path := strings.TrimSpace(override.SingboxConfigPath); path != "" {
		result.SingboxConfigPath = path
	}
	if path := strings.TrimSpace(override.XrayConfigPath); path != "" {
		result.XrayConfigPath = path
	}
	return result
}

func mergeRoutingConfig(base RoutingConfig, override *RoutingConfig) RoutingConfig {
	if override == nil {
		return base
	}
	result := base
	if override.BypassSuffixes != nil {
		result.BypassSuffixes = mergeBypassSuffixes(base.BypassSuffixes, override.BypassSuffixes)
	}
	if override.BypassExcludes != nil {
		result.BypassExcludes = cloneStrings(override.BypassExcludes)
	}
	if override.Routes != nil {
		result.Routes = cloneStrings(override.Routes)
	}
	if override.RouteDescriptions != nil {
		result.RouteDescriptions = cloneStringMap(override.RouteDescriptions)
	}
	if override.Rules != nil {
		result.Rules = mergeRoutingRules(base.Rules, override.Rules)
	} else if base.Rules != nil {
		result.Rules = cloneRoutingRules(base.Rules)
	}
	if override.DirectProcessNames != nil {
		result.DirectProcessNames = cloneStrings(override.DirectProcessNames)
	} else if base.DirectProcessNames != nil {
		result.DirectProcessNames = cloneStrings(base.DirectProcessNames)
	}
	return result
}

func mergeBypassSuffixes(base []string, override []string) []string {
	if override == nil {
		return cloneStrings(base)
	}
	if len(override) == 0 {
		// An explicit empty list preserves the documented full-tunnel reset.
		return []string{}
	}
	return normalizeSuffixes(append(cloneStrings(base), override...))
}

func mergeEngineConfig(base *EngineConfig, override *EngineConfig) *EngineConfig {
	if base == nil && override == nil {
		return nil
	}

	result := cloneEngineConfig(base)
	if result == nil {
		result = &EngineConfig{}
	}
	if override == nil {
		return result
	}

	if engineType := strings.TrimSpace(override.Type); engineType != "" {
		result.Type = engineType
	}
	result.Xray = mergeXrayEngineConfig(result.Xray, override.Xray)
	result.AWG = mergeAWGEngineConfig(result.AWG, override.AWG)
	return result
}

func mergeXrayEngineConfig(base *XrayEngineConfig, override *XrayEngineConfig) *XrayEngineConfig {
	if base == nil && override == nil {
		return nil
	}

	result := cloneXrayEngineConfig(base)
	if result == nil {
		result = &XrayEngineConfig{}
	}
	if override == nil {
		return result
	}

	if executable := strings.TrimSpace(override.Executable); executable != "" {
		result.Executable = executable
	}
	if listen := strings.TrimSpace(override.SocksListen); listen != "" {
		result.SocksListen = listen
	}
	if override.SocksPort > 0 {
		result.SocksPort = override.SocksPort
	}
	if override.ProcessNames != nil {
		result.ProcessNames = cloneStrings(override.ProcessNames)
	}
	return result
}

func mergeSingboxConfig(base *SingboxConfig, override *SingboxConfig) *SingboxConfig {
	if base == nil && override == nil {
		return nil
	}

	result := cloneSingboxConfig(base)
	if result == nil {
		result = &SingboxConfig{}
	}
	if override == nil {
		return result
	}

	if override.Sniff != nil {
		result.Sniff = mergeSniffConfig(result.Sniff, override.Sniff)
	}
	result.TLS = mergeTLSClientConfig(result.TLS, override.TLS)
	return result
}

func mergeSniffConfig(base *SniffConfig, override *SniffConfig) *SniffConfig {
	result := cloneSniffConfig(base)
	if result == nil {
		result = &SniffConfig{}
	}
	if override.Enabled != nil {
		enabled := *override.Enabled
		result.Enabled = &enabled
	}
	if override.Sniffers != nil {
		result.Sniffers = cloneStrings(override.Sniffers)
	}
	if timeout := strings.TrimSpace(override.Timeout); timeout != "" {
		result.Timeout = timeout
	}
	return result
}

func mergeTLSClientConfig(base TLSClientConfig, override TLSClientConfig) TLSClientConfig {
	result := cloneTLSClientConfig(base)
	if override.Fragment != nil {
		fragment := *override.Fragment
		result.Fragment = &fragment
	}
	if fallbackDelay := strings.TrimSpace(override.FragmentFallbackDelay); fallbackDelay != "" {
		result.FragmentFallbackDelay = fallbackDelay
	}
	if override.RecordFragment != nil {
		recordFragment := *override.RecordFragment
		result.RecordFragment = &recordFragment
	}
	if override.CurvePreferences != nil {
		result.CurvePreferences = cloneStrings(override.CurvePreferences)
	}
	return result
}

func (c ProjectConfig) legacyDefaultProfileSelector() string {
	if c.Default != nil {
		if selector := strings.TrimSpace(c.Default.ProfileSelector); selector != "" {
			return selector
		}
	}
	return strings.TrimSpace(c.SelectedProfile)
}

func (c ProjectConfig) legacyDefaultProfileTransport() string {
	if c.Default != nil {
		return normalizeTransport(c.Default.Transport)
	}
	return ""
}

func (c *ProjectConfig) setDefaultProfileSelector(selector string) {
	selector = strings.TrimSpace(selector)
	c.SelectedProfile = ""
	if selector == "" {
		if c.Default != nil {
			c.Default.ProfileSelector = ""
		}
		return
	}
	if c.Default == nil {
		c.Default = &DefaultConfig{}
	}
	c.Default.ProfileSelector = selector
}

func (c *ProjectConfig) setDefaultProfileTransport(transport string) {
	transport = normalizeTransport(transport)
	if transport == "" {
		if c.Default != nil {
			c.Default.Transport = ""
		}
		return
	}
	if c.Default == nil {
		c.Default = &DefaultConfig{}
	}
	c.Default.Transport = transport
}

func (p ProfileConfig) profileTransport() string {
	return firstNonEmpty(normalizeTransport(p.Transport), normalizeTransport(p.PreferredTransport))
}

func normalizeTransport(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func (c *ProjectConfig) resolveRelativePaths(baseDir string) {
	resolvePAC := func(p *openconnectcfg.PACConfig) {
		if p != nil && p.File != "" && !filepath.IsAbs(p.File) {
			p.File = filepath.Join(baseDir, p.File)
		}
	}
	if c.OpenConnectConfigPath != "" && !filepath.IsAbs(c.OpenConnectConfigPath) {
		c.OpenConnectConfigPath = filepath.Join(baseDir, c.OpenConnectConfigPath)
	}
	if c.Source.Auth != nil && c.Source.Auth.Path != "" && !filepath.IsAbs(c.Source.Auth.Path) && !strings.HasPrefix(c.Source.Auth.Path, "~/") {
		c.Source.Auth.Path = filepath.Join(baseDir, c.Source.Auth.Path)
	}
	for name, server := range c.Servers {
		if server.OpenConnect != nil {
			if server.OpenConnect.CacheDir != "" && !filepath.IsAbs(server.OpenConnect.CacheDir) {
				server.OpenConnect.CacheDir = filepath.Join(baseDir, server.OpenConnect.CacheDir)
			}
			resolvePAC(server.OpenConnect.PAC)
		}
		if server.Source.Auth != nil && server.Source.Auth.Path != "" && !filepath.IsAbs(server.Source.Auth.Path) && !strings.HasPrefix(server.Source.Auth.Path, "~/") {
			server.Source.Auth.Path = filepath.Join(baseDir, server.Source.Auth.Path)
		}
		for _, profile := range server.Profiles {
			if profile.OpenConnect != nil {
				resolvePAC(profile.OpenConnect.PAC)
			}
		}
		c.Servers[name] = server
	}

	if !filepath.IsAbs(c.CacheDir) {
		c.CacheDir = filepath.Join(baseDir, c.CacheDir)
	}
	if path := strings.TrimSpace(c.Artifacts.SingboxConfigPath); path != "" && !filepath.IsAbs(path) {
		c.Artifacts.SingboxConfigPath = filepath.Join(baseDir, path)
	}
	if path := strings.TrimSpace(c.Artifacts.XrayConfigPath); path != "" && !filepath.IsAbs(path) {
		c.Artifacts.XrayConfigPath = filepath.Join(baseDir, path)
	}
	if path := strings.TrimSpace(c.Artifacts.AWGConfigPath); path != "" && !filepath.IsAbs(path) {
		c.Artifacts.AWGConfigPath = filepath.Join(baseDir, path)
	}
	if c.Render != nil {
		if path := strings.TrimSpace(c.Render.OutputPath); path != "" && !filepath.IsAbs(path) {
			c.Render.OutputPath = filepath.Join(baseDir, path)
		}
	}
	for name, server := range c.Servers {
		if server.CacheDir != "" && !filepath.IsAbs(server.CacheDir) {
			server.CacheDir = filepath.Join(baseDir, server.CacheDir)
		}
		if server.Artifacts != nil {
			if path := strings.TrimSpace(server.Artifacts.AWGConfigPath); path != "" && !filepath.IsAbs(path) {
				server.Artifacts.AWGConfigPath = filepath.Join(baseDir, path)
			}
			if path := strings.TrimSpace(server.Artifacts.SingboxConfigPath); path != "" && !filepath.IsAbs(path) {
				server.Artifacts.SingboxConfigPath = filepath.Join(baseDir, path)
			}
			if path := strings.TrimSpace(server.Artifacts.XrayConfigPath); path != "" && !filepath.IsAbs(path) {
				server.Artifacts.XrayConfigPath = filepath.Join(baseDir, path)
			}
		}
		c.Servers[name] = server
	}
}

func (c ProjectConfig) SourceURL() string {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.SourceURL()
	}
	return firstNonEmpty(strings.TrimSpace(c.Source.URL), strings.TrimSpace(c.SubscriptionURL))
}

func (c ProjectConfig) SourceKeychain() SourceKeychainConfig {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.SourceKeychain()
	}
	value := SourceKeychainConfig{}
	if c.Source.Keychain != nil {
		value = *c.Source.Keychain
	} else if c.Source.Auth != nil && strings.EqualFold(strings.TrimSpace(c.Source.Auth.Mode), "keychain") {
		value.Service = c.Source.Auth.Service
		value.FallbackService = c.Source.Auth.FallbackService
		value.Account = c.Source.Auth.Record
	}
	value.Service = firstNonEmpty(value.Service, "wave-tun")
	if value.FallbackService == "" {
		switch value.Service {
		case "tun-wave":
			value.FallbackService = "multi-tun"
		case "multi-tun":
			value.FallbackService = "multi-tun"
		default:
			value.FallbackService = "tun-wave"
		}
	}
	value.Account = firstNonEmpty(value.Account, "amnezia/key")
	return value
}

func (c ProjectConfig) SourceAuth() *SourceAuthConfig {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.SourceAuth()
	}
	if c.Source.Auth != nil {
		cp := *c.Source.Auth
		cp.Mode = strings.ToLower(strings.TrimSpace(cp.Mode))
		if cp.Mode == "keychain" {
			cp.Service = firstNonEmpty(strings.TrimSpace(cp.Service), "wave-tun")
			cp.FallbackService = strings.TrimSpace(cp.FallbackService)
			if cp.FallbackService == "" {
				switch cp.Service {
				case "tun-wave":
					cp.FallbackService = "multi-tun"
				case "multi-tun":
					cp.FallbackService = "multi-tun"
				default:
					cp.FallbackService = "tun-wave"
				}
			}
		}
		return &cp
	}
	if c.Source.Keychain != nil {
		kc := c.SourceKeychain()
		return &SourceAuthConfig{
			Mode:            "keychain",
			Service:         kc.Service,
			FallbackService: kc.FallbackService,
			Record:          kc.Account,
		}
	}
	return nil
}

// SourceUserAgent returns the optional User-Agent used for subscription fetches.
func (c ProjectConfig) SourceUserAgent() string {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.SourceUserAgent()
	}
	return strings.TrimSpace(c.Source.UserAgent)
}

// SourceHeaders returns extra HTTP headers sent with subscription fetches.
func (c ProjectConfig) SourceHeaders() map[string]string {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.SourceHeaders()
	}
	return c.Source.Headers
}

func (c ProjectConfig) SourceMode() string {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.SourceMode()
	}
	mode := strings.TrimSpace(strings.ToLower(c.Source.Mode))
	if mode != "" {
		return mode
	}
	return inferSourceMode(c.SourceURL())
}

func (c ProjectConfig) DefaultProfileSelector() string {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.DefaultProfileSelector()
	}
	return c.legacyDefaultProfileSelector()
}

func (c ProjectConfig) DefaultProfileTransport() string {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.DefaultProfileTransport()
	}
	return c.legacyDefaultProfileTransport()
}

func (c ProjectConfig) NetworkMode() string {
	if mode := strings.TrimSpace(c.Network.Mode); mode != "" {
		return mode
	}
	if c.Render != nil {
		return c.Render.ModeOrDefault()
	}
	return defaultRenderMode()
}

func (c ProjectConfig) SingboxConfigPath() string {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.SingboxConfigPath()
	}
	return firstNonEmpty(strings.TrimSpace(c.Artifacts.SingboxConfigPath), c.legacyRenderOutputPath())
}

func (c ProjectConfig) XrayConfigPath() string {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.XrayConfigPath()
	}
	if path := strings.TrimSpace(c.Artifacts.XrayConfigPath); path != "" {
		return path
	}
	return deriveXrayConfigPath(c.SingboxConfigPath())
}

// TunStack returns the configured sing-box TUN stack, or "" for the sing-box default.
func (c ProjectConfig) TunStack() string {
	return strings.TrimSpace(c.Network.TUN.Stack)
}

func (c ProjectConfig) TunInterfaceName() string {
	return firstNonEmpty(strings.TrimSpace(c.Network.TUN.InterfaceName), c.legacyRenderInterfaceName())
}

func (c ProjectConfig) TunAddresses() []string {
	if c.Network.TUN.Addresses != nil {
		return cloneStrings(c.Network.TUN.Addresses)
	}
	if c.Render != nil {
		return cloneStrings(c.Render.TunAddresses)
	}
	return nil
}

func (c ProjectConfig) LogLevel() string {
	return normalizeLogLevel(firstNonEmpty(strings.TrimSpace(c.Logging.Level), c.legacyRenderLogLevel()))
}

func (c ProjectConfig) LogMaxLines() int {
	return c.Logging.MaxLines
}

func (c ProjectConfig) BypassSuffixes() []string {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.BypassSuffixes()
	}
	if c.Routing.BypassSuffixes != nil {
		return cloneStrings(c.Routing.BypassSuffixes)
	}
	if c.Render != nil {
		return cloneStrings(c.Render.BypassSuffixes)
	}
	return nil
}

func (c ProjectConfig) BypassExcludes() []string {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.BypassExcludes()
	}
	if c.Routing.BypassExcludes != nil {
		return cloneStrings(c.Routing.BypassExcludes)
	}
	if c.Render != nil {
		return cloneStrings(c.Render.BypassExcludes)
	}
	return nil
}

func (c ProjectConfig) Routes() []string {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.Routes()
	}
	if c.Routing.Routes != nil {
		return cloneStrings(c.Routing.Routes)
	}
	return nil
}

func (c ProjectConfig) Sniff() SniffConfig {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.Sniff()
	}
	if c.Singbox == nil || c.Singbox.Sniff == nil {
		return SniffConfig{}
	}
	return *cloneSniffConfig(c.Singbox.Sniff)
}

func (c ProjectConfig) TLSOptions() TLSClientConfig {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.TLSOptions()
	}
	if c.Singbox == nil {
		return TLSClientConfig{}
	}
	return cloneTLSClientConfig(c.Singbox.TLS)
}

func (c ProjectConfig) EngineConfig() EngineConfig {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.EngineConfig()
	}
	if c.Engine == nil {
		return EngineConfig{}
	}
	return *cloneEngineConfig(c.Engine)
}

func (c ProjectConfig) EngineType() string {
	engineType := normalizeEngineType(c.EngineConfig().Type)
	switch engineType {
	case "":
		return EngineSingbox
	default:
		return engineType
	}
}

func (c ProjectConfig) XrayExecutable() string {
	engine := c.EngineConfig()
	if engine.Xray == nil {
		return "xray"
	}
	return firstNonEmpty(engine.Xray.Executable, "xray")
}

func (c ProjectConfig) XraySocksListen() string {
	engine := c.EngineConfig()
	if engine.Xray == nil {
		return "127.0.0.1"
	}
	return firstNonEmpty(engine.Xray.SocksListen, "127.0.0.1")
}

func (c ProjectConfig) XraySocksPort() int {
	engine := c.EngineConfig()
	if engine.Xray != nil && engine.Xray.SocksPort > 0 {
		return engine.Xray.SocksPort
	}
	return 20808
}

func (c ProjectConfig) XrayProcessNames() []string {
	engine := c.EngineConfig()
	if engine.Xray != nil && engine.Xray.ProcessNames != nil {
		return normalizeStrings(engine.Xray.ProcessNames)
	}
	executable := filepath.Base(c.XrayExecutable())
	if executable == "" || executable == "." || executable == string(filepath.Separator) {
		return []string{"xray"}
	}
	return []string{executable}
}

func (c ProjectConfig) effectiveFromServers() (ProjectConfig, bool) {
	if len(c.Servers) == 0 {
		return ProjectConfig{}, false
	}
	effective, _, err := c.Effective(SelectionOptions{})
	if err != nil {
		return ProjectConfig{}, false
	}
	return effective, true
}

func (c ProjectConfig) NormalizedBypassSuffixes() []string {
	return normalizeSuffixes(c.BypassSuffixes())
}

func (c ProjectConfig) NormalizedBypassExcludes() []string {
	return normalizeSuffixes(c.BypassExcludes())
}

func (c ProjectConfig) NormalizedRoutes() []string {
	return normalizeRoutes(c.Routes())
}

func (c ProjectConfig) NormalizedSniffers() []string {
	return normalizeStrings(c.Sniff().Sniffers)
}

func (c ProjectConfig) NormalizedCurvePreferences() []string {
	return normalizeStrings(c.TLSOptions().CurvePreferences)
}

func (c ProjectConfig) SniffEnabled() bool {
	sniff := c.Sniff()
	if sniff.Enabled == nil {
		return true
	}
	return *sniff.Enabled
}

func (c ProjectConfig) SniffTimeout() string {
	return strings.TrimSpace(c.Sniff().Timeout)
}

func hasRawJSONObject(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func (c ProjectConfig) ProxyResolver() ProxyDNSConfig {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.ProxyResolver()
	}
	if c.DNS.ProxyResolver.Address != "" || c.DNS.ProxyResolver.Port != 0 || c.DNS.ProxyResolver.TLSServerName != "" || c.DNS.ProxyResolver.Type != "" {
		return resolveProxyDNS(c.DNS.ProxyResolver)
	}
	if c.Render != nil {
		return resolveProxyDNS(c.Render.ProxyDNS)
	}
	return resolveProxyDNS(ProxyDNSConfig{})
}

func (c ProjectConfig) LaunchOrDefault() PrivilegedLaunchConfig {
	cfg := PrivilegedLaunchConfig{
		Mode:      LaunchModeAuto,
		Label:     defaultLaunchdLabel,
		PlistPath: defaultLaunchdPlistPath,
	}
	if c.Launch != nil {
		if mode := strings.TrimSpace(c.Launch.Mode); mode != "" {
			cfg.Mode = mode
		}
		if label := strings.TrimSpace(c.Launch.Label); label != "" {
			cfg.Label = label
		}
		if plistPath := strings.TrimSpace(c.Launch.PlistPath); plistPath != "" {
			cfg.PlistPath = plistPath
		}
		return cfg
	}
	if c.Render != nil {
		return c.Render.PrivilegedLaunchOrDefault()
	}
	return cfg
}

func normalizeSuffixes(values []string) []string {
	seen := map[string]struct{}{}
	result := make([]string, 0, len(values))
	for _, raw := range values {
		value := normalizeSuffix(raw)
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func normalizeSuffix(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	switch value {
	case "", ".":
		return ""
	case ".рф", "рф":
		return ".xn--p1ai"
	}
	return value
}

func normalizeRoutes(values []string) []string {
	seen := map[string]struct{}{}
	result := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func normalizeStrings(values []string) []string {
	seen := map[string]struct{}{}
	result := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func normalizeEngineType(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "singbox" || value == EngineVLESS || value == EngineVLESSReality {
		return EngineSingbox
	}
	return value
}

func normalizeLogLevel(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func validateLogLevel(value string) error {
	level := normalizeLogLevel(value)
	if level == "" {
		return nil
	}
	for _, allowed := range allowedLogLevels {
		if level == allowed {
			return nil
		}
	}
	return fmt.Errorf("logging.level must be one of: %s; set it under top-level \"logging\": {\"level\": %q}", strings.Join(allowedLogLevels, ", "), DefaultLogLevel)
}

func writeJSON(path string, value any) error {
	return writeJSONAtomic(path, value)
}

func defaultPathAbs() string {
	path := DefaultPath()
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

func legacyTunWaveGlobalConfigPathAbs() string {
	path := LegacyTunWaveGlobalConfigPath()
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

func legacyGlobalConfigPathAbs() string {
	path := LegacyGlobalConfigPath()
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

func findUpward(relativePath string) (string, bool) {
	current, err := os.Getwd()
	if err != nil {
		return "", false
	}

	for {
		candidate := filepath.Join(current, relativePath)
		if _, err := os.Stat(candidate); err == nil {
			if abs, absErr := filepath.Abs(candidate); absErr == nil {
				return abs, true
			}
			return candidate, true
		}

		parent := filepath.Dir(current)
		if parent == current {
			return "", false
		}
		current = parent
	}
}

func userConfigRoot() string {
	if value := os.Getenv("XDG_CONFIG_HOME"); value != "" {
		return value
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".config")
	}
	return ""
}

func userCacheRoot() string {
	if value := os.Getenv("XDG_CACHE_HOME"); value != "" {
		return value
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".cache")
	}
	return ""
}

func (c RenderConfig) PrivilegedLaunchOrDefault() PrivilegedLaunchConfig {
	cfg := PrivilegedLaunchConfig{
		Mode:      LaunchModeAuto,
		Label:     defaultLaunchdLabel,
		PlistPath: defaultLaunchdPlistPath,
	}
	if c.PrivilegedLaunch == nil {
		return cfg
	}
	if mode := strings.TrimSpace(c.PrivilegedLaunch.Mode); mode != "" {
		cfg.Mode = mode
	}
	if label := strings.TrimSpace(c.PrivilegedLaunch.Label); label != "" {
		cfg.Label = label
	}
	if plistPath := strings.TrimSpace(c.PrivilegedLaunch.PlistPath); plistPath != "" {
		cfg.PlistPath = plistPath
	}
	return cfg
}

func (c RenderConfig) ModeOrDefault() string {
	mode := strings.TrimSpace(c.Mode)
	if mode == "" {
		return defaultRenderMode()
	}
	return mode
}

func (c ProjectConfig) legacyRenderOutputPath() string {
	if c.Render == nil {
		return ""
	}
	return strings.TrimSpace(c.Render.OutputPath)
}

func (c ProjectConfig) legacyRenderInterfaceName() string {
	if c.Render == nil {
		return ""
	}
	return strings.TrimSpace(c.Render.InterfaceName)
}

func (c ProjectConfig) legacyRenderLogLevel() string {
	if c.Render == nil {
		return ""
	}
	return strings.TrimSpace(c.Render.LogLevel)
}

func deriveXrayConfigPath(singboxPath string) string {
	singboxPath = strings.TrimSpace(singboxPath)
	if singboxPath == "" {
		return ""
	}

	dir := filepath.Dir(singboxPath)
	base := filepath.Base(singboxPath)
	switch {
	case strings.HasPrefix(base, "sing-box"):
		base = "xray" + strings.TrimPrefix(base, "sing-box")
	case strings.HasPrefix(base, "singbox"):
		base = "xray" + strings.TrimPrefix(base, "singbox")
	default:
		ext := filepath.Ext(base)
		base = strings.TrimSuffix(base, ext) + "-xray" + ext
	}
	return filepath.Join(dir, base)
}

func cloneStrings(values []string) []string {
	if values == nil {
		return nil
	}
	return append([]string(nil), values...)
}

func cloneStringMap(values map[string]string) map[string]string {
	if values == nil {
		return nil
	}
	result := make(map[string]string, len(values))
	for key, value := range values {
		result[key] = value
	}
	return result
}

func cloneEngineConfig(value *EngineConfig) *EngineConfig {
	if value == nil {
		return nil
	}
	return &EngineConfig{
		Type: strings.TrimSpace(value.Type),
		Xray: cloneXrayEngineConfig(value.Xray),
		AWG:  cloneAWGEngineConfig(value.AWG),
	}
}

func cloneXrayEngineConfig(value *XrayEngineConfig) *XrayEngineConfig {
	if value == nil {
		return nil
	}
	return &XrayEngineConfig{
		Executable:   strings.TrimSpace(value.Executable),
		SocksListen:  strings.TrimSpace(value.SocksListen),
		SocksPort:    value.SocksPort,
		ProcessNames: cloneStrings(value.ProcessNames),
	}
}

func cloneSingboxConfig(value *SingboxConfig) *SingboxConfig {
	if value == nil {
		return nil
	}
	return &SingboxConfig{
		Sniff: cloneSniffConfig(value.Sniff),
		TLS:   cloneTLSClientConfig(value.TLS),
	}
}

func cloneSniffConfig(value *SniffConfig) *SniffConfig {
	if value == nil {
		return nil
	}
	result := &SniffConfig{
		Sniffers: cloneStrings(value.Sniffers),
		Timeout:  strings.TrimSpace(value.Timeout),
	}
	if value.Enabled != nil {
		enabled := *value.Enabled
		result.Enabled = &enabled
	}
	return result
}

func cloneTLSClientConfig(value TLSClientConfig) TLSClientConfig {
	result := TLSClientConfig{
		FragmentFallbackDelay: strings.TrimSpace(value.FragmentFallbackDelay),
		CurvePreferences:      cloneStrings(value.CurvePreferences),
	}
	if value.Fragment != nil {
		fragment := *value.Fragment
		result.Fragment = &fragment
	}
	if value.RecordFragment != nil {
		recordFragment := *value.RecordFragment
		result.RecordFragment = &recordFragment
	}
	return result
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func inferSourceMode(sourceURL string) string {
	value := strings.TrimSpace(strings.ToLower(sourceURL))
	if strings.HasPrefix(value, "vless://") {
		return SourceModeDirect
	}
	return SourceModeProxy
}

func defaultRenderMode() string {
	return RenderModeTun
}

func validateAWGEngineConfig(value *AWGEngineConfig) error {
	if value == nil {
		return nil
	}
	if value.SocksListen != "" {
		addr, err := netip.ParseAddr(value.SocksListen)
		if err != nil || !addr.IsLoopback() {
			return errors.New("engine.awg.socks_listen must be a loopback IP")
		}
	}
	if value.SocksPort != 0 && (value.SocksPort < 1 || value.SocksPort > 65535) {
		return errors.New("engine.awg.socks_port must be between 1 and 65535")
	}
	if value.MTU != 0 && (value.MTU < 576 || value.MTU > 65535) {
		return errors.New("engine.awg.mtu must be between 576 and 65535")
	}
	return nil
}

func cloneAWGEngineConfig(value *AWGEngineConfig) *AWGEngineConfig {
	if value == nil {
		return nil
	}
	result := *value
	result.ProcessNames = cloneStrings(value.ProcessNames)
	return &result
}

func mergeAWGEngineConfig(base, override *AWGEngineConfig) *AWGEngineConfig {
	result := cloneAWGEngineConfig(base)
	if override == nil {
		return result
	}
	if result == nil {
		result = &AWGEngineConfig{}
	}
	if override.SocksListen != "" {
		result.SocksListen = override.SocksListen
	}
	if override.SocksPort != 0 {
		result.SocksPort = override.SocksPort
	}
	if override.MTU != 0 {
		result.MTU = override.MTU
	}
	if override.ProcessNames != nil {
		result.ProcessNames = cloneStrings(override.ProcessNames)
	}
	return result
}

func (c ProjectConfig) AWGConfigPath() string {
	if effective, ok := c.effectiveFromServers(); ok {
		return effective.AWGConfigPath()
	}
	if path := strings.TrimSpace(c.Artifacts.AWGConfigPath); path != "" {
		return path
	}
	path := c.SingboxConfigPath()
	if path == "" {
		return ""
	}
	base := filepath.Base(path)
	switch {
	case strings.HasPrefix(base, "sing-box"):
		base = "awg" + strings.TrimPrefix(base, "sing-box")
	case strings.HasPrefix(base, "singbox"):
		base = "awg" + strings.TrimPrefix(base, "singbox")
	default:
		ext := filepath.Ext(base)
		base = strings.TrimSuffix(base, ext) + "-awg" + ext
	}
	return filepath.Join(filepath.Dir(path), base)
}
func (c ProjectConfig) AWGSocksListen() string {
	value := c.EngineConfig().AWG
	if value != nil && value.SocksListen != "" {
		return value.SocksListen
	}
	return "127.0.0.1"
}
func (c ProjectConfig) AWGSocksPort() int {
	value := c.EngineConfig().AWG
	if value != nil && value.SocksPort != 0 {
		return value.SocksPort
	}
	return 20809
}
func (c ProjectConfig) AWGProcessNames() []string {
	value := c.EngineConfig().AWG
	if value != nil && value.ProcessNames != nil {
		return normalizeStrings(value.ProcessNames)
	}
	return []string{"wave-tun", "tun-wave", "vless-tun"}
}
func (c ProjectConfig) AWGMTU() int {
	value := c.EngineConfig().AWG
	if value != nil && value.MTU != 0 {
		return value.MTU
	}
	return 1280
}

func cloneOpenConnectServerConfig(value *OpenConnectServerConfig) *OpenConnectServerConfig {
	if value == nil {
		return nil
	}
	cp := *value
	if value.Auth != nil {
		auth := *value.Auth
		auth.FallbackServers = cloneStrings(auth.FallbackServers)
		if auth.SecondFactor != nil {
			factor := *auth.SecondFactor
			auth.SecondFactor = &factor
		}
		cp.Auth = &auth
	}
	if value.PAC != nil {
		pac := *value.PAC
		pac.Rewrites = append([]openconnectcfg.PACRewriteRule(nil), pac.Rewrites...)
		cp.PAC = &pac
	}
	if value.SplitInclude != nil {
		split := *value.SplitInclude
		split.Routes = cloneStrings(split.Routes)
		split.VPNDomains = cloneStrings(split.VPNDomains)
		split.BypassSuffixes = cloneStrings(split.BypassSuffixes)
		split.Nameservers = cloneStrings(split.Nameservers)
		cp.SplitInclude = &split
	}
	if value.ClientMimicry != nil {
		mimic := *value.ClientMimicry
		mimic.AuthMethods = cloneStrings(mimic.AuthMethods)
		mimic.HTTPHeaders = cloneStringMap(mimic.HTTPHeaders)
		cp.ClientMimicry = &mimic
	}
	return &cp
}
