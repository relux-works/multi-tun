package cli

import (
	"context"
	"crypto/sha1"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/relux-works/wave-tun/desktop/internal/vless/amnezia"
	"github.com/relux-works/wave-tun/desktop/internal/vless/awg"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
	"github.com/relux-works/wave-tun/desktop/internal/vless/model"
	"github.com/relux-works/wave-tun/desktop/internal/vless/subscription"
)

// Tests replace these hooks before running a command; no host credential or
// terminal operation is needed to exercise the CLI.
var (
	amneziaStoreFunc                   = amnezia.DefaultKeychainStore
	amneziaStdin             io.Reader = os.Stdin
	amneziaIsTTY                       = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
	amneziaReadPassword                = func() ([]byte, error) { return term.ReadPassword(int(os.Stdin.Fd())) }
	amneziaFetchFunc                   = subscription.FetchWithOptions
	amneziaGatewayClientFunc           = amnezia.NewGatewayClient
)

func (a *App) runAuth(args []string) int {
	if len(args) == 0 {
		fmt.Fprintf(a.stderr, "Usage: %s auth <server|amnezia|migrate> [--stdin | --clipboard | --check | --delete]\n", a.programName)
		return 2
	}
	if args[0] == "migrate" {
		return a.runAuthMigrate(args[1:])
	}
	targetServer := strings.TrimSpace(args[0])
	if strings.HasPrefix(targetServer, "-") {
		fmt.Fprintf(a.stderr, "Usage: %s auth <server|amnezia|migrate> [--stdin | --clipboard | --check | --delete]\n", a.programName)
		return 2
	}
	fs := flag.NewFlagSet("auth "+targetServer, flag.ContinueOnError)
	// flag errors can quote input (including accidental keys). Never print them.
	fs.SetOutput(io.Discard)
	stdin := fs.Bool("stdin", false, "Read key from stdin")
	clipboard := fs.Bool("clipboard", false, "Read key from clipboard")
	check := fs.Bool("check", false, "Print redacted Keychain status")
	deleteKey := fs.Bool("delete", false, "Delete the primary Keychain item")
	defaultAccount := targetServer + "/key"
	if targetServer == "amnezia" {
		defaultAccount = amnezia.DefaultKeychainAccount
	}
	service := fs.String("service", amnezia.DefaultKeychainService, "Keychain service")
	fallback := fs.String("fallback-service", amnezia.FallbackKeychainService, "Fallback service for lookup")
	account := fs.String("account", defaultAccount, "Keychain account")
	allowPlaceholder := fs.Bool("allow-placeholder", false, "Allow the scaffolding placeholder")
	warning := "Raw keys MUST NOT be passed in CLI arguments; use the interactive prompt, --stdin, or --clipboard."
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if fs.NArg() != 0 {
				fmt.Fprintln(a.stderr, warning)
				return 2
			}
			fmt.Fprintf(a.stdout, "Usage: %s auth %s [--stdin | --clipboard | --check | --delete] [--service name] [--fallback-service name] [--account name] [--allow-placeholder]\n", a.programName, targetServer)
			return 0
		}
		fmt.Fprintln(a.stderr, "Invalid auth flags. "+warning)
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(a.stderr, warning)
		return 2
	}
	if (*stdin && *clipboard) || (*check && *deleteKey) || ((*check || *deleteKey) && (*stdin || *clipboard)) {
		fmt.Fprintln(a.stderr, "Choose one of --stdin, --clipboard, --check, or --delete.")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	store := amneziaStoreFunc()
	spec := (amnezia.KeychainSpec{Service: *service, FallbackService: *fallback, Account: *account}).Normalize()
	if *check {
		status := store.CheckKey(ctx, spec)
		fmt.Fprintf(a.stdout, "state: %s\nservice: %s\naccount: %s\nused_fallback: %t\nbytes: %d\nrefusal_code: %s\n",
			status.State, status.Service, status.Account, status.UsedFallback, status.ByteLength, status.RefusalCode)
		if status.State == "present" {
			return 0
		}
		return 1
	}
	if *deleteKey {
		deleted, err := store.DeleteKey(ctx, spec.Service, spec.Account)
		if err != nil {
			fmt.Fprintf(a.stderr, "auth amnezia failed: %v\n", err)
			return 1
		}
		fmt.Fprintf(a.stdout, "deleted: %t\nservice: %s\naccount: %s\n", deleted, spec.Service, spec.Account)
		return 0
	}
	secret, err := store.ReadSecretInput(ctx, amnezia.ReadSecretOptions{
		FromStdin: *stdin, FromClipboard: *clipboard, Stdin: amneziaStdin,
		IsTTY: amneziaIsTTY, ReadPassword: amneziaReadPassword, PromptWriter: a.stderr,
	})
	if err == nil {
		err = store.StoreKey(ctx, amnezia.StoreOptions{Service: spec.Service, Account: spec.Account, Secret: secret, AllowPlaceholder: *allowPlaceholder})
	}
	if err != nil {
		fmt.Fprintf(a.stderr, "auth amnezia failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(a.stdout, "stored: true\nservice: %s\naccount: %s\n", spec.Service, spec.Account)
	if decoded, err := amnezia.DecodeKey(secret); err == nil {
		fmt.Fprintf(a.stdout, "detected_format: %s\ndetected_protocol: %s\ndetected_profiles: %d\ndetected_countries: %s\n",
			decoded.Format, decoded.Protocol, len(decoded.Profiles), strings.Join(decoded.Summary.Countries, ","))
	}
	return 0
}

func amneziaKeychainSpec(cfg config.ProjectConfig) amnezia.KeychainSpec {
	spec := cfg.SourceKeychain()
	return amnezia.KeychainSpec{Service: spec.Service, FallbackService: spec.FallbackService, Account: spec.Account}
}

func resolveConfiguredSourceSecret(ctx context.Context, cfg config.ProjectConfig) (string, string, error) {
	auth := cfg.SourceAuth()
	if auth == nil {
		if cfg.SourceMode() != config.SourceModeAmnezia {
			return "", "", errors.New("source.url or source.auth is required")
		}
		legacy := cfg.SourceKeychain()
		auth = &config.SourceAuthConfig{Mode: "keychain", Service: legacy.Service, FallbackService: legacy.FallbackService, Record: legacy.Account}
	}
	switch auth.Mode {
	case "keychain":
		spec := (amnezia.KeychainSpec{
			Service:         auth.Service,
			FallbackService: auth.FallbackService,
			Account:         auth.Record,
		}).Normalize()
		res, err := amneziaStoreFunc().LookupKey(ctx, spec)
		if err != nil {
			return "", "", err
		}
		return strings.TrimSpace(res.Secret), fmt.Sprintf("keychain://%s/%s", res.Service, res.Account), nil
	case "file":
		path := expandAuthFilePath(auth.Path)
		info, err := os.Lstat(path)
		if err != nil {
			return "", "", fmt.Errorf("read source.auth.path: %w", err)
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			return "", "", errors.New("source.auth.path must be a regular 0600 file")
		}
		file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return "", "", errors.New("cannot open source.auth.path")
		}
		defer file.Close()
		opened, err := file.Stat()
		if err != nil || !opened.Mode().IsRegular() || opened.Mode().Perm()&0o077 != 0 || !os.SameFile(info, opened) {
			return "", "", errors.New("source.auth.path changed while opening")
		}
		raw, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
		if err != nil || len(raw) > 1<<20 {
			return "", "", errors.New("cannot read source.auth.path or secret exceeds 1 MiB")
		}
		secret := strings.TrimSpace(string(raw))
		if secret == "" {
			return "", "", errors.New("source.auth.path secret is empty")
		}
		return secret, "file://" + auth.Path, nil
	default:
		return "", "", fmt.Errorf("unsupported source.auth.mode %q", auth.Mode)
	}
}

func expandAuthFilePath(path string) string {
	path = strings.TrimSpace(path)
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return home + path[1:]
		}
	}
	return path
}

func (a *App) runAuthMigrate(args []string) int {
	fs := flag.NewFlagSet("auth migrate", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	configPath := fs.String("config", "", "Path to config file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	resolvedPath, err := config.ResolveLoadPath(*configPath)
	if err != nil {
		fmt.Fprintf(a.stderr, "auth migrate failed: %v\n", err)
		return 1
	}
	cfg, err := config.Load(resolvedPath)
	if err != nil {
		fmt.Fprintf(a.stderr, "auth migrate failed: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	store := amneziaStoreFunc()
	migrated := 0
	for name, srv := range cfg.Servers {
		if isOpenConnectServerCLI(srv) {
			continue
		}
		record := name + "/key"
		if srv.Source.Keychain != nil && strings.TrimSpace(srv.Source.Keychain.Account) != "" {
			record = strings.TrimSpace(srv.Source.Keychain.Account)
		} else if srv.Source.Auth != nil && strings.TrimSpace(srv.Source.Auth.Record) != "" {
			record = strings.TrimSpace(srv.Source.Auth.Record)
		}
		if secret := strings.TrimSpace(srv.Source.URL); secret != "" {
			if err := store.StoreKey(ctx, amnezia.StoreOptions{
				Service: amnezia.DefaultKeychainService,
				Account: record,
				Secret:  secret,
			}); err != nil {
				fmt.Fprintf(a.stderr, "auth migrate failed for %s: %v\n", name, err)
				return 1
			}
			srv.Source.URL = ""
			srv.Source.Keychain = nil
			srv.Source.Auth = &config.SourceAuthConfig{
				Mode:   "keychain",
				Record: record,
			}
			cfg.Servers[name] = srv
			migrated++
			fmt.Fprintf(a.stdout, "migrated: %s -> keychain (%s)\n", name, record)
		} else if srv.Source.Keychain != nil {
			legacy := *srv.Source.Keychain
			srv.Source.Keychain = nil
			srv.Source.Auth = &config.SourceAuthConfig{
				Mode:   "keychain",
				Record: record,
			}
			cfg.Servers[name] = srv
			migrated++
			srv.Source.Auth.Service = legacy.Service
			srv.Source.Auth.FallbackService = legacy.FallbackService
			cfg.Servers[name] = srv
			fmt.Fprintf(a.stdout, "normalized: %s -> auth.mode=keychain (%s)\n", name, record)
		}
		if srv.Source.Auth == nil || srv.Source.Auth.Mode != "keychain" {
			continue
		}
		if eff, _, eerr := cfg.Effective(config.SelectionOptions{Server: name, AllowMissingProfile: true}); eerr == nil && eff.CacheDir != "" {
			if snap, lerr := subscription.LoadCache(eff.CacheDir); lerr == nil {
				ref := "keychain://" + firstNonEmptyLocal(srv.Source.Auth.Service, amnezia.DefaultKeychainService) + "/" + record
				if snap.SourceURL != ref || snap.Raw != "" {
					snap.SourceURL = ref
					snap.Raw = ""
					if err := subscription.SaveCache(eff.CacheDir, snap); err != nil {
						fmt.Fprintln(a.stderr, "auth migrate failed: cannot redact cached snapshot")
						return 1
					}
				}
			}
		}
	}
	if _, err := config.SaveConfig(resolvedPath, cfg); err != nil {
		fmt.Fprintf(a.stderr, "auth migrate save failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(a.stdout, "saved: %s (migrated=%d)\n", resolvedPath, migrated)
	return 0
}

func refreshAmneziaSource(cfg config.ProjectConfig) (subscription.CacheSnapshot, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	secret, secretRef, err := resolveConfiguredSourceSecret(ctx, cfg)
	if err != nil {
		return subscription.CacheSnapshot{}, err
	}
	decoded, err := amnezia.DecodeKey(secret)
	if err != nil {
		return subscription.CacheSnapshot{}, err
	}
	if err := decoded.ValidateRunnable(cfg.EngineType()); err != nil {
		return subscription.CacheSnapshot{}, err
	}
	profiles := decoded.Profiles
	switch {
	case decoded.Protocol == "amnezia-gateway" && decoded.Gateway != nil:
		installUUID, err := amnezia.LoadOrCreateInstallationUUID(cfg.CacheDir)
		if err != nil {
			return subscription.CacheSnapshot{}, err
		}
		info, err := amneziaGatewayClientFunc().FetchAccountInfo(ctx, *decoded.Gateway, installUUID)
		if err != nil {
			// Gateway refusals stay hard failures, including transport failures.
			return subscription.CacheSnapshot{}, err
		}
		profiles = info.CatalogProfiles(decoded.Gateway.ServiceProtocol)
	case decoded.Protocol == "amnezia-awg" && decoded.AWG != nil:
		c := decoded.AWG
		endpoint := net.JoinHostPort(c.EndpointHost, strconv.Itoa(c.EndpointPort))
		name := c.Name
		if name == "" {
			name = endpoint
		}
		id := sha1.Sum([]byte("amnezia-awg|" + endpoint + "|" + name))
		profiles = []model.Profile{{ID: fmt.Sprintf("%x", id)[:12], Name: name, CountryCode: c.CountryCode,
			Protocol: "amnezia-awg", Network: "udp", Host: c.EndpointHost, Port: c.EndpointPort}}
	case decoded.Format == "subscription_url":
		body, err := amneziaFetchFunc(ctx, decoded.SubscriptionURL, subscription.FetchOptions{UserAgent: cfg.SourceUserAgent(), Headers: cfg.SourceHeaders()})
		if err != nil {
			// Neither transport errors nor parser errors may quote the secret URL.
			redacted := amnezia.WrapRefusal(amnezia.CodeKeyInvalid, "Amnezia subscription fetch failed", err)
			if subscription.IsTransientFetchError(err) {
				return subscription.CacheSnapshot{}, &subscription.TransientFetchError{Err: redacted}
			}
			return subscription.CacheSnapshot{}, redacted
		}
		normalized, _, err := subscription.NormalizePayload(body)
		if err == nil {
			profiles, err = subscription.ParseProfiles(normalized)
		}
		if err != nil {
			return subscription.CacheSnapshot{}, amnezia.WrapRefusal(amnezia.CodeKeyInvalid, "Invalid Amnezia subscription payload", err)
		}
		for i := range profiles {
			profiles[i].CountryCode = subscription.ProfileCountryCode(profiles[i])
		}
	}
	if len(profiles) == 0 {
		return subscription.CacheSnapshot{}, amnezia.NewRefusal(amnezia.CodeKeyInvalid, "Amnezia key contains no runnable profiles")
	}
	snapshot := subscription.CacheSnapshot{
		SourceURL:  secretRef,
		SourceMode: config.SourceModeAmnezia, FetchedAt: time.Now().UTC(),
		PayloadFormat: decoded.Format, Raw: "", Profiles: profiles,
	}
	if err := subscription.SaveCache(cfg.CacheDir, snapshot); err != nil {
		return subscription.CacheSnapshot{}, err
	}
	return snapshot, nil
}

const maxAWGNegotiateAttempts = 3

// amneziaSourceRef returns a deterministic, secret-free identifier for the
// configured Amnezia credential source so LKG records are bound to the active
// credential configuration.
func amneziaSourceRef(cfg config.ProjectConfig) string {
	auth := cfg.SourceAuth()
	if auth == nil {
		if cfg.SourceMode() != config.SourceModeAmnezia {
			return ""
		}
		legacy := cfg.SourceKeychain()
		spec := (amnezia.KeychainSpec{
			Service:         legacy.Service,
			FallbackService: legacy.FallbackService,
			Account:         legacy.Account,
		}).Normalize()
		return "keychain://" + spec.Service + "/" + spec.Account
	}
	switch auth.Mode {
	case "keychain":
		spec := (amnezia.KeychainSpec{
			Service:         auth.Service,
			FallbackService: auth.FallbackService,
			Account:         auth.Record,
		}).Normalize()
		return "keychain://" + spec.Service + "/" + spec.Account
	case "file":
		return "file://" + strings.TrimSpace(auth.Path)
	default:
		return ""
	}
}

// Resolve key material only at runtime; catalog snapshots never contain it.
func resolveAmneziaRuntime(ctx context.Context, cfg config.ProjectConfig, profile model.Profile) (model.Profile, *amnezia.AWGConfig, error) {
	return resolveAmneziaRuntimeWithCatalog(ctx, cfg, profile, nil, "", "")
}

// resolveAmneziaRuntimeWithCatalog negotiates runtime key material while
// skipping endpoints currently on dead-endpoint cooldown. When the gateway
// returns a cooled-down AWG endpoint, it calls best-effort RevokeConfig (unless
// that server code currently backs a live session or valid non-cooled LKG) and
// tries alternate same-country gateway profiles from catalog (bounded to
// maxAWGNegotiateAttempts total attempts).
func resolveAmneziaRuntimeWithCatalog(ctx context.Context, cfg config.ProjectConfig, profile model.Profile, catalog []model.Profile, serverName, aliasName string) (model.Profile, *amnezia.AWGConfig, error) {
	secret, secretRef, err := resolveConfiguredSourceSecret(ctx, cfg)
	if err != nil {
		return model.Profile{}, nil, err
	}
	decoded, err := amnezia.DecodeKey(secret)
	if err != nil {
		return model.Profile{}, nil, err
	}
	if err := decoded.ValidateRunnable(cfg.EngineType()); err != nil {
		return model.Profile{}, nil, err
	}
	if amnezia.IsGatewayCatalogProfile(profile) {
		if decoded.Gateway == nil {
			return model.Profile{}, nil, amnezia.NewRefusal(amnezia.CodeKeyInvalid, "gateway catalog requires gateway credentials")
		}
		installUUID, err := amnezia.LoadOrCreateInstallationUUID(cfg.CacheDir)
		if err != nil {
			return model.Profile{}, nil, err
		}
		serviceProto := amnezia.GatewayServiceProtocol(profile)
		client := amneziaGatewayClientFunc()
		if serviceProto != "awg" {
			negotiated, err := client.NegotiateConfig(ctx, *decoded.Gateway, installUUID, amnezia.GatewayServerCountryCode(profile), serviceProto)
			if err != nil {
				return model.Profile{}, nil, err
			}
			if negotiated.ServiceProtocol == "vless" && len(negotiated.Profiles) > 0 {
				return negotiated.Profiles[0], nil, nil
			}
			return model.Profile{}, nil, amnezia.NewRefusal(amnezia.CodeKeyInvalid, "gateway returned no runnable configuration")
		}

		candidates := sameCountryAWGCandidates(profile, catalog)
		now := watchdogNowFunc()
		candidates = prioritizeUncooledServerCandidates(cfg.CacheDir, candidates, now)
		var cooledEndpoints []string
		var lastErr error
		erroredCandidates := map[string]bool{}

		for attempt := 0; attempt < maxAWGNegotiateAttempts; attempt++ {
			cand, ok := pickAWGCandidate(candidates, attempt, erroredCandidates)
			if !ok {
				break
			}
			serverCode := amnezia.GatewayServerCountryCode(cand)
			negotiated, negErr := client.NegotiateConfig(ctx, *decoded.Gateway, installUUID, serverCode, "awg")
			if negErr != nil {
				lastErr = negErr
				erroredCandidates[strings.ToLower(serverCode)] = true
				if !isRetryableGatewayError(negErr) || len(candidates) <= 1 {
					return model.Profile{}, nil, negErr
				}
				continue
			}
			if negotiated.ServiceProtocol != "awg" || negotiated.AWG == nil {
				return model.Profile{}, nil, amnezia.NewRefusal(amnezia.CodeKeyInvalid, "gateway returned no runnable configuration")
			}
			c := negotiated.AWG
			effectiveCand := cand
			effectiveCode := serverCode
			retCode := strings.ToLower(strings.TrimSpace(negotiated.ServerCountryCode))
			retCountry := strings.ToUpper(strings.TrimSpace(negotiated.CountryCode))
			candCountry := normalizedGatewayCountry(cand)
			if (retCode != "" && !strings.EqualFold(retCode, serverCode)) ||
				(retCountry != "" && candCountry != "" && !strings.EqualFold(retCountry, candCountry)) {
				matched, ok := findEligibleAWGCandidateByCode(candidates, retCode, candCountry)
				if !ok {
					lastErr = amnezia.NewRefusal(
						amnezia.CodeGatewayError,
						fmt.Sprintf("gateway returned disallowed server %q (%s) for requested %q", retCode, retCountry, serverCode),
					)
					erroredCandidates[strings.ToLower(serverCode)] = true
					if len(candidates) <= 1 {
						return model.Profile{}, nil, lastErr
					}
					continue
				}
				effectiveCand = matched
				effectiveCode = amnezia.GatewayServerCountryCode(matched)
			}
			ep := net.JoinHostPort(strings.TrimSpace(c.EndpointHost), strconv.Itoa(c.EndpointPort))
			if cfg.CacheDir != "" && ep != "" && awg.IsEndpointOnCooldown(cfg.CacheDir, ep, now) {
				cooledEndpoints = append(cooledEndpoints, ep)
				scope := firstNonEmptyLocal(serverName+"/"+aliasName, aliasName, effectiveCode)
				if serverName == "" || aliasName == "" {
					scope = firstNonEmptyLocal(aliasName, serverName, effectiveCode)
				}
				_ = awg.MarkServerDead(cfg.CacheDir, effectiveCode, scope, "cooled_endpoint_returned", awg.DefaultDeadEndpointCooldown, now)
				// Best-effort revoke so the gateway releases the dead port assignment
				// before retrying or trying an alternate same-country gateway profile,
				// but NEVER revoke a server code that backs a live session or valid LKG.
				if shouldRevokeAWGServerCode(cfg, serverName, aliasName, effectiveCand.ID, effectiveCode, secretRef, ep, now) {
					_ = client.RevokeConfig(ctx, *decoded.Gateway, installUUID, effectiveCode)
				}
				continue
			}
			if effectiveCand.Name == "" {
				effectiveCand.Name = c.Name
			}
			effectiveCand.CountryCode, effectiveCand.Host, effectiveCand.Port = c.CountryCode, c.EndpointHost, c.EndpointPort
			effectiveCand.Protocol, effectiveCand.Network = "amnezia-awg", "udp"
			return effectiveCand, c, nil
		}
		if len(cooledEndpoints) > 0 {
			return model.Profile{}, nil, amnezia.NewRefusal(
				amnezia.CodeGatewayError,
				fmt.Sprintf("all negotiated AmneziaWG endpoints are on dead-endpoint cooldown (%s)", strings.Join(compactStrings(cooledEndpoints), ", ")),
			)
		}
		if lastErr != nil {
			return model.Profile{}, nil, lastErr
		}
		return model.Profile{}, nil, amnezia.NewRefusal(amnezia.CodeGatewayError, "no runnable AmneziaWG gateway candidate available")
	}
	if decoded.Protocol == "amnezia-awg" && decoded.AWG != nil {
		c := decoded.AWG
		ep := net.JoinHostPort(strings.TrimSpace(c.EndpointHost), strconv.Itoa(c.EndpointPort))
		if cfg.CacheDir != "" && ep != "" && awg.IsEndpointOnCooldown(cfg.CacheDir, ep, watchdogNowFunc()) {
			return model.Profile{}, nil, amnezia.NewRefusal(
				amnezia.CodeGatewayError,
				fmt.Sprintf("native AmneziaWG endpoint %s is on dead-endpoint cooldown", ep),
			)
		}
		return profile, decoded.AWG, nil
	}
	return profile, nil, nil
}

// shouldRevokeAWGServerCode protects active sessions and valid non-cooled LKG
// configs across all aliases sharing the same gateway installation and server
// code from premature server-side revocation. Fails closed when liveness or
// LKG protection state cannot be verified.
func shouldRevokeAWGServerCode(cfg config.ProjectConfig, serverName, aliasName, profileID, serverCode, sourceRef, deadEP string, now time.Time) bool {
	if strings.TrimSpace(cfg.CacheDir) == "" || strings.TrimSpace(serverCode) == "" {
		return true
	}
	cur, _, alive, err := currentSessionStateForSelection(cfg.CacheDir, cfg.LaunchOrDefault())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		// Fail closed: unknown session liveness must never trigger remote revocation.
		return false
	}
	if alive && cur != nil && cur.Engine == config.EngineAWG {
		curCode := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(cur.ProfileID)), "amnezia-")
		if strings.EqualFold(curCode, serverCode) {
			return false
		}
	}
	protected, perr := awg.HasProtectedLKGForServer(cfg.CacheDir, serverCode, sourceRef, deadEP, now)
	if perr != nil || protected {
		return false
	}
	return true
}

func findEligibleAWGCandidateByCode(candidates []model.Profile, serverCode, expectedCountry string) (model.Profile, bool) {
	code := strings.ToLower(strings.TrimSpace(serverCode))
	if code == "" {
		return model.Profile{}, false
	}
	for _, p := range candidates {
		if !strings.EqualFold(strings.TrimSpace(amnezia.GatewayServerCountryCode(p)), code) {
			continue
		}
		if expectedCountry != "" && !strings.EqualFold(normalizedGatewayCountry(p), expectedCountry) {
			continue
		}
		return p, true
	}
	return model.Profile{}, false
}

// prioritizeUncooledServerCandidates stably moves gateway server codes that are
// NOT currently on server-level cooldown ahead of cooled-down server codes so
// retries immediately prefer a healthy same-country sibling (e.g. us-east) first.
// Cooled server codes remain behind uncooled siblings rather than hard-removed
// so a single-server profile can still request a fresh port after RevokeConfig
// while dead-endpoint cooldown continues to strictly block known-dead host:port.
func prioritizeUncooledServerCandidates(cacheDir string, candidates []model.Profile, now time.Time) []model.Profile {
	if strings.TrimSpace(cacheDir) == "" || len(candidates) <= 1 {
		return candidates
	}
	var healthyCands, cooledCands []model.Profile
	for _, c := range candidates {
		code := amnezia.GatewayServerCountryCode(c)
		if code != "" && awg.IsServerOnCooldown(cacheDir, code, now) {
			cooledCands = append(cooledCands, c)
		} else {
			healthyCands = append(healthyCands, c)
		}
	}
	if len(healthyCands) == 0 || len(cooledCands) == 0 {
		return candidates
	}
	return append(healthyCands, cooledCands...)
}

// revokeAWGServerConfigBestEffort revokes a gateway server assignment after a
// freshly negotiated endpoint fails startup readiness, while protecting any
// active session or valid non-cooled LKG sharing that server code.
func revokeAWGServerConfigBestEffort(ctx context.Context, cfg config.ProjectConfig, serverName, aliasName, profileID, serverCode, deadEP string, now time.Time) {
	if strings.TrimSpace(serverCode) == "" || cfg.SourceMode() != config.SourceModeAmnezia {
		return
	}
	secret, secretRef, err := resolveConfiguredSourceSecret(ctx, cfg)
	if err != nil {
		return
	}
	decoded, err := amnezia.DecodeKey(secret)
	if err != nil || decoded.Gateway == nil {
		return
	}
	if !shouldRevokeAWGServerCode(cfg, serverName, aliasName, profileID, serverCode, secretRef, deadEP, now) {
		return
	}
	installUUID, err := amnezia.LoadOrCreateInstallationUUID(cfg.CacheDir)
	if err != nil {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_ = amneziaGatewayClientFunc().RevokeConfig(rctx, *decoded.Gateway, installUUID, serverCode)
}

func sameCountryAWGCandidates(primary model.Profile, catalog []model.Profile) []model.Profile {
	primaryCode := strings.ToLower(strings.TrimSpace(amnezia.GatewayServerCountryCode(primary)))
	primaryCountry := normalizedGatewayCountry(primary)
	out := []model.Profile{primary}
	if len(catalog) == 0 || primaryCountry == "" {
		return out
	}
	seen := map[string]bool{primaryCode: true}
	var alternates []model.Profile
	for _, p := range catalog {
		if !amnezia.IsGatewayCatalogProfile(p) || amnezia.GatewayServiceProtocol(p) != "awg" {
			continue
		}
		code := strings.ToLower(strings.TrimSpace(amnezia.GatewayServerCountryCode(p)))
		if code == "" || seen[code] {
			continue
		}
		if !strings.EqualFold(normalizedGatewayCountry(p), primaryCountry) {
			continue
		}
		seen[code] = true
		alternates = append(alternates, p)
	}
	sort.Slice(alternates, func(i, j int) bool {
		if alternates[i].ID != alternates[j].ID {
			return alternates[i].ID < alternates[j].ID
		}
		return amnezia.GatewayServerCountryCode(alternates[i]) < amnezia.GatewayServerCountryCode(alternates[j])
	})
	return append(out, alternates...)
}

func normalizedGatewayCountry(p model.Profile) string {
	if cc := strings.ToUpper(strings.TrimSpace(p.CountryCode)); len(cc) == 2 {
		return cc
	}
	code := strings.TrimSpace(amnezia.GatewayServerCountryCode(p))
	if prefix, _, ok := strings.Cut(code, "-"); ok && len(prefix) == 2 {
		return strings.ToUpper(prefix)
	}
	if len(code) == 2 {
		return strings.ToUpper(code)
	}
	return ""
}

func pickAWGCandidate(candidates []model.Profile, attempt int, errored map[string]bool) (model.Profile, bool) {
	if len(candidates) == 0 {
		return model.Profile{}, false
	}
	for offset := 0; offset < len(candidates); offset++ {
		idx := (attempt + offset) % len(candidates)
		code := strings.ToLower(strings.TrimSpace(amnezia.GatewayServerCountryCode(candidates[idx])))
		if !errored[code] {
			return candidates[idx], true
		}
	}
	return model.Profile{}, false
}

func isRetryableGatewayError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var ref *amnezia.RefusalError
	if errors.As(err, &ref) {
		return ref.Code == amnezia.CodeGatewayError
	}
	return true
}

func amneziaShouldSkipTCPProbe(profiles []model.Profile, match *config.ProfileMatch) bool {
	if match == nil {
		return false
	}
	// Reuse the selector's filters so excluded AWG profiles do not suppress
	// probes for matching VLESS profiles. Pick=first never probes endpoints.
	matched := false
	for _, p := range profiles {
		_, err := subscription.ResolveProfileWithOptions([]model.Profile{p}, subscription.SelectOptions{
			Match: subscriptionMatch(match), Pick: "first",
		})
		if err != nil {
			continue
		}
		matched = true
		if p.Protocol != "amnezia-awg" && !amnezia.IsGatewayCatalogProfile(p) {
			return false
		}
	}
	return matched
}

// refreshConfiguredSource never materializes the credential URL or raw payload
// in the cache, including the intermediate state before snapshot publication.
func refreshConfiguredSource(ctx context.Context, cfg config.ProjectConfig, secret, ref string) (subscription.CacheSnapshot, error) {
	payload := []byte(secret)
	format := "direct"
	if cfg.SourceMode() == config.SourceModeProxy {
		var err error
		payload, err = subscription.FetchWithOptions(ctx, secret, subscription.FetchOptions{UserAgent: cfg.SourceUserAgent(), Headers: cfg.SourceHeaders()})
		if err != nil {
			safe := errors.New("configured source fetch failed")
			if subscription.IsTransientFetchError(err) {
				return subscription.CacheSnapshot{}, &subscription.TransientFetchError{Err: safe}
			}
			return subscription.CacheSnapshot{}, safe
		}
	}
	normalized, detected, err := subscription.NormalizePayload(payload)
	if err != nil {
		return subscription.CacheSnapshot{}, errors.New("configured source payload is invalid")
	}
	if cfg.SourceMode() == config.SourceModeProxy {
		format = detected
	}
	profiles, err := subscription.ParseProfiles(normalized)
	if err != nil {
		return subscription.CacheSnapshot{}, errors.New("configured source profiles are invalid")
	}
	snap := subscription.CacheSnapshot{SourceURL: ref, SourceMode: cfg.SourceMode(), FetchedAt: time.Now().UTC(), PayloadFormat: format, Profiles: profiles}
	if err := subscription.SaveCache(cfg.CacheDir, snap); err != nil {
		return subscription.CacheSnapshot{}, err
	}
	return snap, nil
}
