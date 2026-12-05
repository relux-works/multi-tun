package awg

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	// DefaultDeadEndpointCooldown bounds how long a dead AWG endpoint (host:port)
	// is skipped during automatic renegotiation and LKG fallback.
	DefaultDeadEndpointCooldown = 10 * time.Minute
	maxDeadEndpointEntries      = 128
	maxRecoveryFileBytes        = 256 << 10
	maxReasonCodeLen            = 64
)

// LastKnownGoodRecord persists a validated working AWG RuntimeConfig strictly
// under 0600 permissions so a failed fresh NegotiateConfig() can automatically
// roll back to the previously proven endpoint without logging any key material.
type LastKnownGoodRecord struct {
	Version           int           `json:"version"`
	Server            string        `json:"server,omitempty"`
	Alias             string        `json:"alias,omitempty"`
	ProfileID         string        `json:"profile_id,omitempty"`
	ProfileName       string        `json:"profile_name,omitempty"`
	CountryCode       string        `json:"country_code,omitempty"`
	ServerCountryCode string        `json:"server_country_code,omitempty"`
	SourceRef         string        `json:"source_ref,omitempty"`
	SavedAt           time.Time     `json:"saved_at"`
	Runtime           RuntimeConfig `json:"runtime"`
}

// LastKnownGoodQuery constrains LoadLastKnownGood validation so LKG recovery
// never crosses server, alias, profile, country, or credential-source boundaries.
type LastKnownGoodQuery struct {
	Server      string
	Alias       string
	ProfileID   string
	CountryCode string
	SourceRef   string
}

func recoveryKeyHash(server, alias, profileID string) string {
	s := strings.TrimSpace(server)
	a := strings.TrimSpace(alias)
	p := ""
	if a == "" {
		p = strings.TrimSpace(profileID)
	}
	payload := fmt.Sprintf("v1\x00%s\x00%s\x00%s", s, a, p)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:16])
}

func recoveryDir(cacheDir string) string {
	return filepath.Join(cacheDir, "runtime")
}

// LastKnownGoodPath returns the unambiguous owner-private file path for a
// server/alias (or server/profileID when alias is empty) LKG record.
func LastKnownGoodPath(cacheDir, server, alias, profileID string) string {
	return filepath.Join(recoveryDir(cacheDir), "awg-lkg-"+recoveryKeyHash(server, alias, profileID)+".json")
}

// DeadEndpointsPath returns the owner-private cooldown table path for dead AWG endpoints.
func DeadEndpointsPath(cacheDir string) string {
	return filepath.Join(recoveryDir(cacheDir), "awg-dead-endpoints.json")
}

func deadEndpointsLockPath(cacheDir string) string {
	return filepath.Join(recoveryDir(cacheDir), "awg-dead-endpoints.lock")
}

// DeadServersPath returns the owner-private cooldown table path for dead AWG
// gateway server codes, stored separately from awg-dead-endpoints.json so older
// daemons writing endpoint cooldowns never erase server-level entries.
func DeadServersPath(cacheDir string) string {
	return filepath.Join(recoveryDir(cacheDir), "awg-dead-servers.json")
}

func deadServersLockPath(cacheDir string) string {
	return filepath.Join(recoveryDir(cacheDir), "awg-dead-servers.lock")
}

func verifyOwnedDir(path string, requirePrivatePerms bool) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return errors.New("unsafe non-directory recovery path")
	}
	if requirePrivatePerms && st.Mode().Perm()&0o077 != 0 {
		return errors.New("recovery directory permissions are too open")
	}
	if stat, ok := st.Sys().(*syscall.Stat_t); ok {
		if int(stat.Uid) != os.Geteuid() {
			return errors.New("recovery directory owner mismatch")
		}
	}
	return nil
}

func verifyRecoveryDirs(cacheDir string, create bool) (string, error) {
	cacheDir = strings.TrimSpace(cacheDir)
	if cacheDir == "" {
		return "", errors.New("cache directory is required")
	}
	if create {
		if err := os.MkdirAll(cacheDir, 0o700); err != nil {
			return "", err
		}
	}
	if err := verifyOwnedDir(cacheDir, false); err != nil {
		return "", err
	}
	dir := recoveryDir(cacheDir)
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
		if st, err := os.Lstat(dir); err == nil && st.Mode()&os.ModeSymlink == 0 && st.IsDir() && st.Mode().Perm()&0o077 != 0 {
			_ = os.Chmod(dir, 0o700)
		}
	}
	// Existing cache/runtime dirs created by session.Start may have 0o755; require
	// owned non-symlink directory and never allow world-writable (0o002) dirs.
	st, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return "", errors.New("unsafe recovery runtime directory")
	}
	if st.Mode().Perm()&0o022 != 0 {
		return "", errors.New("recovery runtime directory is group/world writable")
	}
	if stat, ok := st.Sys().(*syscall.Stat_t); ok {
		if int(stat.Uid) != os.Geteuid() {
			return "", errors.New("recovery runtime directory owner mismatch")
		}
	}
	return dir, nil
}

func writePrivateJSON(cacheDir, filename string, value any) error {
	dir, err := verifyRecoveryDirs(cacheDir, true)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, filename)
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return errors.New("refusing to write through non-regular recovery path")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	data, err := json.Marshal(value)
	if err != nil {
		return errors.New("encode recovery state")
	}
	data = append(data, '\n')
	f, err := os.CreateTemp(dir, ".awg-rec-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// Re-verify directory is not a symlink right before rename.
	if _, err := verifyRecoveryDirs(cacheDir, false); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readPrivateBytes(path string, maxBytes int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return nil, errors.New("recovery file is not a regular file")
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("recovery file permissions are too open")
	}
	if stat, ok := st.Sys().(*syscall.Stat_t); ok {
		if int(stat.Uid) != os.Geteuid() {
			return nil, errors.New("recovery file owner mismatch")
		}
	}
	if maxBytes > 0 && st.Size() > maxBytes {
		return nil, errors.New("recovery file exceeds size limit")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || opened.Mode().Perm()&0o077 != 0 || !os.SameFile(st, opened) {
		return nil, errors.New("recovery file changed while opening")
	}
	if maxBytes > 0 {
		data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > maxBytes {
			return nil, errors.New("recovery file exceeds size limit")
		}
		return data, nil
	}
	return io.ReadAll(f)
}

// ReadPrivateRuntimeConfig reads and validates an owner-private 0600 AWG
// RuntimeConfig file through a single O_NOFOLLOW verified descriptor.
func ReadPrivateRuntimeConfig(path string) (RuntimeConfig, error) {
	data, err := readPrivateBytes(path, maxRecoveryFileBytes)
	if err != nil {
		return RuntimeConfig{}, err
	}
	var cfg RuntimeConfig
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return RuntimeConfig{}, errors.New("invalid AmneziaWG runtime JSON")
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return RuntimeConfig{}, errors.New("unexpected trailing AmneziaWG runtime JSON")
	}
	if err := ValidateRuntimeConfig(cfg); err != nil {
		return RuntimeConfig{}, err
	}
	return cfg, nil
}

// SaveLastKnownGood atomically persists a validated working AWG RuntimeConfig (0600).
func SaveLastKnownGood(cacheDir string, rec LastKnownGoodRecord) error {
	if strings.TrimSpace(cacheDir) == "" {
		return errors.New("cache directory is required")
	}
	if err := ValidateRuntimeConfig(rec.Runtime); err != nil {
		return err
	}
	rec.Version = 1
	rec.CountryCode = strings.ToUpper(strings.TrimSpace(rec.CountryCode))
	if rec.SavedAt.IsZero() {
		rec.SavedAt = time.Now().UTC()
	}
	filename := filepath.Base(LastKnownGoodPath(cacheDir, rec.Server, rec.Alias, rec.ProfileID))
	return writePrivateJSON(cacheDir, filename, rec)
}

// LoadLastKnownGood reads and strictly validates a persisted 0600 LKG AWG record.
func LoadLastKnownGood(cacheDir string, q LastKnownGoodQuery) (LastKnownGoodRecord, error) {
	if _, err := verifyRecoveryDirs(cacheDir, false); err != nil {
		return LastKnownGoodRecord{}, err
	}
	path := LastKnownGoodPath(cacheDir, q.Server, q.Alias, q.ProfileID)
	data, err := readPrivateBytes(path, maxRecoveryFileBytes)
	if err != nil {
		return LastKnownGoodRecord{}, err
	}
	var rec LastKnownGoodRecord
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return LastKnownGoodRecord{}, errors.New("invalid LKG AWG JSON")
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return LastKnownGoodRecord{}, errors.New("unexpected trailing LKG AWG JSON")
	}
	if rec.Version != 1 {
		return LastKnownGoodRecord{}, fmt.Errorf("unsupported LKG version %d", rec.Version)
	}
	if err := ValidateRuntimeConfig(rec.Runtime); err != nil {
		return LastKnownGoodRecord{}, err
	}
	if s := strings.TrimSpace(q.Server); s != "" && rec.Server != "" && rec.Server != s {
		return LastKnownGoodRecord{}, errors.New("LKG server mismatch")
	}
	if a := strings.TrimSpace(q.Alias); a != "" {
		if rec.Alias != "" && rec.Alias != a {
			return LastKnownGoodRecord{}, errors.New("LKG alias mismatch")
		}
	} else if pid := strings.TrimSpace(q.ProfileID); pid != "" && rec.ProfileID != "" && rec.ProfileID != pid {
		return LastKnownGoodRecord{}, errors.New("LKG profile mismatch")
	}
	if cc := strings.ToUpper(strings.TrimSpace(q.CountryCode)); cc != "" && strings.TrimSpace(rec.CountryCode) != "" && !strings.EqualFold(rec.CountryCode, cc) {
		return LastKnownGoodRecord{}, errors.New("LKG country mismatch")
	}
	if src := strings.TrimSpace(q.SourceRef); src != "" && strings.TrimSpace(rec.SourceRef) != "" && rec.SourceRef != src {
		return LastKnownGoodRecord{}, errors.New("LKG source mismatch")
	}
	return rec, nil
}

// HasProtectedLKGForServer reports whether ANY persisted LKG record in cacheDir
// sharing the credential source (when provided) currently protects serverCode
// with a valid, non-cooled endpoint different from deadEP. Fails closed (returns
// true and an error) when the recovery directory cannot be inspected safely so
// callers never revoke an active server assignment blindly.
func HasProtectedLKGForServer(cacheDir, serverCode, sourceRef, deadEP string, now time.Time) (bool, error) {
	serverCode = strings.ToLower(strings.TrimSpace(serverCode))
	if strings.TrimSpace(cacheDir) == "" || serverCode == "" {
		return false, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	dir, err := verifyRecoveryDirs(cacheDir, false)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return true, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return true, err
	}
	src := strings.TrimSpace(sourceRef)
	deadEP = strings.TrimSpace(deadEP)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "awg-lkg-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		data, rerr := readPrivateBytes(filepath.Join(dir, name), maxRecoveryFileBytes)
		if rerr != nil {
			if os.IsNotExist(rerr) {
				continue
			}
			// Fail closed if an existing LKG record cannot be read safely.
			return true, rerr
		}
		var rec LastKnownGoodRecord
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if derr := dec.Decode(&rec); derr != nil || rec.Version != 1 {
			continue
		}
		if err := ValidateRuntimeConfig(rec.Runtime); err != nil {
			continue
		}
		if src != "" && strings.TrimSpace(rec.SourceRef) != "" && rec.SourceRef != src {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(rec.ServerCountryCode), serverCode) &&
			!strings.EqualFold(strings.TrimPrefix(strings.TrimSpace(rec.ProfileID), "amnezia-"), serverCode) {
			continue
		}
		lkgEP := strings.TrimSpace(rec.Runtime.Endpoint)
		if lkgEP != "" && lkgEP != deadEP && !IsEndpointOnCooldown(cacheDir, lkgEP, now) {
			return true, nil
		}
	}
	return false, nil
}

// DeadEndpointEntry records one cooled-down AWG endpoint (host:port) with bounded TTL.
type DeadEndpointEntry struct {
	Endpoint  string    `json:"endpoint"`
	Scope     string    `json:"scope,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	MarkedAt  time.Time `json:"marked_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// DeadServerEntry records one cooled-down AWG gateway server code (e.g.
// "us-west") that repeatedly failed readiness or handed out dead ports.
type DeadServerEntry struct {
	ServerCode string    `json:"server_code"`
	Scope      string    `json:"scope,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	MarkedAt   time.Time `json:"marked_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type deadEndpointStore struct {
	Version int                          `json:"version"`
	Entries map[string]DeadEndpointEntry `json:"entries"`
}

type deadServerStore struct {
	Version int                        `json:"version"`
	Servers map[string]DeadServerEntry `json:"servers"`
}

func sanitizeReasonCode(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return "endpoint_unreachable"
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxReasonCodeLen))
	for _, r := range raw {
		if b.Len() >= maxReasonCodeLen {
			break
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == ':' || r == '.' {
			b.WriteRune(r)
		} else if r == ' ' || r == '/' {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_:-.")
	if out == "" {
		return "endpoint_unreachable"
	}
	return out
}

func withRecoveryLock(cacheDir, lockPath string, fn func() error) error {
	if _, err := verifyRecoveryDirs(cacheDir, true); err != nil {
		return err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	return fn()
}

func withDeadEndpointLock(cacheDir string, fn func() error) error {
	return withRecoveryLock(cacheDir, deadEndpointsLockPath(cacheDir), fn)
}

func withDeadServerLock(cacheDir string, fn func() error) error {
	return withRecoveryLock(cacheDir, deadServersLockPath(cacheDir), fn)
}

func loadDeadStore(cacheDir string, now time.Time) deadEndpointStore {
	out := deadEndpointStore{
		Version: 1,
		Entries: map[string]DeadEndpointEntry{},
	}
	if _, err := verifyRecoveryDirs(cacheDir, false); err != nil {
		return out
	}
	data, err := readPrivateBytes(DeadEndpointsPath(cacheDir), maxRecoveryFileBytes)
	if err != nil {
		return out
	}
	var raw deadEndpointStore
	if err := json.Unmarshal(data, &raw); err != nil || raw.Version != 1 {
		return out
	}
	for ep, entry := range raw.Entries {
		ep = strings.TrimSpace(ep)
		if ep == "" || !entry.ExpiresAt.After(now) {
			continue
		}
		entry.Endpoint = ep
		out.Entries[ep] = entry
	}
	return out
}

func loadDeadServerStore(cacheDir string, now time.Time) deadServerStore {
	out := deadServerStore{
		Version: 1,
		Servers: map[string]DeadServerEntry{},
	}
	if _, err := verifyRecoveryDirs(cacheDir, false); err != nil {
		return out
	}
	data, err := readPrivateBytes(DeadServersPath(cacheDir), maxRecoveryFileBytes)
	if err != nil {
		return out
	}
	var raw deadServerStore
	if err := json.Unmarshal(data, &raw); err != nil || raw.Version != 1 {
		return out
	}
	for code, entry := range raw.Servers {
		code = strings.ToLower(strings.TrimSpace(code))
		if code == "" || !entry.ExpiresAt.After(now) {
			continue
		}
		entry.ServerCode = code
		out.Servers[code] = entry
	}
	return out
}

// MarkEndpointDead records host:port on cooldown for ttl (default 10m) under
// an interprocess flock so concurrent CLI and watchdog writes never drop entries.
func MarkEndpointDead(cacheDir, endpoint, scope, reason string, ttl time.Duration, now time.Time) error {
	endpoint = strings.TrimSpace(endpoint)
	if strings.TrimSpace(cacheDir) == "" || endpoint == "" {
		return nil
	}
	if _, _, err := splitEndpoint(endpoint); err != nil {
		return err
	}
	if ttl <= 0 {
		ttl = DefaultDeadEndpointCooldown
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return withDeadEndpointLock(cacheDir, func() error {
		store := loadDeadStore(cacheDir, now)
		store.Entries[endpoint] = DeadEndpointEntry{
			Endpoint:  endpoint,
			Scope:     sanitizeReasonCode(scope),
			Reason:    sanitizeReasonCode(reason),
			MarkedAt:  now.UTC(),
			ExpiresAt: now.UTC().Add(ttl),
		}
		if len(store.Entries) > maxDeadEndpointEntries {
			all := make([]DeadEndpointEntry, 0, len(store.Entries))
			for _, e := range store.Entries {
				all = append(all, e)
			}
			sort.Slice(all, func(i, j int) bool {
				return all[i].ExpiresAt.Before(all[j].ExpiresAt)
			})
			for i := 0; i < len(all)-maxDeadEndpointEntries; i++ {
				delete(store.Entries, all[i].Endpoint)
			}
		}
		return writePrivateJSON(cacheDir, filepath.Base(DeadEndpointsPath(cacheDir)), store)
	})
}

// ClearEndpointCooldown removes host:port from the cooldown store once it
// proves healthy or starts cleanly.
func ClearEndpointCooldown(cacheDir, endpoint string, now time.Time) error {
	endpoint = strings.TrimSpace(endpoint)
	if strings.TrimSpace(cacheDir) == "" || endpoint == "" {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	// Fast path: skip locking/creating files if no cooldown table exists yet.
	if _, err := os.Lstat(DeadEndpointsPath(cacheDir)); os.IsNotExist(err) {
		return nil
	}
	return withDeadEndpointLock(cacheDir, func() error {
		store := loadDeadStore(cacheDir, now)
		if _, ok := store.Entries[endpoint]; !ok {
			return nil
		}
		delete(store.Entries, endpoint)
		return writePrivateJSON(cacheDir, filepath.Base(DeadEndpointsPath(cacheDir)), store)
	})
}

// IsEndpointOnCooldown reports whether host:port is currently marked dead.
func IsEndpointOnCooldown(cacheDir, endpoint string, now time.Time) bool {
	endpoint = strings.TrimSpace(endpoint)
	if strings.TrimSpace(cacheDir) == "" || endpoint == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	store := loadDeadStore(cacheDir, now)
	entry, ok := store.Entries[endpoint]
	return ok && entry.ExpiresAt.After(now)
}

// MarkServerDead records a gateway server code (e.g. "us-west") on cooldown
// under an interprocess flock in awg-dead-servers.json so retries immediately
// prefer healthy same-country siblings without clobbering awg-dead-endpoints.json.
func MarkServerDead(cacheDir, serverCode, scope, reason string, ttl time.Duration, now time.Time) error {
	serverCode = strings.ToLower(strings.TrimSpace(serverCode))
	if strings.TrimSpace(cacheDir) == "" || serverCode == "" {
		return nil
	}
	if ttl <= 0 {
		ttl = DefaultDeadEndpointCooldown
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return withDeadServerLock(cacheDir, func() error {
		store := loadDeadServerStore(cacheDir, now)
		store.Servers[serverCode] = DeadServerEntry{
			ServerCode: serverCode,
			Scope:      sanitizeReasonCode(scope),
			Reason:     sanitizeReasonCode(reason),
			MarkedAt:   now.UTC(),
			ExpiresAt:  now.UTC().Add(ttl),
		}
		if len(store.Servers) > maxDeadEndpointEntries {
			all := make([]DeadServerEntry, 0, len(store.Servers))
			for _, e := range store.Servers {
				all = append(all, e)
			}
			sort.Slice(all, func(i, j int) bool {
				return all[i].ExpiresAt.Before(all[j].ExpiresAt)
			})
			for i := 0; i < len(all)-maxDeadEndpointEntries; i++ {
				delete(store.Servers, all[i].ServerCode)
			}
		}
		return writePrivateJSON(cacheDir, filepath.Base(DeadServersPath(cacheDir)), store)
	})
}

// ClearServerCooldown removes serverCode from the server-level cooldown store
// once a session on that server proves healthy or starts cleanly.
func ClearServerCooldown(cacheDir, serverCode string, now time.Time) error {
	serverCode = strings.ToLower(strings.TrimSpace(serverCode))
	if strings.TrimSpace(cacheDir) == "" || serverCode == "" {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if _, err := os.Lstat(DeadServersPath(cacheDir)); os.IsNotExist(err) {
		return nil
	}
	return withDeadServerLock(cacheDir, func() error {
		store := loadDeadServerStore(cacheDir, now)
		if _, ok := store.Servers[serverCode]; !ok {
			return nil
		}
		delete(store.Servers, serverCode)
		return writePrivateJSON(cacheDir, filepath.Base(DeadServersPath(cacheDir)), store)
	})
}

// IsServerOnCooldown reports whether a gateway server code is currently on cooldown.
func IsServerOnCooldown(cacheDir, serverCode string, now time.Time) bool {
	serverCode = strings.ToLower(strings.TrimSpace(serverCode))
	if strings.TrimSpace(cacheDir) == "" || serverCode == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	store := loadDeadServerStore(cacheDir, now)
	entry, ok := store.Servers[serverCode]
	return ok && entry.ExpiresAt.After(now)
}

// EndpointFromRuntimeFile safely extracts only the Endpoint string (never key
// material) from an owner-private AWG RuntimeConfig file.
func EndpointFromRuntimeFile(path string) string {
	data, err := readPrivateBytes(path, maxRecoveryFileBytes)
	if err != nil {
		return ""
	}
	var slim struct {
		Endpoint string `json:"endpoint"`
	}
	if err := json.Unmarshal(data, &slim); err != nil {
		return ""
	}
	if _, _, err := splitEndpoint(slim.Endpoint); err != nil {
		return ""
	}
	return slim.Endpoint
}
