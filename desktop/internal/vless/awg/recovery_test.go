package awg

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testSyntheticKey(seed byte) string {
	var raw [32]byte
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(raw[:])
}

func testValidRuntimeConfig(endpoint string) RuntimeConfig {
	return RuntimeConfig{
		Listen:              "127.0.0.1:20809",
		Endpoint:            endpoint,
		Addresses:           []string{"10.8.1.2/32"},
		DNS:                 []string{"1.1.1.1"},
		MTU:                 1280,
		PrivateKey:          testSyntheticKey(1),
		PublicKey:           testSyntheticKey(40),
		PresharedKey:        testSyntheticKey(80),
		AllowedIPs:          []string{"0.0.0.0/0"},
		PersistentKeepalive: "25",
	}
}

func TestLastKnownGoodSaveLoadAndSecurityGuards(t *testing.T) {
	t.Parallel()

	cacheDir := filepath.Join(t.TempDir(), "cache")
	rt := testValidRuntimeConfig("198.51.100.10:51820")
	savedAt := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	if err := SaveLastKnownGood(cacheDir, LastKnownGoodRecord{
		Server:            "amnezia",
		Alias:             "us",
		ProfileID:         "amnezia-us-west",
		ProfileName:       "USA West",
		CountryCode:       "US",
		ServerCountryCode: "us-west",
		SourceRef:         "keychain://wave-tun/amnezia/key",
		SavedAt:           savedAt,
		Runtime:           rt,
	}); err != nil {
		t.Fatalf("SaveLastKnownGood() error = %v", err)
	}

	path := LastKnownGoodPath(cacheDir, "amnezia", "us", "amnezia-us-west")
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat(LKG) error = %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("LKG file perms = %#o, want 0600", st.Mode().Perm())
	}

	// Unambiguous SHA-256 keying prevents delimiter collisions.
	if LastKnownGoodPath(cacheDir, "a_b", "c", "") == LastKnownGoodPath(cacheDir, "a", "b_c", "") {
		t.Fatal("LKG path must not collide on underscore boundaries")
	}

	// Alias-scoped LKG loads cleanly across same-country alternates when country & source match.
	loaded, err := LoadLastKnownGood(cacheDir, LastKnownGoodQuery{
		Server:      "amnezia",
		Alias:       "us",
		ProfileID:   "amnezia-us-east",
		CountryCode: "US",
		SourceRef:   "keychain://wave-tun/amnezia/key",
	})
	if err != nil {
		t.Fatalf("LoadLastKnownGood() error = %v", err)
	}
	if loaded.Runtime.Endpoint != "198.51.100.10:51820" || loaded.ProfileID != "amnezia-us-west" || loaded.Runtime.PrivateKey != rt.PrivateKey {
		t.Fatalf("loaded LKG mismatch: endpoint=%q profile_id=%q key_match=%t", loaded.Runtime.Endpoint, loaded.ProfileID, loaded.Runtime.PrivateKey == rt.PrivateKey)
	}

	// Negative 1: country mismatch refused (prevents cross-country rollback).
	if _, err := LoadLastKnownGood(cacheDir, LastKnownGoodQuery{Server: "amnezia", Alias: "us", CountryCode: "DE"}); err == nil {
		t.Fatal("expected error loading LKG for mismatched country")
	}

	// Negative 2: credential source mismatch refused.
	if _, err := LoadLastKnownGood(cacheDir, LastKnownGoodQuery{Server: "amnezia", Alias: "us", CountryCode: "US", SourceRef: "file:///other"}); err == nil {
		t.Fatal("expected error loading LKG for mismatched source_ref")
	}

	// Negative 3: different alias must not collide.
	if _, err := LoadLastKnownGood(cacheDir, LastKnownGoodQuery{Server: "amnezia", Alias: "de"}); err == nil {
		t.Fatal("expected error loading LKG for different alias")
	}

	// Negative 4: invalid RuntimeConfig refused on save.
	badRT := rt
	badRT.PrivateKey = ""
	if err := SaveLastKnownGood(cacheDir, LastKnownGoodRecord{Server: "amnezia", Alias: "us", Runtime: badRT}); err == nil {
		t.Fatal("expected SaveLastKnownGood to refuse invalid RuntimeConfig")
	}

	// Negative 5: unknown JSON field rejected.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"extra":true`), 1)
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLastKnownGood(cacheDir, LastKnownGoodQuery{Server: "amnezia", Alias: "us"}); err == nil {
		t.Fatal("expected LoadLastKnownGood to reject unknown JSON fields")
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Negative 6: world-readable permissions (0644) refused.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLastKnownGood(cacheDir, LastKnownGoodQuery{Server: "amnezia", Alias: "us"}); err == nil {
		t.Fatal("expected LoadLastKnownGood to refuse 0644 permissions")
	}

	// Negative 7: symlink at file path refused on BOTH read and write.
	target := filepath.Join(t.TempDir(), "target.json")
	if err := os.WriteFile(target, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLastKnownGood(cacheDir, LastKnownGoodQuery{Server: "amnezia", Alias: "us"}); err == nil {
		t.Fatal("expected LoadLastKnownGood to refuse symlink")
	}
	if err := SaveLastKnownGood(cacheDir, LastKnownGoodRecord{Server: "amnezia", Alias: "us", Runtime: rt}); err == nil {
		t.Fatal("expected SaveLastKnownGood to refuse writing through symlink")
	}

	// Negative 8: symlinked parent runtime directory refused on read and write.
	symCache := filepath.Join(t.TempDir(), "sym-cache")
	realRuntime := filepath.Join(t.TempDir(), "real-runtime")
	if err := os.MkdirAll(symCache, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(realRuntime, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realRuntime, filepath.Join(symCache, "runtime")); err != nil {
		t.Fatal(err)
	}
	if err := SaveLastKnownGood(symCache, LastKnownGoodRecord{Server: "amnezia", Alias: "us", Runtime: rt}); err == nil {
		t.Fatal("expected SaveLastKnownGood to refuse symlinked runtime dir")
	}
	if _, err := LoadLastKnownGood(symCache, LastKnownGoodQuery{Server: "amnezia", Alias: "us"}); err == nil {
		t.Fatal("expected LoadLastKnownGood to refuse symlinked runtime dir")
	}
}

func TestDeadEndpointCooldownExpiryClearConcurrencyAndExtraction(t *testing.T) {
	t.Parallel()

	cacheDir := filepath.Join(t.TempDir(), "cache")
	t0 := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)

	if err := MarkEndpointDead(cacheDir, "198.51.100.10:51821", "amnezia/us", "startup_readiness_failed secret-token-should-be-bounded-and-sanitized-beyond-64-chars-1234567890", 10*time.Minute, t0); err != nil {
		t.Fatalf("MarkEndpointDead() error = %v", err)
	}
	st, err := os.Lstat(DeadEndpointsPath(cacheDir))
	if err != nil {
		t.Fatalf("Lstat(dead-endpoints) error = %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("dead-endpoints perms = %#o, want 0600", st.Mode().Perm())
	}
	rawCooldown, err := os.ReadFile(DeadEndpointsPath(cacheDir))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawCooldown), "1234567890") {
		t.Fatal("reason code exceeded bounded length")
	}

	if !IsEndpointOnCooldown(cacheDir, "198.51.100.10:51821", t0.Add(5*time.Minute)) {
		t.Fatal("expected endpoint on cooldown within TTL")
	}
	if IsEndpointOnCooldown(cacheDir, "198.51.100.10:51820", t0.Add(5*time.Minute)) {
		t.Fatal("unrelated port must not be on cooldown")
	}
	if IsEndpointOnCooldown(cacheDir, "198.51.100.10:51821", t0.Add(10*time.Minute+time.Second)) {
		t.Fatal("expected cooldown to expire after TTL")
	}

	// ClearEndpointCooldown removes an active cooldown entry.
	if err := ClearEndpointCooldown(cacheDir, "198.51.100.10:51821", t0.Add(2*time.Minute)); err != nil {
		t.Fatalf("ClearEndpointCooldown() error = %v", err)
	}
	if IsEndpointOnCooldown(cacheDir, "198.51.100.10:51821", t0.Add(2*time.Minute)) {
		t.Fatal("expected ClearEndpointCooldown to remove endpoint")
	}

	// Concurrent MarkEndpointDead calls preserve all endpoints under flock.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		ep := fmt.Sprintf("198.51.100.%d:%d", 50+i, 52000+i)
		wg.Add(1)
		go func(endpoint string) {
			defer wg.Done()
			if err := MarkEndpointDead(cacheDir, endpoint, "amnezia/us", "handshake_timeout", 10*time.Minute, t0); err != nil {
				t.Errorf("concurrent MarkEndpointDead(%s) error = %v", endpoint, err)
			}
		}(ep)
	}
	wg.Wait()
	for i := 0; i < 8; i++ {
		ep := fmt.Sprintf("198.51.100.%d:%d", 50+i, 52000+i)
		if !IsEndpointOnCooldown(cacheDir, ep, t0.Add(time.Minute)) {
			t.Fatalf("concurrent update lost cooldown entry for %s", ep)
		}
	}

	// Negative: malformed endpoint rejected.
	if err := MarkEndpointDead(cacheDir, "not-an-endpoint", "us", "bad", time.Minute, t0); err == nil {
		t.Fatal("expected error for malformed endpoint")
	}

	// Bounded eviction: inserting > maxDeadEndpointEntries keeps table <= 128 and retains newest.
	for i := 0; i < maxDeadEndpointEntries+12; i++ {
		ep := fmt.Sprintf("198.51.100.%d:%d", (i%200)+1, 5000+i)
		if err := MarkEndpointDead(cacheDir, ep, "us", "dead", 10*time.Minute, t0.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("MarkEndpointDead(%d) error = %v", i, err)
		}
	}
	store := loadDeadStore(cacheDir, t0.Add(200*time.Second))
	if len(store.Entries) > maxDeadEndpointEntries {
		t.Fatalf("dead endpoint table grew to %d, want <= %d", len(store.Entries), maxDeadEndpointEntries)
	}
	newest := fmt.Sprintf("198.51.100.%d:%d", ((maxDeadEndpointEntries+11)%200)+1, 5000+maxDeadEndpointEntries+11)
	if !IsEndpointOnCooldown(cacheDir, newest, t0.Add(200*time.Second)) {
		t.Fatalf("expected newest endpoint %s to survive eviction", newest)
	}

	// EndpointFromRuntimeFile & ReadPrivateRuntimeConfig extract safely and refuse non-0600 files.
	rtPath := filepath.Join(cacheDir, "runtime", "awg.json")
	if err := WriteRuntimeConfig(rtPath, testValidRuntimeConfig("198.51.100.20:51822")); err != nil {
		t.Fatal(err)
	}
	if got := EndpointFromRuntimeFile(rtPath); got != "198.51.100.20:51822" {
		t.Fatalf("EndpointFromRuntimeFile() = %q, want 198.51.100.20:51822", got)
	}
	if rt, err := ReadPrivateRuntimeConfig(rtPath); err != nil || rt.Endpoint != "198.51.100.20:51822" {
		t.Fatalf("ReadPrivateRuntimeConfig() endpoint=%q err=%v", rt.Endpoint, err)
	}
	if err := os.Chmod(rtPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := EndpointFromRuntimeFile(rtPath); got != "" {
		t.Fatalf("EndpointFromRuntimeFile(0644) = %q, want empty", got)
	}
	if _, err := ReadPrivateRuntimeConfig(rtPath); err == nil {
		t.Fatal("ReadPrivateRuntimeConfig(0644) must fail")
	}
}

// Claim: server-level cooldowns persist in a dedicated 0600 store isolated from
// endpoint cooldown writes, respect TTL expiry and explicit clearing, evict the
// oldest entries beyond maxDeadEndpointEntries, and cross-alias LKG scanning
// protects any server code still backed by a valid non-cooled LKG record.
func TestServerCooldownMarkClearExpiryAndEviction(t *testing.T) {
	t.Parallel()

	cacheDir := filepath.Join(t.TempDir(), "cache")
	t0 := time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC)

	if err := MarkServerDead(cacheDir, "us-west", "amnezia/us", "awg_handshake_timeout", 10*time.Minute, t0); err != nil {
		t.Fatalf("MarkServerDead() error = %v", err)
	}
	st, err := os.Lstat(DeadServersPath(cacheDir))
	if err != nil {
		t.Fatalf("Lstat(DeadServersPath) error = %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("DeadServersPath perms = %04o, want 0600", st.Mode().Perm())
	}
	// Endpoint cooldown writes must never clobber server cooldowns (separate store).
	if err := MarkEndpointDead(cacheDir, "198.51.100.10:51821", "amnezia/us", "awg_handshake_timeout", 10*time.Minute, t0); err != nil {
		t.Fatalf("MarkEndpointDead() error = %v", err)
	}
	if !IsServerOnCooldown(cacheDir, "US-WEST", t0.Add(5*time.Minute)) {
		t.Fatal("expected server cooldown active within TTL (case-insensitive)")
	}
	if IsServerOnCooldown(cacheDir, "us-east", t0.Add(5*time.Minute)) {
		t.Fatal("sibling server must not be on cooldown")
	}
	if IsServerOnCooldown(cacheDir, "us-west", t0.Add(10*time.Minute+time.Second)) {
		t.Fatal("expected server cooldown expired after TTL")
	}
	if err := ClearServerCooldown(cacheDir, "us-west", t0.Add(time.Minute)); err != nil {
		t.Fatalf("ClearServerCooldown() error = %v", err)
	}
	if IsServerOnCooldown(cacheDir, "us-west", t0.Add(time.Minute)) {
		t.Fatal("expected ClearServerCooldown to remove server entry")
	}

	// Eviction bound: inserting maxDeadEndpointEntries+5 server codes must evict oldest entries.
	evictDir := filepath.Join(t.TempDir(), "evict")
	for i := 0; i < maxDeadEndpointEntries+5; i++ {
		code := fmt.Sprintf("srv-%03d", i)
		ttl := time.Duration(i+1) * time.Minute
		if err := MarkServerDead(evictDir, code, "amnezia/us", "timeout", ttl, t0); err != nil {
			t.Fatalf("MarkServerDead(%s) error = %v", code, err)
		}
	}
	store := loadDeadServerStore(evictDir, t0)
	if len(store.Servers) != maxDeadEndpointEntries {
		t.Fatalf("len(store.Servers) = %d, want %d", len(store.Servers), maxDeadEndpointEntries)
	}
	if IsServerOnCooldown(evictDir, "srv-000", t0) {
		t.Fatal("oldest server cooldown entry should have been evicted")
	}
	if !IsServerOnCooldown(evictDir, fmt.Sprintf("srv-%03d", maxDeadEndpointEntries+4), t0) {
		t.Fatal("newest server cooldown entry should survive eviction")
	}

	// Cross-alias LKG protection scan: valid LKG on alias-b protects us-west from revocation.
	lkgDir := filepath.Join(t.TempDir(), "lkg-scan")
	rt := RuntimeConfig{
		Listen:              "127.0.0.1:20809",
		Endpoint:            "198.51.100.10:51820",
		Addresses:           []string{"10.8.1.2/32"},
		DNS:                 []string{"1.1.1.1"},
		MTU:                 1280,
		PrivateKey:          "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=",
		PublicKey:           "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmI=",
		PresharedKey:        "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M=",
		AllowedIPs:          []string{"0.0.0.0/0"},
		PersistentKeepalive: "25",
	}
	if err := SaveLastKnownGood(lkgDir, LastKnownGoodRecord{
		Server: "amnezia", Alias: "backup-us", ProfileID: "amnezia-us-west",
		CountryCode: "US", ServerCountryCode: "us-west", SourceRef: "keychain://wave-tun/amnezia/key",
		SavedAt: t0, Runtime: rt,
	}); err != nil {
		t.Fatalf("SaveLastKnownGood() error = %v", err)
	}
	if ok, err := HasProtectedLKGForServer(lkgDir, "us-west", "keychain://wave-tun/amnezia/key", "198.51.100.10:51821", t0); err != nil || !ok {
		t.Fatalf("HasProtectedLKGForServer(cross-alias) = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := HasProtectedLKGForServer(lkgDir, "us-east", "keychain://wave-tun/amnezia/key", "198.51.100.10:51821", t0); err != nil || ok {
		t.Fatalf("HasProtectedLKGForServer(unrelated server) = (%v, %v), want (false, nil)", ok, err)
	}
}
