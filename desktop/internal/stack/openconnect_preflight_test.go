package stack

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/relux-works/wave-tun/desktop/internal/anyconnect/openconnect"
	"github.com/relux-works/wave-tun/desktop/internal/anyconnect/openconnectcfg"
	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
)

func TestOpenConnectProviderPrepareFailsFastOnPreflightError(t *testing.T) {
	t.Parallel()

	lookupCalled := false
	connectCalled := false
	provider := &OpenConnectProvider{
		Config: config.ProjectConfig{
			Servers: map[string]config.ServerConfig{
				"work": {
					Source: config.SourceConfig{Mode: config.SourceModeOpenConnect},
					Engine: &config.EngineConfig{Type: config.EngineOpenConnect},
					OpenConnect: &config.OpenConnectServerConfig{
						ServerURL: "https://vpn.corp.example/outside",
						Mode:      openconnect.ConnectModeSplitInclude,
						Auth: &openconnectcfg.AuthConfig{
							Username: "user",
						},
					},
					Profiles: map[string]config.ProfileConfig{
						"work-outside": {OpenConnect: &openconnectcfg.ProfileConfig{Name: "Outside"}},
					},
				},
			},
		},
		PreflightTools: func(opts openconnect.ConnectOptions) error {
			if opts.Mode != openconnect.ConnectModeSplitInclude || opts.Auth != "aggregate" {
				t.Fatalf("unexpected preflight options: %+v", opts)
			}
			return errors.New("vpn-auth not found: broken symlink at /Users/example/.local/bin/vpn-auth -> /Users/example/src/multi-tun/vpn-auth")
		},
		LookupIP: func(context.Context, string) ([]net.IPAddr, error) {
			lookupCalled = true
			return []net.IPAddr{{IP: net.ParseIP("192.0.2.10")}}, nil
		},
		Connect: func(openconnect.ConnectOptions) (openconnect.ConnectResult, error) {
			connectCalled = true
			return openconnect.ConnectResult{}, nil
		},
	}

	_, err := provider.Prepare(context.Background(), MemberSpec{Selector: "work/work-outside", Server: "work", Profile: "work-outside", Kind: ProviderOpenConnect, Role: "overlay"}, nil)
	if err == nil || !strings.Contains(err.Error(), "broken symlink") {
		t.Fatalf("Prepare() error = %v, want broken symlink preflight failure", err)
	}
	if lookupCalled || connectCalled {
		t.Fatalf("Prepare() should fail before DNS/Connect: lookupCalled=%v connectCalled=%v", lookupCalled, connectCalled)
	}
}
