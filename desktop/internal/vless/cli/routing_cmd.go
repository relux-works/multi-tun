package cli

import (
	"flag"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/relux-works/wave-tun/desktop/internal/vless/config"
)

func (a *App) runRouting(cmd string, args []string) int {
	sub := "status"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
		rest = args[1:]
	}
	fs := flag.NewFlagSet(cmd+" "+sub, flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	configPath := fs.String("config", "", "Path to config file")
	noApply := fs.Bool("no-apply", false, "Save config without hot-applying to active session")
	if err := fs.Parse(rest); err != nil {
		return 2
	}

	switch sub {
	case "status", "list":
		cfg, err := loadConfig(*configPath)
		if err != nil {
			fmt.Fprintf(a.stderr, "%s %s failed: %v\n", cmd, sub, err)
			return 1
		}
		fmt.Fprintf(a.stdout, "bypass_suffixes (%d): %s\n", len(cfg.NormalizedBypassSuffixes()), strings.Join(cfg.NormalizedBypassSuffixes(), ", "))
		fmt.Fprintf(a.stdout, "bypass_exclude_suffixes (%d): %s\n", len(cfg.NormalizedBypassExcludes()), strings.Join(cfg.NormalizedBypassExcludes(), ", "))
		fmt.Fprintf(a.stdout, "direct_routes (%d): %s\n", len(cfg.NormalizedRoutes()), strings.Join(cfg.NormalizedRoutes(), ", "))
		return 0

	case "apply":
		recArgs := []string{"--force", "--reason", "runtime_routing_apply"}
		if *configPath != "" {
			recArgs = append(recArgs, "--config", *configPath)
		}
		return a.runReconcile(recArgs)

	case "add", "remove", "rm":
		items := fs.Args()
		if len(items) == 0 {
			fmt.Fprintf(a.stderr, "usage: %s %s %s <item...> [--config path] [--no-apply]\n", a.programName, cmd, sub)
			return 2
		}
		resolvedPath, err := config.ResolveLoadPath(*configPath)
		if err != nil {
			fmt.Fprintf(a.stderr, "%s %s failed: %v\n", cmd, sub, err)
			return 1
		}
		cfg, err := config.Load(resolvedPath)
		if err != nil {
			fmt.Fprintf(a.stderr, "%s %s failed: %v\n", cmd, sub, err)
			return 1
		}
		adding := sub == "add"
		isRoute := cmd == "route"
		if !isRoute && cmd == "routing" {
			// Auto-detect CIDR vs domain suffix
			if _, perr := netip.ParsePrefix(strings.TrimSpace(items[0])); perr == nil {
				isRoute = true
			}
		}
		if isRoute {
			for _, raw := range items {
				pfx, perr := netip.ParsePrefix(strings.TrimSpace(raw))
				if perr != nil {
					fmt.Fprintf(a.stderr, "invalid CIDR %q: %v\n", raw, perr)
					return 1
				}
				cidr := pfx.Masked().String()
				if adding {
					if !slices.Contains(cfg.Routing.Routes, cidr) {
						cfg.Routing.Routes = append(cfg.Routing.Routes, cidr)
					}
				} else {
					cfg.Routing.Routes = slices.DeleteFunc(cfg.Routing.Routes, func(s string) bool {
						return strings.TrimSpace(s) == cidr
					})
				}
			}
		} else {
			for _, raw := range items {
				d := strings.ToLower(strings.TrimSpace(raw))
				if d == "" {
					continue
				}
				base := strings.TrimPrefix(d, ".")
				variants := []string{base, "." + base}
				if strings.HasPrefix(d, ".") {
					variants = []string{d}
				}
				if adding {
					for _, v := range variants {
						if !slices.Contains(cfg.Routing.BypassSuffixes, v) {
							cfg.Routing.BypassSuffixes = append(cfg.Routing.BypassSuffixes, v)
						}
					}
				} else {
					cfg.Routing.BypassSuffixes = slices.DeleteFunc(cfg.Routing.BypassSuffixes, func(s string) bool {
						s = strings.ToLower(strings.TrimSpace(s))
						return s == base || s == "."+base
					})
				}
			}
		}
		if _, err := config.SaveConfig(resolvedPath, cfg); err != nil {
			fmt.Fprintf(a.stderr, "%s %s save failed: %v\n", cmd, sub, err)
			return 1
		}
		fmt.Fprintf(a.stdout, "routing: saved in %s\n", resolvedPath)
		if *noApply {
			return 0
		}
		recArgs := []string{"--force", "--reason", "runtime_" + cmd + "_" + sub}
		if *configPath != "" {
			recArgs = append(recArgs, "--config", *configPath)
		}
		return a.runReconcile(recArgs)

	default:
		fmt.Fprintf(a.stderr, "usage: %s %s status|apply|add|remove [--config path]\n", a.programName, cmd)
		return 2
	}
}
