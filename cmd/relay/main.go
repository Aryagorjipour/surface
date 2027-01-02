package main

import (
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/Aryagorjipour/surface/internal/relay"
	"github.com/Aryagorjipour/surface/internal/shared"
)

func main() {
	logger := shared.NewLogger("relay")
	if err := run(os.Args[1:], os.LookupEnv, logger); err != nil {
		logger.Error("refused startup", "err", err)
		os.Exit(1)
	}
}

func run(args []string, lookup func(string) (string, bool), logger *slog.Logger) error {
	cfg, err := parseConfig(args, lookup)
	if err != nil {
		return err
	}
	if cfg.help {
		_, err := fmt.Fprint(os.Stdout, relayHelp())
		return err
	}
	store := relay.NewMemoryEntitlementStore()
	if cfg.entitlementsFile != "" {
		if err := relay.LoadEntitlementsFile(store, cfg.entitlementsFile); err != nil {
			return err
		}
	}
	acct := relay.NewByteAccountant()
	srv, err := relay.Listen(relay.Config{
		ListenAddr:        cfg.listen,
		ListenTCP:         cfg.listenTCP,
		PublicIP:          cfg.publicIP,
		Realm:             cfg.realm,
		SharedSecret:      cfg.secret,
		Entitlements:      store,
		Policy:            cfg.policy,
		Accountant:        acct,
		DefaultQuota:      cfg.defaultQuota,
		AllowPrivatePeers: cfg.allowPrivatePeers,
		Logger:            logger,
	})
	if err != nil {
		return err
	}
	logger.Info("relay listening", "addr", srv.Addr().String(), "realm", srv.Realm(), "policy", string(cfg.policy))

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	return srv.Close()
}

type relayConfig struct {
	help              bool
	listen            string
	listenTCP         string
	publicIP          net.IP
	realm             string
	secret            string
	policy            relay.Policy
	entitlementsFile  string
	defaultQuota      int64
	allowPrivatePeers bool
}

func parseConfig(args []string, lookup func(string) (string, bool)) (relayConfig, error) {
	if lookup == nil {
		lookup = func(string) (string, bool) { return "", false }
	}
	fs := flag.NewFlagSet("relay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	help := fs.Bool("help", false, "show help")
	listen := fs.String("listen", "", "listen address")
	listenTCP := fs.String("listen-tcp", "", "tcp listen address")
	publicIP := fs.String("public-ip", "", "public IP")
	realm := fs.String("realm", "", "realm")
	secret := fs.String("secret", "", "shared secret")
	policy := fs.String("policy", "", "paid or open")
	entFile := fs.String("entitlements-file", "", "entitlements file")
	quota := fs.String("default-quota-bytes", "", "default quota bytes")
	allowPrivate := fs.Bool("allow-private-peers", false, "allow loopback and private peer addresses")
	if err := fs.Parse(args); err != nil {
		return relayConfig{}, err
	}
	if fs.NArg() > 0 {
		return relayConfig{}, fmt.Errorf("unexpected argument")
	}
	if *help {
		return relayConfig{help: true}, nil
	}

	cfg := relayConfig{
		listen:           firstSet(*listen, lookup, "SURFACE_RELAY_LISTEN", "127.0.0.1:3478"),
		listenTCP:        firstSet(*listenTCP, lookup, "SURFACE_RELAY_LISTEN_TCP", ""),
		realm:            firstSet(*realm, lookup, "SURFACE_RELAY_REALM", "surface"),
		secret:           firstSet(*secret, lookup, "SURFACE_RELAY_SECRET", ""),
		entitlementsFile: firstSet(*entFile, lookup, "SURFACE_RELAY_ENTITLEMENTS_FILE", ""),
	}
	ipText := firstSet(*publicIP, lookup, "SURFACE_RELAY_PUBLIC_IP", "")
	if ipText == "" {
		return relayConfig{}, fmt.Errorf("SURFACE_RELAY_PUBLIC_IP is required")
	}
	cfg.publicIP = net.ParseIP(ipText)
	if cfg.publicIP == nil {
		return relayConfig{}, fmt.Errorf("SURFACE_RELAY_PUBLIC_IP is not an IP")
	}
	if strings.TrimSpace(cfg.secret) == "" {
		return relayConfig{}, fmt.Errorf("SURFACE_RELAY_SECRET is required")
	}
	pol, err := relay.ParsePolicy(firstSet(*policy, lookup, "SURFACE_RELAY_POLICY", "paid"))
	if err != nil {
		return relayConfig{}, err
	}
	cfg.policy = pol
	quotaText := firstSet(*quota, lookup, "SURFACE_RELAY_DEFAULT_QUOTA_BYTES", "")
	if quotaText != "" {
		n, err := strconv.ParseInt(quotaText, 10, 64)
		if err != nil || n < 0 {
			return relayConfig{}, fmt.Errorf("SURFACE_RELAY_DEFAULT_QUOTA_BYTES is not a non-negative integer")
		}
		cfg.defaultQuota = n
	}
	allow, err := parseAllowPrivatePeers(fs, *allowPrivate, lookup)
	if err != nil {
		return relayConfig{}, err
	}
	cfg.allowPrivatePeers = allow
	return cfg, nil
}

func parseAllowPrivatePeers(fs *flag.FlagSet, flagVal bool, lookup func(string) (string, bool)) (bool, error) {
	flagSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "allow-private-peers" {
			flagSet = true
		}
	})
	if flagSet {
		return flagVal, nil
	}
	raw, ok := lookup("SURFACE_RELAY_ALLOW_PRIVATE_PEERS")
	if !ok || strings.TrimSpace(raw) == "" {
		return false, nil
	}
	return shared.ParseBoolSetting("SURFACE_RELAY_ALLOW_PRIVATE_PEERS", raw)
}

func firstSet(flagVal string, lookup func(string) (string, bool), env, fallback string) string {
	if strings.TrimSpace(flagVal) != "" {
		return strings.TrimSpace(flagVal)
	}
	if raw, ok := lookup(env); ok && strings.TrimSpace(raw) != "" {
		return strings.TrimSpace(raw)
	}
	return fallback
}

func relayHelp() string {
	return `usage: relay [flags]
  --listen address
        UDP listen address (default 127.0.0.1:3478)
  --listen-tcp address
        TCP listen address (default unset)
  --public-ip ip
        public relay IP
  --realm name
        TURN realm (default surface)
  --secret value
        TURN REST shared secret
  --policy paid|open
        admission policy (default paid)
  --entitlements-file path
        JSON entitlements file (default unset)
  --default-quota-bytes n
        default byte quota (default plan quota)
  --allow-private-peers
        allow loopback, private, link-local, and CGNAT peers
  --help
        show help
`
}
