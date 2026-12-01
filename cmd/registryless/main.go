package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/codemowers/registryless/internal/auth"
	"github.com/codemowers/registryless/internal/distribution"
	"github.com/codemowers/registryless/internal/identity"
	"github.com/codemowers/registryless/internal/metrics"
	"github.com/codemowers/registryless/internal/multicast"
	"github.com/codemowers/registryless/internal/network"
	"github.com/codemowers/registryless/internal/registry"
	"github.com/codemowers/registryless/internal/store"
	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/platforms"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"k8s.io/apimachinery/pkg/api/resource"
	authnclient "k8s.io/client-go/kubernetes/typed/authentication/v1"
	authzclient "k8s.io/client-go/kubernetes/typed/authorization/v1"
	corev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

func env(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return fallback
}
func integer(key string, fallback int64) (int64, error) {
	v, err := strconv.ParseInt(env(key, strconv.FormatInt(fallback, 10)), 10, 64)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", key)
	}
	return v, nil
}

func byteQuantity(key, fallback string) (int64, error) {
	q, err := resource.ParseQuantity(env(key, fallback))
	if err != nil || q.Sign() <= 0 {
		return 0, fmt.Errorf("%s must be a positive byte quantity, such as 10Mi", key)
	}
	value := q.Value()
	if value <= 0 {
		return 0, fmt.Errorf("%s is outside the supported byte range", key)
	}
	return value, nil
}

// config holds the validated environment settings.
type config struct {
	host, hostname   string // REGISTRY_HOST, and it without any port
	namespace        string
	httpPort         int
	udpPort, ttl     int
	rate, maxBlob    int64
	authless         bool
	legacyAuth       bool
	unpack, pushSync bool
	syncTimeout      time.Duration
	oidc             *oidcConfig // nil when OIDC is disabled
}

type oidcConfig struct {
	issuer, clientID, secret      string
	usernameClaim, usernamePrefix string
	groupsPrefix                  string
	passwordTTL                   time.Duration
}

func loadConfig() (*config, error) {
	c := &config{namespace: env("REGISTRY_NAMESPACE", "registry")}
	port := func(key string, fallback, limit int64) (int, error) {
		v, err := integer(key, fallback)
		if err != nil || v > limit {
			return 0, fmt.Errorf("invalid %s", key)
		}
		return int(v), nil
	}
	boolean := func(key, fallback string) (bool, error) {
		v, err := strconv.ParseBool(env(key, fallback))
		if err != nil {
			return false, fmt.Errorf("%s must be true or false", key)
		}
		return v, nil
	}
	var err error
	if c.httpPort, err = port("HTTP_PORT", 5282, 65535); err != nil {
		return nil, err
	}
	if c.udpPort, err = port("MULTICAST_PORT", 5283, 65535); err != nil {
		return nil, err
	}
	if c.ttl, err = port("MULTICAST_TTL", 1, 255); err != nil {
		return nil, err
	}
	if c.rate, err = byteQuantity("MULTICAST_BYTES_PER_SECOND", "10Mi"); err != nil {
		return nil, err
	}
	if c.maxBlob, err = integer("MAX_BLOB_BYTES", 2<<30); err != nil || c.maxBlob > 16<<30 {
		return nil, fmt.Errorf("MAX_BLOB_BYTES must be between 1 and 17179869184")
	}
	if c.host, c.hostname, err = registryHost(env("REGISTRY_HOST", "")); err != nil {
		return nil, err
	}
	switch env("AUTH_MODE", "rbac") {
	case "rbac":
	case "none":
		c.authless = true
	default:
		return nil, fmt.Errorf("AUTH_MODE must be rbac or none")
	}
	if c.legacyAuth, err = boolean("LEGACY_NAMESPACE_AUTH", "true"); err != nil {
		return nil, err
	}
	if c.unpack, err = boolean("UNPACK_IMAGES", "true"); err != nil {
		return nil, err
	}
	if c.pushSync, err = boolean("PUSH_SYNC", "true"); err != nil {
		return nil, err
	}
	if c.syncTimeout, err = time.ParseDuration(env("PUSH_SYNC_TIMEOUT", "5m")); err != nil || c.syncTimeout <= 0 || c.syncTimeout > 30*time.Minute {
		return nil, fmt.Errorf("PUSH_SYNC_TIMEOUT must be positive and at most 30m")
	}
	oidcEnabled, err := boolean("OIDC_ENABLED", "false")
	if err != nil || !oidcEnabled {
		return c, err
	}
	if c.authless {
		return nil, fmt.Errorf("OIDC_ENABLED must be false when AUTH_MODE is none")
	}
	o := &oidcConfig{issuer: env("OIDC_ISSUER", ""), clientID: env("OIDC_CLIENT_ID", ""), secret: env("OIDC_CLIENT_SECRET", ""), usernameClaim: env("OIDC_USERNAME_CLAIM", "sub"), groupsPrefix: env("OIDC_GROUPS_PREFIX", "")}
	if o.issuer == "" || o.clientID == "" || o.secret == "" {
		return nil, fmt.Errorf("OIDC issuer, client ID and secret are required")
	}
	if o.passwordTTL, err = time.ParseDuration(env("DOCKER_PASSWORD_TTL", "24h")); err != nil || o.passwordTTL <= 0 {
		return nil, fmt.Errorf("DOCKER_PASSWORD_TTL must be positive")
	}
	prefix := ""
	if o.usernameClaim == "sub" {
		prefix = o.issuer + "#"
	}
	o.usernamePrefix = env("OIDC_USERNAME_PREFIX", prefix)
	c.oidc = o
	return c, nil
}

// registryHost validates REGISTRY_HOST and returns it with and without a port.
func registryHost(host string) (string, string, error) {
	if host == "" {
		return "", "", fmt.Errorf("REGISTRY_HOST is required (hostname[:port], without scheme)")
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		if h == "" {
			return "", "", fmt.Errorf("invalid REGISTRY_HOST")
		}
		return host, h, nil
	}
	if net.ParseIP(host) == nil && strings.ContainsAny(host, "/ \n") {
		return "", "", fmt.Errorf("invalid REGISTRY_HOST")
	}
	return host, host, nil
}

func run() error {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if err := requireTrustRoots(x509.SystemCertPool()); err != nil {
		return err
	}
	c, err := loadConfig()
	if err != nil {
		return err
	}
	iface, ip, err := network.Discover(env("MULTICAST_INTERFACE", ""), env("ADVERTISE_IP", ""))
	if err != nil {
		return err
	}
	platform := network.Platform(platforms.DefaultSpec())
	group := network.Group(platform)
	client, err := containerd.New(env("CONTAINERD_ADDRESS", "/run/containerd/containerd.sock"), containerd.WithDefaultNamespace(env("CONTAINERD_NAMESPACE", "k8s.io")))
	if err != nil {
		return err
	}
	defer client.Close()
	checkCtx, checkCancel := context.WithTimeout(ctx, 10*time.Second)
	serving, err := client.IsServing(checkCtx)
	checkCancel()
	if err != nil || !serving {
		return fmt.Errorf("containerd is not serving: %v", err)
	}
	var cfg *rest.Config
	if path := env("KUBECONFIG", ""); path != "" {
		cfg, err = clientcmd.BuildConfigFromFlags("", path)
	} else {
		cfg, err = rest.InClusterConfig()
	}
	if err != nil {
		return err
	}
	cfg.Timeout = 5 * time.Second
	kube, err := corev1.NewForConfig(cfg)
	if err != nil {
		return err
	}
	vault := &identity.Vault{Client: kube, Namespace: c.namespace, Name: env("AUTH_SECRET_NAME", "registryless-auth")}
	if err := vault.Initialize(ctx); err != nil {
		return fmt.Errorf("initialize named credential Secret: %w", err)
	}
	var keys auth.Keys = vault
	var legacy auth.Keys
	if c.legacyAuth {
		legacy = &auth.Secrets{Client: kube}
	}
	authz, err := authzclient.NewForConfig(cfg)
	if err != nil {
		return err
	}
	credentials := identity.NewAuthorizer(vault, kube, authz, legacy)
	authn, err := authnclient.NewForConfig(cfg)
	if err != nil {
		return err
	}
	apiClient, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return err
	}
	// ServiceAccount tokens must be issued for the registry hostname.
	credentials.Tokens = authn
	credentials.ServiceAccounts = &identity.ServiceAccountVerifier{Audience: c.hostname, Discover: identity.KubernetesIssuer(apiClient, cfg.Host)}
	s := &store.Store{Client: client, Host: c.host, Platform: platform, Snapshotter: env("SNAPSHOTTER", ""), Unpack: c.unpack, TTL: time.Hour}
	reg := prometheus.NewRegistry()
	reg.MustRegister(prometheus.NewGoCollector(), prometheus.NewProcessCollector(prometheus.ProcessCollectorOpts{}))
	m := metrics.New(reg)
	address := net.JoinHostPort(ip.String(), strconv.Itoa(c.httpPort))
	agent := &multicast.Agent{Store: s, Keys: keys, Metrics: m, Log: log, Address: address, MaxBlob: c.maxBlob, BytesPerSecond: c.rate, ReorderWindow: 2 * time.Second, Timeout: 10 * time.Minute}
	if err := agent.Open(ctx, iface, group, c.udpPort, c.ttl); err != nil {
		return err
	}
	proxy := &http.Client{Timeout: 10 * time.Minute, Transport: &http.Transport{Proxy: nil, MaxConnsPerHost: 16, ResponseHeaderTimeout: 10 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	barrier := &distribution.Barrier{Core: kube, Keys: keys, Namespace: c.namespace, Selector: env("AGENT_SELECTOR", "app.kubernetes.io/name=registryless"), Platform: platform, Port: c.httpPort, Timeout: c.syncTimeout}
	handler := &registry.Server{Store: s, Keys: keys, Publisher: agent, Authenticator: credentials, Barrier: barrier, Dependencies: barrier, PushSync: c.pushSync, Authless: c.authless, Address: address, MaxBlob: c.maxBlob, Log: log, Proxy: proxy, Slots: make(chan struct{}, 128)}
	routes := http.NewServeMux()
	routes.Handle("/v2/", handler)
	routes.Handle("/v2", handler)
	routes.Handle("/internal/", handler)
	if o := c.oidc; o != nil {
		discoveryCtx, discoveryCancel := context.WithTimeout(ctx, 20*time.Second)
		web, err := identity.NewWeb(discoveryCtx, vault, "https://"+c.host, o.issuer, o.clientID, o.secret, o.usernameClaim, o.usernamePrefix, o.groupsPrefix, o.passwordTTL)
		discoveryCancel()
		if err != nil {
			return err
		}
		routes.Handle("/", web)
	} else {
		routes.Handle("/", registry.Home(c.host, c.authless))
	}
	server := &http.Server{Addr: net.JoinHostPort("", strconv.Itoa(c.httpPort)), Handler: routes, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 10 * time.Minute, WriteTimeout: 10*time.Minute + c.syncTimeout, IdleTimeout: time.Minute, MaxHeaderBytes: 32 << 10}
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		c, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		ok, err := client.IsServing(c)
		if err != nil || !ok {
			http.Error(w, "containerd unavailable", 503)
			return
		}
		w.WriteHeader(200)
	})
	admin := &http.Server{Addr: env("METRICS_ADDRESS", ":5284"), Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
	errs := make(chan error, 3)
	go func() { errs <- agent.Run() }()
	go func() { errs <- server.ListenAndServe() }()
	go func() { errs <- admin.ListenAndServe() }()
	log.Info("registryless started", "interface", iface.Name, "address", address, "platform", platform, "multicast_group", group.String(), "multicast_port", c.udpPort)
	var result error
	select {
	case <-ctx.Done():
	case result = <-errs:
	}
	cancel()
	if err := agent.Close(); err != nil {
		log.Warn("close multicast socket", "error", err)
	}
	shutdown, done := context.WithTimeout(context.Background(), 15*time.Second)
	defer done()
	for _, srv := range []*http.Server{server, admin} {
		if err := srv.Shutdown(shutdown); err != nil {
			log.Warn("HTTP shutdown", "error", err)
		}
	}
	if result == http.ErrServerClosed {
		return nil
	}
	return result
}

// requireTrustRoots fails startup without CA certificates: the image ships
// none, and platform admission is expected to mount them.
func requireTrustRoots(pool *x509.CertPool, err error) error {
	if err != nil {
		return fmt.Errorf("load CA certificates: %w", err)
	}
	if pool == nil || pool.Equal(x509.NewCertPool()) {
		return fmt.Errorf("no CA certificates found; the image includes none, so mount a bundle (platform admission normally does) or set SSL_CERT_FILE or SSL_CERT_DIR")
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		slog.Error("registryless stopped", "error", err)
		os.Exit(1)
	}
}
