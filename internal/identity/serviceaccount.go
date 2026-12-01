package identity

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// ServiceAccountVerifier authenticates ServiceAccount token signatures,
// issuer, audience and lifetime locally, so forged or foreign tokens never
// cause Kubernetes API requests. Discovery is lazy and retried at most every
// RetryAfter; until it succeeds, tokens are rejected with an error.
type ServiceAccountVerifier struct {
	Audience   string
	Discover   func(context.Context) (issuer string, keys oidc.KeySet, err error)
	RetryAfter time.Duration

	mu       sync.Mutex
	verifier *oidc.IDTokenVerifier
	failed   time.Time
	lastErr  error
}

// Verify returns nil only for a token signed by the cluster's ServiceAccount
// issuer, issued for Audience, currently valid, and naming a ServiceAccount.
func (v *ServiceAccountVerifier) Verify(ctx context.Context, token string) error {
	verifier, err := v.current(ctx)
	if err != nil {
		return err
	}
	parsed, err := verifier.Verify(ctx, token)
	if err != nil {
		return errInvalidToken
	}
	if !strings.HasPrefix(parsed.Subject, "system:serviceaccount:") {
		return errInvalidToken
	}
	return nil
}

var errInvalidToken = fmt.Errorf("invalid ServiceAccount token")

func (v *ServiceAccountVerifier) current(ctx context.Context) (*oidc.IDTokenVerifier, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.verifier != nil {
		return v.verifier, nil
	}
	retry := v.RetryAfter
	if retry <= 0 {
		retry = 30 * time.Second
	}
	if !v.failed.IsZero() && time.Since(v.failed) < retry {
		return nil, fmt.Errorf("ServiceAccount issuer discovery: %w", v.lastErr)
	}
	issuer, keys, err := v.Discover(ctx)
	if err != nil {
		v.failed, v.lastErr = time.Now(), err
		return nil, fmt.Errorf("ServiceAccount issuer discovery: %w", err)
	}
	v.verifier = oidc.NewVerifier(issuer, keys, &oidc.Config{ClientID: v.Audience, SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256}})
	return v.verifier, nil
}

// KubernetesIssuer discovers the ServiceAccount issuer from the API server and
// fetches its signing keys from the API server itself, never from an external
// jwks_uri. client must carry the agent's API credentials.
func KubernetesIssuer(client *http.Client, apiServer string) func(context.Context) (string, oidc.KeySet, error) {
	apiServer = strings.TrimSuffix(apiServer, "/")
	return func(ctx context.Context) (string, oidc.KeySet, error) {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, apiServer+"/.well-known/openid-configuration", nil)
		if err != nil {
			return "", nil, err
		}
		response, err := client.Do(request)
		if err != nil {
			return "", nil, err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return "", nil, fmt.Errorf("openid-configuration: %s", response.Status)
		}
		var document struct {
			Issuer string `json:"issuer"`
		}
		if err := json.NewDecoder(io.LimitReader(response.Body, 1<<16)).Decode(&document); err != nil {
			return "", nil, fmt.Errorf("openid-configuration: %w", err)
		}
		if document.Issuer == "" {
			return "", nil, fmt.Errorf("openid-configuration has no issuer")
		}
		// The key set refetches on unknown key IDs, following issuer key rotation.
		keys := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), client), apiServer+"/openid/v1/jwks")
		return document.Issuer, keys, nil
	}
}
