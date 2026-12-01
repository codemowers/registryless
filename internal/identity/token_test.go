package identity

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	authnv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clienttesting "k8s.io/client-go/testing"
)

const testIssuer = "https://kubernetes.default.svc"

func signToken(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "sa"))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	token, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func serviceAccountClaims(subject, audience string, expires time.Time) map[string]any {
	return map[string]any{"iss": testIssuer, "sub": subject, "aud": []string{audience}, "iat": time.Now().Add(-time.Minute).Unix(), "exp": expires.Unix()}
}

func TestServiceAccountTokenUsesItsOwnRBAC(t *testing.T) {
	v, c := testVault(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	username := "system:serviceaccount:agents:worker"
	audience := "registry.example.test"
	hour := time.Now().Add(time.Hour)
	token := signToken(t, key, serviceAccountClaims(username, audience, hour))
	reviews := 0
	c.PrependReactor("create", "tokenreviews", func(action clienttesting.Action) (bool, runtime.Object, error) {
		reviews++
		r := action.(clienttesting.CreateAction).GetObject().(*authnv1.TokenReview)
		if len(r.Spec.Audiences) != 1 || r.Spec.Audiences[0] != audience {
			t.Fatalf("audience %v", r.Spec.Audiences)
		}
		r.Status.Authenticated = r.Spec.Token == token
		r.Status.User = authnv1.UserInfo{Username: username, UID: "sa-uid", Groups: []string{"system:serviceaccounts"}, Extra: map[string]authnv1.ExtraValue{"authentication.kubernetes.io/pod-name": {"worker-1"}}}
		return true, r, nil
	})
	c.PrependReactor("create", "subjectaccessreviews", func(action clienttesting.Action) (bool, runtime.Object, error) {
		r := action.(clienttesting.CreateAction).GetObject().(*authzv1.SubjectAccessReview)
		if r.Spec.User != username || r.Spec.UID != "sa-uid" || len(r.Spec.Extra["authentication.kubernetes.io/pod-name"]) != 1 {
			t.Fatalf("identity %+v", r.Spec)
		}
		a := r.Spec.ResourceAttributes
		r.Status.Allowed = a.Namespace == "demo" && a.Verb == "create" && a.Resource == "deployments"
		return true, r, nil
	})
	a := NewAuthorizer(v, c.CoreV1(), c.AuthorizationV1(), nil)
	a.Tokens = c.AuthenticationV1()
	a.ServiceAccounts = &ServiceAccountVerifier{Audience: audience, Discover: func(context.Context) (string, oidc.KeySet, error) {
		return testIssuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, nil
	}}
	check := func(name, password, namespace string, want bool) {
		t.Helper()
		if ok, err := a.Check(context.Background(), "serviceaccount", password, namespace, true); err != nil || ok != want {
			t.Fatalf("%s: allowed=%v err=%v want=%v", name, ok, err, want)
		}
	}
	check("own namespace", token, "demo", true)
	check("other namespace", token, "other", false)
	if reviews != 1 {
		t.Fatalf("successful review should be cached, got %d reviews", reviews)
	}
	// None of these may reach the Kubernetes API.
	for name, forged := range map[string]string{
		"tampered":             token[:len(token)-4] + "AAAA",
		"unsigned key":         signToken(t, other, serviceAccountClaims(username, audience, hour)),
		"wrong audience":       signToken(t, key, serviceAccountClaims(username, "kubernetes", hour)),
		"expired":              signToken(t, key, serviceAccountClaims(username, audience, time.Now().Add(-time.Minute))),
		"not a ServiceAccount": signToken(t, key, serviceAccountClaims("alice", audience, hour)),
		"wrong issuer":         signToken(t, key, map[string]any{"iss": "https://attacker.example", "sub": username, "aud": []string{audience}, "exp": hour.Unix()}),
	} {
		check(name, forged, "demo", false)
	}
	if reviews != 1 {
		t.Fatalf("locally invalid tokens caused %d TokenReviews", reviews-1)
	}
}

func TestServiceAccountDiscoveryFailureIsThrottled(t *testing.T) {
	calls := 0
	v := &ServiceAccountVerifier{Audience: "registry.example.test", RetryAfter: time.Hour, Discover: func(context.Context) (string, oidc.KeySet, error) {
		calls++
		return "", nil, errors.New("forbidden")
	}}
	for range 3 {
		if err := v.Verify(context.Background(), "eyJ.a.b"); err == nil || errors.Is(err, errInvalidToken) {
			t.Fatalf("discovery failure must fail closed with an error, got %v", err)
		}
	}
	if calls != 1 {
		t.Fatalf("discovery retried %d times within RetryAfter", calls)
	}
}

func TestKubernetesIssuerUsesAPIServerKeys(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(rw http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(rw).Encode(map[string]any{"issuer": testIssuer, "jwks_uri": "https://unreachable.example/keys"})
	})
	mux.HandleFunc("/openid/v1/jwks", func(rw http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(rw).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "sa", Algorithm: "RS256", Use: "sig"}}})
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	v := &ServiceAccountVerifier{Audience: "registry.example.test", Discover: KubernetesIssuer(server.Client(), server.URL+"/")}
	token := signToken(t, key, serviceAccountClaims("system:serviceaccount:demo:builder", "registry.example.test", time.Now().Add(time.Hour)))
	if err := v.Verify(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	if err := v.Verify(context.Background(), strings.Replace(token, ".", ".x", 1)); !errors.Is(err, errInvalidToken) {
		t.Fatalf("corrupted token: %v", err)
	}
}
