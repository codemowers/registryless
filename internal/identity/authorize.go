package identity

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/codemowers/registryless/internal/auth"
	authnv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	authnclient "k8s.io/client-go/kubernetes/typed/authentication/v1"
	authzclient "k8s.io/client-go/kubernetes/typed/authorization/v1"
	corev1 "k8s.io/client-go/kubernetes/typed/core/v1"
)

type Authorizer struct {
	// Tokens and ServiceAccounts accept Kubernetes ServiceAccount tokens as
	// Docker passwords; either nil disables them. Tokens are verified locally
	// before any TokenReview is requested.
	Tokens          authnclient.AuthenticationV1Interface
	ServiceAccounts *ServiceAccountVerifier
	Vault           *Vault
	Core            corev1.CoreV1Interface
	Authorization   authzclient.AuthorizationV1Interface
	Legacy          auth.Keys
	work            chan struct{}
	reviews         chan struct{}
	mu              sync.Mutex
	verified        map[[32]byte]time.Time
	tokens          map[[32]byte]reviewedToken
}

func NewAuthorizer(v *Vault, c corev1.CoreV1Interface, a authzclient.AuthorizationV1Interface, legacy auth.Keys) *Authorizer {
	return &Authorizer{Vault: v, Core: c, Authorization: a, Legacy: legacy, work: make(chan struct{}, 2), reviews: make(chan struct{}, 4), verified: map[[32]byte]time.Time{}, tokens: map[[32]byte]reviewedToken{}}
}

func (a *Authorizer) Check(ctx context.Context, user, password, namespace string, write bool) (bool, error) {
	if a.Tokens != nil && a.ServiceAccounts != nil && looksLikeJWT(password) {
		return a.checkToken(ctx, password, namespace, write)
	}
	if !strings.HasPrefix(user, "u-") {
		if a.Legacy == nil || (namespace != "" && namespace != user) {
			return false, nil
		}
		roles := []string{"push"}
		if !write {
			roles = append(roles, "pull")
		}
		for _, role := range roles {
			key, err := a.Legacy.Key(ctx, user, role)
			if err == nil && auth.Equal(key, password) {
				return true, nil
			}
		}
		return false, nil
	}
	if len(user) != 34 {
		return false, nil
	}
	entry, err := a.Vault.Lookup(ctx, user)
	if err != nil {
		return false, err
	}
	if entry.Hash == "" || time.Now().After(entry.Expires) || len(password) > 256 {
		return false, nil
	}
	cacheKey := sha256.Sum256([]byte(user + "\x00" + entry.Hash + "\x00" + password))
	a.mu.Lock()
	expires, cached := a.verified[cacheKey]
	a.mu.Unlock()
	if !cached || time.Now().After(expires) {
		select {
		case a.work <- struct{}{}:
		case <-ctx.Done():
			return false, ctx.Err()
		}
		valid := verifyPassword(entry.Hash, password)
		<-a.work
		if !valid {
			return false, nil
		}
		a.mu.Lock()
		if len(a.verified) >= 1024 {
			clear(a.verified)
		}
		a.verified[cacheKey] = time.Now().Add(time.Minute)
		a.mu.Unlock()
	}
	return a.allowed(ctx, entry.Principal.Username, "", entry.Principal.Groups, nil, namespace, write)
}

// looksLikeJWT recognises a compact JWS; personal and robot passwords are not.
func looksLikeJWT(password string) bool {
	return len(password) > 32 && len(password) <= 8192 && strings.Count(password, ".") == 2 && strings.HasPrefix(password, "eyJ")
}

// checkToken authenticates a ServiceAccount token bound to the registry
// audience, then authorizes it like any other Kubernetes user. Only tokens with
// a valid local signature reach TokenReview, which confirms they are not
// revoked and supplies groups and extras.
func (a *Authorizer) checkToken(ctx context.Context, token, namespace string, write bool) (bool, error) {
	cacheKey := sha256.Sum256([]byte("token\x00" + token))
	a.mu.Lock()
	user, cached := a.tokens[cacheKey]
	a.mu.Unlock()
	if !cached || time.Now().After(user.expires) {
		if err := a.ServiceAccounts.Verify(ctx, token); err == errInvalidToken {
			return false, nil
		} else if err != nil {
			return false, err
		}
		select {
		case a.reviews <- struct{}{}:
		case <-ctx.Done():
			return false, ctx.Err()
		}
		review, err := a.Tokens.TokenReviews().Create(ctx, &authnv1.TokenReview{Spec: authnv1.TokenReviewSpec{Token: token, Audiences: []string{a.ServiceAccounts.Audience}}}, metav1.CreateOptions{})
		<-a.reviews
		if err != nil {
			return false, fmt.Errorf("token review: %w", err)
		}
		if !review.Status.Authenticated || review.Status.Error != "" || !strings.HasPrefix(review.Status.User.Username, "system:serviceaccount:") {
			return false, nil
		}
		user = reviewedToken{info: review.Status.User, expires: time.Now().Add(30 * time.Second)}
		a.mu.Lock()
		if len(a.tokens) >= 1024 {
			clear(a.tokens)
		}
		a.tokens[cacheKey] = user
		a.mu.Unlock()
	}
	extra := map[string]authzv1.ExtraValue{}
	for k, v := range user.info.Extra {
		extra[k] = authzv1.ExtraValue(v)
	}
	return a.allowed(ctx, user.info.Username, user.info.UID, user.info.Groups, extra, namespace, write)
}

type reviewedToken struct {
	info    authnv1.UserInfo
	expires time.Time
}

// allowed checks access to the repository's target namespace.
func (a *Authorizer) allowed(ctx context.Context, username, uid string, groups []string, extra map[string]authzv1.ExtraValue, namespace string, write bool) (bool, error) {
	if namespace == "" {
		return true, nil
	}
	ns, err := a.Core.Namespaces().Get(ctx, namespace, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if ns.DeletionTimestamp != nil {
		return false, nil
	}
	attributes := &authzv1.ResourceAttributes{Namespace: namespace, Verb: "get", Group: "", Resource: "pods"}
	if write {
		attributes.Verb = "create"
		attributes.Group = "apps"
		attributes.Resource = "deployments"
	}
	review, err := a.Authorization.SubjectAccessReviews().Create(ctx, &authzv1.SubjectAccessReview{Spec: authzv1.SubjectAccessReviewSpec{User: username, UID: uid, Groups: groups, Extra: extra, ResourceAttributes: attributes}}, metav1.CreateOptions{})
	if err != nil {
		return false, fmt.Errorf("namespace authorization review: %w", err)
	}
	return review.Status.Allowed, nil
}
