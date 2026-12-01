package identity

import (
	"context"
	"encoding/base64"
	"testing"

	authnv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clienttesting "k8s.io/client-go/testing"
)

func TestServiceAccountTokenUsesItsOwnRBAC(t *testing.T) {
	v, c := testVault(t)
	username := "system:serviceaccount:agents:worker"
	// Built at runtime so secret scanners do not mistake the fixture for a key.
	segment := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	token := segment(`{"alg":"RS256"}`) + "." + segment(`{"sub":"`+username+`"}`) + ".signature"
	c.PrependReactor("create", "tokenreviews", func(action clienttesting.Action) (bool, runtime.Object, error) {
		r := action.(clienttesting.CreateAction).GetObject().(*authnv1.TokenReview)
		if len(r.Spec.Audiences) != 1 || r.Spec.Audiences[0] != "registry.example.test" {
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
	a.Tokens, a.Audience = c.AuthenticationV1(), "registry.example.test"
	for _, tc := range []struct {
		password, namespace string
		want                bool
	}{
		{token, "demo", true},
		{token, "other", false},
		{token[:len(token)-1] + "x", "demo", false},
	} {
		if ok, err := a.Check(context.Background(), "serviceaccount", tc.password, tc.namespace, true); err != nil || ok != tc.want {
			t.Fatalf("%s: allowed=%v err=%v want=%v", tc.namespace, ok, err, tc.want)
		}
	}
}
