package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

type dependencyKeys struct{}

func (dependencyKeys) Key(_ context.Context, ns, role string) ([]byte, error) {
	return []byte("key-for-" + ns + "-" + role), nil
}

func TestDependencyRequestsRejectInvalidAuthorityBeforeStoreAccess(t *testing.T) {
	for _, tc := range []struct {
		name, signRepo, signPath string
		expiry                   time.Duration
		unsigned                 bool
	}{
		{"unsigned", "demo", "/internal/dependencies", time.Minute, true},
		{"cross-namespace", "other", "/internal/dependencies", time.Minute, false},
		{"wrong-operation", "demo", "/internal/rebroadcast", time.Minute, false},
		{"expired", "demo", "/internal/dependencies", -time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			message := DependencyMessage{Repository: "demo/app", Expires: time.Now().Add(tc.expiry).Unix(), Descriptors: []ocispec.Descriptor{{Digest: digest.FromString("layer"), Size: 2}}}
			body, _ := json.Marshal(message)
			r := httptest.NewRequest("POST", "/internal/dependencies", bytes.NewReader(body))
			if !tc.unsigned {
				r.Header.Set("X-Registryless-Signature", DependencySignature([]byte("key-for-"+tc.signRepo+"-push"), tc.signPath, body))
			}
			s := &Server{Authless: true, Keys: dependencyKeys{}, MaxBlob: 1024}
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != 400 && w.Code != 403 {
				t.Fatal(w.Code, w.Body.String())
			}
		})
	}
}

func TestDependencyDescriptorBounds(t *testing.T) {
	d := ocispec.Descriptor{Digest: digest.FromString("blob"), Size: 10}
	if err := ValidateDependencies([]ocispec.Descriptor{d}, 10); err != nil {
		t.Fatal(err)
	}
	for _, ds := range [][]ocispec.Descriptor{nil, make([]ocispec.Descriptor, MaxDependencies+1), {{Digest: d.Digest, Size: 11}}, {{Digest: digest.Digest("sha256:" + strings.Repeat("g", 64)), Size: 1}}, {d, {Digest: d.Digest, Size: 9}}} {
		if err := ValidateDependencies(ds, 10); err == nil {
			t.Fatal("invalid dependency list accepted")
		}
	}
}
