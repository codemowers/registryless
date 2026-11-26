package distribution

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codemowers/registryless/internal/registry"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

func TestDependenciesAnnounceAndChooseOneSourceForMissingBlob(t *testing.T) {
	config := ocispec.Descriptor{Digest: digest.FromString("config"), Size: 10}
	layer := ocispec.Descriptor{Digest: digest.FromString("layer"), Size: 20}
	var mu sync.Mutex
	local := map[digest.Digest]bool{config.Digest: true}
	announced := map[string]int{}
	sent := map[string]int{}
	peer := func(name string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if r.Header.Get("X-Registryless-Signature") != registry.DependencySignature([]byte("test-distribution-key"), r.URL.Path, body) {
				t.Error("unauthenticated dependency request")
				w.WriteHeader(403)
				return
			}
			var m registry.DependencyMessage
			if json.Unmarshal(body, &m) != nil || m.Repository != "demo/app" || m.Expires <= time.Now().Unix() {
				t.Error("invalid announcement")
				w.WriteHeader(400)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if r.URL.Path == "/internal/dependencies" {
				announced[name]++
				if len(m.Descriptors) != 2 {
					t.Error("duplicate dependencies were not collapsed")
				}
				present := []digest.Digest{config.Digest}
				if name == "source" || local[layer.Digest] {
					present = append(present, layer.Digest)
				}
				_ = json.NewEncoder(w).Encode(registry.DependencyStatus{Platform: "linux/amd64", Available: present})
				return
			}
			if r.URL.Path != "/internal/rebroadcast" || name != "source" || len(m.Descriptors) != 1 || m.Descriptors[0].Digest != layer.Digest {
				t.Error("wrong rebroadcast source or blob")
				w.WriteHeader(400)
				return
			}
			sent[name]++
			local[layer.Digest] = true
			w.WriteHeader(202)
		}))
	}
	a, b := peer("source"), peer("incomplete")
	defer a.Close()
	defer b.Close()
	resolver := &Barrier{Keys: testKeys{}, Platform: "linux/amd64", Discover: func(context.Context) ([]Peer, error) {
		return []Peer{{Name: "a-source", Address: strings.TrimPrefix(a.URL, "http://")}, {Name: "b-incomplete", Address: strings.TrimPrefix(b.URL, "http://")}}, nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := resolver.Ensure(ctx, "demo/app", []ocispec.Descriptor{config, layer, layer}, func(d ocispec.Descriptor) (bool, error) { mu.Lock(); defer mu.Unlock(); return local[d.Digest], nil })
	if err != nil {
		t.Fatal(err)
	}
	if announced["source"] != 1 || announced["incomplete"] != 1 || sent["source"] != 1 {
		t.Fatal(announced, sent)
	}
}

func TestMissingDependencyNamesDigestAndTimesOut(t *testing.T) {
	layer := ocispec.Descriptor{Digest: digest.FromString("unavailable"), Size: 20}
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(registry.DependencyStatus{Platform: "linux/amd64", Available: []digest.Digest{}})
	}))
	defer peer.Close()
	b := &Barrier{Keys: testKeys{}, Platform: "linux/amd64", Discover: func(context.Context) ([]Peer, error) {
		return []Peer{{Name: "current", Address: strings.TrimPrefix(peer.URL, "http://")}}, nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	err := b.Ensure(ctx, "demo/app", []ocispec.Descriptor{layer}, func(ocispec.Descriptor) (bool, error) { return false, nil })
	if err == nil || !strings.Contains(err.Error(), layer.Digest.String()) || !strings.Contains(err.Error(), "no current peer offered") {
		t.Fatal(err)
	}
}
