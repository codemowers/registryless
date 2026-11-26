package multicast

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/codemowers/registryless/internal/distribution"
	"github.com/codemowers/registryless/internal/metrics"
	"github.com/codemowers/registryless/internal/network"
	"github.com/codemowers/registryless/internal/registry"
	"github.com/codemowers/registryless/internal/store"
	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/platforms"
	digest "github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/prometheus/client_golang/prometheus"
)

func TestIncompleteManifestReceiverRecoversPreviouslyStoredLayers(t *testing.T) {
	source, destination := testStore(t), testStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	leaseCtx, err := source.NewLease(ctx, "seed-"+NewID().String())
	if err != nil {
		t.Fatal(err)
	}
	layer := []byte("old layer already stored on one peer; no original upload broadcast")
	config, _ := json.Marshal(ocispec.Image{Platform: platforms.DefaultSpec(), RootFS: ocispec.RootFS{Type: "layers", DiffIDs: []digest.Digest{digest.FromBytes(layer)}}})
	descriptors := []ocispec.Descriptor{}
	for i, data := range [][]byte{config, layer} {
		d := ocispec.Descriptor{Digest: digest.FromBytes(data), Size: int64(len(data)), MediaType: ocispec.MediaTypeImageLayer}
		if i == 0 {
			d.MediaType = ocispec.MediaTypeImageConfig
		}
		if err := source.Put(leaseCtx, "project/api", "seed-"+NewID().String(), d, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		descriptors = append(descriptors, d)
	}
	iface, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()
	group := network.Group("recovery/" + NewID().String())
	agents := []*Agent{}
	servers := []*httptest.Server{}
	for _, s := range []*store.Store{source, destination} {
		a := &Agent{Store: s, Keys: testKeys{}, Metrics: metrics.New(prometheus.NewRegistry()), Log: slog.Default(), MaxBlob: 4 << 20, BytesPerSecond: 1 << 20, ReorderWindow: 20 * time.Millisecond, Timeout: 5 * time.Second}
		server := testHTTP(t, s, a, "127.0.0.1")
		a.Address = strings.TrimPrefix(server.URL, "http://")
		if err := a.Open(ctx, iface, group, port, 1); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- a.Run() }()
		t.Cleanup(func() {
			_ = a.Close()
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(10 * time.Second):
				t.Error("agent did not stop")
			}
		})
		agents = append(agents, a)
		servers = append(servers, server)
	}
	discover := func(context.Context) ([]distribution.Peer, error) {
		return []distribution.Peer{{Name: "a-source", Address: agents[0].Address}, {Name: "b-incomplete", Address: agents[1].Address}}, nil
	}
	for i, server := range servers {
		server.Config.Handler.(*registry.Server).Dependencies = &distribution.Barrier{Keys: testKeys{}, Platform: agents[i].Store.Platform, Discover: discover}
	}
	if _, err := destination.Info(ctx, "project/api", descriptors[1].Digest); err == nil {
		t.Fatal("destination unexpectedly seeded")
	}
	manifest := ocispec.Manifest{Versioned: specs.Versioned{SchemaVersion: 2}, MediaType: ocispec.MediaTypeImageManifest, Config: descriptors[0], Layers: descriptors[1:]}
	body, _ := json.Marshal(manifest)
	request(t, "PUT", servers[1].URL+"/v2/project/api/manifests/recovered", body, string(pushKey), map[string]string{"Content-Type": ocispec.MediaTypeImageManifest}, 201)
	got, err := content.ReadBlob(ctx, destination.Client.ContentStore(), descriptors[1])
	if err != nil || !bytes.Equal(got, layer) {
		t.Fatal("rebroadcast did not recover exact layer", err)
	}
	if _, err := destination.Resolve(ctx, "project/api", "recovered"); err != nil {
		t.Fatal("manifest was not published", err)
	}
}

func TestConcurrentRebroadcastsShareOneQueuedTransfer(t *testing.T) {
	s := testStore(t)
	ctx, err := s.NewLease(context.Background(), "seed-"+NewID().String())
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("shared-layer")
	desc := ocispec.Descriptor{Digest: digest.FromBytes(data), Size: int64(len(data))}
	if err := s.Put(ctx, "project/api", "seed-"+NewID().String(), desc, bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	a := &Agent{Store: s, ctx: context.Background(), queue: make(chan publication, 64)}
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := a.Publish("project/api", "", desc); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if len(a.queue) != 1 {
		t.Fatalf("queued %d transfers for one digest", len(a.queue))
	}
}
