package distribution

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/codemowers/registryless/internal/registry"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// Ensure announces dependencies to current peers, selects one available source
// for each requested blob, and waits for the caller's local content to arrive.
// Its callback also keeps present blobs leased until the manifest is published.
func (b *Barrier) Ensure(ctx context.Context, repo string, children []ocispec.Descriptor, available func(ocispec.Descriptor) (bool, error)) error {
	key, err := b.Keys.Key(ctx, registry.Namespace(repo), "push")
	if err != nil {
		return err
	}
	client := b.Client
	if client == nil {
		transport := &http.Transport{Proxy: nil, MaxConnsPerHost: 2, IdleConnTimeout: 30 * time.Second}
		defer transport.CloseIdleConnections()
		client = &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	// Repeated entries in a manifest share one transfer, but every declared
	// descriptor was validated by the manifest handler before reaching here.
	unique := make([]ocispec.Descriptor, 0, len(children))
	seen := map[digest.Digest]bool{}
	for _, d := range children {
		if !seen[d.Digest] {
			unique = append(unique, d)
			seen[d.Digest] = true
		}
	}
	var peers []Peer
	var refreshed time.Time
	lastRequest := map[digest.Digest]time.Time{}
	var lastProblem string
	for {
		missing := map[digest.Digest]bool{}
		for _, d := range unique {
			ok, err := available(d)
			if err != nil {
				return err
			}
			if !ok {
				missing[d.Digest] = true
			}
		}
		if peers == nil || time.Since(refreshed) >= 5*time.Second {
			peers, err = b.peers(ctx)
			if err != nil {
				return fmt.Errorf("discover dependency peers: %w", err)
			}
			if len(peers) == 0 {
				return fmt.Errorf("no current dependency peers")
			}
			sort.Slice(peers, func(i, j int) bool { return peers[i].Name < peers[j].Name })
			refreshed = time.Now()
		}
		// Each response is an offer for exactly the signed repository and
		// descriptor set. Peer addresses come only from Kubernetes discovery.
		type offer struct {
			present  map[digest.Digest]bool
			err      error
			matching bool
		}
		offers := make([]offer, len(peers))
		var wg sync.WaitGroup
		slots := make(chan struct{}, 8)
		for i, p := range peers {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				wg.Wait()
				return dependencyTimeout(ctx, missing, lastProblem)
			}
			wg.Add(1)
			go func(i int, p Peer) {
				defer wg.Done()
				defer func() { <-slots }()
				var status registry.DependencyStatus
				err := dependencyHTTP(ctx, client, p.Address, "/internal/dependencies", registry.DependencyMessage{Repository: repo, Expires: time.Now().Add(10 * time.Minute).Unix(), Descriptors: unique}, key, &status)
				o := offer{err: err, present: map[digest.Digest]bool{}, matching: status.Platform == b.Platform}
				for _, d := range status.Available {
					if seen[d] {
						o.present[d] = true
					}
				}
				offers[i] = o
			}(i, p)
		}
		wg.Wait()
		for i, o := range offers {
			if o.err != nil {
				lastProblem = fmt.Sprintf("peer %s: %v", peers[i].Name, o.err)
				continue
			}
			if !o.matching {
				continue
			}
			for _, d := range unique {
				if !o.present[d.Digest] {
					missing[d.Digest] = true
				}
			}
		}
		// Choose one offering peer per digest. Local publisher deduplication
		// also covers concurrent manifests and retries while a transfer runs.
		for _, d := range unique {
			if !missing[d.Digest] || time.Since(lastRequest[d.Digest]) < 2*time.Second {
				continue
			}
			requested := false
			for i, o := range offers {
				if o.err != nil || !o.matching || !o.present[d.Digest] {
					continue
				}
				err := dependencyHTTP(ctx, client, peers[i].Address, "/internal/rebroadcast", registry.DependencyMessage{Repository: repo, Expires: time.Now().Add(10 * time.Minute).Unix(), Descriptors: []ocispec.Descriptor{d}}, key, nil)
				if err != nil {
					lastProblem = fmt.Sprintf("rebroadcast %s from %s: %v", d.Digest, peers[i].Name, err)
					continue
				}
				lastRequest[d.Digest] = time.Now()
				requested = true
				break
			}
			if !requested {
				lastProblem = fmt.Sprintf("no current peer offered dependency %s", d.Digest)
			}
		}
		localMissing := map[digest.Digest]bool{}
		for _, d := range unique {
			ok, err := available(d)
			if err != nil {
				return err
			}
			if !ok {
				localMissing[d.Digest] = true
			}
		}
		if len(localMissing) == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return dependencyTimeout(ctx, localMissing, lastProblem)
		case <-time.After(time.Second):
		}
	}
}

func dependencyTimeout(ctx context.Context, missing map[digest.Digest]bool, problem string) error {
	names := make([]string, 0, len(missing))
	for d := range missing {
		names = append(names, d.String())
	}
	sort.Strings(names)
	return fmt.Errorf("dependencies unavailable [%s] (%s): %w", strings.Join(names, ","), problem, ctx.Err())
}

func dependencyHTTP(ctx context.Context, client *http.Client, address, path string, message registry.DependencyMessage, key []byte, status *registry.DependencyStatus) error {
	body, err := json.Marshal(message)
	if err != nil {
		return err
	}
	requestCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(requestCtx, http.MethodPost, "http://"+address+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Registryless-Signature", registry.DependencySignature(key, path, body))
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	want := http.StatusAccepted
	if status != nil {
		want = http.StatusOK
	}
	if resp.StatusCode != want {
		return fmt.Errorf("dependency endpoint returned HTTP %d", resp.StatusCode)
	}
	if status != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(status)
	}
	return nil
}
