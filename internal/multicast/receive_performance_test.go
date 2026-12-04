package multicast

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/codemowers/registryless/internal/metrics"
	"github.com/containerd/containerd/v2/core/content"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/prometheus/client_golang/prometheus"
)

func BenchmarkReceiveContainerd(b *testing.B) {
	data := bytes.Repeat([]byte("abcdefgh"), 2<<20)
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		// Avoid the content store's already-present fast path on repeated runs.
		binary.LittleEndian.PutUint64(data, uint64(time.Now().UnixNano()))
		destination := testStore(b)
		desc := ocispec.Descriptor{Digest: digest.FromBytes(data), Size: int64(len(data))}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		a := &Agent{Store: destination, Keys: testKeys{}, Metrics: metrics.New(prometheus.NewRegistry()), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), MaxBlob: 32 << 20, ReorderWindow: time.Millisecond, Timeout: time.Minute, ctx: ctx}
		tr := &transfer{a: Announcement{Platform: destination.Platform, Repository: "project/api", Descriptor: desc}, packets: make(chan packet, 128)}
		go func() {
			for offset := 0; offset < len(data); offset += ChunkSize {
				select {
				case tr.packets <- packet{kind: Data, offset: uint64(offset), data: data[offset:min(offset+ChunkSize, len(data))]}:
				case <-ctx.Done():
					return
				}
			}
			select {
			case tr.packets <- packet{kind: Done}:
			case <-ctx.Done():
			}
		}()
		a.receive(NewID(), tr, pushKey)
		cancel()
		got, err := content.ReadBlob(context.Background(), destination.Client.ContentStore(), desc)
		if err != nil {
			b.Fatal(err)
		}
		if !bytes.Equal(got, data) {
			b.Fatal("received content mismatch")
		}
	}
}

func TestReceiveLargeBlobAndRejectCorruption(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		name := "complete"
		if corrupt {
			name = "corrupt"
		}
		t.Run(name, func(t *testing.T) {
			destination := testStore(t)
			data := append([]byte(NewID().String()), bytes.Repeat([]byte("abcdefgh"), (2<<20)/8+1)...)
			desc := ocispec.Descriptor{Digest: digest.FromBytes(data), Size: int64(len(data))}
			if corrupt {
				data[len(data)-1] ^= 1
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			a := &Agent{Store: destination, Keys: testKeys{}, Metrics: metrics.New(prometheus.NewRegistry()), Log: slog.New(slog.NewTextHandler(io.Discard, nil)), MaxBlob: 4 << 20, ReorderWindow: time.Millisecond, Timeout: time.Minute, ctx: ctx}
			tr := &transfer{a: Announcement{Platform: destination.Platform, Repository: "project/api", Descriptor: desc}, packets: make(chan packet, 128)}
			go func() {
				for offset := 0; offset < len(data); offset += ChunkSize {
					select {
					case tr.packets <- packet{kind: Data, offset: uint64(offset), data: data[offset:min(offset+ChunkSize, len(data))]}:
					case <-ctx.Done():
						return
					}
				}
				select {
				case tr.packets <- packet{kind: Done}:
				case <-ctx.Done():
				}
			}()
			a.receive(NewID(), tr, pushKey)
			if corrupt {
				if _, err := destination.Info(context.Background(), "project/api", desc.Digest); err == nil {
					t.Fatal("corrupt content accepted")
				}
				return
			}
			got, err := content.ReadBlob(context.Background(), destination.Client.ContentStore(), desc)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, data) {
				t.Fatal("received content mismatch")
			}
		})
	}
}
