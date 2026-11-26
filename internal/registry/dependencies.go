package registry

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/codemowers/registryless/internal/auth"
	"github.com/containerd/errdefs"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

const MaxDependencies = 1024

// DependencyMessage announces runnable-image dependencies without transferring
// their bodies. Signatures bind the exact body to its operation and namespace.
type DependencyMessage struct {
	Repository  string               `json:"repository"`
	Expires     int64                `json:"expires"`
	Descriptors []ocispec.Descriptor `json:"descriptors"`
}

type DependencyStatus struct {
	Platform  string          `json:"platform"`
	Available []digest.Digest `json:"available"`
}

func DependencySignature(key []byte, path string, body []byte) string {
	return auth.MAC(key, "dependency-http:"+path, body)
}

func (s *Server) dependencyRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, storeDependencyBodyLimit))
	if err != nil {
		fail(w, 413, "SIZE_INVALID", "dependency request too large")
		return
	}
	var message DependencyMessage
	if json.Unmarshal(data, &message) != nil || !ValidRepo(message.Repository) || message.Expires < time.Now().Unix() || message.Expires > time.Now().Add(time.Hour).Unix() || len(message.Descriptors) == 0 || len(message.Descriptors) > MaxDependencies {
		fail(w, 400, "MANIFEST_INVALID", "invalid dependency request")
		return
	}
	if s.Keys == nil {
		fail(w, 403, "DENIED", "dependency authentication required")
		return
	}
	key, err := s.Keys.Key(r.Context(), Namespace(message.Repository), "push")
	if err != nil {
		fail(w, 503, "UNAVAILABLE", "dependency authentication unavailable")
		return
	}
	if !auth.Verify(key, "dependency-http:"+r.URL.Path, data, r.Header.Get("X-Registryless-Signature")) {
		fail(w, 403, "DENIED", "invalid dependency signature")
		return
	}
	if err := ValidateDependencies(message.Descriptors, s.MaxBlob); err != nil {
		fail(w, 400, "MANIFEST_INVALID", err.Error())
		return
	}
	if r.URL.Path == "/internal/rebroadcast" && len(message.Descriptors) != 1 {
		fail(w, 400, "MANIFEST_INVALID", "rebroadcast requires one descriptor")
		return
	}
	status := DependencyStatus{Platform: s.Store.Platform, Available: []digest.Digest{}}
	for _, d := range message.Descriptors {
		info, err := s.Store.Info(r.Context(), message.Repository, d.Digest)
		if errdefs.IsNotFound(err) {
			continue
		}
		if err != nil {
			fail(w, 503, "UNAVAILABLE", "dependency lookup failed")
			return
		}
		if info.Size != d.Size {
			fail(w, 409, "SIZE_INVALID", "dependency size mismatch")
			return
		}
		status.Available = append(status.Available, d.Digest)
	}
	if r.URL.Path == "/internal/rebroadcast" {
		if len(status.Available) != 1 {
			fail(w, 404, "BLOB_UNKNOWN", "requested repository blob unavailable")
			return
		}
		if err := s.Publisher.Publish(message.Repository, "", message.Descriptors[0]); err != nil {
			fail(w, 503, "UNAVAILABLE", "rebroadcast queue unavailable")
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(status)
}

const storeDependencyBodyLimit = 4 << 20

func ValidateDependencies(children []ocispec.Descriptor, maxBlob int64) error {
	if len(children) == 0 || len(children) > MaxDependencies {
		return fmt.Errorf("image must have between 1 and %d dependencies", MaxDependencies)
	}
	seen := map[digest.Digest]int64{}
	for _, d := range children {
		if d.Digest.Validate() != nil || d.Digest.Algorithm() != digest.SHA256 || d.Size < 0 || d.Size > maxBlob {
			return fmt.Errorf("invalid child descriptor")
		}
		if size, ok := seen[d.Digest]; ok && size != d.Size {
			return fmt.Errorf("conflicting sizes for dependency %s", d.Digest)
		}
		seen[d.Digest] = d.Size
	}
	return nil
}
