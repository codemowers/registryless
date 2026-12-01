package registry

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Use a real HTTP server: ResponseRecorder does not suppress HEAD bodies,
// whereas net/http and registry clients must do so on the wire.
func TestInvalidRepositoryErrorOverHTTP(t *testing.T) {
	server := httptest.NewServer(&Server{})
	defer server.Close()
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			path := "/v2/app/blobs/sha256:" + strings.Repeat("a", 64)
			if method == http.MethodPost {
				path = "/v2/app/blobs/uploads/"
			}
			request, err := http.NewRequest(method, server.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := server.Client().Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != http.StatusBadRequest || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Docker-Distribution-API-Version") != "registry/2.0" {
				t.Fatalf("invalid repository response: %s %v %s", response.Status, response.Header, body)
			}
			if method == http.MethodHead {
				if len(body) != 0 {
					t.Fatalf("HEAD must not return a body: %q", body)
				}
				return
			}
			var result struct {
				Errors []struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"errors"`
			}
			if err := json.Unmarshal(body, &result); err != nil {
				t.Fatal(err)
			}
			if len(result.Errors) != 1 || result.Errors[0].Code != "NAME_INVALID" || !strings.Contains(result.Errors[0].Message, "--default-repo=<registry>/<namespace>") {
				t.Fatalf("missing actionable registry error: %s", body)
			}
		})
	}
}

func TestNamespacedRepositoryReachesAuthentication(t *testing.T) {
	s := &Server{}
	response := httptest.NewRecorder()
	s.ServeHTTP(response, httptest.NewRequest(http.MethodHead, "/v2/team/app/blobs/sha256:"+strings.Repeat("a", 64), nil))
	if response.Code != http.StatusUnauthorized || response.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("valid repository must require authentication, not fail name validation: %d %s", response.Code, response.Body)
	}
}
