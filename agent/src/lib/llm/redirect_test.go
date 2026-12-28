package llm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openai/openai-go/v2/responses"
)

// A redirect is an answer, not somewhere to go: the key travels in a header
// Go does not drop on the way to another host.
func TestClient_FollowsNoRedirect(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer other.Close()
	provider := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer provider.Close()

	c, err := NewClient(Config{Endpoint: provider.URL, APIKey: "k", APIVersion: "2025-04-01-preview", Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.New(context.Background(), responses.ResponseNewParams{Model: "m"})
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Errorf("err = %v, want a refused redirect", err)
	}
	if n := reached.Load(); n != 0 {
		t.Errorf("the redirect's target was called %d times", n)
	}
}
