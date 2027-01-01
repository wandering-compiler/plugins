package llm

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An endpoint resolving to the cloud's metadata address is refused where it
// is dialled; the public, private and loopback ones a deployment uses are not.
func TestRefuseAddress(t *testing.T) {
	for address, refused := range map[string]bool{
		"169.254.169.254:80":          true,
		"[fe80::1%eth0]:443":          true,
		"[::ffff:169.254.169.254]:80": true,
		"0.0.0.0:443":                 true,
		"224.0.0.1:443":               true,
		"10.1.2.3:443":                false,
		"100.64.0.1:443":              false,
		"127.0.0.1:8080":              false,
		"[::1]:8080":                  false,
		"20.62.1.1:443":               false,
	} {
		if err := refuseAddress("tcp", address, nil); (err != nil) != refused {
			t.Errorf("%s: err = %v, want refused = %t", address, err, refused)
		}
	}
}

// The client dials through the check, and keeps the environment's proxy.
func TestProviderHTTPClient(t *testing.T) {
	c := providerHTTPClient()
	tr := c.Transport.(*http.Transport)
	if tr.Proxy == nil {
		t.Error("no proxy function: HTTPS_PROXY would be ignored")
	}
	tr.Proxy = nil // the address dialled is the host's, whatever the environment
	resp, err := c.Get("http://169.254.169.254/latest/meta-data")
	if err == nil {
		_ = resp.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "link-local") {
		t.Errorf("err = %v, want the address refused", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	resp, err = c.Get(srv.URL)
	if err != nil {
		t.Fatalf("loopback: %v", err)
	}
	_ = resp.Body.Close()
}
