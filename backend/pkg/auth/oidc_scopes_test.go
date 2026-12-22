package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kubemg/kubemg/backend/pkg/db"
)

// discoveryServer serves an issuer whose discovery document advertises the
// given scopes, which is all CheckOIDC reads.
func discoveryServer(t *testing.T, scopes []string) string {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 srv.URL,
			"authorization_endpoint": srv.URL + "/authorize",
			"token_endpoint":         srv.URL + "/token",
			"jwks_uri":               srv.URL + "/keys",
			"scopes_supported":       scopes,
		})
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestCheckOIDCFailsAnOktaScopeTheServerDoesNotOffer(t *testing.T) {
	issuer := discoveryServer(t, []string{"openid", "profile", "email"})

	okta := &db.SSOProviderConfig{Protocol: db.ProtocolOIDC, Vendor: db.VendorOkta, IssuerURL: issuer, Scopes: "profile email groups"}
	if _, err := CheckOIDC(context.Background(), okta); err == nil || !strings.Contains(err.Error(), `"groups"`) {
		t.Fatalf("okta check err = %v, want a refusal naming groups", err)
	}

	generic := &db.SSOProviderConfig{Protocol: db.ProtocolOIDC, IssuerURL: issuer, Scopes: "profile email groups"}
	message, err := CheckOIDC(context.Background(), generic)
	if err != nil || !strings.Contains(message, `"groups"`) {
		t.Fatalf("generic check = %q, %v; want healthy with a note naming groups", message, err)
	}

	okta.Scopes = "profile email"
	if _, err := CheckOIDC(context.Background(), okta); err != nil {
		t.Fatalf("okta check with offered scopes: %v", err)
	}
}

func TestUnofferedScopesTrustsAnIssuerThatAdvertisesNothing(t *testing.T) {
	if got := unofferedScopes("profile groups", nil); got != nil {
		t.Fatalf("got %v, want nothing second-guessed", got)
	}
	if got := unofferedScopes("openid profile groups", []string{"profile"}); len(got) != 1 || got[0] != "groups" {
		t.Fatalf("got %v, want [groups]", got)
	}
}

// Auth0 and others state an issuer that ends in a slash. The saved one never
// does, and the two have to match exactly for discovery to succeed.
func TestCheckOIDCAcceptsAnIssuerThatEndsInASlash(t *testing.T) {
	for suffix, ok := range map[string]bool{"": true, "/": true, "/other": false} {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/.well-known/openid-configuration" {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 srv.URL + suffix,
				"authorization_endpoint": srv.URL + "/authorize",
				"token_endpoint":         srv.URL + "/token",
				"jwks_uri":               srv.URL + "/keys",
			})
		}))
		config := &db.SSOProviderConfig{Protocol: db.ProtocolOIDC, ClientID: "kubemg", IssuerURL: srv.URL + "/"}
		config.Normalize()
		_, checkErr := CheckOIDC(context.Background(), config)
		_, clientErr := NewOIDCClient(context.Background(), config, "https://kubemg.example.com/callback")
		srv.Close()
		if (checkErr == nil) != ok || (clientErr == nil) != ok {
			t.Errorf("an issuer stated as host%q: check err %v, sign-in err %v, want success %v", suffix, checkErr, clientErr, ok)
		}
	}
}
