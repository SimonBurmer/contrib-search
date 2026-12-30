/*
Copyright The Platform Mesh Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package middleware

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	"go.platform-mesh.io/golang-commons/logger/testlogger"
	pmmw "go.platform-mesh.io/golang-commons/middleware"
	"go.platform-mesh.io/search-service/internal/clients/kcp"
	"go.platform-mesh.io/search-service/internal/config"
	appcontext "go.platform-mesh.io/search-service/internal/context"
	authenticationv1 "k8s.io/api/authentication/v1"
	"k8s.io/client-go/rest"
)

// This exercises the production parsing middleware and KCP TokenReview client.
// The test API server verifies signatures and trust; it does not simulate org membership.
func TestOrganizationBindingWithSignedTokenReview(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuer := "https://identity.example.org"
	secondIssuer := "https://identity.example.org/secondary"
	bindings := []config.OrganizationTokenBinding{
		{Issuer: issuer, Audience: "alpha-portal", Organization: "alpha"},
		{Issuer: issuer, Audience: "beta-portal", Organization: "beta"},
		{Issuer: secondIssuer, Audience: "alpha-portal", Organization: "beta"},
	}
	var reviews atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/clusters/root:orgs/apis/authentication.k8s.io/v1/tokenreviews" {
			t.Errorf("unexpected review path: %s", r.URL.Path)
			w.WriteHeader(404)
			return
		}
		reviews.Add(1)
		var review authenticationv1.TokenReview
		if err := json.NewDecoder(r.Body).Decode(&review); err != nil {
			t.Error("decode TokenReview failed")
			w.WriteHeader(400)
			return
		}
		signed, err := josejwt.ParseSigned(review.Spec.Token, []jose.SignatureAlgorithm{jose.RS256})
		var claims josejwt.Claims
		valid := err == nil && signed.Claims(&key.PublicKey, &claims) == nil
		valid = valid && claims.Validate(josejwt.Expected{Time: time.Now()}) == nil
		valid = valid && slices.Contains([]string{issuer, secondIssuer, issuer + "/realms/alpha", issuer + "/realms/beta"}, claims.Issuer)
		valid = valid && (claims.Audience.Contains("alpha-portal") || claims.Audience.Contains("beta-portal") || claims.Audience.Contains("unmapped-portal"))
		review.TypeMeta.APIVersion = "authentication.k8s.io/v1"
		review.TypeMeta.Kind = "TokenReview"
		review.Spec.Token = ""
		review.Status.Authenticated = valid
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(review); err != nil {
			t.Error("encode TokenReview failed")
		}
	}))
	defer server.Close()
	validator, err := kcp.NewOrgAccessValidator(&rest.Config{Host: server.URL + "/clusters/root", ContentConfig: rest.ContentConfig{ContentType: "application/json"}}, "root:orgs", testlogger.New().HideLogOutput().Logger)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, org, issuer                             string
		audiences                                     any
		noBindings, expired, wrongKey, tamper, noUser bool
		want                                          int
	}{
		{name: "alpha token alpha host", org: "alpha", issuer: issuer, audiences: "alpha-portal", want: 204},
		{name: "beta token beta host", org: "beta", issuer: issuer, audiences: "beta-portal", want: 204},
		{name: "alpha token beta host", org: "beta", issuer: issuer, audiences: "alpha-portal", want: 403},
		{name: "beta token alpha host", org: "alpha", issuer: issuer, audiences: "beta-portal", want: 403},
		{name: "second issuer same audience bound to beta", org: "beta", issuer: secondIssuer, audiences: "alpha-portal", want: 204},
		{name: "second issuer same audience cannot select alpha", org: "alpha", issuer: secondIssuer, audiences: "alpha-portal", want: 403},
		{name: "explicit multiple org audiences", org: "beta", issuer: issuer, audiences: []string{"alpha-portal", "beta-portal"}, want: 204},
		{name: "multiple audiences do not grant third org", org: "gamma", issuer: issuer, audiences: []string{"alpha-portal", "beta-portal"}, want: 403},
		{name: "trusted but unbound audience", org: "alpha", issuer: issuer, audiences: "unmapped-portal", want: 403},
		{name: "unknown issuer", org: "alpha", issuer: issuer + "/other", audiences: "alpha-portal", want: 401},
		{name: "missing issuer", org: "alpha", audiences: "alpha-portal", want: 401},
		{name: "missing audience", org: "alpha", issuer: issuer, want: 401},
		{name: "external provider without bindings", org: "alpha", issuer: issuer, audiences: "alpha-portal", noBindings: true, want: 403},
		{name: "expired signed token", org: "alpha", issuer: issuer, audiences: "alpha-portal", expired: true, want: 401},
		{name: "untrusted signature", org: "alpha", issuer: issuer, audiences: "alpha-portal", wrongKey: true, want: 401},
		{name: "tampered org audience", org: "beta", issuer: issuer, audiences: "alpha-portal", tamper: true, want: 401},
		{name: "missing configured user", org: "alpha", issuer: issuer, audiences: "alpha-portal", noUser: true, want: 401},
		{name: "realm compatibility", org: "alpha", issuer: issuer + "/realms/alpha", audiences: "alpha-portal", noBindings: true, want: 204},
		{name: "realm must match host", org: "alpha", issuer: issuer + "/realms/beta", audiences: "beta-portal", noBindings: true, want: 403},
		{name: "configured bindings disable realm fallback", org: "alpha", issuer: issuer + "/realms/alpha", audiences: "alpha-portal", want: 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expires := time.Now().Add(time.Hour)
			if tc.expired {
				expires = time.Now().Add(-time.Hour)
			}
			claims := map[string]any{"iss": tc.issuer, "aud": tc.audiences, "exp": expires.Unix()}
			if !tc.noUser {
				claims["email"] = "user@example.org"
			}
			signingKey := key
			if tc.wrongKey {
				signingKey = otherKey
			}
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: signingKey}, nil)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := josejwt.Signed(signer).Claims(claims).Serialize()
			if err != nil {
				t.Fatal(err)
			}
			if tc.tamper {
				parts := strings.Split(raw, ".")
				claims["aud"] = "beta-portal"
				payload, err := json.Marshal(claims)
				if err != nil {
					t.Fatal(err)
				}
				parts[1] = base64.RawURLEncoding.EncodeToString(payload)
				raw = strings.Join(parts, ".")
			}
			configured := bindings
			if tc.noBindings {
				configured = nil
			}
			mw := NewOrgContextMiddleware(validator, false, "local", "email", configured...)
			called := false
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				rc, err := appcontext.GetRequestContext(r.Context())
				if err != nil || rc.Organization != tc.org || rc.User != "user@example.org" {
					t.Fatal("incorrect authenticated organization/user context")
				}
				w.WriteHeader(204)
			})
			handler := pmmw.StoreWebToken()(pmmw.StoreAuthHeader()(mw.SetRequestContext()(next)))
			req := httptest.NewRequest("GET", "/rest/v1/search", nil)
			req.Host = tc.org + ".platform-mesh.example.org:8443"
			req.Header.Set("Authorization", "Bearer "+raw)
			before := reviews.Load()
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != tc.want || called != (tc.want == 204) {
				t.Fatalf("status=%d called=%v, want=%d", rr.Code, called, tc.want)
			}
			if reviews.Load() != before+1 {
				t.Fatal("production request did not execute TokenReview")
			}
		})
	}
}
