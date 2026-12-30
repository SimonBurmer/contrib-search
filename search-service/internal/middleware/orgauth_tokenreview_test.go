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
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	josejwt "github.com/go-jose/go-jose/v4/jwt"
	openfgav1 "github.com/openfga/api/proto/openfga/v1"
	"google.golang.org/grpc"

	"go.platform-mesh.io/golang-commons/logger/testlogger"
	pmmw "go.platform-mesh.io/golang-commons/middleware"
	fgaclient "go.platform-mesh.io/search-service/internal/clients/fga"
	"go.platform-mesh.io/search-service/internal/clients/kcp"
	"go.platform-mesh.io/search-service/internal/config"
	appcontext "go.platform-mesh.io/search-service/internal/context"
	"go.platform-mesh.io/search-service/internal/service/search"

	authenticationv1 "k8s.io/api/authentication/v1"
	"k8s.io/client-go/rest"
)

type tokenModeFGAClient struct {
	t     *testing.T
	calls int
}

func (f *tokenModeFGAClient) ListStores(context.Context, *openfgav1.ListStoresRequest, ...grpc.CallOption) (*openfgav1.ListStoresResponse, error) {
	return &openfgav1.ListStoresResponse{Stores: []*openfgav1.Store{{Id: "store-alpha", Name: "alpha"}}}, nil
}
func (f *tokenModeFGAClient) ListObjects(context.Context, *openfgav1.ListObjectsRequest, ...grpc.CallOption) (*openfgav1.ListObjectsResponse, error) {
	f.t.Fatal("unexpected ListObjects call")
	return nil, nil
}
func (f *tokenModeFGAClient) BatchCheck(_ context.Context, req *openfgav1.BatchCheckRequest, _ ...grpc.CallOption) (*openfgav1.BatchCheckResponse, error) {
	f.calls++
	result := map[string]*openfgav1.BatchCheckSingleResult{}
	if req.GetStoreId() != "store-alpha" || len(req.GetChecks()) != 2 {
		f.t.Fatal("incorrect FGA store/checks")
	}
	for i, check := range req.GetChecks() {
		if check.GetTupleKey().GetUser() != "user:user@example.org" || check.GetTupleKey().GetRelation() != "get" {
			f.t.Fatal("incorrect FGA user/relation")
		}
		result[check.GetCorrelationId()] = &openfgav1.BatchCheckSingleResult{CheckResult: &openfgav1.BatchCheckSingleResult_Allowed{Allowed: i == 0}}
	}
	return &openfgav1.BatchCheckResponse{Result: result}, nil
}

// This exercises the production parsing middleware and KCP TokenReview client.
// The test API server verifies signatures and trust; it does not simulate org membership.
func TestTokenModesWithSignedTokenReview(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuer := "https://identity.example.org"
	var reviews atomic.Int32
	var reviewError atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/clusters/root:orgs/apis/authentication.k8s.io/v1/tokenreviews" {
			t.Errorf("unexpected review path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		reviews.Add(1)
		if reviewError.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var review authenticationv1.TokenReview
		if err := json.NewDecoder(r.Body).Decode(&review); err != nil {
			t.Error("decode TokenReview failed")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		signed, err := josejwt.ParseSigned(review.Spec.Token, []jose.SignatureAlgorithm{jose.RS256})
		var claims josejwt.Claims
		valid := err == nil && signed.Claims(&key.PublicKey, &claims) == nil
		valid = valid && claims.Validate(josejwt.Expected{Time: time.Now()}) == nil
		valid = valid && (claims.Issuer == issuer || claims.Issuer == issuer+"/realms/alpha")
		valid = valid && claims.Audience.Contains("alpha-portal")
		review.APIVersion = "authentication.k8s.io/v1"
		review.Kind = "TokenReview"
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
		name, org, issuer                           string
		audiences                                   any
		external, expired, wrongKey, tamper, noUser bool
		blankUser, apiError, malformedBearer        bool
		want                                        int
	}{
		{name: "legacy realm default", org: "alpha", issuer: issuer + "/realms/alpha", audiences: "alpha-portal", want: 204},
		{name: "legacy rejects external issuer", org: "alpha", issuer: issuer, audiences: "alpha-portal", want: 401},
		{name: "external signed token", org: "alpha", issuer: issuer, audiences: "alpha-portal", external: true, want: 204},
		{name: "external realm token", org: "alpha", issuer: issuer + "/realms/alpha", audiences: "alpha-portal", external: true, want: 204},
		{name: "unknown issuer", org: "alpha", issuer: issuer + "/other", audiences: "alpha-portal", external: true, want: 401},
		{name: "wrong audience", org: "alpha", issuer: issuer, audiences: "other-portal", external: true, want: 401},
		{name: "expired token", org: "alpha", issuer: issuer, audiences: "alpha-portal", external: true, expired: true, want: 401},
		{name: "invalid signature", org: "alpha", issuer: issuer, audiences: "alpha-portal", external: true, wrongKey: true, want: 401},
		{name: "tampered token", org: "alpha", issuer: issuer, audiences: "alpha-portal", external: true, tamper: true, want: 401},
		{name: "missing user", org: "alpha", issuer: issuer, audiences: "alpha-portal", external: true, noUser: true, want: 401},
		{name: "blank user", org: "alpha", issuer: issuer, audiences: "alpha-portal", external: true, blankUser: true, want: 401},
		{name: "review API failure", org: "alpha", issuer: issuer, audiences: "alpha-portal", external: true, apiError: true, want: 500},
		{name: "malformed bearer", org: "alpha", issuer: issuer, audiences: "alpha-portal", external: true, malformedBearer: true, want: 401},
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
			if tc.blankUser {
				claims["email"] = "  "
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
			mw := NewOrgContextMiddleware(validator, false, "local", "email", tc.external)
			called := false
			fga := &tokenModeFGAClient{t: t}
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				rc, err := appcontext.GetRequestContext(r.Context())
				if err != nil || rc.Organization != tc.org || rc.User != "user@example.org" {
					t.Fatal("incorrect authenticated organization/user context")
				}
				wantTenant := "alpha"
				if tc.external {
					wantTenant = ""
				}
				if rc.IDMTenant != wantTenant {
					t.Fatalf("tenant=%q, want %q", rc.IDMTenant, wantTenant)
				}
				result, err := fgaclient.NewAuthorizer(fga, *config.NewServiceConfig()).FilterAuthorized(r.Context(), search.AuthorizationRequest{
					Organization: rc.Organization, User: rc.User, Relation: "get",
					Hits: []search.OpenSearchHit{
						{Source: map[string]any{"fga_object": "component:allowed"}},
						{Source: map[string]any{"fga_object": "component:denied"}},
					},
				})
				if err != nil || len(result.Allowed) != 2 || !result.Allowed[0] || result.Allowed[1] || result.Denied != 1 {
					t.Fatalf("FGA filtering failed: %+v, %v", result, err)
				}
				w.WriteHeader(http.StatusNoContent)
			})
			handler := pmmw.StoreWebToken()(pmmw.StoreAuthHeader()(mw.SetRequestContext()(next)))
			req := httptest.NewRequest(http.MethodGet, "/rest/v1/search", nil)
			req.Host = tc.org + ".platform-mesh.example.org:8443"
			req.Header.Set("Authorization", "Bearer "+raw)
			if tc.malformedBearer {
				req.Header.Set("Authorization", "Basic "+raw)
			}
			reviewError.Store(tc.apiError)
			before := reviews.Load()
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			if rr.Code != tc.want || called != (tc.want == 204) {
				t.Fatalf("status=%d called=%v, want=%d", rr.Code, called, tc.want)
			}
			wantReviews := before + 1
			if tc.malformedBearer {
				wantReviews = before
			}
			if reviews.Load() != wantReviews {
				t.Fatal("production request did not execute TokenReview")
			}
			if fga.calls != 0 && tc.want != 204 || fga.calls != 1 && tc.want == 204 {
				t.Fatalf("unexpected FGA calls=%d", fga.calls)
			}
		})
	}
}
