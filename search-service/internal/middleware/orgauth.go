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
	"fmt"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"

	pmcontext "go.platform-mesh.io/golang-commons/context"
	"go.platform-mesh.io/golang-commons/logger"
	"go.platform-mesh.io/search-service/internal/config"
	appcontext "go.platform-mesh.io/search-service/internal/context"
	"go.platform-mesh.io/search-service/internal/httperr"
	"go.platform-mesh.io/search-service/internal/service/search"
)

var issuerRegex = regexp.MustCompile(`^.*/realms/(.*?)/?$`)

const defaultLocalDevelopmentOrg = "local"

type OrgContextMiddleware struct {
	validator        search.OrgAccessValidator
	localDevelopment bool
	localOrg         string
	userClaim        string
	bindings         []config.OrganizationTokenBinding
}

func NewOrgContextMiddleware(validator search.OrgAccessValidator, localDevelopment bool, localOrg, userClaim string, bindings ...config.OrganizationTokenBinding) *OrgContextMiddleware {
	localOrg = strings.TrimSpace(localOrg)
	if localOrg == "" {
		localOrg = defaultLocalDevelopmentOrg
	}
	return &OrgContextMiddleware{
		validator:        validator,
		localDevelopment: localDevelopment,
		localOrg:         localOrg,
		userClaim:        strings.TrimSpace(userClaim),
		bindings:         slices.Clone(bindings),
	}
}

func (o *OrgContextMiddleware) SetRequestContext() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			log := logger.LoadLoggerFromContext(ctx)

			org := extractSubdomain(r.Host)
			if org == "" {
				httperr.Write(w, r, httperr.AuthenticationRequired)
				return
			}

			if o.localDevelopment {
				org = o.localOrg
			}

			token, err := pmcontext.GetWebTokenFromContext(ctx)
			if err != nil {
				httperr.Write(w, r, httperr.AuthenticationRequired)
				return
			}

			if !o.localDevelopment {
				authHeader, err := pmcontext.GetAuthHeaderFromContext(ctx)
				if err != nil {
					httperr.Write(w, r, httperr.AuthenticationRequired)
					return
				}
				authHeader, err = normalizeBearerAuthHeader(authHeader)
				if err != nil {
					httperr.Write(w, r, httperr.AuthenticationRequired)
					return
				}

				valid, err := o.validator.ValidateTokenForOrg(ctx, authHeader, org)
				if err != nil {
					log.Error().
						Err(err).
						Str("organization", org).
						Msg("failed to validate JWT")
					httperr.Write(w, r, httperr.AuthenticationUnavailable)
					return
				}
				if !valid {
					httperr.Write(w, r, httperr.AuthenticationRequired)
					return
				}
				if !o.tokenAllowsOrganization(token.Issuer, token.Audiences, org) {
					httperr.Write(w, r, httperr.AccessDenied)
					return
				}
			}

			user, found := token.Claims.String(o.userClaim)
			user = strings.TrimSpace(user)
			if !found || user == "" {
				httperr.Write(w, r, httperr.AuthenticationRequired)
				return
			}

			// Realm metadata is optional for external OIDC providers.
			// Token validation and authorization are independent of the realm name.
			tenant, _ := extractTenant(token.Issuer)

			rc := appcontext.RequestContext{Organization: org, User: user, IDMTenant: tenant}
			ctx = appcontext.WithRequestContext(ctx, rc)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func (o *OrgContextMiddleware) tokenAllowsOrganization(issuer string, audiences []string, org string) bool {
	if issuer == "" || len(audiences) == 0 || org == "" {
		return false
	}
	if len(o.bindings) == 0 {
		// Without explicit bindings, only an organization-matching realm is accepted.
		// External providers require an explicit issuer/audience binding.
		realm, err := extractTenant(issuer)
		return err == nil && realm == org
	}
	for _, binding := range o.bindings {
		if binding.Issuer == issuer && binding.Organization == org && binding.Audience != "" && slices.Contains(audiences, binding.Audience) {
			return true
		}
	}
	return false
}

func extractSubdomain(host string) string {
	if host == "" {
		return ""
	}

	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else {
		host = strings.Split(host, ":")[0]
	}

	parts := strings.Split(host, ".")
	if len(parts) == 0 {
		return ""
	}
	return strings.TrimSpace(parts[0])
}

func normalizeBearerAuthHeader(header string) (string, error) {
	parts := strings.Fields(strings.TrimSpace(header))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return "", fmt.Errorf("invalid authorization header")
	}
	return "Bearer " + parts[1], nil
}

func extractTenant(issuer string) (string, error) {
	match := issuerRegex.FindStringSubmatch(issuer)
	if len(match) < 2 || match[1] == "" {
		return "", fmt.Errorf("invalid issuer")
	}
	return match[1], nil
}
