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

package kcp

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"

	pmsearchv1alpha1 "go.platform-mesh.io/search-operator/api/v1alpha1"
	"go.platform-mesh.io/search-service/internal/config"

	"k8s.io/client-go/rest"
)

func TestListIndicesBuildsResourceDescriptors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/clusters/root:orgs/apis/tenancy.kcp.io/v1alpha1/workspaces/acme":
			writeJSON(t, w, workspacePayload("acme", "cluster-123"))
		case "/clusters/root:providers:search/apis/search.platform-mesh.io/v1alpha1/searchindexes":
			writeJSON(t, w, searchIndexListPayload(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "pm-cluster-123-accounts"},
						"spec": map[string]any{
							"indexPrefix":           "pm",
							"organizationClusterID": "cluster-123",
							"defaultFields":         []string{"displayName", "description", "spec.extra"},
							"defaultFieldTypes":     map[string]string{"displayName": "string", "description": "string"},
							"filterableFields":      []string{"status"},
							"semanticFields":        []string{"description"},
						},
						"status": map[string]any{"indexName": "pm-cluster-123-accounts"},
					},
					{
						"metadata": map[string]any{"name": "pm-cluster-123-products"},
						"spec": map[string]any{
							"indexPrefix":           "pm",
							"organizationClusterID": "cluster-123",
							"defaultFields":         []string{"name"},
							"filterableFields":      []string{"category"},
						},
						"status": map[string]any{"indexName": "pm-cluster-123-products"},
					},
				},
			}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	resolver := newTestResolver(t, server.URL)
	refs, err := resolver.ListIndices(context.Background(), "acme")
	if err != nil {
		t.Fatalf("ListIndices returned error: %v", err)
	}
	if len(refs) != 2 {
		t.Fatalf("expected 2 refs, got %d", len(refs))
	}
	if refs[0].Resource != "accounts" || refs[1].Resource != "products" {
		t.Fatalf("unexpected resources: %+v", refs)
	}
	if want := map[string]string{"displayName": "string", "description": "string"}; !maps.Equal(refs[0].DefaultFieldTypes, want) {
		t.Fatalf("DefaultFieldTypes = %v, want %v", refs[0].DefaultFieldTypes, want)
	}
	if refs[1].DefaultFieldTypes != nil {
		t.Fatalf("expected no DefaultFieldTypes without types, got %v", refs[1].DefaultFieldTypes)
	}
}

func TestResolveIndexByResource(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/clusters/root:orgs/apis/tenancy.kcp.io/v1alpha1/workspaces/acme":
			writeJSON(t, w, workspacePayload("acme", "cluster-123"))
		case "/clusters/root:providers:search/apis/search.platform-mesh.io/v1alpha1/searchindexes":
			writeJSON(t, w, searchIndexListPayload(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "pm-cluster-123-accounts"},
						"spec": map[string]any{
							"indexPrefix":           "pm",
							"organizationClusterID": "cluster-123",
						},
						"status": map[string]any{"indexName": "pm-cluster-123-accounts"},
					},
				},
			}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	resolver := newTestResolver(t, server.URL)
	refs, err := resolver.ResolveIndex(context.Background(), "acme", "accounts")
	if err != nil {
		t.Fatalf("ResolveIndex returned error: %v", err)
	}
	if len(refs) != 1 {
		t.Fatalf("expected 1 ref, got %d", len(refs))
	}
	if refs[0].IndexName != "pm-cluster-123-accounts" {
		t.Fatalf("unexpected index name: %s", refs[0].IndexName)
	}
	if refs[0].Resource != "accounts" {
		t.Fatalf("unexpected resource: %s", refs[0].Resource)
	}
}

func TestListIndicesFallsBackToOrgWorkspace(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/clusters/root:orgs/apis/tenancy.kcp.io/v1alpha1/workspaces/acme":
			writeJSON(t, w, workspacePayload("acme", "cluster-123"))
		case "/clusters/root:providers:search/apis/search.platform-mesh.io/v1alpha1/searchindexes":
			writeJSON(t, w, searchIndexListPayload(map[string]any{"items": []map[string]any{}}))
		case "/clusters/root:orgs/apis/search.platform-mesh.io/v1alpha1/searchindexes":
			writeJSON(t, w, searchIndexListPayload(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "pm-orgs-cluster-123-components"},
						"spec": map[string]any{
							"indexPrefix":           "pm-orgs",
							"organizationClusterID": "cluster-123",
						},
						"status": map[string]any{"indexName": "pm-orgs-cluster-123-components"},
					},
				},
			}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	resolver := newTestResolver(t, server.URL)
	refs, err := resolver.ListIndices(context.Background(), "acme")
	if err != nil {
		t.Fatalf("ListIndices returned error: %v", err)
	}
	if len(refs) != 1 {
		t.Fatalf("expected 1 ref, got %d", len(refs))
	}
	if refs[0].Resource != "components" {
		t.Fatalf("unexpected resource: %s", refs[0].Resource)
	}
}

func TestListIndicesReturnsMultipleIndexesPerResource(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/clusters/root:orgs/apis/tenancy.kcp.io/v1alpha1/workspaces/acme":
			writeJSON(t, w, workspacePayload("acme", "cluster-123"))
		case "/clusters/root:providers:search/apis/search.platform-mesh.io/v1alpha1/searchindexes":
			writeJSON(t, w, searchIndexListPayload(map[string]any{
				"items": []map[string]any{
					{
						"metadata": map[string]any{"name": "pm-cluster-123-accounts-a"},
						"spec": map[string]any{
							"indexPrefix":           "pm",
							"organizationClusterID": "cluster-123",
						},
						"status": map[string]any{"indexName": "pm-cluster-123-accounts-a"},
					},
					{
						"metadata": map[string]any{"name": "pm-cluster-123-accounts-b"},
						"spec": map[string]any{
							"indexPrefix":           "pm",
							"organizationClusterID": "cluster-123",
						},
						"status": map[string]any{"indexName": "pm-cluster-123-accounts-b"},
					},
				},
			}))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	resolver := newTestResolver(t, server.URL)
	refs, err := resolver.ListIndices(context.Background(), "acme")
	if err != nil {
		t.Fatalf("ListIndices returned error: %v", err)
	}
	if len(refs) != 2 {
		t.Fatalf("expected 2 refs, got %d", len(refs))
	}
}

func TestListIndicesKeepsFallbackWithinOrganization(t *testing.T) {
	for _, tc := range []struct {
		name         string
		labeled      bool
		onlyOtherOrg bool
	}{
		{name: "unlabeled mixed organizations"},
		{name: "labeled explicit mismatch", labeled: true},
		{name: "unlabeled other organization only", onlyOtherOrg: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/clusters/root:orgs/apis/tenancy.kcp.io/v1alpha1/workspaces/alpha" {
					writeJSON(t, w, workspacePayload("alpha", "cluster-alpha"))
					return
				}
				if r.URL.Path != "/clusters/root:providers:search/apis/search.platform-mesh.io/v1alpha1/searchindexes" {
					writeJSON(t, w, searchIndexListPayload(map[string]any{"items": []map[string]any{}}))
					return
				}
				items := []map[string]any{}
				if tc.labeled || r.URL.Query().Get("labelSelector") == "" {
					items = append(items, map[string]any{
						"metadata": map[string]any{"name": "pm-cluster-beta-components"},
						"spec":     map[string]any{"indexPrefix": "pm", "organizationClusterID": "cluster-beta"},
						"status":   map[string]any{"indexName": "pm-cluster-beta-components"},
					})
					if !tc.onlyOtherOrg {
						items = append(items, map[string]any{
							"metadata": map[string]any{"name": "pm-cluster-alpha-accounts"},
							"spec":     map[string]any{"indexPrefix": "pm"},
							"status":   map[string]any{"indexName": "pm-cluster-alpha-accounts"},
						})
					}
				}
				writeJSON(t, w, searchIndexListPayload(map[string]any{"items": items}))
			}))
			defer server.Close()
			refs, err := newTestResolver(t, server.URL).ListIndices(t.Context(), "alpha")
			if tc.onlyOtherOrg {
				if err == nil {
					t.Fatalf("other organization index accepted: %+v", refs)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(refs) != 1 || refs[0].IndexName != "pm-cluster-alpha-accounts" || refs[0].OrganizationClusterID != "cluster-alpha" {
				t.Fatalf("cross-organization index: %+v", refs)
			}
		})
	}
}

func TestMapSearchIndexRejectsCrossOrganization(t *testing.T) {
	for _, tc := range []struct {
		name, explicitOrg, indexName string
	}{
		{name: "explicit organization mismatch", explicitOrg: "cluster-beta", indexName: "pm-cluster-beta-components"},
		{name: "status points to other organization", explicitOrg: "cluster-alpha", indexName: "pm-cluster-beta-components"},
		{name: "unscoped concrete index", explicitOrg: "cluster-alpha", indexName: "components"},
		{name: "multiple index expression", explicitOrg: "cluster-alpha", indexName: "pm-cluster-alpha-components,pm-cluster-beta-components"},
		{name: "wildcard index expression", explicitOrg: "cluster-alpha", indexName: "pm-cluster-alpha-*"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item := pmsearchv1alpha1.SearchIndex{}
			item.Name = "pm-cluster-alpha-components"
			item.Spec.IndexPrefix = "pm"
			item.Spec.OrganizationClusterID = tc.explicitOrg
			item.Status.IndexName = tc.indexName
			if ref, ok := mapSearchIndexRef(item, "cluster-alpha", config.SearchIndexConfig{}); ok {
				t.Fatalf("cross-organization reference: %+v", ref)
			}
		})
	}
}

func TestMapSearchIndexKeepsOrganizationScopedLegacyIndex(t *testing.T) {
	item := pmsearchv1alpha1.SearchIndex{}
	item.Name = "pm-cluster-alpha-components"
	item.Spec.IndexPrefix = "pm"
	item.Spec.OrganizationClusterID = "cluster-alpha"
	item.Status.IndexName = "cluster-alpha"
	ref, ok := mapSearchIndexRef(item, "cluster-alpha", config.SearchIndexConfig{})
	if !ok || ref.IndexName != "cluster-alpha" || ref.Resource != "components" {
		t.Fatalf("legacy index rejected: %+v", ref)
	}
}

func newTestResolver(t *testing.T, base string) *SearchIndexResolver {
	t.Helper()

	resolver, err := NewSearchIndexResolver(&rest.Config{Host: base}, config.SearchIndexConfig{
		WorkspacePath:    "root:providers:search",
		OrgWorkspacePath: "root:orgs",
		Group:            "search.platform-mesh.io",
		Version:          "v1alpha1",
		Resource:         "searchindexes",
		Prefix:           []string{"pm", "pm-orgs"},
	}, nil)
	if err != nil {
		t.Fatalf("create resolver: %v", err)
	}

	return resolver
}

func writeJSON(t *testing.T, w http.ResponseWriter, payload any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		t.Fatalf("encode json: %v", err)
	}
}

func workspacePayload(name, clusterID string) map[string]any {
	return map[string]any{
		"apiVersion": "tenancy.kcp.io/v1alpha1",
		"kind":       "Workspace",
		"metadata": map[string]any{
			"name": name,
		},
		"spec": map[string]any{
			"cluster": clusterID,
		},
	}
}

func searchIndexListPayload(payload map[string]any) map[string]any {
	payload["apiVersion"] = "search.platform-mesh.io/v1alpha1"
	payload["kind"] = "SearchIndexList"
	return payload
}
