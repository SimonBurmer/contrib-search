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

package config

import (
	"testing"

	"github.com/spf13/pflag"
)

func TestOrganizationTokenBindingConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		wantErr     bool
	}{
		{name: "unconfigured"},
		{name: "explicit bindings", value: `[{"issuer":"https://identity.example.org","audience":"alpha-portal","organization":"alpha"}]`},
		{name: "missing audience", value: `[{"issuer":"https://identity.example.org","organization":"alpha"}]`, wantErr: true},
		{name: "unknown field", value: `[{"issuer":"https://identity.example.org","audience":"alpha-portal","organization":"alpha","tenant":"beta"}]`, wantErr: true},
		{name: "non-string audience", value: `[{"issuer":"https://identity.example.org","audience":["alpha-portal"],"organization":"alpha"}]`, wantErr: true},
		{name: "whitespace", value: `[{"issuer":"https://identity.example.org","audience":"alpha-portal","organization":" alpha "}]`, wantErr: true},
		{name: "trailing document", value: `[] []`, wantErr: true},
		{name: "not an array", value: `{}`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := NewServiceConfig()
			flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
			cfg.AddFlags(flags)
			if err := flags.Parse([]string{"--organization-token-bindings=" + tc.value}); err != nil {
				t.Fatal(err)
			}
			bindings, err := cfg.ParseOrganizationTokenBindings()
			if (err != nil) != tc.wantErr {
				t.Fatalf("unexpected parse error: %v", err)
			}
			if tc.name == "explicit bindings" && (len(bindings) != 1 || bindings[0].Organization != "alpha") {
				t.Fatalf("unexpected bindings: %+v", bindings)
			}
		})
	}
}

func TestUserClaimConfiguration(t *testing.T) {
	cfg := NewServiceConfig()
	if cfg.UserClaim != "email" {
		t.Fatalf("expected default user claim email, got %q", cfg.UserClaim)
	}

	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	cfg.AddFlags(flags)
	if err := flags.Parse([]string{"--user-claim=preferred_username"}); err != nil {
		t.Fatalf("parse user claim flag: %v", err)
	}
	if cfg.UserClaim != "preferred_username" {
		t.Fatalf("expected configured user claim preferred_username, got %q", cfg.UserClaim)
	}
}

func TestNewServiceConfigOpenFGADefaults(t *testing.T) {
	cfg := NewServiceConfig()

	if cfg.BatchSize != 50 {
		t.Errorf("BatchSize = %d, want 50", cfg.BatchSize)
	}
	if cfg.OpenFGA.ObjectType != "core_platform-mesh_io_account" {
		t.Errorf("OpenFGA.ObjectType = %q, want %q", cfg.OpenFGA.ObjectType, "core_platform-mesh_io_account")
	}
	if cfg.OpenFGA.DefaultRole != "member" {
		t.Errorf("OpenFGA.DefaultRole = %q, want %q", cfg.OpenFGA.DefaultRole, "member")
	}
}

func TestNewServiceConfigSearchIndexDefaults(t *testing.T) {
	cfg := NewServiceConfig()

	if cfg.SearchIndex.Resource != "searchindexes" {
		t.Errorf("SearchIndex.Resource = %q, want %q", cfg.SearchIndex.Resource, "searchindexes")
	}
}

func TestNewServiceConfigSemanticMinScoreDefault(t *testing.T) {
	cfg := NewServiceConfig()
	if cfg.Search.SemanticMinScore != 1.0 {
		t.Errorf("Search.SemanticMinScore = %f, want 1.0", cfg.Search.SemanticMinScore)
	}
}

func TestSemanticMinScoreFlagOverride(t *testing.T) {
	cfg := NewServiceConfig()
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	cfg.AddFlags(flags)
	if err := flags.Parse([]string{"--search-semantic-min-score=0.75"}); err != nil {
		t.Fatalf("parse flag: %v", err)
	}
	if cfg.Search.SemanticMinScore != 0.75 {
		t.Fatalf("expected 0.75, got %f", cfg.Search.SemanticMinScore)
	}
}
