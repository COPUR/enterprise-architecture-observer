package guardrails

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDependabotConfigValidation(t *testing.T) {
	cases := []struct {
		name    string
		cfg     DependabotConfig
		enabled bool
		wantErr bool
	}{
		{name: "empty", cfg: DependabotConfig{}, enabled: false, wantErr: false},
		{name: "off", cfg: DependabotConfig{Mode: "off"}, enabled: false, wantErr: false},
		{name: "valid-auto", cfg: DependabotConfig{Mode: "AUTO", Owner: "COPUR", Token: "unit-test-bearer"}, enabled: true, wantErr: false},
		{name: "valid-graphql", cfg: DependabotConfig{Mode: "graphql", Owner: "COPUR", Token: "unit-test-bearer"}, enabled: true, wantErr: false},
		{name: "valid-rest", cfg: DependabotConfig{Mode: "rest", Owner: "COPUR", Token: "unit-test-bearer"}, enabled: true, wantErr: false},
		{name: "missing-owner", cfg: DependabotConfig{Mode: "graphql", Token: "unit-test-bearer"}, enabled: true, wantErr: true},
		{name: "missing-token", cfg: DependabotConfig{Mode: "rest", Owner: "COPUR"}, enabled: true, wantErr: true},
		{name: "invalid-mode", cfg: DependabotConfig{Mode: "xml", Owner: "COPUR", Token: "unit-test-bearer"}, enabled: true, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.Enabled(); got != tc.enabled {
				t.Fatalf("Enabled() = %v, want %v", got, tc.enabled)
			}
			err := tc.cfg.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestFetchDependabotGraphQLPaginationAndSeverities(t *testing.T) {
	var calls atomic.Int32
	client := mockClient(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer unit-test-bearer" {
			http.Error(w, `{"message":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var req graphQLRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		n := calls.Add(1)
		if n == 1 {
			if req.Variables["after"] != nil {
				t.Errorf("expected nil cursor on page 1, got %v", req.Variables["after"])
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"repository": map[string]any{
						"vulnerabilityAlerts": map[string]any{
							"nodes": []map[string]any{
								{
									"number": 1,
									"state":  "OPEN",
									"securityVulnerability": map[string]any{
										"severity": "CRITICAL",
										"package":  map[string]any{"ecosystem": "GO", "name": "pkg-crit"},
										"advisory": map[string]any{"ghsaId": "GHSA-0001", "summary": "crit"},
									},
								},
								{
									"number": 2,
									"state":  "FIXED",
									"securityVulnerability": map[string]any{
										"severity": "HIGH",
										"package":  map[string]any{"ecosystem": "GO", "name": "pkg-fixed"},
									},
								},
							},
							"pageInfo": map[string]any{"hasNextPage": true, "endCursor": "cursor-2"},
						},
					},
				},
			})
			return
		}
		if req.Variables["after"] != "cursor-2" {
			t.Errorf("expected cursor-2 on page 2, got %v", req.Variables["after"])
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"repository": map[string]any{
					"vulnerabilityAlerts": map[string]any{
						"nodes": []map[string]any{
							{
								"number": 3,
								"state":  "OPEN",
								"securityVulnerability": map[string]any{
									"severity": "HIGH",
									"package":  map[string]any{"ecosystem": "NPM", "name": "pkg-high"},
									"advisory": map[string]any{"ghsaId": "GHSA-0003", "summary": "high"},
								},
							},
							{
								"number": 4,
								"state":  "OPEN",
								"securityVulnerability": map[string]any{
									"severity": "MEDIUM",
									"package":  map[string]any{"ecosystem": "MAVEN", "name": "pkg-mod"},
								},
							},
							{
								"number": 5,
								"state":  "OPEN",
								"securityVulnerability": map[string]any{
									"severity": "LOW",
									"package":  map[string]any{"ecosystem": "MAVEN", "name": "pkg-low"},
								},
							},
							{
								"number": 6,
								"state":  "OPEN",
								"securityVulnerability": map[string]any{
									"severity": "INFO",
									"package":  map[string]any{"ecosystem": "GO", "name": "pkg-unknown"},
								},
							},
						},
						"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
					},
				},
			},
		})
	})

	sum := FetchDependabotAlerts(context.Background(), "enterprise-architecture-observer", DependabotConfig{
		Mode:       "graphql",
		Owner:      "COPUR",
		Token:      "unit-test-bearer",
		GraphQLURL: "https://github.local/graphql",
	}, client)

	if !sum.Checked || sum.Error != "" || sum.Source != "graphql" {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	if sum.OpenTotal != 5 || sum.Critical != 1 || sum.High != 1 || sum.Moderate != 1 || sum.Low != 1 {
		t.Fatalf("unexpected severity counts: %+v", sum)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 GraphQL pages, got %d", calls.Load())
	}
}

func TestFetchDependabotRESTPaginationAndFallbackSeverity(t *testing.T) {
	base := "https://api.github.local"
	client := mockClient(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-GitHub-Api-Version") != githubAPIVersion {
			http.Error(w, "missing api version", http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("page") == "2" {
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"number": 20,
					"state":  "open",
					"dependency": map[string]any{
						"package": map[string]any{"ecosystem": "gomod", "name": "golang.org/x/net"},
					},
					"security_vulnerability": map[string]any{"severity": "high"},
				},
				{
					"number": 21,
					"state":  "dismissed",
					"security_advisory": map[string]any{
						"ghsa_id":  "GHSA-dismissed",
						"severity": "critical",
					},
				},
			})
			return
		}
		w.Header().Set("Link", `<`+base+`/repos/COPUR/demo/dependabot/alerts?state=open&per_page=100&page=2>; rel="next", <`+base+`/last>; rel="last"`)
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{
				"number": 10,
				"state":  "open",
				"dependency": map[string]any{
					"package": map[string]any{"ecosystem": "npm", "name": "vite"},
				},
				"security_advisory": map[string]any{
					"ghsa_id":  "GHSA-1010",
					"severity": "moderate",
					"summary":  "moderate vuln",
				},
			},
		})
	})

	sum := FetchDependabotAlerts(context.Background(), "demo", DependabotConfig{
		Mode:        "rest",
		Owner:       "COPUR",
		Token:       "unit-test-bearer",
		RESTBaseURL: base,
	}, client)

	if !sum.Checked || sum.Error != "" || sum.Source != "rest" {
		t.Fatalf("unexpected rest summary: %+v", sum)
	}
	if sum.OpenTotal != 2 || sum.High != 1 || sum.Moderate != 1 || sum.Critical != 0 {
		t.Fatalf("unexpected rest counts: %+v", sum)
	}
}

func TestFetchDependabotAutoFallbackAndErrors(t *testing.T) {
	client := mockClient(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/graphql" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"errors": []map[string]any{{"message": "Resource not accessible by integration"}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{
				"number": 7,
				"state":  "open",
				"security_advisory": map[string]any{
					"ghsa_id":  "GHSA-7777",
					"severity": "low",
				},
			},
		})
	})

	sum := FetchDependabotAlerts(context.Background(), "demo", DependabotConfig{
		Mode:        "auto",
		Owner:       "COPUR",
		Token:       "unit-test-bearer",
		GraphQLURL:  "https://api.github.local/graphql",
		RESTBaseURL: "https://api.github.local",
	}, client)
	if !sum.Checked || sum.Source != "rest" || sum.OpenTotal != 1 || sum.Low != 1 {
		t.Fatalf("expected auto fallback to REST, got %+v", sum)
	}

	// Both GraphQL and REST fail (e.g. rate-limited 429).
	rateLimitClient := mockClient(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/graphql" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"errors": []map[string]any{{"message": "Resource not accessible"}},
			})
			return
		}
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"message":"API rate limit exceeded"}`))
	})

	bothFail := FetchDependabotAlerts(context.Background(), "demo", DependabotConfig{
		Mode:        "auto",
		Owner:       "COPUR",
		Token:       "unit-test-bearer",
		GraphQLURL:  "https://api.github.local/graphql",
		RESTBaseURL: "https://api.github.local",
	}, rateLimitClient)
	if bothFail.Checked || !strings.Contains(bothFail.Error, "graphql failed") || !strings.Contains(bothFail.Error, "API rate limit exceeded") {
		t.Fatalf("expected combined auto error, got %+v", bothFail)
	}

	// Auto mode succeeding directly via GraphQL.
	gqlOKClient := mockClient(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"repository": map[string]any{
					"vulnerabilityAlerts": map[string]any{
						"nodes":    []map[string]any{},
						"pageInfo": map[string]any{"hasNextPage": false},
					},
				},
			},
		})
	})

	autoGQL := FetchDependabotAlerts(context.Background(), "demo", DependabotConfig{
		Mode:        "auto",
		Owner:       "COPUR",
		Token:       "unit-test-bearer",
		GraphQLURL:  "https://api.github.local/graphql",
		RESTBaseURL: "https://api.github.local",
	}, gqlOKClient)
	if !autoGQL.Checked || autoGQL.Source != "graphql" || autoGQL.OpenTotal != 0 {
		t.Fatalf("expected auto to use GraphQL first, got %+v", autoGQL)
	}
}

func TestFetchDependabotEdgeAndSecurityCases(t *testing.T) {
	// Off mode returns empty summary without network access.
	off := FetchDependabotAlerts(context.Background(), "demo", DependabotConfig{Mode: "off"}, nil)
	if off.Checked || off.Error != "" {
		t.Fatalf("expected empty off summary, got %+v", off)
	}

	// Missing repo name and invalid config.
	if s := FetchDependabotAlerts(context.Background(), "", DependabotConfig{Mode: "rest", Owner: "COPUR", Token: "unit-test-bearer"}, nil); s.Error == "" {
		t.Fatalf("expected error for empty repo name")
	}
	if s := FetchDependabotAlerts(context.Background(), "demo", DependabotConfig{Mode: "rest", Owner: "COPUR"}, nil); s.Error == "" {
		t.Fatalf("expected error for missing token")
	}

	// Transport error handling for GraphQL and REST.
	errClient := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return nil, errors.New("network unreachable")
		}),
	}
	if s := FetchDependabotAlerts(nil, "demo", DependabotConfig{Mode: "graphql", Owner: "COPUR", Token: "unit-test-bearer", GraphQLURL: "https://api.github.local/graphql"}, errClient); !strings.Contains(s.Error, "network unreachable") {
		t.Fatalf("expected graphql transport error, got %+v", s)
	}
	if s := FetchDependabotAlerts(context.Background(), "demo", DependabotConfig{Mode: "rest", Owner: "COPUR", Token: "unit-test-bearer", RESTBaseURL: "https://api.github.local"}, errClient); !strings.Contains(s.Error, "network unreachable") {
		t.Fatalf("expected rest transport error, got %+v", s)
	}

	// GraphQL repository null, bad JSON, and HTTP 500 truncation.
	gqlNull := mockClient(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"repository":null}}`))
	})
	if s := FetchDependabotAlerts(context.Background(), "missing", DependabotConfig{Mode: "graphql", Owner: "COPUR", Token: "unit-test-bearer", GraphQLURL: "https://api.github.local/graphql"}, gqlNull); !strings.Contains(s.Error, "not found") {
		t.Fatalf("expected not found error, got %+v", s)
	}

	badJSON := mockClient(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`not-json`))
	})
	if s := FetchDependabotAlerts(context.Background(), "demo", DependabotConfig{Mode: "graphql", Owner: "COPUR", Token: "unit-test-bearer", GraphQLURL: "https://api.github.local/graphql"}, badJSON); !strings.Contains(s.Error, "decode graphql") {
		t.Fatalf("expected decode error, got %+v", s)
	}

	gql500 := mockClient(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(strings.Repeat("x", 200)))
	})
	if s := FetchDependabotAlerts(context.Background(), "demo", DependabotConfig{Mode: "graphql", Owner: "COPUR", Token: "unit-test-bearer", GraphQLURL: "https://api.github.local/graphql"}, gql500); !strings.Contains(s.Error, "graphql status 500") || !strings.Contains(s.Error, "...") {
		t.Fatalf("expected truncated 500 error, got %+v", s)
	}

	// REST cross-origin pagination link must be rejected to protect Authorization header.
	restCrossOrigin := mockClient(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Link", `<https://evil.example.invalid/steal>; rel="next"`)
		_, _ = w.Write([]byte(`[]`))
	})
	if s := FetchDependabotAlerts(context.Background(), "demo", DependabotConfig{Mode: "rest", Owner: "COPUR", Token: "unit-test-bearer", RESTBaseURL: "https://api.github.local"}, restCrossOrigin); !strings.Contains(s.Error, "cross-origin") {
		t.Fatalf("expected cross-origin pagination rejection, got %+v", s)
	}

	// Invalid REST base URL and REST bad JSON.
	if s := FetchDependabotAlerts(context.Background(), "demo", DependabotConfig{Mode: "rest", Owner: "COPUR", Token: "unit-test-bearer", RESTBaseURL: "://bad"}, errClient); !strings.Contains(s.Error, "invalid github rest base url") {
		t.Fatalf("expected invalid base url error, got %+v", s)
	}
	if s := FetchDependabotAlerts(context.Background(), "demo", DependabotConfig{Mode: "rest", Owner: "COPUR", Token: "unit-test-bearer", RESTBaseURL: "https://api.github.local"}, badJSON); !strings.Contains(s.Error, "decode rest") {
		t.Fatalf("expected rest decode error, got %+v", s)
	}

	// Helper edge checks.
	if got := compactMessage(nil); got != "empty response" {
		t.Fatalf("expected empty response, got %q", got)
	}
	if got := parseNextLink(`malformed; rel="next", <https://api.github.com/p2>; rel="prev"`); got != "" {
		t.Fatalf("expected empty next link, got %q", got)
	}
	if cfg := (DependabotConfig{}); cfg.effectiveGraphQLURL() != defaultGraphQLURL || cfg.effectiveRESTBaseURL() != defaultRESTBaseURL || cfg.effectiveMaxPages() != defaultMaxPages {
		t.Fatalf("unexpected config defaults")
	}
	if cfg := (DependabotConfig{MaxPages: 3}); cfg.effectiveMaxPages() != 3 {
		t.Fatalf("expected custom MaxPages=3")
	}
}
