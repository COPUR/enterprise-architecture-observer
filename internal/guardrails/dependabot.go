package guardrails

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const (
	defaultGraphQLURL   = "https://api.github.com/graphql"
	defaultRESTBaseURL  = "https://api.github.com"
	defaultMaxPages     = 10
	maxResponseBodySize = 5 << 20 // 5 MiB
	githubUserAgent     = "enterprise-architecture-observer"
	githubAPIVersion    = "2022-11-28"
)

// DependabotConfig configures optional GitHub Dependabot open-alert ingestion.
type DependabotConfig struct {
	Mode        string // "" | "off" | "auto" | "graphql" | "rest"
	Owner       string
	Token       string
	GraphQLURL  string
	RESTBaseURL string
	MaxPages    int
}

// DependabotAlert represents a single normalized open Dependabot vulnerability alert.
type DependabotAlert struct {
	Number    int    `json:"number"`
	GHSAID    string `json:"ghsa_id,omitempty"`
	Package   string `json:"package,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Severity  string `json:"severity"`
	Summary   string `json:"summary,omitempty"`
}

// DependabotSummary aggregates open Dependabot alerts for one repository.
type DependabotSummary struct {
	Checked   bool              `json:"checked"`
	Source    string            `json:"source,omitempty"`
	OpenTotal int               `json:"open_total"`
	Critical  int               `json:"critical"`
	High      int               `json:"high"`
	Moderate  int               `json:"moderate"`
	Low       int               `json:"low"`
	Error     string            `json:"error,omitempty"`
	Alerts    []DependabotAlert `json:"alerts,omitempty"`
}

// Enabled reports whether Dependabot ingestion is configured to run.
func (c DependabotConfig) Enabled() bool {
	m := normalizeDependabotMode(c.Mode)
	return m != "" && m != "off"
}

// Validate checks that Mode and required settings are valid when enabled.
func (c DependabotConfig) Validate() error {
	m := normalizeDependabotMode(c.Mode)
	switch m {
	case "", "off":
		return nil
	case "auto", "graphql", "rest":
		if strings.TrimSpace(c.Owner) == "" {
			return fmt.Errorf("github owner is required when github-mode=%s", m)
		}
		if strings.TrimSpace(c.Token) == "" {
			return fmt.Errorf("github token is required when github-mode=%s", m)
		}
		return nil
	default:
		return fmt.Errorf("invalid github-mode %q (expected off|auto|graphql|rest)", c.Mode)
	}
}

func normalizeDependabotMode(mode string) string {
	return strings.ToLower(strings.TrimSpace(mode))
}

func (c DependabotConfig) effectiveGraphQLURL() string {
	if u := strings.TrimSpace(c.GraphQLURL); u != "" {
		return u
	}
	return defaultGraphQLURL
}

func (c DependabotConfig) effectiveRESTBaseURL() string {
	if u := strings.TrimSpace(c.RESTBaseURL); u != "" {
		return strings.TrimRight(u, "/")
	}
	return defaultRESTBaseURL
}

func (c DependabotConfig) effectiveMaxPages() int {
	if c.MaxPages > 0 {
		return c.MaxPages
	}
	return defaultMaxPages
}

// FetchDependabotAlerts retrieves open Dependabot alerts for owner/repoName via GitHub GraphQL and/or REST.
func FetchDependabotAlerts(ctx context.Context, repoName string, cfg DependabotConfig, client *http.Client) DependabotSummary {
	mode := normalizeDependabotMode(cfg.Mode)
	if mode == "" || mode == "off" {
		return DependabotSummary{}
	}
	if err := cfg.Validate(); err != nil {
		return DependabotSummary{Error: err.Error()}
	}
	if strings.TrimSpace(repoName) == "" {
		return DependabotSummary{Error: "repository name is required"}
	}
	if client == nil {
		client = NewHTTPClient()
	}
	if ctx == nil {
		ctx = context.Background()
	}

	switch mode {
	case "graphql":
		alerts, err := fetchDependabotGraphQL(ctx, repoName, cfg, client)
		if err != nil {
			return DependabotSummary{Source: "graphql", Error: err.Error()}
		}
		return summarizeDependabotAlerts("graphql", alerts)
	case "rest":
		alerts, err := fetchDependabotREST(ctx, repoName, cfg, client)
		if err != nil {
			return DependabotSummary{Source: "rest", Error: err.Error()}
		}
		return summarizeDependabotAlerts("rest", alerts)
	case "auto":
		alerts, gqlErr := fetchDependabotGraphQL(ctx, repoName, cfg, client)
		if gqlErr == nil {
			return summarizeDependabotAlerts("graphql", alerts)
		}
		alerts, restErr := fetchDependabotREST(ctx, repoName, cfg, client)
		if restErr == nil {
			return summarizeDependabotAlerts("rest", alerts)
		}
		return DependabotSummary{
			Source: "auto",
			Error:  fmt.Sprintf("graphql failed (%v); rest fallback failed (%v)", gqlErr, restErr),
		}
	default:
		return DependabotSummary{Error: fmt.Sprintf("invalid github-mode %q", cfg.Mode)}
	}
}

func summarizeDependabotAlerts(source string, alerts []DependabotAlert) DependabotSummary {
	sum := DependabotSummary{
		Checked:   true,
		Source:    source,
		OpenTotal: len(alerts),
		Alerts:    alerts,
	}
	for _, a := range alerts {
		switch a.Severity {
		case "CRITICAL":
			sum.Critical++
		case "HIGH":
			sum.High++
		case "MODERATE":
			sum.Moderate++
		case "LOW":
			sum.Low++
		}
	}
	return sum
}

func normalizeSeverity(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MODERATE", "MEDIUM":
		return "MODERATE"
	case "LOW":
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

const dependabotGraphQLQuery = `query($owner: String!, $name: String!, $after: String) {
  repository(owner: $owner, name: $name) {
    vulnerabilityAlerts(first: 100, states: [OPEN], after: $after) {
      nodes {
        number
        state
        securityVulnerability {
          severity
          package {
            ecosystem
            name
          }
          advisory {
            ghsaId
            summary
          }
        }
      }
      pageInfo {
        hasNextPage
        endCursor
      }
    }
  }
}`

type graphQLRequest struct {
	Query     string         `json:"query"`
	Variables map[string]any `json:"variables"`
}

type graphQLDependabotResponse struct {
	Data struct {
		Repository *struct {
			VulnerabilityAlerts struct {
				Nodes []struct {
					Number                int    `json:"number"`
					State                 string `json:"state"`
					SecurityVulnerability struct {
						Severity string `json:"severity"`
						Package  struct {
							Ecosystem string `json:"ecosystem"`
							Name      string `json:"name"`
						} `json:"package"`
						Advisory struct {
							GHSAID  string `json:"ghsaId"`
							Summary string `json:"summary"`
						} `json:"advisory"`
					} `json:"securityVulnerability"`
				} `json:"nodes"`
				PageInfo struct {
					HasNextPage bool   `json:"hasNextPage"`
					EndCursor   string `json:"endCursor"`
				} `json:"pageInfo"`
			} `json:"vulnerabilityAlerts"`
		} `json:"repository"`
	} `json:"data"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

func fetchDependabotGraphQL(ctx context.Context, repoName string, cfg DependabotConfig, client *http.Client) ([]DependabotAlert, error) {
	endpoint := cfg.effectiveGraphQLURL()
	maxPages := cfg.effectiveMaxPages()

	var (
		alerts []DependabotAlert
		cursor any
	)
	for page := 0; page < maxPages; page++ {
		bodyBytes, err := json.Marshal(graphQLRequest{
			Query: dependabotGraphQLQuery,
			Variables: map[string]any{
				"owner": cfg.Owner,
				"name":  repoName,
				"after": cursor,
			},
		})
		if err != nil {
			return nil, fmt.Errorf("marshal graphql request: %w", err)
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
		if err != nil {
			return nil, fmt.Errorf("create graphql request: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", githubUserAgent)

		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("graphql request: %w", err)
		}
		raw, readErr := readLimited(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read graphql response: %w", readErr)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("graphql status %d: %s", resp.StatusCode, compactMessage(raw))
		}

		var parsed graphQLDependabotResponse
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return nil, fmt.Errorf("decode graphql response: %w", err)
		}
		if len(parsed.Errors) > 0 {
			return nil, fmt.Errorf("graphql error: %s", parsed.Errors[0].Message)
		}
		if parsed.Data.Repository == nil {
			return nil, fmt.Errorf("graphql repository %s/%s not found", cfg.Owner, repoName)
		}

		va := parsed.Data.Repository.VulnerabilityAlerts
		for _, node := range va.Nodes {
			if node.State != "" && !strings.EqualFold(node.State, "OPEN") {
				continue
			}
			alerts = append(alerts, DependabotAlert{
				Number:    node.Number,
				GHSAID:    node.SecurityVulnerability.Advisory.GHSAID,
				Package:   node.SecurityVulnerability.Package.Name,
				Ecosystem: node.SecurityVulnerability.Package.Ecosystem,
				Severity:  normalizeSeverity(node.SecurityVulnerability.Severity),
				Summary:   node.SecurityVulnerability.Advisory.Summary,
			})
		}

		if !va.PageInfo.HasNextPage || va.PageInfo.EndCursor == "" {
			break
		}
		cursor = va.PageInfo.EndCursor
	}
	return alerts, nil
}

type restDependabotAlert struct {
	Number     int    `json:"number"`
	State      string `json:"state"`
	Dependency struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
	} `json:"dependency"`
	SecurityAdvisory struct {
		GHSAID   string `json:"ghsa_id"`
		Severity string `json:"severity"`
		Summary  string `json:"summary"`
	} `json:"security_advisory"`
	SecurityVulnerability struct {
		Severity string `json:"severity"`
	} `json:"security_vulnerability"`
}

func fetchDependabotREST(ctx context.Context, repoName string, cfg DependabotConfig, client *http.Client) ([]DependabotAlert, error) {
	baseURL := cfg.effectiveRESTBaseURL()
	parsedBase, err := url.Parse(baseURL)
	if err != nil || parsedBase.Scheme == "" || parsedBase.Host == "" {
		return nil, fmt.Errorf("invalid github rest base url %q", baseURL)
	}

	nextURL := fmt.Sprintf("%s/repos/%s/%s/dependabot/alerts?state=open&per_page=100",
		baseURL, url.PathEscape(cfg.Owner), url.PathEscape(repoName))
	maxPages := cfg.effectiveMaxPages()

	var alerts []DependabotAlert
	for page := 0; page < maxPages && nextURL != ""; page++ {
		if err := validateSameOrigin(parsedBase, nextURL); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, nextURL, nil)
		if err != nil {
			return nil, fmt.Errorf("create rest request: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
		req.Header.Set("User-Agent", githubUserAgent)

		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("rest request: %w", err)
		}
		raw, readErr := readLimited(resp.Body)
		linkHeader := resp.Header.Get("Link")
		resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read rest response: %w", readErr)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("rest status %d: %s", resp.StatusCode, compactMessage(raw))
		}

		var pageAlerts []restDependabotAlert
		if err := json.Unmarshal(raw, &pageAlerts); err != nil {
			return nil, fmt.Errorf("decode rest response: %w", err)
		}
		for _, item := range pageAlerts {
			if item.State != "" && !strings.EqualFold(item.State, "open") {
				continue
			}
			sev := item.SecurityAdvisory.Severity
			if sev == "" {
				sev = item.SecurityVulnerability.Severity
			}
			alerts = append(alerts, DependabotAlert{
				Number:    item.Number,
				GHSAID:    item.SecurityAdvisory.GHSAID,
				Package:   item.Dependency.Package.Name,
				Ecosystem: item.Dependency.Package.Ecosystem,
				Severity:  normalizeSeverity(sev),
				Summary:   item.SecurityAdvisory.Summary,
			})
		}

		nextURL = parseNextLink(linkHeader)
	}
	return alerts, nil
}

func parseNextLink(header string) string {
	for _, part := range strings.Split(header, ",") {
		segments := strings.Split(strings.TrimSpace(part), ";")
		if len(segments) < 2 {
			continue
		}
		target := strings.TrimSpace(segments[0])
		if !strings.HasPrefix(target, "<") || !strings.HasSuffix(target, ">") {
			continue
		}
		for _, param := range segments[1:] {
			if strings.TrimSpace(param) == `rel="next"` {
				return strings.TrimSuffix(strings.TrimPrefix(target, "<"), ">")
			}
		}
	}
	return ""
}

func validateSameOrigin(base *url.URL, candidate string) error {
	parsed, err := url.Parse(candidate)
	if err != nil {
		return fmt.Errorf("invalid pagination url: %w", err)
	}
	if !strings.EqualFold(base.Scheme, parsed.Scheme) || !strings.EqualFold(base.Host, parsed.Host) {
		return fmt.Errorf("refusing cross-origin pagination url %q", parsed.Host)
	}
	return nil
}

func readLimited(r io.Reader) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, maxResponseBodySize))
}

func compactMessage(raw []byte) string {
	msg := strings.TrimSpace(string(raw))
	if msg == "" {
		return "empty response"
	}
	var ghErr struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(raw, &ghErr) == nil && strings.TrimSpace(ghErr.Message) != "" {
		msg = strings.TrimSpace(ghErr.Message)
	}
	if len(msg) > 160 {
		return msg[:160] + "..."
	}
	return msg
}
