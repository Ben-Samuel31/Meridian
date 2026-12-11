package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/meridian-observability/meridian/internal/netguard"
)

// BaselineStore persists the first successful response shape of each target,
// so later runs can report fields that were added, removed or changed type.
type BaselineStore interface {
	// Baseline returns the stored shape; found is false when none exists yet.
	Baseline(ctx context.Context, targetID uuid.UUID) (shape map[string]string, found bool, err error)
	// SaveBaseline stores the first shape for a target.
	SaveBaseline(ctx context.Context, targetID uuid.UUID, shape map[string]string) error
}

// Engine executes the L1-L4 layers against a target.
type Engine struct {
	client    *http.Client
	baselines BaselineStore
	// validate and lookupEnv are replaceable only from this package's tests.
	validate  func(*url.URL) error
	lookupEnv func(string) string
}

// NewEngine returns an engine that makes requests with client (which should
// come from netguard.NewHTTPClient) and records baselines in baselines.
func NewEngine(client *http.Client, baselines BaselineStore) *Engine {
	return &Engine{client: client, baselines: baselines, validate: netguard.ValidateURL, lookupEnv: os.Getenv}
}

// Run executes the layers in order and stops at the first failure: the layers
// after it are reported as skipped. It always returns four results.
func (e *Engine) Run(ctx context.Context, t Target, cfg Config) (results []LayerResult, failed bool) {
	l1 := e.l1(ctx, t, cfg)
	results = append(results, l1)
	if l1.Status == StatusFail {
		return append(results, skipped(2), skipped(3), skipped(4)), true
	}
	l2 := e.l2(ctx, t, cfg)
	results = append(results, l2)
	failed = l2.Status == StatusFail
	if !failed {
		l3, data := e.l3(ctx, t, cfg)
		results = append(results, l3)
		failed = l3.Status == StatusFail
		if !failed {
			l4 := e.l4(cfg, data)
			results = append(results, l4)
			failed = l4.Status == StatusFail
		}
	}
	for len(results) < 4 {
		results = append(results, skipped(len(results)+1))
	}
	return results, failed
}

func skipped(layer int) LayerResult {
	return LayerResult{Layer: layer, Status: StatusSkip, CheckedAt: time.Now().UTC()}
}

// l1 checks that a TCP connection to the target host opens within the timeout.
func (e *Engine) l1(ctx context.Context, t Target, cfg Config) LayerResult {
	start := time.Now()
	r := LayerResult{Layer: 1, Status: StatusPass, CheckedAt: start.UTC()}
	u, err := url.Parse(t.BaseURL)
	if err != nil {
		r.Status = StatusFail
		r.ErrorMessage = "invalid target URL"
		return r
	}
	if err := e.validate(u); err != nil {
		r.Status = StatusFail
		r.ErrorMessage = "connectivity blocked by outbound security policy: " + err.Error()
		return r
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	timeout := time.Duration(cfg.L1.TimeoutMS) * time.Millisecond
	if timeout == 0 {
		timeout = 3 * time.Second
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	r.LatencyMS = int(time.Since(start).Milliseconds())
	if err != nil {
		r.Status = StatusFail
		r.ErrorMessage = "connectivity failed: " + err.Error()
		return r
	}
	_ = conn.Close()
	return r
}

// l2 checks that the configured credentials are accepted.
func (e *Engine) l2(ctx context.Context, t Target, cfg Config) LayerResult {
	start := time.Now()
	r := LayerResult{Layer: 2, Status: StatusPass, CheckedAt: start.UTC()}
	if cfg.L2.AuthType == "" || cfg.L2.AuthType == "none" {
		r.ErrorMessage = "auth check not configured"
		return r
	}
	resp, _, err := e.request(ctx, t, cfg)
	r.LatencyMS = int(time.Since(start).Milliseconds())
	if err != nil {
		r.Status = StatusFail
		r.ErrorMessage = "auth request failed: " + err.Error()
		return r
	}
	defer resp.Body.Close()
	expected := cfg.L2.ExpectedStatus
	if expected == 0 {
		expected = 200
	}
	if resp.StatusCode != expected {
		r.Status = StatusFail
		r.ErrorMessage = fmt.Sprintf("expected auth status %d, got %d", expected, resp.StatusCode)
	}
	return r
}

// l3 checks the status code, JSON validity, GraphQL errors and expected shape,
// and compares the response with the stored baseline. It returns the decoded
// body (the GraphQL "data" object for GraphQL targets) for L4.
func (e *Engine) l3(ctx context.Context, t Target, cfg Config) (LayerResult, map[string]any) {
	start := time.Now()
	r := LayerResult{Layer: 3, Status: StatusPass, CheckedAt: start.UTC()}
	expected := cfg.L3.ExpectedStatus
	if expected == 0 {
		expected = 200
	}
	resp, body, err := e.request(ctx, t, cfg)
	r.LatencyMS = int(time.Since(start).Milliseconds())
	if err != nil {
		r.Status = StatusFail
		r.ErrorMessage = "contract request failed: " + err.Error()
		r.Diagnostics = contractDiagnostics(expected, 0, cfg.L3.ExpectedShape, nil)
		return r, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != expected {
		r.Status = StatusFail
		r.ErrorMessage = fmt.Sprintf("expected status %d, got %d", expected, resp.StatusCode)
		r.Diagnostics = contractDiagnostics(expected, resp.StatusCode, cfg.L3.ExpectedShape, body)
		return r, nil
	}
	var data map[string]any
	if err := json.Unmarshal(body, &data); err != nil {
		r.Status = StatusFail
		r.ErrorMessage = "response is not valid JSON"
		r.Diagnostics = contractDiagnostics(expected, resp.StatusCode, cfg.L3.ExpectedShape, body)
		return r, nil
	}
	if t.Type == "graphql" {
		if errs, ok := data["errors"]; ok && errs != nil {
			r.Status = StatusFail
			r.ErrorMessage = "GraphQL response contains errors"
			r.Diagnostics = contractDiagnostics(expected, resp.StatusCode, cfg.L3.ExpectedShape, body)
			return r, data
		}
		if nested, ok := data["data"].(map[string]any); ok {
			data = nested
		}
	}
	if len(cfg.L3.ExpectedShape) > 0 && !MatchesShape(data, cfg.L3.ExpectedShape) {
		r.Status = StatusFail
		r.ErrorMessage = "response does not match expected shape"
		r.Diagnostics = contractDiagnostics(expected, resp.StatusCode, cfg.L3.ExpectedShape, body)
	}
	if r.Status == StatusPass {
		captured, changes, err := e.compareBaseline(ctx, t.ID, data)
		if err == nil && (captured || len(changes) > 0) {
			r.Diagnostics = &Diagnostics{BaselineCaptured: captured, BaselineChanges: changes}
		}
	}
	return r, data
}

// l4 evaluates the data assertions, stopping at the first that fails.
func (e *Engine) l4(cfg Config, data map[string]any) LayerResult {
	r := LayerResult{Layer: 4, Status: StatusPass, CheckedAt: time.Now().UTC()}
	for _, as := range cfg.L4.Assertions {
		v, ok := JSONPath(data, as.Field)
		if !AssertionOK(v, ok, as) {
			r.Status = StatusFail
			r.ErrorMessage = "assertion failed: " + as.Field + " " + as.Rule
			break
		}
	}
	return r
}

// compareBaseline stores the first response shape for a target (captured) or
// reports how the current response differs from it.
func (e *Engine) compareBaseline(ctx context.Context, targetID uuid.UUID, response map[string]any) (captured bool, changes []BaselineChange, err error) {
	current := ResponseShape(response)
	baseline, found, err := e.baselines.Baseline(ctx, targetID)
	if err != nil {
		return false, nil, err
	}
	if !found {
		err := e.baselines.SaveBaseline(ctx, targetID, current)
		return err == nil, nil, err
	}
	return false, DiffShapes(baseline, current), nil
}

// request sends the configured L3 request with the configured L2 credentials.
// It reads at most 1 MiB of the body and returns it both as bytes and as a
// re-readable resp.Body.
func (e *Engine) request(ctx context.Context, t Target, cfg Config) (*http.Response, []byte, error) {
	endpoint := strings.TrimRight(t.BaseURL, "/")
	if cfg.L3.Path != "" {
		endpoint += "/" + strings.TrimLeft(cfg.L3.Path, "/")
	}
	parsedEndpoint, err := url.Parse(endpoint)
	if err != nil {
		return nil, nil, err
	}
	if err := e.validate(parsedEndpoint); err != nil {
		return nil, nil, errors.New("outbound request blocked by security policy: " + err.Error())
	}
	method := cfg.L3.Method
	if method == "" {
		method = http.MethodGet
	}
	var reader io.Reader
	if t.Type == "graphql" {
		method = http.MethodPost
		b, _ := json.Marshal(map[string]string{"query": cfg.L3.Query})
		reader = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if t.Type == "graphql" {
		req.Header.Set("Content-Type", "application/json")
	}
	if cfg.L2.AuthType == "bearer" || cfg.L2.AuthType == "header" {
		token := e.lookupEnv(cfg.L2.TokenEnvVar)
		if token == "" {
			return nil, nil, errors.New("configured token environment variable is empty")
		}
		if cfg.L2.AuthType == "bearer" {
			req.Header.Set("Authorization", "Bearer "+token)
		} else {
			header := cfg.L2.HeaderName
			if header == "" {
				return nil, nil, errors.New("header_name is required for header authentication")
			}
			req.Header.Set(header, token)
		}
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		resp.Body.Close()
		return nil, nil, err
	}
	resp.Body.Close()
	resp.Body = io.NopCloser(strings.NewReader(string(body)))
	return resp, body, nil
}
