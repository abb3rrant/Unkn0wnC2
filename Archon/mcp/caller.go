package mcp

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Caller is the Archon API surface the MCP tools use. The stdio server talks
// over HTTPS to a remote Archon (HTTPCaller); the hosted /mcp endpoint calls
// the Archon router in-process with the same bearer token (LocalCaller).
type Caller interface {
	Do(method, path string, body interface{}) (interface{}, error)
	Get(path string) (map[string]interface{}, error)
}

// APIError is a non-2xx answer from Archon.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("Archon API %d: %s", e.Status, e.Message)
}

// HTTPCaller talks to the Archon REST API with a scoped bearer token. The
// token (not this process) decides what the calls are allowed to touch:
// Archon enforces capabilities and the engagement binding on every request.
type HTTPCaller struct {
	baseURL string
	token   string
	http    *http.Client
}

// NewHTTPCaller validates the configuration and builds an HTTP client.
func NewHTTPCaller(baseURL, token, caCertPath string, insecureSkipVerify bool, timeout time.Duration) (*HTTPCaller, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return nil, fmt.Errorf("ARCHON_URL is required (for example https://archon.example:8443)")
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("ARCHON_URL must be an http:// or https:// URL, got %q", baseURL)
	}
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("ARCHON_TOKEN is required (mint one in Archon under Settings -> MCP)")
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caCertPath != "" {
		pem, readErr := os.ReadFile(caCertPath)
		if readErr != nil {
			return nil, fmt.Errorf("read ARCHON_CA_CERT: %w", readErr)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ARCHON_CA_CERT %q contains no PEM certificates", caCertPath)
		}
		tlsCfg.RootCAs = pool
	}
	if insecureSkipVerify {
		tlsCfg.InsecureSkipVerify = true
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSClientConfig:       tlsCfg,
		ResponseHeaderTimeout: timeout,
	}
	return &HTTPCaller{
		baseURL: baseURL,
		token:   token,
		http:    &http.Client{Transport: transport, Timeout: timeout},
	}, nil
}

// Do issues a request and returns the decoded JSON body (nil for an empty body).
func (c *HTTPCaller) Do(method, path string, body interface{}) (interface{}, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.baseURL+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		return nil, NewAPIError(resp.StatusCode, data)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	var out interface{}
	if err := json.Unmarshal(data, &out); err != nil {
		return strings.TrimSpace(string(data)), nil
	}
	return out, nil
}

// Get fetches a JSON document and always returns a map.
func (c *HTTPCaller) Get(path string) (map[string]interface{}, error) {
	v, err := c.Do(http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	m, _ := v.(map[string]interface{})
	if m == nil {
		m = map[string]interface{}{}
	}
	return m, nil
}

// newAPIError builds an APIError from a non-2xx response body, preferring the
// human message Archon returns in the error envelope.
func NewAPIError(status int, body []byte) *APIError {
	msg := strings.TrimSpace(string(body))
	var e struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &e) == nil {
		switch {
		case e.Message != "":
			msg = e.Message
		case e.Error != "":
			msg = e.Error
		}
	}
	return &APIError{Status: status, Message: msg}
}
