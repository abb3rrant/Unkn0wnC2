package main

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

// Client talks to the Archon REST API with a scoped bearer token. The token
// (not this process) decides what the calls are allowed to touch: Archon
// enforces capabilities and the engagement binding on every request.
type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

// apiError is a non-2xx answer from Archon.
type apiError struct {
	Status  int
	Message string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("Archon API %d: %s", e.Status, e.Message)
}

// NewClient validates the configuration and builds an HTTP client.
func NewClient(baseURL, token, caCertPath string, insecureSkipVerify bool, timeout time.Duration) (*Client, error) {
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
	return &Client{
		baseURL: baseURL,
		token:   token,
		http:    &http.Client{Transport: transport, Timeout: timeout},
	}, nil
}

// do issues a request and returns the decoded JSON body (nil for an empty body).
func (c *Client) do(method, path string, body interface{}) (interface{}, error) {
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
		msg := strings.TrimSpace(string(data))
		var e struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal(data, &e) == nil {
			switch {
			case e.Message != "":
				msg = e.Message
			case e.Error != "":
				msg = e.Error
			}
		}
		return nil, &apiError{Status: resp.StatusCode, Message: msg}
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

// getJSON is do() for callers that want the raw decoded document.
func (c *Client) getJSON(path string) (map[string]interface{}, error) {
	v, err := c.do(http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	m, _ := v.(map[string]interface{})
	if m == nil {
		m = map[string]interface{}{}
	}
	return m, nil
}
