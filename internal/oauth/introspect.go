package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrInactiveToken indicates the token is inactive.
var ErrInactiveToken = errors.New("token is not active")

// Introspector validates tokens via introspection endpoint.
type Introspector struct {
	endpoint   string
	httpClient *http.Client
}

// NewIntrospector creates a new token introspector for the given introspection endpoint.
func NewIntrospector(introspectionEndpoint string) *Introspector {
	return &Introspector{
		endpoint:   introspectionEndpoint,
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}
}

// Introspect validates a token and returns its claims if active.
func (i *Introspector) Introspect(ctx context.Context, token string) (Claims, error) {
	data := url.Values{"token": {token}}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, i.endpoint, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := i.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("introspection returned status %d", resp.StatusCode)
	}

	var claims Claims
	if err := json.NewDecoder(resp.Body).Decode(&claims); err != nil {
		return nil, err
	}

	if !claims.IsActive() {
		return nil, ErrInactiveToken
	}
	return claims, nil
}

// TokenFromHeader extracts a Bearer token from an HTTP Authorization header.
func TokenFromHeader(h http.Header) string {
	auth := strings.TrimSpace(h.Get("Authorization"))
	if !strings.HasPrefix(auth, "Bearer ") {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
}
