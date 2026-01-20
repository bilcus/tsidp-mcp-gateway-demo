package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// ClientCredentials represents OAuth Dynamic Client Registration response (RFC 7591).
type ClientCredentials struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

// RegisterClient performs OAuth Dynamic Client Registration (RFC 7591).
func RegisterClient(ctx context.Context, registrationEndpoint, clientName, redirectURI string, grantTypes []string) (*ClientCredentials, error) {
	regRequest := map[string]any{
		"client_name":                clientName,
		"grant_types":                grantTypes,
		"token_endpoint_auth_method": "client_secret_post",
		"scope":                      "openid profile email",
		"redirect_uris":              []string{redirectURI},
	}

	reqBody, err := json.Marshal(regRequest)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, registrationEndpoint, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("registration failed with status %d", resp.StatusCode)
	}

	var creds ClientCredentials
	if err := json.NewDecoder(resp.Body).Decode(&creds); err != nil {
		return nil, fmt.Errorf("failed to decode registration response: %w", err)
	}

	return &creds, nil
}
