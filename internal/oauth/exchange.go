package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// RFC 8693 Token Exchange constants.
const (
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	TokenTypeAccessToken   = "urn:ietf:params:oauth:token-type:access_token"
)

// TokenExchangeResponse represents RFC 8693 token exchange response.
type TokenExchangeResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

// TokenExchanger performs RFC 8693 token exchange.
type TokenExchanger struct {
	tokenEndpoint string
	clientID      string
	clientSecret  string
	httpClient    *http.Client
}

// NewTokenExchanger creates a new token exchanger.
func NewTokenExchanger(tokenEndpoint, clientID, clientSecret string) *TokenExchanger {
	return &TokenExchanger{
		tokenEndpoint: tokenEndpoint,
		clientID:      clientID,
		clientSecret:  clientSecret,
		httpClient:    &http.Client{Timeout: 10 * time.Second},
	}
}

// Exchange exchanges a subject token for a new token with the specified audience.
func (t *TokenExchanger) Exchange(ctx context.Context, subjectToken, audience string) (*TokenExchangeResponse, error) {
	data := url.Values{
		"grant_type":           {GrantTypeTokenExchange},
		"subject_token":        {subjectToken},
		"subject_token_type":   {TokenTypeAccessToken},
		"requested_token_type": {TokenTypeAccessToken},
		"audience":             {strings.TrimSuffix(audience, "/")},
		"resource":             {strings.TrimSuffix(audience, "/")},
		"client_id":            {t.clientID},
		"client_secret":        {t.clientSecret},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.tokenEndpoint, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := t.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token exchange failed with status %d", resp.StatusCode)
	}

	var tokenResp TokenExchangeResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return nil, fmt.Errorf("failed to decode token response: %w", err)
	}

	return &tokenResp, nil
}
