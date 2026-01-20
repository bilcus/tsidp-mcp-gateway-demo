// Package oauth provides OAuth client functionality including metadata discovery,
// dynamic client registration (RFC 7591), token exchange (RFC 8693), and token introspection.
package oauth

import (
	"fmt"
	"slices"
)

// Claims represents token claims from introspection.
type Claims map[string]any

// Username returns the username claim.
func (c Claims) Username() string {
	s, _ := c["username"].(string)
	return s
}

// Subject returns the sub claim (numeric in TSIDP).
func (c Claims) Subject() string {
	if n, ok := c["sub"].(float64); ok {
		return fmt.Sprintf("%.0f", n)
	}
	s, _ := c["sub"].(string)
	return s
}

// Issuer returns the iss claim.
func (c Claims) Issuer() string {
	s, _ := c["iss"].(string)
	return s
}

// Audience returns the first aud claim (array in TSIDP).
func (c Claims) Audience() string {
	if auds := c.Audiences(); len(auds) > 0 {
		return auds[0]
	}
	return ""
}

// Audiences returns all audience values.
func (c Claims) Audiences() []string {
	switch v := c["aud"].(type) {
	case string:
		if v != "" {
			return []string{v}
		}
	case []any:
		var result []string
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				result = append(result, s)
			}
		}
		return result
	}
	return nil
}

// MatchesAudience checks whether the token audience matches the expected audience.
// Returns true if expected is empty.
func (c Claims) MatchesAudience(expected string) bool {
	return expected == "" || slices.Contains(c.Audiences(), expected)
}

// IsActive returns true if the token is marked as active.
func (c Claims) IsActive() bool {
	active, _ := c["active"].(bool)
	return active
}
