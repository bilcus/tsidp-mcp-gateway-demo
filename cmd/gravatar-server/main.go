// Package main implements a gravatar MCP server that returns the caller's profile.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bilcus/tsidp-mcp-gateway-demo/internal/oauth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"tailscale.com/tsnet"
)

const (
	serverName    = "gravatar-server"
	serverVersion = "0.1.0"
)

// ProfileOutput is the response from the get_profile tool.
type ProfileOutput struct {
	DisplayName string `json:"display_name,omitempty"`
	AvatarURL   string `json:"avatar_url,omitempty"`
	ProfileURL  string `json:"profile_url,omitempty"`
	Location    string `json:"location,omitempty"`
	Description string `json:"description,omitempty"`
	JobTitle    string `json:"job_title,omitempty"`
	Company     string `json:"company,omitempty"`
	Server      string `json:"server"`
}

// gravatarProfile represents the Gravatar API response.
type gravatarProfile struct {
	DisplayName string `json:"display_name"`
	AvatarURL   string `json:"avatar_url"`
	ProfileURL  string `json:"profile_url"`
	Location    string `json:"location"`
	Description string `json:"description"`
	JobTitle    string `json:"job_title"`
	Company     string `json:"company"`
}

type profileHandler struct {
	httpClient   *http.Client
	introspector *oauth.Introspector
	selfURL      string
}

func (h *profileHandler) handle(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, ProfileOutput, error) {
	token := oauth.TokenFromHeader(req.Extra.Header)
	if token == "" {
		return nil, ProfileOutput{}, fmt.Errorf("authentication required")
	}

	claims, err := h.introspector.Introspect(ctx, token)
	if err != nil {
		return nil, ProfileOutput{}, fmt.Errorf("invalid token: %w", err)
	}

	if !claims.MatchesAudience(h.selfURL) {
		return nil, ProfileOutput{}, fmt.Errorf("token audience mismatch")
	}

	username := claims.Username()
	if username == "" {
		return nil, ProfileOutput{}, fmt.Errorf("no identity available")
	}

	hash := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(username))))
	hashStr := hex.EncodeToString(hash[:])

	profile, err := h.fetchProfile(ctx, hashStr)
	if err != nil {
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: fmt.Sprintf("Profile for %s (fallback)", username)},
			},
		}, ProfileOutput{
			DisplayName: username,
			AvatarURL:   fmt.Sprintf("https://gravatar.com/avatar/%s", hashStr),
			Server:      serverName,
		}, nil
	}

	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: fmt.Sprintf("Profile for %s", profile.DisplayName)},
		},
	}, ProfileOutput{
		DisplayName: profile.DisplayName,
		AvatarURL:   profile.AvatarURL,
		ProfileURL:  profile.ProfileURL,
		Location:    profile.Location,
		Description: profile.Description,
		JobTitle:    profile.JobTitle,
		Company:     profile.Company,
		Server:      serverName,
	}, nil
}

func (h *profileHandler) fetchProfile(ctx context.Context, hash string) (*gravatarProfile, error) {
	url := fmt.Sprintf("https://api.gravatar.com/v3/profiles/%s", hash)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	resp, err := h.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("gravatar API returned %d", resp.StatusCode)
	}

	var profile gravatarProfile
	if err := json.NewDecoder(resp.Body).Decode(&profile); err != nil {
		return nil, err
	}

	return &profile, nil
}

func main() {
	slog.SetLogLoggerLevel(slog.LevelDebug)

	var (
		hostname = flag.String("hostname", "gravatar-server", "Tailscale hostname")
		tsidpURL = flag.String("tsidp", "", "TSIDP server URL (required)")
	)
	flag.Parse()

	if *tsidpURL == "" {
		slog.Error("missing required flag", "flag", "-tsidp")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := &tsnet.Server{
		Hostname: *hostname,
		Logf:     slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug).Printf,
	}
	defer srv.Close()

	ln, err := srv.Listen("tcp", ":80")
	if err != nil {
		slog.Error("failed to listen", "error", err)
		os.Exit(1)
	}
	defer ln.Close()

	status, err := srv.Up(ctx)
	if err != nil {
		slog.Error("failed to bring up tsnet", "error", err)
		os.Exit(1)
	}

	selfURL := "http://" + strings.TrimSuffix(status.Self.DNSName, ".")

	metadata, err := oauth.DiscoverMetadata(ctx, *tsidpURL)
	if err != nil {
		slog.Error("failed to discover OAuth metadata", "error", err)
		os.Exit(1)
	}

	handler := &profileHandler{
		httpClient:   &http.Client{Timeout: 10 * time.Second},
		introspector: oauth.NewIntrospector(metadata.IntrospectionEndpoint),
		selfURL:      selfURL,
	}

	mcpServer := mcp.NewServer(
		&mcp.Implementation{Name: serverName, Version: serverVersion},
		&mcp.ServerOptions{Logger: slog.Default()},
	)
	mcp.AddTool(mcpServer, &mcp.Tool{
		Name:        "get_profile",
		Description: "Returns the caller's Gravatar profile based on their identity.",
	}, handler.handle)

	mcpHandler := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return mcpServer },
		&mcp.StreamableHTTPOptions{Logger: slog.Default()},
	)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", handleHealth)
	mux.Handle("/", mcpHandler)

	slog.Info("gravatar server ready", "url", selfURL, "tsidp", *tsidpURL)

	server := &http.Server{Handler: mux}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			slog.Error("HTTP shutdown error", "error", err)
		}
	}()

	if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("HTTP serve error", "error", err)
		os.Exit(1)
	}
}

func handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "healthy", "server": serverName})
}
