// Package main implements a whoami MCP server that demonstrates identity delegation.
package main

import (
	"context"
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
	serverName    = "whoami-server"
	serverVersion = "0.1.0"
)

// WhoamiOutput is the response from the whoami tool.
type WhoamiOutput struct {
	Username string `json:"username,omitempty"`
	Subject  string `json:"subject,omitempty"`
	Audience string `json:"audience,omitempty"`
	Issuer   string `json:"issuer,omitempty"`
	Server   string `json:"server"`
}

type whoamiHandler struct {
	introspector *oauth.Introspector
	selfURL      string
}

func (h *whoamiHandler) handle(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, WhoamiOutput, error) {
	token := oauth.TokenFromHeader(req.Extra.Header)
	if token == "" {
		return nil, WhoamiOutput{}, fmt.Errorf("authentication required")
	}

	claims, err := h.introspector.Introspect(ctx, token)
	if err != nil {
		return nil, WhoamiOutput{}, fmt.Errorf("invalid token: %w", err)
	}

	if !claims.MatchesAudience(h.selfURL) {
		return nil, WhoamiOutput{}, fmt.Errorf("token audience mismatch")
	}

	output := WhoamiOutput{
		Username: claims.Username(),
		Subject:  claims.Subject(),
		Audience: claims.Audience(),
		Issuer:   claims.Issuer(),
		Server:   serverName,
	}

	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: fmt.Sprintf("You are: %s", output.Username)},
		},
	}, output, nil
}

func main() {
	slog.SetLogLoggerLevel(slog.LevelDebug)

	var (
		hostname = flag.String("hostname", "whoami-server", "Tailscale hostname")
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

	handler := &whoamiHandler{
		introspector: oauth.NewIntrospector(metadata.IntrospectionEndpoint),
		selfURL:      selfURL,
	}

	mcpServer := mcp.NewServer(
		&mcp.Implementation{Name: serverName, Version: serverVersion},
		&mcp.ServerOptions{Logger: slog.Default()},
	)
	mcp.AddTool(mcpServer, &mcp.Tool{
		Name:        "whoami",
		Description: "Returns the caller's identity as seen by this backend server.",
	}, handler.handle)

	mcpHandler := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return mcpServer },
		&mcp.StreamableHTTPOptions{Logger: slog.Default()},
	)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", handleHealth)
	mux.Handle("/", mcpHandler)

	slog.Info("whoami server ready", "url", selfURL, "tsidp", *tsidpURL)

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
