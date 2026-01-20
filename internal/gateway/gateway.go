// Package gateway implements an MCP gateway that aggregates multiple backends.
package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bilcus/tsidp-mcp-gateway-demo/internal/oauth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rs/cors"
)

const (
	serverName         = "tsidp-mcp-gateway"
	serverVersion      = "0.1.0"
	mcpProtocolVersion = "2024-11-05"
	jsonRPCVersion     = "2.0"
)

// Config holds gateway configuration.
type Config struct {
	SelfURL  string
	TSIDPURL string
	Backends map[string]string
	Logger   *slog.Logger
}

// Gateway aggregates multiple MCP backends behind a single endpoint.
type Gateway struct {
	config         Config
	tokenExchanger *oauth.TokenExchanger
	httpClient     *http.Client
	logger         *slog.Logger

	// Tool routing: toolName → backendName
	toolIndex map[string]string
	allTools  []any

	// Session management: clientSessionID → backendName → backendSessionID
	sessions   map[string]map[string]string
	sessionsMu sync.RWMutex
}

// New creates a new Gateway.
func New(cfg Config) *Gateway {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	return &Gateway{
		config:     cfg,
		httpClient: &http.Client{Timeout: 20 * time.Second},
		logger:     cfg.Logger,
		toolIndex:  make(map[string]string),
		sessions:   make(map[string]map[string]string),
	}
}

// Initialize sets up the gateway.
func (g *Gateway) Initialize(ctx context.Context) error {
	g.logger.Info("initializing gateway",
		"selfURL", g.config.SelfURL,
		"authServer", g.config.TSIDPURL,
		"backends", len(g.config.Backends),
	)

	// Discover OAuth metadata
	metadata, err := oauth.DiscoverMetadata(ctx, g.config.TSIDPURL)
	if err != nil {
		return fmt.Errorf("OAuth metadata discovery failed: %w", err)
	}

	if !slices.Contains(metadata.GrantTypesSupported, oauth.GrantTypeTokenExchange) {
		return fmt.Errorf("authorization server does not support token exchange")
	}

	// Register as OAuth client
	creds, err := oauth.RegisterClient(
		ctx,
		metadata.RegistrationEndpoint,
		"mcp-gateway-"+rand.Text(),
		"http://localhost/unused", // redirect_uri required by RFC 7591 but unused for token exchange
		[]string{oauth.GrantTypeTokenExchange},
	)
	if err != nil {
		return fmt.Errorf("OAuth client registration failed: %w", err)
	}

	g.tokenExchanger = oauth.NewTokenExchanger(metadata.TokenEndpoint, creds.ClientID, creds.ClientSecret)

	if err := g.initToolIndex(ctx); err != nil {
		g.logger.Warn("tool discovery partial failure", "error", err)
	}

	g.logger.Info("gateway ready", "tools", len(g.toolIndex))
	return nil
}

// Handler returns the HTTP handler.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", g.handleProtectedResource)
	mux.HandleFunc("GET /health", g.handleHealth)
	mux.HandleFunc("/", g.handleMCP)

	return cors.New(cors.Options{
		AllowOriginFunc:  func(origin string) bool { return true },
		AllowedMethods:   []string{"GET", "http.MethodPost", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Authorization", "Content-Type", "Accept", "Mcp-Session-Id"},
		AllowCredentials: true,
		MaxAge:           86400,
	}).Handler(mux)
}

// handleMCP handles all MCP protocol requests.
func (g *Gateway) handleMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Failed to read request", http.StatusBadRequest)
		return
	}

	var req struct {
		ID     any    `json:"id"`
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		g.writeError(w, nil, -32700, "Parse error")
		return
	}

	if req.Method == "initialize" {
		g.handleInitialize(w, req.ID)
		return
	}

	if strings.HasPrefix(req.Method, "notifications/") {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	switch req.Method {
	case "tools/list":
		g.writeResult(w, req.ID, map[string]any{"tools": g.allTools})
	case "tools/call":
		g.handleToolsCall(w, r, body, req.ID, req.Params.Name)
	default:
		g.writeError(w, req.ID, -32601, "Method not found: "+req.Method)
	}
}

// handleInitialize creates a new session.
func (g *Gateway) handleInitialize(w http.ResponseWriter, id any) {
	sessionID := rand.Text()

	g.sessionsMu.Lock()
	g.sessions[sessionID] = make(map[string]string)
	g.sessionsMu.Unlock()

	w.Header().Set("Mcp-Session-Id", sessionID)
	g.writeResult(w, id, map[string]any{
		"protocolVersion": mcpProtocolVersion,
		"capabilities":    map[string]any{"tools": map[string]any{}},
		"serverInfo":      map[string]any{"name": serverName, "version": serverVersion},
	})
}

// handleToolsCall proxies a tool call to the appropriate backend.
func (g *Gateway) handleToolsCall(w http.ResponseWriter, r *http.Request, body []byte, id any, toolName string) {
	clientSessionID := r.Header.Get("Mcp-Session-Id")
	if clientSessionID == "" {
		g.writeError(w, id, -32600, "Missing Mcp-Session-Id header")
		return
	}

	backendName := g.toolIndex[toolName]
	backendURL := g.config.Backends[backendName]
	if backendURL == "" {
		g.writeError(w, id, -32603, "No backend for tool: "+toolName)
		return
	}

	backendSessionID, err := g.ensureBackendSession(r.Context(), clientSessionID, backendName, backendURL)
	if err != nil {
		g.logger.Error("backend session failed", "backend", backendName, "error", err)
		g.writeError(w, id, -32603, "Backend init failed")
		return
	}

	backendReq, err := http.NewRequestWithContext(r.Context(), "http.MethodPost", backendURL, bytes.NewReader(body))
	if err != nil {
		g.writeError(w, id, -32603, "Request creation failed")
		return
	}
	backendReq.Header.Set("Content-Type", "application/json")
	backendReq.Header.Set("Accept", "application/json, text/event-stream")
	backendReq.Header.Set("Mcp-Session-Id", backendSessionID)

	// Token exchange
	if token := oauth.TokenFromHeader(r.Header); token != "" {
		if resp, err := g.tokenExchanger.Exchange(r.Context(), token, backendURL); err == nil {
			backendReq.Header.Set("Authorization", "Bearer "+resp.AccessToken)
		} else {
			g.logger.Error("token exchange failed", "backend", backendName, "error", err)
		}
	}

	// Proxy request and stream response
	resp, err := g.httpClient.Do(backendReq)
	if err != nil {
		g.writeError(w, id, -32603, "Backend error")
		return
	}
	defer resp.Body.Close()

	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil {
		g.logger.Error("failed to stream response", "error", err)
	}
}

// ensureBackendSession ensures a session exists with a backend.
func (g *Gateway) ensureBackendSession(ctx context.Context, clientSessionID, backendName, backendURL string) (string, error) {
	g.sessionsMu.RLock()
	if sessions := g.sessions[clientSessionID]; sessions != nil {
		if id, ok := sessions[backendName]; ok {
			g.sessionsMu.RUnlock()
			return id, nil
		}
	}
	g.sessionsMu.RUnlock()

	sessionID, err := g.initBackend(ctx, backendURL)
	if err != nil {
		return "", err
	}

	g.sessionsMu.Lock()
	if g.sessions[clientSessionID] == nil {
		g.sessions[clientSessionID] = make(map[string]string)
	}
	g.sessions[clientSessionID][backendName] = sessionID
	g.sessionsMu.Unlock()

	return sessionID, nil
}

// initBackend initializes a session with a backend.
func (g *Gateway) initBackend(ctx context.Context, backendURL string) (string, error) {
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": jsonRPCVersion,
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": mcpProtocolVersion,
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": serverName, "version": serverVersion},
		},
	})

	req, err := http.NewRequestWithContext(ctx, "http.MethodPost", backendURL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("backend status %d", resp.StatusCode)
	}

	sessionID := resp.Header.Get("Mcp-Session-Id")
	if sessionID == "" {
		return "", fmt.Errorf("no Mcp-Session-Id from backend")
	}
	return sessionID, nil
}

// initToolIndex discovers tools from all backends.
func (g *Gateway) initToolIndex(ctx context.Context) error {
	var ok bool
	for name, url := range g.config.Backends {
		tools, err := g.queryBackendTools(ctx, url)
		if err != nil {
			g.logger.Error("tool discovery failed", "backend", name, "error", err)
			continue
		}
		for _, tool := range tools {
			if m, isMap := tool.(map[string]any); isMap {
				if toolName, hasName := m["name"].(string); hasName {
					g.toolIndex[toolName] = name
				}
			}
		}
		g.allTools = append(g.allTools, tools...)
		ok = true
	}
	if !ok {
		return fmt.Errorf("all backends unavailable")
	}
	return nil
}

// queryBackendTools queries a backend for its tools using the MCP SDK client.
func (g *Gateway) queryBackendTools(ctx context.Context, backendURL string) ([]any, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	client := mcp.NewClient(&mcp.Implementation{Name: serverName, Version: serverVersion}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: backendURL}, nil)
	if err != nil {
		return nil, fmt.Errorf("connect failed: %w", err)
	}
	defer session.Close()

	result, err := session.ListTools(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("list tools failed: %w", err)
	}

	// Convert to []any for storage
	tools := make([]any, len(result.Tools))
	for i, t := range result.Tools {
		tools[i] = map[string]any{
			"name":        t.Name,
			"description": t.Description,
			"inputSchema": t.InputSchema,
		}
	}
	return tools, nil
}

// handleProtectedResource returns OAuth protected resource metadata.
func (g *Gateway) handleProtectedResource(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"resource":              g.config.SelfURL,
		"authorization_servers": []string{g.config.TSIDPURL},
	})
}

// handleHealth returns health status.
func (g *Gateway) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":  "healthy",
		"server":  serverName,
		"version": serverVersion,
		"tools":   len(g.toolIndex),
	})
}

func (g *Gateway) writeResult(w http.ResponseWriter, id, result any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": jsonRPCVersion, "id": id, "result": result})
}

func (g *Gateway) writeError(w http.ResponseWriter, id any, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": jsonRPCVersion, "id": id, "error": map[string]any{"code": code, "message": msg}})
}
