// Package main implements the MCP gateway entry point.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bilcus/tsidp-mcp-gateway-demo/internal/gateway"
	"tailscale.com/tsnet"
)

func main() {
	slog.SetLogLoggerLevel(slog.LevelDebug)

	var (
		hostname = flag.String("hostname", "mcp-gateway", "Tailscale hostname")
		tsidpURL = flag.String("tsidp", "", "TSIDP server URL (required)")
		backends []string
	)
	flag.Func("backend", "Backend server in name=url format (can be repeated)", func(s string) error {
		backends = append(backends, s)
		return nil
	})
	flag.Parse()

	if *tsidpURL == "" {
		slog.Error("missing required flag", "flag", "-tsidp")
		os.Exit(1)
	}

	backendMap, err := parseBackends(backends)
	if err != nil {
		slog.Error("invalid backend configuration", "error", err)
		os.Exit(1)
	}

	if len(backendMap) == 0 {
		slog.Error("missing required flag", "flag", "-backend")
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

	cfg := gateway.Config{
		SelfURL:  selfURL,
		TSIDPURL: *tsidpURL,
		Backends: backendMap,
		Logger:   slog.Default(),
	}

	gw := gateway.New(cfg)
	if err := gw.Initialize(ctx); err != nil {
		slog.Error("failed to initialize gateway", "error", err)
		os.Exit(1)
	}

	server := &http.Server{Handler: gw.Handler()}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			slog.Error("HTTP shutdown error", "error", err)
		}
	}()

	slog.Info("gateway ready",
		"url", selfURL,
		"tsidp", *tsidpURL,
		"backends", len(backendMap),
	)

	if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("HTTP serve error", "error", err)
		os.Exit(1)
	}
}

func parseBackends(backends []string) (map[string]string, error) {
	result := make(map[string]string)
	for _, b := range backends {
		parts := strings.SplitN(b, "=", 2)
		if len(parts) != 2 {
			return nil, errors.New("invalid format, expected name=url: " + b)
		}
		name := strings.TrimSpace(parts[0])
		url := strings.TrimSpace(parts[1])
		if name == "" || url == "" {
			return nil, errors.New("name and url cannot be empty: " + b)
		}
		if _, exists := result[name]; exists {
			return nil, errors.New("duplicate backend name: " + name)
		}
		result[name] = url
	}
	return result, nil
}
