# TSIDP MCP Gateway Demo

A zero-trust MCP gateway using Tailscale's tsnet and TSIDP. The gateway and backends run as tsnet nodes on your tailnet - no localhost ports or manual network config needed.

Aggregates tools from multiple MCP backends and routes requests by tool name. Authentication uses TSIDP's OAuth flow with [Dynamic Client Registration](https://datatracker.ietf.org/doc/html/rfc7591) and [Token Exchange](https://datatracker.ietf.org/doc/html/rfc8693).

```
MCP Client → gateway → whoami-server   (whoami tool)
                     → gravatar-server (get_profile tool)
```

When you call `whoami`, the backend introspects your delegated token and returns your identity claims. When you call `get_profile`, it extracts your email and fetches your Gravatar profile.

## Setup

### 1. Run TSIDP

```bash
docker run -it --rm --name tsidp \
  -v tsidp-data:/data \
  -e TS_STATE_DIR=/data \
  -e TS_HOSTNAME=tsidp \
  -e TSIDP_ENABLE_STS=1 \
  -e TAILSCALE_USE_WIP_CODE=1 \
  ghcr.io/tailscale/tsidp:latest
```

### 2. Update ACL rules

Add an [ACL application grant](https://tailscale.com/kb/1537/grants-app-capabilities) to allow token exchange:

```json
{
  "src": ["*"],
  "dst": ["*"],
  "app": {
    "tailscale.com/cap/tsidp": [
      {
        "users": ["*"],
        "resources": ["*"],
        "allow_dcr": true
      }
    ]
  }
}
```

### 3. Build and run

```bash
# Build all
go build -o bin/ ./cmd/...

# Set TSIDP URL
export TSIDP_URL=https://tsidp.<your-tailnet>.ts.net

# Run backends (separate terminals, authorize each in Tailscale admin)
./bin/whoami-server -tsidp $TSIDP_URL
./bin/gravatar-server -tsidp $TSIDP_URL

# Run gateway with backend FQDNs (after backends are authorized)
./bin/gateway -tsidp $TSIDP_URL \
  -backend whoami=http://whoami-server.<your-tailnet>.ts.net \
  -backend gravatar=http://gravatar-server.<your-tailnet>.ts.net
```

You should see:
```
gateway ready url=http://mcp-gateway.<tailnet>.ts.net tsidp=https://tsidp.<tailnet>.ts.net backends=2
```

## Using with Claude Code

```bash
claude mcp add --transport http gateway http://mcp-gateway.<your-tailnet>.ts.net
```

Then use `/mcp` to authenticate with the server. After auth:

```
> Who am I?

> What's my Gravatar profile?
```

## How it works

1. **Client authenticates** - OAuth flow with TSIDP, gets access token for gateway
2. **Gateway routes** - Looks up which backend provides the requested tool
3. **Token exchange** - Exchanges client token for backend-scoped token (RFC 8693)
4. **Backend validates** - Introspects exchanged token, verifies audience, extracts identity

Everything runs on the tailnet as tsnet nodes.
