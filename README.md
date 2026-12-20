> **Cititec fork** of [WYRE-AI/threatlocker-mcp](https://github.com/WYRE-AI/threatlocker-mcp). Before changing anything, read
> [CITITEC-FORK.md](CITITEC-FORK.md): which changes go back to Wyre and which stay in this fork.

# ThreatLocker MCP Server

A Model Context Protocol (MCP) server that provides AI assistants with access to the ThreatLocker Portal API. Manage computers, approval requests, audit logs, and organizations through natural language interactions.

## Features

- **Stateless Architecture**: No session state required, fresh connections per request
- **Decision-Tree Navigation**: Navigate domains with `threatlocker_navigate`
- **Gateway Mode**: Multi-tenant support via HTTP headers
- **Elicitation Support**: Interactive prompts for missing parameters
- **Comprehensive Error Handling**: Detailed error messages and logging
- **Docker Support**: Production-ready containerization

## Tools

### Navigation
- `threatlocker_navigate` - Navigate to a domain to see available tools
- `threatlocker_status` - Check API connection status and available domains

### Computers
- `threatlocker_computers_list` - List computers with filters (search, group, pagination)
- `threatlocker_computers_get` - Get detailed computer information
- `threatlocker_computers_get_checkins` - Get computer checkin history
- `threatlocker_computers_agent_versions` - ThreatLocker agent versions across computers
- `threatlocker_computers_list_online` - Computers checked in right now

### Computer Groups
- `threatlocker_computer_groups_list` - List computer groups with filters
- `threatlocker_computer_groups_dropdown` - Get computer groups for dropdown selection
- `threatlocker_computer_groups_for_permit` - Groups an approval can target

### Applications and Policies
- `threatlocker_policies_get` - Get a policy (use the policyId on an audit row or request)
- `threatlocker_applications_get` - Get an application and its file rules
- `threatlocker_applications_research` - ThreatLocker research details for an application
- `threatlocker_applications_search` - Search applications by name
- `threatlocker_applications_matching` - Applications a file matches (hash, SHA256, path, certificate)
- `threatlocker_ringfence_get` - What a ringfenced application may reach
- `threatlocker_ringfence_legacy_check` - Whether applications or ringfence policies use the legacy format
- `threatlocker_ringfence_agent_version` - Agent version the current ringfencing needs
- `threatlocker_tags_list` / `threatlocker_tags_get` - Tags used in policies

### System Audit
- `threatlocker_system_audit_search` - The portal's own audit: sign-ins, approvals, policy and computer changes

### Approval Requests
- `threatlocker_approvals_list` - List approval requests with status filters
- `threatlocker_approvals_get` - Get detailed approval request information
- `threatlocker_approvals_pending_count` - Get count of pending approvals
- `threatlocker_approvals_get_permit_application` - Get permit application details
- `threatlocker_approvals_permit_preview` - Read only: show exactly what a permit (computer, group or organization) would send, without sending it
- `threatlocker_approvals_permit` - Approve a request for the requesting computer or a computer group (write; preview it first)
- `threatlocker_approvals_permit_org_wide` - Approve a request for every computer in its organization (write, marked destructive: it changes policy for the whole organization)
- `threatlocker_approvals_reject` - Reject a request, optionally emailing the requestor (write, marked destructive: a rejection cannot be undone from this server)
- `threatlocker_approvals_take_ownership` - Assign a request to the API user (write)

> **Troubleshooting:** if approval tools return an HTTP 401 / "Authentication failed" while audit tools work with the same key, the ThreatLocker API user/role lacks Approval Center permissions. An admin must grant them in the ThreatLocker portal; retrying will not help.

### Audit Log
- `threatlocker_audit_search` - Search audit log entries with filters. `searchText` is a path filter (ThreatLocker `fullPath`), not free text: it matches the file path and also each row's process path and created-by path, so a program's path also finds what that program did. Give a full path or use `*` wildcards (`*\setup.msi`). Filter by computer with `hostname`. Pass `childOrganizations: true` for computers in child organizations. Filter by result with `actionId` (1 Permit, 2 Deny, 3 Deny with option to request, 6 Ringfenced, 99 Any Deny; `onlyTrueDenies` / `simulateDeny` split enforced from monitor-only denies) and by `actionType` (execute, install, network, ...). `groupBys` counts rows by one or two fields, so `actionId: 2, groupBys: [6, 9]` breaks denies down by policy name and action type. These filters need the SDK release that adds them; older SDKs send only `actionType`
- `threatlocker_audit_get` - Get one audit log entry; pass `eActionLogId`, `sourceTableId` and `organizationId` straight from the `threatlocker_audit_search` row (`organizationId` is required for rows from child organizations; deprecated alias: `actionLogId`). HTTP 500 is reported as an actionable error: re-search and pass all three fields from the same row
- `threatlocker_audit_file_history` - Get audit history for a file. Requires `fullPath` and either `hostname` or `computerId`. For a computer in a child organization also pass `organizationId` (from its `threatlocker_computers_list` row); without it the result is empty. Needs `@wyre-ai/node-threatlocker` with `getFileHistory({ organizationId })` support

### Organizations
- `threatlocker_organizations_list_children` - List child organizations
- `threatlocker_organizations_get_auth_key` - **Returns a credential**: the agent installation auth key for the organization the configured credentials are scoped to, in plain text in the tool result. The key is never logged. Remove the tool with `THREATLOCKER_ALLOW_AUTH_KEY=false` (see Sensitive tools). Reports an explicit error instead of `{}` when ThreatLocker returns no JSON key, and returns text bodies with SDK 3.0.2
- `threatlocker_organizations_for_move_computers` - Get organizations for computer moves

Approval request, organization, computer, application and computer group IDs are GUIDs. A tool refuses an ID argument of any other shape before anything is sent to ThreatLocker.

## Configuration

### Environment Variables

#### Stdio Mode (Direct API Access)
```bash
THREATLOCKER_API_KEY=your_api_key_here
THREATLOCKER_ORGANIZATION_ID=your_org_id_here
MCP_TRANSPORT=stdio
```

#### Gateway Mode (Multi-tenant)
```bash
AUTH_MODE=gateway
MCP_TRANSPORT=http
MCP_HTTP_PORT=8080
# Required. The HTTP server exits non-zero if this is empty or a known
# placeholder (including the literal example below).
CONDUIT_S2S_SECRET=gateway-provisioned-secret
# Optional. Unset binds 127.0.0.1. The container image sets 0.0.0.0.
# MCP_HTTP_HOST=127.0.0.1
# Optional. Narrows how old or how far ahead the X-Gateway-S2S timestamp may
# be (whole seconds, 1-300; default 300, the gateway's own window).
# CONDUIT_S2S_MAX_SKEW_SECONDS=60
```

`CONDUIT_S2S_SECRET` is required for the HTTP transport. The process logs an error and exits non-zero when it is unset. A known placeholder value (`changeme`, `secret`, `your-s2s-secret`, `gateway-provisioned-secret`, `dev-secret` and similar) is refused the same way, also together with `MCP_ALLOW_INSECURE_DEV=1`; generate a secret with `openssl rand -hex 32`. For local development only, `MCP_ALLOW_INSECURE_DEV=1` starts the server without a secret and logs a loud warning; do not set that flag in production. The secret is never written to the logs.

When `MCP_HTTP_HOST` is unset, the server binds `127.0.0.1`. The Dockerfile sets `MCP_HTTP_HOST=0.0.0.0` so the process listens inside the container; publish that port on localhost. With `MCP_ALLOW_INSECURE_DEV=1` and no secret, nothing authenticates the caller, so the server always binds `127.0.0.1`: `MCP_HTTP_HOST` is ignored (a warning is logged when it names another address). In a container that means the port cannot be reached from outside the container.

#### Gateway Mode Headers
When running in gateway mode, include these headers with each request:
- `X-Gateway-S2S`: Service-to-service proof from the gateway (`t=<unix>,v1=<hmac>`). Requests without a valid header are rejected with 401 when `CONDUIT_S2S_SECRET` is set. The proof shows that the sender holds the secret and when the header was minted; it is not tied to one request, so keep the port reachable by the gateway only. The timestamp must be within 300 s of this server's clock; `CONDUIT_S2S_MAX_SKEW_SECONDS` (1-300) narrows that, and a value outside that range is ignored with a warning.
- `X-Threatlocker-Api-Key`: Your ThreatLocker API key (required). A request without it is rejected with 401 and does not fall back to `THREATLOCKER_API_KEY`.
- `X-Threatlocker-Organization-Id`: Your organization ID (optional; the API defaults to the key's primary organization)

`/health` and `/healthz` stay unauthenticated and do not read credentials. The stdio transport does not use `CONDUIT_S2S_SECRET`.

### Sensitive tools
```bash
# Default (unset): threatlocker_organizations_get_auth_key is available.
# false or 0: the tool is not listed and a direct call is refused.
THREATLOCKER_ALLOW_AUTH_KEY=false
```

`threatlocker_organizations_get_auth_key` returns an organisation's agent installation key, which is a credential. Leave the switch unset where the host already limits the tool to the people who need it; set it to `false` (or `0`) anywhere else. Any other value keeps the tool.

### Logging
```bash
LOG_LEVEL=debug|info|warn|error  # Default: info
```

## Local Development

1. Clone the repository:
```bash
git clone https://github.com/WYRE-AI/threatlocker-mcp.git
cd threatlocker-mcp
```

2. Install dependencies:
```bash
npm install
```

3. Set environment variables:
```bash
cp .env.example .env
# Edit .env with your ThreatLocker credentials
```

4. Build and run:
```bash
npm run build
npm start

# Or for development with hot reload:
npm run dev
```

5. Test the server:
```bash
# Stdio mode
echo '{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}' | npm start

# HTTP mode. CONDUIT_S2S_SECRET is required unless you set
# MCP_ALLOW_INSECURE_DEV=1 (local development only; logs a loud warning).
# The server binds 127.0.0.1 unless MCP_HTTP_HOST is set (always 127.0.0.1
# with MCP_ALLOW_INSECURE_DEV=1). Placeholder secrets are refused.
MCP_TRANSPORT=http AUTH_MODE=gateway CONDUIT_S2S_SECRET="$(openssl rand -hex 32)" npm run start:http
curl http://127.0.0.1:8080/health
```

## Docker

### Using Docker Compose

```bash
# Required. Compose will not start if this is unset or empty.
export CONDUIT_S2S_SECRET=gateway-provisioned-secret

# Pull and run latest image. The published port is 127.0.0.1:8080.
docker compose up -d

# Or build locally
docker compose -f docker-compose.dev.yml up --build
```

### Using Docker directly

```bash
# Gateway mode (recommended). The container listens on 0.0.0.0 inside
# the network namespace; publish it on localhost only. The process
# exits if CONDUIT_S2S_SECRET is empty.
docker run -d \
  --name threatlocker-mcp \
  -p 127.0.0.1:8080:8080 \
  -e AUTH_MODE=gateway \
  -e CONDUIT_S2S_SECRET=gateway-provisioned-secret \
  ghcr.io/wyre-ai/threatlocker-mcp:latest

# Stdio mode
docker run -d \
  --name threatlocker-mcp \
  -e THREATLOCKER_API_KEY=your_key \
  -e THREATLOCKER_ORGANIZATION_ID=your_org_id \
  -e MCP_TRANSPORT=stdio \
  ghcr.io/wyre-ai/threatlocker-mcp:latest
```

## Architecture

### Directory Structure
```
src/
├── domains/           # Domain-specific handlers
│   ├── computers.ts
│   ├── computer_groups.ts
│   ├── approval_requests.ts
│   ├── audit_log.ts
│   ├── organizations.ts
│   ├── navigation.ts
│   └── index.ts
├── utils/             # Utilities
│   ├── client.ts      # ThreatLocker API client
│   ├── logger.ts      # Structured logging
│   ├── types.ts       # TypeScript types
│   ├── server-ref.ts  # Server reference for elicitation
│   └── elicitation.ts # Interactive prompts
├── server.ts          # MCP server creation
├── index.ts           # Stdio transport entry
└── http.ts            # HTTP transport entry
```

### Design Patterns
- **Domain Handlers**: Each API area has its own handler with `getTools()` and `handleCall()`
- **Lazy Loading**: Domain handlers are imported on-demand
- **Fresh Connections**: New server instance per HTTP request for stateless operation
- **Credential Invalidation**: Client is reset when credentials change
- **Elicitation Framework**: Interactive prompts for missing parameters

## License

Apache-2.0 - see [LICENSE](LICENSE) for details.