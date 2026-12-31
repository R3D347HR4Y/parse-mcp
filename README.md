# Parse MCP Server 🗄️

An [MCP (Model Context Protocol)](https://modelcontextprotocol.io/) server that enables AI agents to interact with [Parse Server](https://github.com/parse-community/parse-server) instances. Explore databases, query classes, troubleshoot issues, and safely modify data through natural language.

By **Eliott Guillaumin**

[![Docker Hub](https://img.shields.io/docker/v/purpleshow/parse-mcp-server?label=Docker%20Hub&logo=docker&sort=semver)](https://hub.docker.com/r/purpleshow/parse-mcp-server)
[![Docker Pulls](https://img.shields.io/docker/pulls/purpleshow/parse-mcp-server?logo=docker)](https://hub.docker.com/r/purpleshow/parse-mcp-server)
[![GitHub](https://img.shields.io/github/license/R3D347HR4Y/parse-mcp)](https://github.com/R3D347HR4Y/parse-mcp/blob/main/LICENSE)
[![Node Version](https://img.shields.io/badge/node-20.19%2B-green.svg?logo=node.js)](https://nodejs.org)

## Features

- 🔍 **Database Exploration** - Discover schemas, classes, and relationships
- 📊 **Querying** - Full Parse query support with filters, sorting, pagination
- 🔗 **Relations** - Query and manage Pointer and Relation fields
- ✏️ **CRUD Operations** - Create, read, update, delete objects (with safety prompts)
- 📦 **Batch Operations** - Bulk create, update, and delete
- ☁️ **Cloud Functions** - Execute Parse Cloud Code
- 📈 **Aggregation** - MongoDB-style aggregation pipelines
- 🔐 **Roles & Users** - Query users and roles
- 🛡️ **Safety First** - Built-in prompts to ask permission before modifications

## Quick Start

### Prerequisites

- Node.js 20.19+, 22.13+ or 24.1+ (or Docker)
- A Parse Server instance with valid credentials

### Installation

```bash
# Clone the repository
git clone https://github.com/R3D347HR4Y/parse-mcp.git
cd parse-mcp

# Install dependencies
npm install

# Build
npm run build
```

**Or use Docker (recommended):**

```bash
docker pull purpleshow/parse-mcp-server:latest
```

### Environment Variables

#### Parse Server Configuration

| Variable           | Required | Description                                              |
| ------------------ | -------- | -------------------------------------------------------- |
| `PARSE_SERVER_URL` | ✅       | Parse Server URL (e.g., `https://parseapi.back4app.com`) |
| `PARSE_APP_ID`     | ✅       | Your Parse Application ID                                |
| `PARSE_MASTER_KEY` | ⚠️       | Master Key for admin operations (schema access, config)  |
| `PARSE_JS_KEY`     | ❌       | JavaScript Key (optional)                                |
| `PARSE_REST_KEY`   | ❌       | REST API Key (optional)                                  |

#### MCP Transport Configuration

| Variable        | Default   | Description                                |
| --------------- | --------- | ------------------------------------------ |
| `MCP_TRANSPORT` | `http`    | Transport mode: `http` or `stdio`          |
| `MCP_PORT`      | `3000`    | HTTP server port (only for HTTP transport) |
| `MCP_HOST`      | `0.0.0.0` | HTTP server host (only for HTTP transport) |

#### Security Configuration

HTTP mode **refuses to start without at least one member key** (see [Security](#security)).

| Variable                    | Default          | Description |
| --------------------------- | ---------------- | ----------- |
| `MCP_AUTH_TOKEN_SHA256`     | –                | Comma-separated `name:role:sha256hex` digests of accepted bearer tokens (role `ro` or `rw`, default `ro`). Recommended: the server never holds the token itself |
| `MCP_AUTH_TOKENS`           | –                | Comma-separated `name:role:token` (≥ 32 chars). Must differ from the master key |
| `MCP_ALLOW_NO_AUTH`         | `false`          | Run HTTP mode without auth. Local development only |
| `MCP_READ_ONLY`             | `false`          | Ceiling for everyone: hide and refuse every tool that writes data, schema, CLPs or config, or runs cloud functions; refuse `$out` / `$merge` stages. Per-caller roles can only restrict further |
| `MCP_BLOCKED_CLASSES`       | –                | Classes no tool may touch, even nested in a query (`$inQuery`, `$select`, `$lookup`, ...). Use `_Session` when sharing access |
| `MCP_DISABLED_TOOLS`        | –                | Tools to hide |
| `MCP_ENABLED_TOOLS`         | –                | When set, only these tools are exposed |
| `MCP_REDACTED_FIELDS`       | built-in list    | Extra field names replaced by `[REDACTED]` in results. Default: `sessionToken`, `authData`, `password`, ... `none` empties this list; `_`-prefixed Parse internals are redacted regardless |
| `MCP_ALLOWED_HOSTS`         | –                | Accepted `Host` headers on `/mcp` (DNS-rebinding protection) |
| `MCP_ALLOWED_ORIGINS`       | –                | Accepted browser `Origin`s. A request carrying any other `Origin` is refused |
| `MCP_TRUST_PROXY`           | `false`          | Express `trust proxy`: number of proxies in front (e.g. `1` behind Traefik) |
| `MCP_RATE_LIMIT_PER_MINUTE` | `120`            | Requests per minute per token and IP (`0` disables) |
| `MCP_AUTH_FAILURE_LIMIT`    | `10`             | Failed auth attempts per IP per 15 min before `429` |
| `MCP_MAX_BODY_SIZE`         | `1mb`            | Maximum JSON body |
| `MCP_AGGREGATE_MAX_RESULTS` | `1000`           | `$limit` appended to every aggregation pipeline |
| `MCP_MAX_RESULT_BYTES`      | `2000000`        | Tool results larger than this are refused |

#### OAuth Configuration

| Variable                       | Default                | Description |
| ------------------------------ | ---------------------- | ----------- |
| `MCP_OAUTH_ENABLED`            | `false`                | Enable the OAuth 2.1 authorization server (login page: members paste their key) |
| `MCP_PUBLIC_URL`               | –                      | Public origin, e.g. `https://mcp.example.com` (https required) |
| `MCP_OAUTH_SECRET`             | –                      | ≥ 32 random chars. Seals clients, codes and tokens; changing it signs everyone out |
| `MCP_OAUTH_REDIRECT_URIS`      | Claude's callbacks     | Redirect URIs clients may register (`https://claude.ai/api/mcp/auth_callback`, `https://claude.com/api/mcp/auth_callback`) |
| `MCP_OAUTH_ALLOW_LOOPBACK`     | `true`                 | Also accept `http://localhost` / `127.0.0.1` redirect URIs (Claude Code) |
| `MCP_OAUTH_ACCESS_TOKEN_TTL`   | `3600`                 | Access token lifetime (s) |
| `MCP_OAUTH_REFRESH_TOKEN_TTL`  | `2592000`              | Refresh token lifetime (s) |
| `MCP_OAUTH_MAX_SESSION`        | `2592000`              | Hard limit after the key was pasted (s); refreshing never extends past it |
| `MCP_OAUTH_NOT_BEFORE`         | –                      | ISO date: tokens issued earlier are rejected (global sign-out) |

**⚠️ Important:** The Master Key grants full access to your database. Only use it when necessary and never expose it publicly.

## Setup Guides

### HTTP Mode (Default - Recommended for Remote/Docker)

The server runs as an HTTP server by default, making it easy to deploy remotely or in containers.

```bash
# Start the HTTP server (default port 3000)
PARSE_SERVER_URL="https://your-server.com/parse" \
PARSE_APP_ID="your-app-id" \
PARSE_MASTER_KEY="your-master-key" \
MCP_AUTH_TOKENS="me:$(openssl rand -hex 32)" \
npm start

# Or specify a custom port
MCP_PORT=8080 npm start
```

The server exposes:

- `POST /mcp` - MCP Streamable HTTP endpoint (stateless: no session, any replica can answer). Requires `Authorization: Bearer <token>`
- `GET /health` - Health check endpoint (unauthenticated, returns only `{"status":"ok"}`)

### Cursor IDE (stdio mode)

For local Cursor IDE integration, use stdio mode. Add to your Cursor settings (`.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "parse": {
      "command": "node",
      "args": ["/path/to/parse-mcp-server/dist/index.js"],
      "env": {
        "MCP_TRANSPORT": "stdio",
        "PARSE_SERVER_URL": "https://your-parse-server.com/parse",
        "PARSE_APP_ID": "your-app-id",
        "PARSE_MASTER_KEY": "your-master-key"
      }
    }
  }
}
```

### Claude Desktop (stdio mode)

Add to your Claude Desktop config (`claude_desktop_config.json`):

**macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`  
**Windows:** `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "parse": {
      "command": "node",
      "args": ["/path/to/parse-mcp-server/dist/index.js"],
      "env": {
        "MCP_TRANSPORT": "stdio",
        "PARSE_SERVER_URL": "https://your-parse-server.com/parse",
        "PARSE_APP_ID": "your-app-id",
        "PARSE_MASTER_KEY": "your-master-key"
      }
    }
  }
}
```

### Running Directly

```bash
# HTTP mode (default) - starts an HTTP server
PARSE_SERVER_URL="https://your-parse-server.com/parse" \
PARSE_APP_ID="your-app-id" \
PARSE_MASTER_KEY="your-master-key" \
node dist/index.js

# stdio mode - for local IDE integration
MCP_TRANSPORT=stdio \
PARSE_SERVER_URL="https://your-parse-server.com/parse" \
PARSE_APP_ID="your-app-id" \
PARSE_MASTER_KEY="your-master-key" \
node dist/index.js
```

### Docker Deployment

Use the pre-built image from Docker Hub:

```bash
# Pull the image
docker pull purpleshow/parse-mcp-server:latest

# Run in HTTP mode (default) - exposes port 3000
docker run -d \
  -p 3000:3000 \
  -e PARSE_SERVER_URL="https://your-parse-server.com/parse" \
  -e PARSE_APP_ID="your-app-id" \
  -e PARSE_MASTER_KEY="your-master-key" \
  -e MCP_AUTH_TOKENS="me:$(openssl rand -hex 32)" \
  purpleshow/parse-mcp-server:latest

# The MCP server is now available at http://localhost:3000/mcp
# Health check: http://localhost:3000/health
```

Or build from source:

```bash
docker build -t parse-mcp-server .
```

#### Using Docker with stdio mode (for Cursor/Claude)

For local IDE integration via stdio:

```json
{
  "mcpServers": {
    "parse": {
      "command": "docker",
      "args": [
        "run",
        "-i",
        "--rm",
        "-e",
        "MCP_TRANSPORT=stdio",
        "-e",
        "PARSE_SERVER_URL=https://your-parse-server.com/parse",
        "-e",
        "PARSE_APP_ID=your-app-id",
        "-e",
        "PARSE_MASTER_KEY=your-master-key",
        "purpleshow/parse-mcp-server:latest"
      ]
    }
  }
}
```

### Back4App Setup

For [Back4App](https://www.back4app.com/) hosted Parse Server:

```json
{
  "mcpServers": {
    "parse": {
      "command": "node",
      "args": ["/path/to/parse-mcp-server/dist/index.js"],
      "env": {
        "PARSE_SERVER_URL": "https://parseapi.back4app.com",
        "PARSE_APP_ID": "your-back4app-app-id",
        "PARSE_MASTER_KEY": "your-back4app-master-key",
        "PARSE_JS_KEY": "your-back4app-js-key"
      }
    }
  }
}
```

Find your keys in Back4App Dashboard → App Settings → Security & Keys.

## Available Tools

### Connection & Health

| Tool               | Description                               |
| ------------------ | ----------------------------------------- |
| `check_connection` | Verify Parse Server connection and health |

### Schema Exploration

| Tool               | Description                                       |
| ------------------ | ------------------------------------------------- |
| `get_all_schemas`  | Get schemas for all classes (requires Master Key) |
| `get_class_schema` | Get schema for a specific class                   |

### Data Exploration

| Tool                 | Description                                                  |
| -------------------- | ------------------------------------------------------------ |
| `get_sample_objects` | Get sample objects from a class to understand data structure |
| `query_class`        | Query objects with filters, sorting, pagination              |
| `count_objects`      | Count objects matching a query                               |
| `get_object_by_id`   | Get a specific object by ID                                  |

### Relations

| Tool                   | Description                       |
| ---------------------- | --------------------------------- |
| `query_relation`       | Query objects in a Relation field |
| `add_to_relation`      | Add objects to a Relation ⚠️      |
| `remove_from_relation` | Remove objects from a Relation ⚠️ |

### CRUD Operations

| Tool            | Description                  |
| --------------- | ---------------------------- |
| `create_object` | Create a new object ⚠️       |
| `update_object` | Update an existing object ⚠️ |
| `delete_object` | Delete an object ⚠️ 🔴       |

### Batch Operations

| Tool           | Description                   |
| -------------- | ----------------------------- |
| `batch_create` | Create multiple objects ⚠️    |
| `batch_update` | Update multiple objects ⚠️    |
| `batch_delete` | Delete multiple objects ⚠️ 🔴 |

### Users & Roles

| Tool             | Description                  |
| ---------------- | ---------------------------- |
| `query_users`    | Query the \_User class       |
| `get_roles`      | Get all defined roles        |
| `get_role_users` | Get users in a specific role |

### Cloud Code

| Tool                 | Description                      |
| -------------------- | -------------------------------- |
| `run_cloud_function` | Execute a Cloud Code function ⚠️ |

### Aggregation

| Tool              | Description                                                             |
| ----------------- | ----------------------------------------------------------------------- |
| `group_class`     | Group, count, sum and average objects, for every role (needs Master Key) |
| `aggregate_class` | Run free aggregation pipelines, `rw` only (requires Master Key)         |

### Troubleshooting

| Tool                     | Description                                  |
| ------------------------ | -------------------------------------------- |
| `validate_pointer`       | Check if a pointer references a valid object |
| `find_orphaned_pointers` | Find broken pointer references in a class    |
| `get_class_statistics`   | Get statistics about a class                 |

### Configuration

| Tool            | Description                   |
| --------------- | ----------------------------- |
| `get_config`    | Get Parse Config values       |
| `update_config` | Update Parse Config values ⚠️ |

**Legend:**

- ⚠️ = Modifies data (asks for permission)
- 🔴 = Destructive operation (extra caution)

## Usage Examples

### Exploring a Database

```
You: "What classes exist in this Parse database and what data do they contain?"

AI: Let me check the connection and explore the schema...
[Uses check_connection, get_all_schemas, get_sample_objects for each class]
```

### Querying Data

```
You: "Find all users who signed up in the last 7 days and have verified their email"

AI: I'll query the _User class with those filters...
[Uses query_class with date and emailVerified constraints]
```

### Troubleshooting

```
You: "Some of our Order objects seem to have broken user references"

AI: I'll scan the Order class for orphaned user pointers...
[Uses find_orphaned_pointers on the "user" field]
```

### Safe Data Modification

```
You: "Update all products in category 'Electronics' to have a 10% discount"

AI: I found 47 products in the Electronics category. Here are some examples:
[Shows sample products]

Do you want me to proceed with updating all 47 products to add a 10% discount?

You: "Yes, go ahead"

AI: Updating products...
[Uses batch_update with user permission]
```

## Recommended Workflow

When working with an unfamiliar database, the AI should follow this workflow:

1. **Check Connection** → `check_connection`
2. **Get Schema Overview** → `get_all_schemas`
3. **Sample Key Classes** → `get_sample_objects` for each relevant class
4. **Understand Statistics** → `get_class_statistics` for important classes
5. **Query as Needed** → `query_class` with appropriate filters
6. **Ask Permission** → Before any write operations

The AI has built-in prompts that guide it through this workflow and remind it to always ask permission before modifying data.

## Query Syntax

The `query_class` tool supports Parse query syntax. Here are examples:

### Basic Equality

```json
{ "status": "active" }
```

### Comparison Operators

```json
{
  "score": { "$gt": 100 },
  "age": { "$gte": 18, "$lte": 65 }
}
```

### Array Operations

```json
{
  "tags": { "$in": ["featured", "sale"] },
  "category": { "$nin": ["deprecated", "hidden"] }
}
```

### Logical Operators

```json
{
  "$or": [{ "status": "active" }, { "featured": true }]
}
```

### Pointer Matching

```json
{
  "author": {
    "__type": "Pointer",
    "className": "_User",
    "objectId": "abc123"
  }
}
```

### Regular Expressions

```json
{
  "email": { "$regex": "@company\\.com$", "$options": "i" }
}
```

### Field Existence

```json
{
  "profilePicture": { "$exists": true }
}
```

## Grouping

`group_class` answers "how many X per Y" without a pipeline. How many pros have at least 8 bookings (read `totalGroups`):

```json
{ "className": "Booking", "groupBy": ["pro"], "having": { "count": { "$gte": 8 } }, "limit": 1 }
```

Revenue per month and per status:

```json
{
  "className": "Booking",
  "groupBy": [{ "field": "createdAt", "by": "month" }, "status"],
  "metrics": [{ "op": "sum", "field": "price" }],
  "timezone": "Europe/Paris"
}
```

Filters use a subset of the query constraints, without subqueries (`$inQuery`), `$regex`, arrays or objects.

## Aggregation Pipeline

The `aggregate_class` tool supports MongoDB-style aggregation:

```json
[
  { "$match": { "status": "completed" } },
  {
    "$group": {
      "_id": "$category",
      "total": { "$sum": "$amount" },
      "count": { "$sum": 1 },
      "avgAmount": { "$avg": "$amount" }
    }
  },
  { "$sort": { "total": -1 } },
  { "$limit": 10 }
]
```

## Security

The master key bypasses every ACL and CLP. Exposing this server over HTTP means anyone holding an MCP token gets
master-key access through the tools it exposes, so the HTTP mode is locked down:

- **Fail-closed**: HTTP mode does not start without member keys, nor with any invalid setting.
- **Roles per person**: every member key is `ro` (read tools only) or `rw` (read and write).
  For a `ro` caller, write tools and `aggregate_class` disappear from `tools/list` and are refused if called anyway.
  They get `group_class`: the caller gives fields and operators, checked against the class schema and a short list,
  and the server builds the pipeline.
  `MCP_READ_ONLY=true` makes everyone `ro`; `MCP_DISABLED_TOOLS` applies to every role.
- **Parse internal and credential fields**, for every role: any argument key, field path or `$reference` with a
  segment starting with `_` (`_hashed_password`, `_perishable_token`, `_email_verify_token`, `_auth_data_*`...),
  and the public names Parse maps onto them (`sessionToken`, `password`, `authData.*` except `authData.<provider>.id`),
  is refused in `where`, `keys`, `order`, `include`, `pointerField`, `$select`, pipelines (`localField`, `$$var.x`,
  `$joined.x`...) and writes. Allowed: `_id`, `__type`, `__op`, `_p_*`, `_created_at`, `_updated_at`. Every
  `_`-prefixed field is redacted from results. Without this, the master key lets a caller read password-reset tokens
  or test guesses against them, and take over app accounts.
- **Forbidden operators**, for every role: `$out`, `$merge` (they would write collections and bypass disabled tools),
  `$function`, `$accumulator`, `$where` (JavaScript inside MongoDB), `$getField`, `$setField`, `$unsetField`,
  `$objectToArray`, `$$ROOT`, `$$CURRENT` (they reach fields by computed name), `$facet` (one output document could
  hold a whole class). Pipelines must be arrays and get a final `$limit` (`MCP_AGGREGATE_MAX_RESULTS`); results over
  `MCP_MAX_RESULT_BYTES` are refused. JSON-RPC batches are refused, so one request is one call for rate limiting.
- **Static bearer tokens**: compared as SHA-256 digests in constant time, ≥ 32 characters, distinct from the master
  key. Each token has a name and a role, logged with every call, and can be revoked separately.
- **OAuth 2.1** (see below), for connectors that cannot send a header: members log in with the same personal key.
- **Blocked classes** (`MCP_BLOCKED_CLASSES=_Session`): arguments are scanned in depth, so a blocked class cannot be
  reached through a nested subquery or a `$lookup`. `_Session` holds live session tokens: reading it lets anyone
  impersonate any user.
- **Redaction**: session tokens, `authData`, password hashes and reset/verification tokens are removed from results.
- **HTTP hardening**: `Host` allow-list, `Origin` refused unless allow-listed, per-token rate limit, per-IP throttling of
  failed auth, body size limit, security headers, no stack traces in responses, `/health` reveals nothing.
- **Stateless transport**: one MCP server instance per request, so concurrent clients never share state.
- **Audit log**: one JSON line on stderr per tool call (`client`, `ip`, `tool`, `className`, `objectId`, `status`,
  `ms`) and per failed auth. Arguments and results are not logged.
- **Container**: non-root numeric UID, read-only root filesystem compatible, npm removed from the runtime image.

Generate a token and its digest:

```bash
TOKEN=$(openssl rand -hex 32)                       # share this with the team (password manager)
printf %s "$TOKEN" | sha256sum | cut -d' ' -f1      # put "team:ro:<digest>" in MCP_AUTH_TOKEN_SHA256
```

Entries are `name:role:digest`, e.g. `alice:rw:<digest>,support:ro:<digest>`. To rotate: add the new digest next
to the old one, redeploy, distribute, then remove the old one.

### OAuth

claude.ai and Claude Desktop custom connectors cannot send a static header: they only speak OAuth. With
`MCP_OAUTH_ENABLED=true` the server is also an OAuth 2.1 authorization server following the
[MCP authorization spec](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization) (protected
resource metadata, authorization server metadata, dynamic client registration, PKCE S256, refresh tokens,
`WWW-Authenticate` discovery). There is no identity provider: the login page asks for the member's personal key.

```
Claude ──/register, /authorize──▶ parse-mcp login page ◀── member pastes their key (once)
       ◀──code (60 s, single use)── /oauth/login         key ∈ MCP_AUTH_TOKEN_SHA256 ? member + role : 401
       ──/token (PKCE)──▶ access + refresh tokens ──▶ POST /mcp
```

- **Who gets in**: whoever holds a member key, nobody else. Tokens carry the member name and a fingerprint of their
  key, both checked on every request: removing a member or rotating their key cuts their sessions at the next
  rollout, and the role is always the current one.
- **Which clients**: dynamic registration only accepts Claude's callback URLs and loopback URLs
  (`MCP_OAUTH_REDIRECT_URIS`), so an authorization code can never be sent to a third-party site.
- **Codes and tokens**: authorization codes live 60 s, are single-use (per replica), bound to the client, the
  redirect URI and the PKCE challenge. Access tokens are bound to this resource (`aud`) and the client; refresh
  tokens to the client. A code, refresh token or client ID cannot be used as an access token.
- **No database**: registered clients, pending logins, codes and tokens are AES-256-GCM blobs sealed with a key
  derived from `MCP_OAUTH_SECRET`, so any replica serves any request. `MCP_OAUTH_NOT_BEFORE` (or a new secret) signs
  everyone out.
- **Sessions**: end `MCP_OAUTH_MAX_SESSION` after the key was pasted, whatever the refreshes.
- **Login page**: strict CSP, no framing, no client-chosen text (only the redirect host), a warning to paste the key
  only after clicking *Connect* yourself, 20 attempts per IP per 15 min, failed attempts logged. Set
  `MCP_OAUTH_ALLOW_LOOPBACK=false` when nobody uses the OAuth flow from Claude Code.

## Deploy on k3s

A Helm chart lives in [`deploy/helm/parse-mcp`](deploy/helm/parse-mcp). It targets k3s with its bundled Traefik
(`traefik.io/v1alpha1` CRDs) and ships: a hardened Deployment (non-root, read-only root FS, all capabilities
dropped, seccomp, no service-account token), a NetworkPolicy (inbound from Traefik only, outbound DNS + Parse
port), an IngressRoute publishing **only** `/mcp`, Traefik middlewares (rate limit, in-flight limit, security
headers, optional IP allow-list), an optional cert-manager `Certificate`, and a PodDisruptionBudget.

```bash
NS=parse-mcp
kubectl create namespace $NS

TOKEN=$(openssl rand -hex 32)
kubectl -n $NS create secret generic parse-mcp \
  --from-literal=PARSE_MASTER_KEY='<master key>' \
  --from-literal=MCP_AUTH_TOKEN_SHA256="team:ro:$(printf %s "$TOKEN" | sha256sum | cut -d' ' -f1)"

helm upgrade --install parse-mcp deploy/helm/parse-mcp -n $NS \
  --set image.tag=<version> \
  --set parse.serverUrl=https://your-parse-server.com/parse \
  --set parse.appId=<app id> \
  --set existingSecret=parse-mcp \
  --set 'ingress.hosts[0]=mcp.example.com'
```

For claude.ai / Desktop connectors, add `--set oauth.enabled=true --set oauth.publicUrl=https://mcp.example.com`
and a `MCP_OAUTH_SECRET` key (`openssl rand -hex 32`) in the secret. The IngressRoute then also publishes the OAuth
endpoints.

TLS options (`ingress.tls`): cert-manager (default, `ClusterIssuer` `letsencrypt-prod`), a Traefik ACME
`certResolver`, or TLS terminated by a proxy in front of the cluster (`ingress.entryPoints=[web]`,
`ingress.tls.enabled=false`, and `security.trustProxy` = number of proxies). See
[`values.yaml`](deploy/helm/parse-mcp/values.yaml) for every option.

### Connecting clients

claude.ai / Claude Desktop (OAuth enabled): Settings → Connectors → *Add custom connector* →
`https://mcp.example.com/mcp`, then *Connect* and paste your personal key.

Claude Code, with the key as a header:

```bash
claude mcp add --transport http --scope user parse-prod https://mcp.example.com/mcp \
  --header "Authorization: Bearer $PARSE_MCP_TOKEN"
```

Claude Desktop / Cursor (any client limited to stdio, through `mcp-remote`):

```json
{
  "mcpServers": {
    "parse-prod": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://mcp.example.com/mcp", "--header", "Authorization:${AUTH_HEADER}"],
      "env": { "AUTH_HEADER": "Bearer <token>" }
    }
  }
}
```

## Troubleshooting

### "Parse Server not initialized"

Check that `PARSE_SERVER_URL` and `PARSE_APP_ID` are set correctly.

### "Master Key is required"

Schema and config operations require the Master Key. Add `PARSE_MASTER_KEY` to your environment.

### "Object not found"

The objectId doesn't exist or you don't have permission to access it. Try with Master Key if appropriate.

### Connection Errors

1. Verify the Parse Server URL is correct and accessible
2. Check if your network/firewall allows the connection
3. Ensure the keys are valid

## Development

```bash
# Install dependencies
npm install

# Run in development mode (with hot reload)
npm run dev

# Build for production
npm run build

# Run built version
npm start
```

## Contributing

Contributions are welcome! Please feel free to submit [issues](https://github.com/R3D347HR4Y/parse-mcp/issues) and [pull requests](https://github.com/R3D347HR4Y/parse-mcp/pulls).

## License

[MIT](LICENSE)

## Links

- **GitHub**: [https://github.com/R3D347HR4Y/parse-mcp](https://github.com/R3D347HR4Y/parse-mcp)
- **Docker Hub**: [https://hub.docker.com/r/purpleshow/parse-mcp-server](https://hub.docker.com/r/purpleshow/parse-mcp-server)

## Related Projects

- [Parse Server](https://github.com/parse-community/parse-server) - The open source backend
- [Parse JS SDK](https://github.com/parse-community/Parse-SDK-JS) - JavaScript SDK for Parse
- [MCP Protocol](https://modelcontextprotocol.io/) - Model Context Protocol specification
