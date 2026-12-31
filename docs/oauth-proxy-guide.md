# OAuth Proxy Implementation Guide

This guide shows you how to implement OAuth authentication in your FastMCP server using the OAuth Proxy.

## Table of Contents

1. [Quick Start](#quick-start)
2. [Provider Setup](#provider-setup)
3. [Configuration Options](#configuration-options)
4. [Advanced Features](#advanced-features)
5. [Security Best Practices](#security-best-practices)
6. [Troubleshooting](#troubleshooting)

## Quick Start

### Basic Setup with Pre-configured Provider

The simplest way to add OAuth is using the `auth` option with a pre-configured provider:

```typescript
import { FastMCP, getAuthSession, GoogleProvider, requireAuth } from "fastmcp";

const server = new FastMCP({
  auth: new GoogleProvider({
    baseUrl: "https://your-server.com",
    clientId: process.env.GOOGLE_CLIENT_ID!,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
    scopes: ["openid", "profile", "email"],
  }),
  name: "My Server",
  version: "1.0.0",
});

// Add a protected tool
server.addTool({
  canAccess: requireAuth,
  description: "Get user profile from Google",
  execute: async (_args, { session }) => {
    const { accessToken } = getAuthSession(session);
    const response = await fetch(
      "https://www.googleapis.com/oauth2/v2/userinfo",
      {
        headers: { Authorization: `Bearer ${accessToken}` },
      },
    );
    return JSON.stringify(await response.json());
  },
  name: "get-profile",
});

await server.start({
  transportType: "httpStream",
  httpStream: { port: 3000 },
});
```

**That's it!** All OAuth endpoints are automatically available:

- `/oauth/register` - Dynamic Client Registration
- `/oauth/authorize` - Authorization endpoint
- `/oauth/callback` - OAuth callback handler
- `/oauth/consent` - User consent screen
- `/oauth/token` - Token exchange endpoint

### Custom OAuth Provider

For providers without pre-built support (SAP, Auth0, Okta, etc.), use `OAuthProvider`:

```typescript
import { FastMCP, getAuthSession, OAuthProvider, requireAuth } from "fastmcp";

const server = new FastMCP({
  auth: new OAuthProvider({
    authorizationEndpoint: "https://provider.com/oauth/authorize",
    baseUrl: "https://your-server.com",
    clientId: process.env.OAUTH_CLIENT_ID!,
    clientSecret: process.env.OAUTH_CLIENT_SECRET!,
    scopes: ["openid", "profile"],
    tokenEndpoint: "https://provider.com/oauth/token",
  }),
  name: "My Server",
  version: "1.0.0",
});

server.addTool({
  canAccess: requireAuth,
  description: "Call protected API",
  execute: async (_args, { session }) => {
    const { accessToken } = getAuthSession(session);
    const response = await fetch("https://api.provider.com/data", {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    return JSON.stringify(await response.json());
  },
  name: "get-data",
});

await server.start({
  transportType: "httpStream",
  httpStream: { port: 3000 },
});
```

### Advanced Configuration

For more control over OAuth behavior, you can use the `oauth` option directly with an `OAuthProxy`:

```typescript
import { FastMCP } from "fastmcp";
import { OAuthProxy } from "fastmcp/auth";

const authProxy = new OAuthProxy({
  upstreamAuthorizationEndpoint: "https://provider.com/oauth/authorize",
  upstreamTokenEndpoint: "https://provider.com/oauth/token",
  upstreamClientId: process.env.OAUTH_CLIENT_ID!,
  upstreamClientSecret: process.env.OAUTH_CLIENT_SECRET!,
  baseUrl: "https://your-server.com",
  scopes: ["openid", "profile"],
});

const server = new FastMCP({
  name: "My Server",
  oauth: {
    enabled: true,
    authorizationServer: authProxy.getAuthorizationServerMetadata(),
    proxy: authProxy,
  },
  version: "1.0.0",
});

await server.start({
  transportType: "httpStream",
  httpStream: { port: 3000 },
});
```

## Provider Setup

### Google OAuth

**1. Create OAuth 2.0 Credentials**

- Go to [Google Cloud Console](https://console.cloud.google.com/apis/credentials)
- Create OAuth 2.0 Client ID
- Application type: "Web application"
- Add authorized redirect URI: `https://your-server.com/oauth/callback`

**2. Implementation**

```typescript
import { FastMCP, GoogleProvider, requireAuth } from "fastmcp";

const server = new FastMCP({
  auth: new GoogleProvider({
    baseUrl: "https://your-server.com",
    clientId: "xxx.apps.googleusercontent.com",
    clientSecret: "your-secret",
    scopes: ["openid", "profile", "email"],
  }),
  name: "My Server",
  version: "1.0.0",
});
```

**Common Scopes:**

- `openid` - OpenID Connect authentication
- `profile` - Basic profile information
- `email` - Email address
- `https://www.googleapis.com/auth/userinfo.profile` - Full profile
- `https://www.googleapis.com/auth/gmail.readonly` - Gmail read access

`GoogleProvider` sends `access_type=offline` so that Google issues a refresh
token. Google sends that token only on the first consent; pass
`extraAuthorizationParams: { prompt: "consent" }` to get a new one every time a
user signs in, or `{ access_type: "online" }` to turn offline access off.

### GitHub OAuth

**1. Create OAuth App**

- Go to [GitHub Developer Settings](https://github.com/settings/developers)
- Click "New OAuth App"
- Set Authorization callback URL: `https://your-server.com/oauth/callback`

**2. Implementation**

```typescript
import { FastMCP, GitHubProvider, requireAuth } from "fastmcp";

const server = new FastMCP({
  auth: new GitHubProvider({
    baseUrl: "https://your-server.com",
    clientId: "your-github-app-id",
    clientSecret: "your-github-app-secret",
    scopes: ["read:user", "user:email"],
  }),
  name: "My Server",
  version: "1.0.0",
});
```

**Common Scopes:**

- `read:user` - Read user profile data
- `user:email` - Access email addresses
- `repo` - Access repositories
- `read:org` - Read organization membership

### Azure/Entra ID

**1. Register Application**

- Go to [Azure Portal](https://portal.azure.com/#blade/Microsoft_AAD_RegisteredApps/ApplicationsListBlade)
- Click "New registration"
- Add redirect URI: `https://your-server.com/oauth/callback`
- Create a client secret under "Certificates & secrets"

**2. Implementation**

```typescript
import { FastMCP, AzureProvider, requireAuth } from "fastmcp";

const server = new FastMCP({
  auth: new AzureProvider({
    baseUrl: "https://your-server.com",
    clientId: "your-azure-app-id",
    clientSecret: "your-azure-app-secret",
    scopes: ["openid", "profile", "email"],
    tenantId: "common", // or specific tenant ID
  }),
  name: "My Server",
  version: "1.0.0",
});
```

**Tenant Options:**

- `common` - Multi-tenant, allows any Azure AD account
- `organizations` - Any organizational account
- `consumers` - Personal Microsoft accounts only
- `<tenant-id>` - Specific tenant only

**Common Scopes:**

- `openid` - OpenID Connect
- `profile` - User profile
- `email` - Email address
- `User.Read` - Read user profile
- `Mail.Read` - Read user's mail

`AzureProvider` adds `offline_access` to the scopes it requests, so that Entra ID
issues a refresh token. You don't need to list it in `scopes`.

## Configuration Options

### OAuthProxyConfig

Complete configuration reference:

```typescript
interface OAuthProxyConfig {
  // REQUIRED: Upstream provider settings
  upstreamAuthorizationEndpoint: string;
  upstreamTokenEndpoint: string;
  upstreamClientId: string;
  upstreamClientSecret: string;
  baseUrl: string;

  // OPTIONAL: OAuth behavior
  redirectPath?: string; // default: "/oauth/callback"
  scopes?: string[]; // provider-specific defaults
  forwardPkce?: boolean; // default: false
  allowPlainPkce?: boolean; // default: true — set false to require S256
  consentRequired?: boolean; // default: true
  consentSigningKey?: string; // auto-generated if not provided
  allowedRedirectUriPatterns?: string[];
  authorizationResponseIss?: boolean; // default: true — RFC 9207 `iss`
  enableCimd?: boolean; // default: false — accept Client ID Metadata Documents
  extraAuthorizationParams?: Record<string, string>; // provider-specific params
  additionalUpstreamScopes?: string[]; // requested upstream, not advertised to clients
  transactionTtl?: number; // seconds, default: 600
  authorizationCodeTtl?: number; // seconds, default: 300
  // default: "client_secret_basic"
  upstreamTokenEndpointAuthMethod?:
    | "client_secret_basic"
    | "client_secret_post";
  upstreamRequestTimeoutMs?: number; // milliseconds, default: 10000
  customClaimsPassthrough?: boolean | CustomClaimsPassthroughConfig; // default: true

  // OPTIONAL: Token swap pattern (enabled by default)
  enableTokenSwap?: boolean; // default: true
  jwtSigningKey?: string; // optional (auto-generated if not provided)
  accessTokenTtl?: number; // fallback seconds; see TTL Configuration
  refreshTokenTtl?: number; // seconds, default: 2592000

  // OPTIONAL: Storage
  tokenStorage?: TokenStorage; // default: MemoryTokenStorage
  encryptionKey?: false | string; // auto-generated if not provided; false disables encryption
  tokenVerifier?: TokenVerifier; // custom JWT verification
}
```

The built-in providers (`OAuthProvider`, `GoogleProvider`, `GitHubProvider`,
`AzureProvider`) also accept `allowPlainPkce`, `authorizationResponseIss`,
`enableCimd` and `extraAuthorizationParams`, and pass them to their proxy.

### Extra Authorization Parameters

Some providers require non-standard parameters on the authorization request.
Google, for example, only issues a `refresh_token` when the request includes
`access_type=offline` — without it, access expires after one hour and can
never be renewed:

```typescript
const authProxy = new OAuthProxy({
  // ... other config
  extraAuthorizationParams: {
    access_type: "offline", // Google: issue a refresh_token
    prompt: "consent", // Google: re-issue refresh_token on re-auth
  },
});
```

These parameters are appended to the upstream authorization URL. Core OAuth
parameters managed by the proxy (`client_id`, `redirect_uri`, `response_type`,
`state`, `scope`, `code_challenge`, `code_challenge_method`) cannot be
overridden — entries with those keys are ignored.

### Redirect URI Patterns

Control which callback URIs clients can register:

```typescript
const authProxy = new OAuthProxy({
  // ... other config
  allowedRedirectUriPatterns: [
    "https://*.example.com/*", // Wildcard subdomain
    "http://localhost:*", // Any localhost port
    "https://app.example.com/callback", // Exact match
  ],
});
```

A pattern is matched against the redirect URI as written, and the host the URI leads to must match the pattern's host too. A wildcard in the host therefore stands for part of a host name: `https://*.example.com/*` accepts `https://app.example.com/callback`, and not a URI on another host that carries `.example.com/` in its path. A wildcard that ends a host name does not reach into a longer one: `https://app.example.com*` accepts any path on `app.example.com`, not `app.example.com.elsewhere.example`.

Patterns are checked again when a client asks for authorization, so tightening them also stops clients that registered under the old ones.

A redirect URI with a fragment (`#…`) is refused whatever the patterns say, as RFC 6749 §3.1.2 requires; an encoded `%23` is part of the URI, not a fragment.

### Client ID Metadata Documents (CIMD)

Some MCP clients — VS Code among them — identify themselves with an HTTPS URL
instead of registering through DCR, and do not fall back to `POST
/oauth/register`. Set `enableCimd: true` to accept them:

```typescript
const authProxy = new OAuthProxy({
  // ... other config
  enableCimd: true,
});
```

An unregistered `client_id` that is an HTTPS URL is then fetched as a [Client
ID Metadata Document](https://modelcontextprotocol.io/specification/draft/basic/authorization)
(SEP-991) and accepted only if it:

- self-identifies with the exact URL it was fetched from,
- lists the `redirect_uri` being requested, with any port on a loopback URI
  ([RFC 8252 §7.3](https://www.rfc-editor.org/rfc/rfc8252#section-7.3)),
- lists only redirect URIs that pass `allowedRedirectUriPatterns` — CIMD does
  not widen the allow-list, and
- allows token endpoint auth method `none`: `token_endpoint_auth_methods_supported`
  includes it, or else `token_endpoint_auth_method` is `none` (a document with
  neither means `none`).

Claude Code and Codex list `http://localhost/callback` and
`http://127.0.0.1/callback`. A custom `allowedRedirectUriPatterns` needs
`http://localhost/*` and `http://127.0.0.1/*` for them, because
`http://localhost:*` does not match a URI without a port.

A CIMD client is a public client: it holds no secret, and its identity is a URL
anyone can name. PKCE is therefore the only thing binding an authorization code
to whoever asked for it, so the proxy **requires `code_challenge` with
`code_challenge_method=S256`** from these clients and rejects the authorization
request otherwise. This holds regardless of `allowPlainPkce`, which only
relaxes the rule for DCR clients that predate it.

Documents are fetched over HTTPS with no redirects followed, a 5s timeout and a
64 KB cap, and hosts that are literal loopback or private-range addresses are
refused (a layer against SSRF, though not a defence against DNS rebinding —
keep the proxy's egress restricted if that matters to you). A resolved document
is cached for 15 minutes and then re-read, so a client that rotates its
redirect URIs is picked up without a restart. If it cannot be fetched because
of a network error, a timeout or a 408, 429 or 5xx answer, the client gets
`server_error` and keeps its tokens, not `invalid_client`.

When enabled, `/.well-known/oauth-authorization-server` advertises
`client_id_metadata_document_supported: true`.

Off by default: leaving it off means only DCR-registered clients are accepted.

### Client authentication at the token endpoint

A DCR client chooses with `token_endpoint_auth_method`:

| Method                          | Secret issued | At `/oauth/token`                                                    |
| ------------------------------- | ------------- | -------------------------------------------------------------------- |
| `client_secret_basic` (default) | yes           | Must authenticate with it, via HTTP Basic or the body — either works |
| `client_secret_post`            | yes           | Same                                                                 |
| `none`                          | no            | Sends `client_id` only; S256 PKCE required, as for CIMD clients      |

Any other method is refused at registration with `invalid_client_metadata`. A
failed client authentication is a `401` with `WWW-Authenticate: Basic`, and
sending credentials in both the header and the body is refused.

Codes and refresh tokens are bound to the client they were issued to. Anyone
can register a client, so a valid secret alone proves nothing about whose
token is being presented: another client presenting it gets `invalid_grant`.

Registrations made before the auth method was recorded were issued a secret
whatever they asked for. The proxy checks that secret when one is sent; a
client that leaves it out is treated as public, may only redeem a code bound
by S256 PKCE, and cannot refresh a token it obtained by authenticating.

Issued JWTs carry `token_use` — `"access"` or `"refresh"`. The proxy accepts
only access tokens as bearer credentials and only refresh tokens at
`/oauth/token`. Tokens issued before `token_use` existed are refused as both,
so their holders sign in once more after upgrading.

In passthrough mode (`enableTokenSwap: false`) the client holds the upstream
refresh token itself, and the upstream sees every refresh as coming from the
proxy's own client. The proxy therefore records which client each upstream
refresh token went to, keyed by its hash, and forwards a refresh only for that
client. Refresh tokens handed out before this was recorded are refused.

### Issuer identification (RFC 9207)

Authorization responses carry `iss` (your `baseUrl`), and the metadata
advertises `authorization_response_iss_parameter_supported: true`, as the MCP
authorization spec recommends. Set `authorizationResponseIss: false` to turn
it off.

ChatGPT uses its stable callback (`https://chatgpt.com/connector_platform_oauth_redirect`)
for servers that advertise this, and a per-connector callback otherwise, so
allow-list the stable one.

### TTL Configuration

Adjust timeouts for your security requirements:

```typescript
const authProxy = new OAuthProxy({
  // ... other config
  transactionTtl: 600, // 10 minutes for authorization flow
  authorizationCodeTtl: 300, // 5 minutes for code exchange
  accessTokenTtl: 3600, // 1 hour for access tokens
  refreshTokenTtl: 2592000, // 30 days for refresh tokens
});
```

In token-swap mode, a positive upstream `expires_in` takes precedence over
`accessTokenTtl`. When `expires_in` is omitted, `accessTokenTtl` supplies the
fallback. If neither is supplied, the default is 3600 seconds with an upstream
refresh token or 31536000 seconds (one year) without one.

An omitted upstream expiry is stored as `expiresIn: 0` and leaves provider
sessions' `expiresAt` undefined. The FastMCP JWT still expires after the selected
lifetime.

## Advanced Features

### Token Swap Pattern (Enhanced Security - Enabled by Default)

Token swap prevents upstream tokens from reaching the client. This is **enabled by default** for enhanced security.

```typescript
import { OAuthProxy, DiskStore, JWTIssuer } from "fastmcp/auth";

const authProxy = new OAuthProxy({
  baseUrl: "https://your-server.com",
  upstreamAuthorizationEndpoint: "https://provider.com/oauth/authorize",
  upstreamTokenEndpoint: "https://provider.com/oauth/token",
  upstreamClientId: process.env.OAUTH_CLIENT_ID,
  upstreamClientSecret: process.env.OAUTH_CLIENT_SECRET,

  // Token swap is enabled by default
  // Optionally provide your own signing key (recommended for production)
  jwtSigningKey: await JWTIssuer.deriveKey(process.env.JWT_SECRET, 100000),

  // Use persistent storage
  tokenStorage: new DiskStore({
    directory: "/var/lib/fastmcp/oauth",
  }),
});
```

**Note:** If you don't provide `jwtSigningKey`, one will be auto-generated. For production, it's recommended to provide your own derived key for consistency across server restarts.

**Loading upstream tokens in your tools:**

```typescript
server.addTool({
  name: "call-api",
  description: "Call upstream API with user's token",
  execute: async (args, { session }) => {
    const clientToken = session?.headers?.["authorization"]?.replace(
      "Bearer ",
      "",
    );

    // Load the upstream tokens
    const upstreamTokens = await authProxy.loadUpstreamTokens(clientToken);

    if (upstreamTokens) {
      const response = await fetch("https://api.provider.com/user", {
        headers: {
          Authorization: `Bearer ${upstreamTokens.accessToken}`,
        },
      });

      const data = await response.json();
      return {
        content: [{ type: "text", text: JSON.stringify(data) }],
      };
    }

    throw new Error("No valid token");
  },
});
```

### Persistent Token Storage

Use `DiskStore` for production deployments:

```typescript
import { DiskStore } from "fastmcp/auth";

const storage = new DiskStore({
  directory: "/var/lib/fastmcp/oauth",
  cleanupIntervalMs: 60000, // Cleanup every minute
  fileExtension: ".json",
});

const authProxy = new OAuthProxy({
  // ... other config
  tokenStorage: storage,
});
```

**Benefits:**

- Tokens persist across server restarts
- Automatic cleanup of expired entries
- Thread-safe concurrent operations

### Custom Claims Passthrough (Enabled by Default)

Pass custom claims from upstream tokens (roles, permissions, etc.) to your proxy-issued JWTs for authorization in MCP tools.

**Enabled by default** - Claims are automatically passed through with secure defaults:

```typescript
import { OAuthProxy } from "fastmcp/auth";

// Default behavior - claims passthrough enabled
const authProxy = new OAuthProxy({
  upstreamAuthorizationEndpoint: "https://provider.com/oauth/authorize",
  upstreamTokenEndpoint: "https://provider.com/oauth/token",
  upstreamClientId: process.env.OAUTH_CLIENT_ID,
  upstreamClientSecret: process.env.OAUTH_CLIENT_SECRET,
  baseUrl: "https://your-server.com",
  // customClaimsPassthrough is enabled by default
});
```

**Custom configuration:**

```typescript
const authProxy = new OAuthProxy({
  // ... other config ...
  customClaimsPassthrough: {
    // Extract from access token (default: true)
    fromAccessToken: true,

    // Extract from ID token (default: true)
    fromIdToken: true,

    // No prefix by default for RBAC compatibility
    claimPrefix: false,

    // Optional: Only allow specific claims
    allowedClaims: ["role", "roles", "permissions", "email", "groups"],

    // Optional: Block specific claims
    blockedClaims: ["internal_id", "debug_info"],

    // Maximum claim value size (default: 2000 chars)
    maxClaimValueSize: 2000,

    // Allow complex objects/arrays (default: false)
    allowComplexClaims: false,
  },
});

// Or disable if not needed
const authProxyNoClaims = new OAuthProxy({
  // ... other config ...
  customClaimsPassthrough: false,
});
```

**Using claims for authorization:**

`canAccess` receives the session your `authenticate` function returned, not the
tool context, and must return a boolean synchronously. A tool whose `canAccess`
returns anything else is hidden from every session, and an `async` function
returns a Promise. Put the claims you authorize on in that session: the
built-in providers do not add them.

```typescript
// Example: Role-based access control
server.addTool({
  name: "admin-dashboard",
  description: "Access admin dashboard",
  // Check the role your authenticate function took from the verified token
  canAccess: (auth) =>
    auth?.role === "admin" ||
    (Array.isArray(auth?.roles) && auth.roles.includes("admin")),
  execute: async () => {
    return {
      content: [{ type: "text", text: "Admin dashboard data..." }],
    };
  },
});

// Example: Permission-based access
server.addTool({
  name: "delete-resource",
  description: "Delete a resource",
  // Check fine-grained permissions
  canAccess: (auth) =>
    Array.isArray(auth?.permissions) &&
    auth.permissions.includes("resource:delete"),
  execute: async (args) => {
    // Delete logic here
    return {
      content: [{ type: "text", text: "Resource deleted" }],
    };
  },
});
```

**Key features:**

- Extracts from both access tokens and ID tokens
- Protected claims (aud, iss, exp, iat, nbf, jti, client_id, scope, token_use) never copied
- Access token claims take precedence over ID token claims
- Size limits and type validation for security
- Supports allowlist/blocklist filtering
- Optional prefix for claim names

### Encrypted Token Storage (Enabled by Default)

**Storage is automatically encrypted** with AES-256-GCM. You don't need to manually wrap with `EncryptedTokenStorage`:

```typescript
import { DiskStore, JWTIssuer } from "fastmcp/auth";

const authProxy = new OAuthProxy({
  // ... other config
  tokenStorage: new DiskStore({ directory: "/var/lib/fastmcp/oauth" }),
  // ← Automatically encrypted!

  // Optional: Provide custom encryption key (recommended for production)
  encryptionKey: await JWTIssuer.deriveKey(
    process.env.ENCRYPTION_SECRET + ":storage",
    100000,
  ),
});
```

**To disable encryption** (only for development/testing):

```typescript
const authProxy = new OAuthProxy({
  // ... other config
  tokenStorage: new MemoryTokenStorage(),
  encryptionKey: false, // Explicitly disable encryption
});
```

**Encryption details:**

- AES-256-GCM encryption (enabled by default)
- Scrypt key derivation
- Authentication tag verification
- Auto-generated key if not provided (recommended to provide your own)

### Custom Token Storage

Implement your own storage backend:

```typescript
import { TokenStorage } from "fastmcp/auth";

class RedisTokenStorage implements TokenStorage {
  private redis: RedisClient;

  constructor(redisClient: RedisClient) {
    this.redis = redisClient;
  }

  async save(key: string, value: unknown, ttl?: number): Promise<void> {
    const serialized = JSON.stringify(value);
    if (ttl === undefined) {
      await this.redis.set(key, serialized);
    } else if (ttl > 0) {
      await this.redis.setex(key, ttl, serialized);
    } else {
      // A TTL of 0 or less has already run out.
      await this.redis.del(key);
    }
  }

  async get(key: string): Promise<unknown | null> {
    const value = await this.redis.get(key);
    return value ? JSON.parse(value) : null;
  }

  async delete(key: string): Promise<void> {
    await this.redis.del(key);
  }

  async cleanup(): Promise<void> {
    // Redis handles TTL automatically
  }

  // Optional, but required to run more than one instance — see below.
  async take(key: string): Promise<unknown | null> {
    const value = await this.redis.getdel(key);
    return value ? JSON.parse(value) : null;
  }
}

const authProxy = new OAuthProxy({
  // ... other config
  tokenStorage: new RedisTokenStorage(redisClient),
});
```

Two requirements your implementation must meet:

- **Honour `ttl`.** Transactions and authorization codes are written with a TTL
  derived from their expiry. A backend that ignores it never reclaims them.
  Expired entries are still rejected on read, so this is a storage leak rather
  than a security hole — but it is an unbounded one.
- **Implement `take` if more than one process shares the storage.** See the
  next section.

### Running Multiple Instances

All proxy state — client registrations, in-flight transactions, and issued
authorization codes — lives in the configured `TokenStorage`, so several
instances behind a load balancer can serve different legs of the same OAuth
flow. Three things have to line up:

**1. Share the storage.** Every instance must point at the same backend.
`MemoryTokenStorage` (the default) is per-process, so it only works for a
single instance.

**2. Share the key material.** `encryptionKey`, `consentSigningKey`, and
`jwtSigningKey` are each auto-generated per instance when you don't supply
them. Two instances then write state the other cannot read, and the failures
are indirect: decryption returns `null`, so a valid request comes back as
`invalid_client` or "Invalid or expired state" rather than as a key error. Set
all three explicitly, from the same secret source:

```typescript
const authProxy = new OAuthProxy({
  // ... other config
  consentSigningKey: process.env.OAUTH_CONSENT_SIGNING_KEY,
  encryptionKey: process.env.OAUTH_ENCRYPTION_KEY,
  jwtSigningKey: process.env.OAUTH_JWT_SIGNING_KEY,
  tokenStorage: new RedisTokenStorage(redisClient),
});
```

**3. Implement `TokenStorage.take`.** Authorization codes, transactions and
refresh tokens are single-use (RFC 6749 §4.1.2, §10.4). The proxy consumes them
through `take`, which must atomically return a value and delete it so that at
most one caller receives it. Without it the proxy falls back to a non-atomic
read-then-delete, and two concurrent requests can both redeem the same
authorization code, or both redeem the same refresh token and walk away with two
independent token chains — which defeats rotation as a stolen-token tripwire.

Most backends have a primitive for this:

| Backend  | Implementation                                   |
| -------- | ------------------------------------------------ |
| Redis    | `GETDEL key`                                     |
| DynamoDB | `DeleteItem` with `ReturnValues: "ALL_OLD"`      |
| SQL      | `DELETE FROM ... WHERE key = $1 RETURNING value` |

The bundled `MemoryTokenStorage` and `DiskStore` both implement it —
`DiskStore` claims entries by creating a file that only one caller can create,
so several processes sharing one directory are safe.

A token request whose client authentication fails — unknown `client_id`, wrong
or missing secret — is refused before the code is touched, so it cannot spend
one. Past that point codes are consumed at the start of the exchange, so a
request that then fails validation — a code issued to another client, a bad
PKCE `code_verifier` — spends the code. The client has to restart at
`/oauth/authorize` rather than retry the same code. That is deliberate: a code
presented by the wrong client, or without its matching verifier, has most
likely leaked, so it should not stay redeemable.

### JWKS Token Verification

For distributed systems or when you need to verify tokens using public keys (RS256/ES256), use JWKS (JSON Web Key Set) verification.

#### Installation

JWKS support requires the optional `jose` package:

```bash
npm install jose
```

#### Basic JWKS Verification

```typescript
import { JWKSVerifier } from "fastmcp/auth";

const verifier = new JWKSVerifier({
  jwksUri: "https://provider.com/.well-known/jwks.json",
  issuer: "https://provider.com",
  audience: "your-client-id",
});

// Verify a token
const result = await verifier.verify(token);
if (result.valid) {
  console.log("Token valid:", result.claims);
} else {
  console.log("Token invalid:", result.error);
}
```

`result.claims.scope` is an array of scopes, read from the token's `scope` claim
or, when it has none, from `scp`, the name Microsoft Entra ID and Okta use.

#### Using JWKS with OAuth Proxy

Set `tokenVerifier` to verify each access token the upstream provider issues,
on code exchange and on refresh. A token that fails verification is refused and
no tokens are issued to the client. `JWKSVerifier` needs a provider that issues
JWT access tokens; an opaque access token fails verification.

```typescript
import { OAuthProxy, JWKSVerifier } from "fastmcp/auth";

const authProxy = new OAuthProxy({
  baseUrl: "https://your-server.com",
  upstreamAuthorizationEndpoint: "https://provider.com/oauth/authorize",
  upstreamTokenEndpoint: "https://provider.com/oauth/token",
  upstreamClientId: process.env.CLIENT_ID,
  upstreamClientSecret: process.env.CLIENT_SECRET,

  // Verify upstream access tokens against the provider's JWKS
  tokenVerifier: new JWKSVerifier({
    jwksUri: "https://provider.com/.well-known/jwks.json",
    issuer: "https://provider.com",
    audience: process.env.CLIENT_ID,
  }),
});
```

#### Configuration Options

```typescript
interface JWKSVerifierConfig {
  /**
   * URL to the JWKS endpoint
   */
  jwksUri: string;

  /**
   * Expected token issuer (checked only when set)
   */
  issuer?: string;

  /**
   * Expected token audience (checked only when set)
   */
  audience?: string;

  /**
   * How long to cache JWKS keys (milliseconds)
   * @default 3600000 (1 hour)
   */
  cacheDuration?: number;

  /**
   * Minimum time between JWKS refetches (milliseconds)
   * @default 30000 (30 seconds)
   */
  cooldownDuration?: number;
}
```

#### Multi-Provider JWKS Support

Verify tokens from multiple OAuth providers:

```typescript
import { JWKSVerifier } from "fastmcp/auth";

// Create verifiers for each provider
const googleVerifier = new JWKSVerifier({
  jwksUri: "https://www.googleapis.com/oauth2/v3/certs",
  issuer: "https://accounts.google.com",
  audience: process.env.GOOGLE_CLIENT_ID,
});

const githubVerifier = new JWKSVerifier({
  jwksUri: "https://token.actions.githubusercontent.com/.well-known/jwks",
  issuer: "https://token.actions.githubusercontent.com",
  audience: "your-app",
});

// Verify based on token issuer
async function verifyToken(token: string, provider: string) {
  const verifier = provider === "google" ? googleVerifier : githubVerifier;
  return await verifier.verify(token);
}
```

#### Performance Considerations

- **Key Caching**: JWKS keys are cached automatically to reduce network requests
- **Cooldown Period**: Prevents excessive refetching during key rotation
- **Lazy Loading**: The `jose` package is only loaded when JWKSVerifier is instantiated
- **Zero Impact**: If you don't use JWKS, the jose package isn't required

#### When to Use JWKS

Use JWKS verification when:

- ✅ You need to verify tokens in multiple services (distributed systems)
- ✅ You want to use asymmetric keys (RS256/ES256)
- ✅ Your upstream provider uses JWKS for token validation
- ✅ You need public key verification without shared secrets

Use default HS256 (JWTIssuer) when:

- ✅ You have a single server verifying tokens
- ✅ You want simpler setup without additional dependencies
- ✅ You prefer symmetric key signing (faster)
- ✅ You don't need to share verification keys with external services

### Protecting Tools with OAuth

Use the built-in authorization helpers to restrict tool access:

```typescript
import {
  requireAuth,
  requireScopes,
  requireRole,
  requireAll,
  requireAny,
  getAuthSession,
} from "fastmcp";

// Require any authenticated user
server.addTool({
  canAccess: requireAuth,
  description: "Requires authentication",
  execute: async (_args, { session }) => {
    const { accessToken } = getAuthSession(session);
    // Use accessToken to call upstream APIs
    return "Authenticated!";
  },
  name: "protected-tool",
});

// Require specific OAuth scopes
server.addTool({
  canAccess: requireScopes("read:user", "write:data"),
  description: "Requires specific scopes",
  execute: async () => "Access granted with required scopes!",
  name: "scoped-tool",
});

// Require specific role (from session)
server.addTool({
  canAccess: requireRole("admin"),
  description: "Admin only",
  execute: async () => "Welcome, admin!",
  name: "admin-tool",
});

// Combine requirements (AND logic)
server.addTool({
  canAccess: requireAll(requireAuth, requireScopes("admin")),
  description: "Auth AND admin scope required",
  execute: async () => "Full access granted!",
  name: "full-access-tool",
});

// Allow alternatives (OR logic)
server.addTool({
  canAccess: requireAny(requireRole("admin"), requireRole("moderator")),
  description: "Admin or moderator",
  execute: async () => "Staff access granted!",
  name: "staff-tool",
});
```

**Custom Authorization:**

For complex authorization logic, use a custom function:

```typescript
server.addTool({
  canAccess: (auth) => {
    if (!auth) return false;
    return auth.role === "admin" || auth.permissions?.includes("special");
  },
  description: "Custom authorization logic",
  execute: async () => "Custom access granted!",
  name: "custom-auth-tool",
});
```

**Extracting Session Data:**

Use `getAuthSession` for type-safe access to the OAuth session:

```typescript
import { getAuthSession, GoogleSession } from "fastmcp";

server.addTool({
  canAccess: requireAuth,
  name: "get-profile",
  execute: async (_args, { session }) => {
    // Type-safe destructuring (throws if not authenticated)
    const { accessToken } = getAuthSession(session);

    // Or with provider-specific typing:
    // const { accessToken } = getAuthSession<GoogleSession>(session);

    const response = await fetch("https://api.example.com/user", {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    return JSON.stringify(await response.json());
  },
});
```

### Disabling Consent for Development

For local testing environments:

```typescript
const authProxy = new GoogleProvider({
  clientId: process.env.GOOGLE_CLIENT_ID,
  clientSecret: process.env.GOOGLE_CLIENT_SECRET,
  baseUrl: "http://localhost:3000",
  consentRequired: false, // ⚠️ Development only!
});
```

**Warning:** Only disable consent in trusted development environments.

## Security Best Practices

### Production Checklist

1. **Use HTTPS**

```typescript
const authProxy = new OAuthProxy({
  baseUrl: "https://your-server.com", // Not http://
  // ...
});
```

2. **Derive Keys from Secrets**

```typescript
import { JWTIssuer } from "fastmcp/auth";

const jwtSigningKey = await JWTIssuer.deriveKey(
  process.env.JWT_SECRET,
  100000, // PBKDF2 iterations
);

const encryptionKey = await JWTIssuer.deriveKey(
  process.env.ENCRYPTION_SECRET,
  100000,
);
```

3. **Use Different Keys for Different Purposes**

```typescript
const jwtKey = await JWTIssuer.deriveKey(process.env.SECRET + ":jwt", 100000);

const storageKey = await JWTIssuer.deriveKey(
  process.env.SECRET + ":storage",
  100000,
);

const consentKey = await JWTIssuer.deriveKey(
  process.env.SECRET + ":consent",
  100000,
);
```

4. **Enable Consent Screen**

```typescript
const authProxy = new OAuthProxy({
  consentRequired: true, // Default, but be explicit
  // ...
});
```

5. **Use Persistent Encrypted Storage**

```typescript
const storage = new EncryptedTokenStorage(
  new DiskStore({ directory: "/var/lib/fastmcp/oauth" }),
  encryptionKey,
);
```

6. **Validate Redirect URIs**

```typescript
const authProxy = new OAuthProxy({
  allowedRedirectUriPatterns: [
    "https://yourdomain.com/*",
    "http://localhost:*", // Only for development
  ],
  // ...
});
```

7. **Set Appropriate TTLs**

```typescript
const authProxy = new OAuthProxy({
  transactionTtl: 600, // 10 minutes
  authorizationCodeTtl: 300, // 5 minutes
  accessTokenTtl: 900, // 15 minutes (shorter = more secure)
  refreshTokenTtl: 604800, // 7 days
  // ...
});
```

8. **If You Run More Than One Instance**

Share the token storage and the key material across instances, and implement
`TokenStorage.take` so authorization codes stay single-use. See
[Running Multiple Instances](#running-multiple-instances).

### Environment Variables

Store all secrets in environment variables:

```bash
# .env file
GOOGLE_CLIENT_ID=xxx.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=your-secret-here
JWT_SECRET=generate-with-crypto-random-bytes
ENCRYPTION_SECRET=different-secret-here
```

Load them securely:

```typescript
import * as dotenv from "dotenv";
dotenv.config();

const authProxy = new GoogleProvider({
  clientId: process.env.GOOGLE_CLIENT_ID!,
  clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
  baseUrl: process.env.BASE_URL!,
});
```

### Secret Generation

Generate strong secrets:

```typescript
import { randomBytes } from "crypto";

// Generate a strong secret (32 bytes = 256 bits)
const secret = randomBytes(32).toString("base64");
console.log(secret);
```

Or use command line:

```bash
# Generate random secret
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
```

## Troubleshooting

### "Invalid redirect URI" error

**Problem:** OAuth provider rejects the redirect URI.

**Solution:** Ensure the redirect URI in provider settings matches exactly:

```
{baseUrl}/oauth/callback
```

Examples:

- `https://your-server.com/oauth/callback`
- `http://localhost:3000/oauth/callback`

### "Invalid state" error

**Causes:**

1. Transaction expired (default 10 minutes)
2. Server restarted (in-memory storage lost)
3. Clock skew between client and server

**Solutions:**

- Use persistent storage (DiskStore)
- Increase `transactionTtl` if needed
- Check system time synchronization

### "PKCE validation failed" error

**Problem:** Code verifier doesn't match the challenge.

**Solution:** Ensure client is:

1. Storing the code verifier correctly
2. Sending it in the token request
3. Using the same verifier that generated the challenge

### Consent screen not showing

**Problem:** Being redirected directly without consent.

**Solutions:**

1. Check `consentRequired` is `true`
2. Clear browser cookies for the domain
3. Check consent cookie signing key is consistent

### "Consent must be given in the browser that requested it" or "This authorization request was not approved in this browser"

**Problem:** The consent screen leaves a cookie in the browser it is shown to, and a request can only be approved and finished there. The first message means the consent form was submitted without that cookie; the second, that the provider's redirect reached `/oauth/callback` without it.

**Solutions:**

1. Finish the flow in the browser that showed the consent screen
2. Check `baseUrl` uses the scheme the server is reached by: with an `https://` `baseUrl` the cookie is `Secure`, and a browser drops it over plain HTTP
3. Allow cookies for the server's origin
4. If you serve the proxy's handlers yourself, return the response headers of `authorize()`, and pass the browser's `Cookie` header in the requests you give `authorize()` (its second argument), `handleConsent()` and `handleCallback()`

### Server restart loses sessions

**Problem:** Using in-memory storage.

**Solution:** Use persistent storage:

```typescript
const authProxy = new OAuthProxy({
  tokenStorage: new DiskStore({
    directory: "/var/lib/fastmcp/oauth",
  }),
  // ...
});
```

### Token expired immediately

**Problem:** TTL configuration issue.

**Solution:** Check your TTL values:

```typescript
const authProxy = new OAuthProxy({
  accessTokenTtl: 3600, // seconds, not milliseconds
  refreshTokenTtl: 2592000, // 30 days
  // ...
});
```

### Cannot find module 'fastmcp/auth'

**Problem:** Import path issue.

**Solution:** Ensure you're importing from the correct path:

```typescript
import { OAuthProxy } from "fastmcp/auth";
```

`OAuthProxy` is only available on the `fastmcp/auth` subpath. The package root
re-exports the auth providers (`OAuthProvider`, `GoogleProvider`,
`GitHubProvider`, `AzureProvider`) and the `canAccess` helpers
(`getAuthSession`, `requireAuth`, `requireRole`, `requireScopes`,
`requireAll`, `requireAny`) for convenience, but not the proxy itself, so
`import { OAuthProxy } from "fastmcp"` fails with
`SyntaxError: The requested module 'fastmcp' does not provide an export named 'OAuthProxy'`.

Make sure `fastmcp` is properly installed:

```bash
npm install fastmcp
```

## Examples

Complete working examples are available in the repository:

- **[oauth-integrated-server.ts](../src/examples/oauth-integrated-server.ts)** - Google OAuth with FastMCP integration
- **[oauth-proxy-server.ts](../src/examples/oauth-proxy-server.ts)** - Standalone OAuth proxy
- **[oauth-proxy-github.ts](../src/examples/oauth-proxy-github.ts)** - GitHub provider example
- **[oauth-proxy-custom.ts](../src/examples/oauth-proxy-custom.ts)** - Custom provider with advanced features

## Testing

### Running Tests

```bash
# All tests
npm test

# OAuth tests only
npm test -- auth/

# Specific test file
npm test -- src/auth/OAuthProxy.token-swap.test.ts
```

### Manual Testing Flow

1. Start your server:

```bash
npm run dev
```

2. Register a client:

```bash
curl -X POST http://localhost:3000/oauth/register \
  -H "Content-Type: application/json" \
  -d '{
    "client_name": "Test Client",
    "redirect_uris": ["http://localhost:8080/callback"]
  }'
```

3. Visit authorization URL in browser:

```
http://localhost:3000/oauth/authorize?client_id=<client_id>&response_type=code&redirect_uri=http://localhost:8080/callback&code_challenge=<challenge>&code_challenge_method=S256
```

4. Complete OAuth flow through consent and provider authentication

5. Exchange authorization code for token:

```bash
curl -X POST http://localhost:3000/oauth/token \
  -u "<client_id>:<client_secret>" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=authorization_code&code=<auth_code>&redirect_uri=http://localhost:8080/callback&code_verifier=<verifier>"
```

## Next Steps

- Review [OAuth Proxy Features](oauth-proxy-features.md) for detailed capabilities
- See [Python vs TypeScript Comparison](oauth-python-typescript.md) for migration guidance
- Check out the example implementations in [`src/examples/`](../src/examples/)
