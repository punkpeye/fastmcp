/**
 * OAuth Proxy Types
 * Type definitions for the OAuth 2.1 Proxy implementation
 */

/**
 * Default TTL values for token expiration (in seconds)
 */
export const DEFAULT_ACCESS_TOKEN_TTL = 3600; // 1 hour
export const DEFAULT_ACCESS_TOKEN_TTL_NO_REFRESH = 31536000; // 1 year
export const DEFAULT_REFRESH_TOKEN_TTL = 2592000; // 30 days

/**
 * The token endpoint authentication methods the proxy can verify, and so the
 * only ones a client may register with.
 */
export const TOKEN_ENDPOINT_AUTH_METHODS = [
  "client_secret_basic",
  "client_secret_post",
  "none",
] as const;
export const DEFAULT_AUTHORIZATION_CODE_TTL = 300; // 5 minutes
export const DEFAULT_TRANSACTION_TTL = 600; // 10 minutes

/**
 * Default timeout for upstream token/refresh HTTP requests (in milliseconds)
 */
export const DEFAULT_UPSTREAM_REQUEST_TIMEOUT_MS = 10000; // 10 seconds

/**
 * OAuth authorization request parameters
 */
export interface AuthorizationParams {
  [key: string]: unknown;
  client_id: string;
  code_challenge?: string;
  code_challenge_method?: string;
  redirect_uri: string;
  response_type: string;
  scope?: string;
  state?: string;
}

/**
 * Authorization code storage with PKCE validation
 */
export interface ClientCode {
  /** Client ID that owns this code */
  clientId: string;
  /** Authorization code */
  code: string;
  /** PKCE code challenge for validation */
  codeChallenge: string;
  /** PKCE code challenge method */
  codeChallengeMethod: string;
  /** Code creation timestamp */
  createdAt: Date;
  /** Code expiration timestamp */
  expiresAt: Date;
  /** Authorization redirect URI; absent on codes issued before it was recorded */
  redirectUri?: string;
  /** Associated transaction ID */
  transactionId: string;
  /** Upstream tokens obtained from provider */
  upstreamTokens: UpstreamTokenSet;
  /** Whether code has been used */
  used?: boolean;
}

/**
 * Consent data for user approval
 */
export interface ConsentData {
  clientName: string;
  provider: string;
  /** Where the client is sent once the user approves. */
  redirectUri?: string;
  scope: string[];
  timestamp: number;
  transactionId: string;
}

/**
 * Custom claims passthrough configuration
 */
export interface CustomClaimsPassthroughConfig {
  /** Allow nested objects/arrays in claims. Default: false (only primitives) */
  allowComplexClaims?: boolean;

  /** Only passthrough these specific claims (allowlist). Default: undefined (allow all non-protected) */
  allowedClaims?: string[];

  /** Never passthrough these claims (blocklist, in addition to protected claims). Default: [] */
  blockedClaims?: string[];

  /** Prefix upstream claims to prevent collisions. Default: false (no prefix) */
  claimPrefix?: false | string;

  /** Enable passthrough from upstream access token (if JWT format). Default: true */
  fromAccessToken?: boolean;

  /** Enable passthrough from upstream ID token. Default: true */
  fromIdToken?: boolean;

  /** Maximum length for claim values. Default: 2000 */
  maxClaimValueSize?: number;
}

/**
 * Client metadata for storage
 */
export interface DCRClientMetadata {
  client_name?: string;
  client_uri?: string;
  contacts?: string[];
  jwks?: Record<string, unknown>;
  jwks_uri?: string;
  logo_uri?: string;
  policy_uri?: string;
  scope?: string;
  software_id?: string;
  software_version?: string;
  tos_uri?: string;
}

/**
 * RFC 7591 Dynamic Client Registration Request
 */
export interface DCRRequest {
  /** Client name */
  client_name?: string;
  /** Client homepage URL */
  client_uri?: string;
  /** Contact email addresses */
  contacts?: string[];
  /** Allowed grant types */
  grant_types?: string[];
  /** JWKS object */
  jwks?: Record<string, unknown>;
  /** JWKS URI */
  jwks_uri?: string;
  /** Client logo URL */
  logo_uri?: string;
  /** Privacy policy URL */
  policy_uri?: string;
  /** REQUIRED: Array of redirect URIs */
  redirect_uris: string[];
  /** Allowed response types */
  response_types?: string[];
  /** Requested scope */
  scope?: string;
  /** Software identifier */
  software_id?: string;
  /** Software version */
  software_version?: string;
  /** Token endpoint authentication method */
  token_endpoint_auth_method?: string;
  /** Terms of service URL */
  tos_uri?: string;
}

/**
 * RFC 7591 Dynamic Client Registration Response
 */
export interface DCRResponse {
  /** REQUIRED: Client identifier */
  client_id: string;
  /** Client ID issued timestamp */
  client_id_issued_at?: number;
  client_name?: string;
  /** Client secret */
  client_secret?: string;
  /** Client secret expiration (0 = never) */
  client_secret_expires_at?: number;
  client_uri?: string;
  contacts?: string[];
  grant_types?: string[];
  jwks?: Record<string, unknown>;
  jwks_uri?: string;
  logo_uri?: string;
  policy_uri?: string;
  /** Echo back all registered metadata */
  redirect_uris: string[];
  /** Registration access token */
  registration_access_token?: string;
  /** Registration client URI */
  registration_client_uri?: string;
  response_types?: string[];
  scope?: string;
  software_id?: string;
  software_version?: string;
  token_endpoint_auth_method?: string;
  tos_uri?: string;
}

/**
 * OAuth error response
 */
export interface OAuthError {
  error: string;
  error_description?: string;
  error_uri?: string;
}

/**
 * OAuth Proxy provider for pre-configured providers
 */
export interface OAuthProviderConfig {
  baseUrl: string;
  clientId: string;
  clientSecret: string;
  consentRequired?: boolean;
  scopes?: string[];
}

/**
 * Configuration for the OAuth Proxy
 */
export interface OAuthProxyConfig {
  /**
   * Fallback lifetime in seconds for swapped access tokens when upstream omits
   * expires_in. Defaults to 3600 with an upstream refresh token, otherwise
   * 31536000 (one year).
   */
  accessTokenTtl?: number;
  /**
   * Scopes the proxy itself needs from the upstream provider. They are added
   * to every upstream authorization request, whatever scopes the client asked
   * for, and are not advertised to clients. Entra ID, for example, only issues
   * a refresh_token when `offline_access` is requested.
   */
  additionalUpstreamScopes?: string[];
  /**
   * Allow-list of redirect URI patterns accepted by Dynamic Client Registration.
   *
   * A client calling POST /oauth/register must present a `redirect_uri` that
   * matches one of these patterns (exact string or glob with `*` / `?`);
   * otherwise the registration is rejected with `invalid_redirect_uri`. The
   * host the URI leads to must match the pattern's host as well, so a
   * wildcard in the host, as in `https://*.example.com/*`, stands for part of
   * a host name rather than for a path on some other host, and one that ends
   * a host name does not reach into a longer one. A `?` in the host may also
   * be read as the start of the query, as in a URL. The patterns are checked
   * again at /oauth/authorize, so a registration they no longer allow cannot
   * be used. A URI with a fragment (`#…`) is refused whatever the patterns
   * say, as RFC 6749 §3.1.2 requires. Once
   * registered, the same exact URI must be echoed back at /oauth/authorize —
   * the proxy performs an exact per-client match per RFC 6749 §3.1.2.3,
   * except that a loopback URI may carry any port (RFC 8252 §7.3).
   *
   * Behaviour by value:
   *   - `undefined` (default): allow `http://localhost:*`, `http://127.0.0.1:*`,
   *     `http://localhost/*` and `http://127.0.0.1/*` only. Covers the standard
   *     MCP use-case of dynamic loopback ports.
   *   - `[]` (empty array): DCR rejects every URI — use for deployments that
   *     configure patterns explicitly and want no implicit fallback.
   *   - `["pattern", ...]`: accept URIs matching any glob pattern in the list.
   *
   * Do not widen the default beyond loopback addresses — allowing arbitrary
   * https URLs enables CWE-601 open-redirect / authorization-code theft.
   */
  allowedRedirectUriPatterns?: string[];
  /**
   * Accept `code_challenge_method=plain` at /oauth/authorize (default: true).
   *
   * `plain` is the weaker PKCE mode by RFC 7636 §7.2: the challenge *is* the
   * verifier, so anyone who observes the authorization request — a proxy, a
   * server log, browser history — can replay a stolen authorization code. S256
   * sends only a hash and has no such exposure. OAuth 2.1 §7.5.2 and the MCP
   * authorization spec both require S256.
   *
   * Set to `false` to refuse `plain`: it is dropped from
   * `codeChallengeMethodsSupported` in the discovery metadata, rejected with
   * `invalid_request` at /oauth/authorize, and any code already issued under it
   * is refused at /oauth/token. Recommended for new deployments; it stays on by
   * default because turning it off breaks clients that still ask for `plain`.
   */
  allowPlainPkce?: boolean;
  /** Authorization code TTL in seconds (default: 300) */
  authorizationCodeTtl?: number;
  /**
   * Add `iss` to authorization responses and advertise
   * `authorization_response_iss_parameter_supported` (RFC 9207; default: true).
   * Note that ChatGPT uses its stable callback URI only for servers that
   * advertise it, and a per-connector one otherwise.
   */
  authorizationResponseIss?: boolean;
  /** Base URL of this proxy server */
  baseUrl: string;
  /** Require user consent (default: true) */
  consentRequired?: boolean;
  /** Secret key for signing consent cookies */
  consentSigningKey?: string;
  /**
   * Custom claims passthrough configuration.
   * When enabled (default), extracts custom claims from upstream access token and ID token
   * and includes them in the proxy's issued JWT tokens.
   * This enables authorization based on upstream roles, permissions, etc.
   * Set to false to disable claims passthrough entirely.
   * Default: true (enabled with default settings)
   */
  customClaimsPassthrough?: boolean | CustomClaimsPassthroughConfig;
  /**
   * Accept Client ID Metadata Documents (CIMD) as an alternative to Dynamic
   * Client Registration (default: false).
   *
   * When enabled, an unregistered `client_id` that is an HTTPS URL is
   * resolved by fetching it as a CIMD document (see `resolveCimdClient` in
   * `utils/cimd.ts` for validation details) and advertised via
   * `client_id_metadata_document_supported` in the AS metadata. See the MCP
   * authorization spec's CIMD mechanism (SEP-991).
   */
  enableCimd?: boolean;
  /** Enable token swap pattern (default: true) - issues short-lived JWTs instead of passing through upstream tokens */
  enableTokenSwap?: boolean;
  /** Encryption key for token storage (default: auto-generated). Set to false to disable encryption. */
  encryptionKey?: false | string;
  /**
   * Extra query parameters appended to the upstream authorization URL.
   * Required by providers such as Google, which only issues a refresh_token
   * when the authorization request carries `access_type=offline` (and
   * re-issues it on re-auth with `prompt=consent`). Without these, access
   * expires after the upstream token TTL and can never be renewed.
   *
   * Core OAuth parameters managed by the proxy (client_id, redirect_uri,
   * response_type, state, scope, code_challenge, code_challenge_method)
   * cannot be overridden — entries with those keys are ignored.
   */
  extraAuthorizationParams?: Record<string, string>;
  /** Forward the client's S256 PKCE to upstream (default: false) */
  forwardPkce?: boolean;
  /** Secret key for signing JWTs when token swap is enabled */
  jwtSigningKey?: string;
  /** OAuth callback path (default: /oauth/callback) */
  redirectPath?: string;
  /** Refresh token TTL in seconds (default: 2592000) */
  refreshTokenTtl?: number;
  /** Scopes to request from upstream provider */
  scopes?: string[];
  /** Custom token storage backend */
  tokenStorage?: TokenStorage;
  /**
   * Verifies each access token the upstream issues, on code exchange and on
   * refresh. A token it rejects is refused and no tokens are issued.
   */
  tokenVerifier?: TokenVerifier;
  /** Transaction TTL in seconds (default: 600) */
  transactionTtl?: number;
  /** Upstream provider's authorization endpoint URL */
  upstreamAuthorizationEndpoint: string;
  /** Pre-registered client ID with upstream provider */
  upstreamClientId: string;
  /** Pre-registered client secret with upstream provider */
  upstreamClientSecret: string;
  /** Timeout in milliseconds for upstream token/refresh HTTP requests (default: 10000) */
  upstreamRequestTimeoutMs?: number;
  /** Upstream provider's token endpoint URL */
  upstreamTokenEndpoint: string;
  /** Upstream token endpoint authentication method (default: "client_secret_basic") */
  upstreamTokenEndpointAuthMethod?:
    | "client_secret_basic"
    | "client_secret_post";
}

/**
 * OAuth transaction tracking active authorization flows
 */
export interface OAuthTransaction {
  /** Client's callback URL */
  clientCallbackUrl: string;
  /** Client's PKCE code challenge */
  clientCodeChallenge: string;
  /** Client's PKCE code challenge method (S256 or plain) */
  clientCodeChallengeMethod: string;
  /** Client ID from registration */
  clientId: string;
  /**
   * Digest of the cookie held by the browser the consent screen was shown to.
   * Approving the request and finishing it both take that cookie.
   */
  consentBinding?: string;
  /** Whether user consent was given */
  consentGiven?: boolean;
  /** Transaction creation timestamp */
  createdAt: Date;
  /** Transaction expiration timestamp */
  expiresAt: Date;
  /** Whether the upstream authorization uses the client's S256 challenge */
  forwardPkce?: true;
  /** Unique transaction ID */
  id: string;
  /** Additional state data */
  metadata?: Record<string, unknown>;
  /** Proxy-generated PKCE challenge for upstream */
  proxyCodeChallenge: string;
  /** Proxy-generated PKCE verifier for upstream */
  proxyCodeVerifier: string;
  /** Requested scopes */
  scope: string[];
  /** The client's OAuth state parameter; empty when it sent none */
  state: string;
}

/**
 * PKCE pair
 */
export interface PKCEPair {
  challenge: string;
  verifier: string;
}

/**
 * Dynamic client registration data
 */
export interface ProxyDCRClient {
  /** Primary (first) registered callback URL */
  callbackUrl: string;
  /** Proxy-issued client ID (not the upstream provider's client_id) */
  clientId: string;
  /** Proxy-issued client secret (not the upstream provider's client_secret) */
  clientSecret?: string;
  /**
   * When set, this is a cached resolution of a live document (CIMD) rather
   * than a permanent registration: past this instant the copy is dropped and
   * the document is fetched again.
   */
  expiresAt?: Date;
  /** Client metadata from registration request */
  metadata?: DCRClientMetadata;
  /** All redirect URIs registered by this client */
  redirectUris: string[];
  /** Client registration timestamp */
  registeredAt: Date;
  /**
   * How this client came to be known, when that changes the rules applied to
   * it. `"cimd"` marks a public client whose identity is a URL anyone can
   * name and which holds no secret, so the proxy requires S256 PKCE from it.
   * Absent for a Dynamic Client Registration.
   */
  source?: "cimd";
  /**
   * How the client authenticates at the token endpoint, as it registered.
   * `"none"` is a public client: it is issued no secret and must use S256
   * PKCE. Either secret method obliges it to authenticate on every token
   * request.
   *
   * Absent on registrations written before this was recorded, when every
   * client was issued a secret whatever it asked for. Those are treated as
   * public clients that may still authenticate with that secret.
   */
  tokenEndpointAuthMethod?: TokenEndpointAuthMethod;
}

/**
 * OAuth refresh token request
 */
export interface RefreshRequest {
  client_id: string;
  client_secret?: string;
  grant_type: "refresh_token";
  refresh_token: string;
  scope?: string;
}

/**
 * Token endpoint authentication methods a Dynamic Client Registration may ask
 * for (RFC 7591 §2).
 */
export type TokenEndpointAuthMethod =
  (typeof TOKEN_ENDPOINT_AUTH_METHODS)[number];

/**
 * Token mapping for JWT swap pattern
 * Maps JTI to upstream token reference
 */
export interface TokenMapping {
  /**
   * Whether the client authenticated with its secret when this token was
   * issued. A refresh token issued that way is only redeemed by a client that
   * authenticates again; otherwise omitting the secret would turn it back into
   * a bearer token.
   */
  clientAuthenticated?: boolean;
  /** Client ID */
  clientId: string;
  /** Creation timestamp */
  createdAt: Date;
  /** Expiration timestamp */
  expiresAt: Date;
  /** JTI from FastMCP JWT */
  jti: string;
  /** Scopes */
  scope: string[];
  /** Reference to upstream token set */
  upstreamTokenKey: string;
}

/**
 * OAuth token request
 */
export interface TokenRequest {
  client_id: string;
  client_secret?: string;
  code: string;
  code_verifier?: string;
  grant_type: "authorization_code";
  redirect_uri?: string;
}

/**
 * OAuth token response
 */
export interface TokenResponse {
  access_token: string;
  expires_in: number;
  id_token?: string;
  refresh_token?: string;
  scope?: string;
  token_type: string;
}

/**
 * Token storage interface
 */
export interface TokenStorage {
  /** Clean up expired entries */
  cleanup(): Promise<void>;
  /** Delete a value */
  delete(key: string): Promise<void>;
  /**
   * Retrieve a value, or `null` if the key is absent or expired. Reject when
   * the storage cannot be read: the proxy answers `server_error` then, while
   * `null` makes it tell the client that its token is no longer valid.
   */
  get(key: string): Promise<null | unknown>;
  /**
   * Save a value. `ttl` is in seconds: without one the value never expires,
   * and 0 or less expires it at once.
   */
  save(key: string, value: unknown, ttl?: number): Promise<void>;
  /**
   * Atomically retrieve a value and delete it, returning `null` if the key was
   * absent. At most one caller may observe a given value. As with `get`, reject
   * when the storage cannot be read.
   *
   * Optional, but **required for correctness whenever concurrent requests can
   * reach the same record** — which includes a single process, since the check
   * and the delete straddle an await. The OAuth proxy consumes authorization
   * codes, transactions and refresh-token mappings through it, and single-use
   * enforcement depends on the atomicity. Without it the proxy falls back to a
   * non-atomic get + delete, where two concurrent requests can both redeem the
   * same authorization code, or both redeem the same refresh token and walk
   * away with two independent token chains.
   *
   * Most backends expose a suitable primitive: Redis `GETDEL`, DynamoDB
   * `DeleteItem` with `ReturnValues: "ALL_OLD"`, or SQL
   * `DELETE ... RETURNING *`.
   */
  take?(key: string): Promise<null | unknown>;
}

/**
 * Token verification result
 */
export interface TokenVerificationResult {
  claims?: Record<string, unknown>;
  error?: string;
  valid: boolean;
}

/**
 * Token verifier for validating upstream tokens
 */
export interface TokenVerifier {
  verify(token: string): Promise<TokenVerificationResult>;
}

/**
 * Token set from upstream OAuth provider
 */
export interface UpstreamTokenSet {
  /** Access token */
  accessToken: string;
  /** Token expiration in seconds; 0 when upstream expiry is unknown */
  expiresIn: number;
  /** ID token (for OIDC) */
  idToken?: string;
  /** Token issuance timestamp */
  issuedAt: Date;
  /** Refresh token expiration in seconds (if provided by upstream) */
  refreshExpiresIn?: number;
  /** Refresh token (if provided) */
  refreshToken?: string;
  /** Granted scopes */
  scope: string[];
  /** Token type (usually "Bearer") */
  tokenType: string;
}
