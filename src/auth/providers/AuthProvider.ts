/**
 * AuthProvider Base Class
 * High-level abstraction for OAuth authentication that simplifies configuration
 */

import type { IncomingMessage } from "node:http";

import type {
  OAuthProxyConfig,
  TokenStorage,
  UpstreamTokenSet,
} from "../types.js";

import { OAuthProxy } from "../OAuthProxy.js";

/**
 * Configuration common to all OAuth providers.
 */
export interface AuthProviderConfig extends ForwardedProxyOptions {
  /**
   * Allow-list of redirect URI patterns accepted by Dynamic Client
   * Registration. Required for any deployment that exposes /oauth/register
   * or /oauth/authorize — an empty/unset list rejects every URI.
   *
   * Example: `["https://yourapp.example.com/*"]`
   *
   * Prior versions defaulted to `["http://localhost:*", "https://*"]`, which
   * enabled CWE-601 open-redirect / authorization-code theft. See the
   * SECURITY advisory before loosening this.
   */
  allowedRedirectUriPatterns?: string[];
  /** Base URL where the MCP server is accessible */
  baseUrl: string;
  /** OAuth client ID */
  clientId: string;
  /** OAuth client secret */
  clientSecret: string;
  /** Require user consent screen (default: true) */
  consentRequired?: boolean;
  /** Encryption key for token storage (auto-generated if not provided, set to false to disable) */
  encryptionKey?: false | string;
  /** JWT signing key (auto-generated if not provided) */
  jwtSigningKey?: string;
  /** Scopes to request (defaults vary by provider) */
  scopes?: string[];
  /** Token storage backend (default: MemoryTokenStorage) */
  tokenStorage?: TokenStorage;
}

/**
 * Configuration for generic OAuth provider (user-specified endpoints).
 */
export interface GenericOAuthProviderConfig extends AuthProviderConfig {
  /** OAuth authorization endpoint URL */
  authorizationEndpoint: string;
  /** OAuth token endpoint URL */
  tokenEndpoint: string;
  /** Token endpoint auth method (default: "client_secret_basic") */
  tokenEndpointAuthMethod?: "client_secret_basic" | "client_secret_post";
}

/**
 * Standard session type for OAuth providers.
 * Contains the upstream access token and optional metadata.
 */
export interface OAuthSession {
  /** The upstream OAuth access token */
  accessToken: string;
  /** Additional claims extracted from the token (if customClaimsPassthrough enabled) */
  claims?: Record<string, unknown>;
  /** Token expiration time (Unix timestamp in seconds) */
  expiresAt?: number;
  /** ID token from OIDC providers */
  idToken?: string;
  /** Refresh token (if available) */
  refreshToken?: string;
  /** Scopes granted by the OAuth provider */
  scopes?: string[];
}

/** OAuthProxy options that providers pass through unchanged. */
type ForwardedProxyOptions = Pick<
  OAuthProxyConfig,
  | "allowPlainPkce"
  | "authorizationResponseIss"
  | "enableCimd"
  | "extraAuthorizationParams"
>;

/**
 * Abstract base class for OAuth providers.
 * Encapsulates OAuthProxy creation, authenticate function, and oauth config.
 *
 * Subclasses only need to implement the endpoint and default scope methods.
 */
export abstract class AuthProvider<
  TSession extends OAuthSession = OAuthSession,
> {
  protected config: AuthProviderConfig;
  /**
   * The forwarded proxy options that are set. Unset ones are left out so the
   * proxy's own defaults apply.
   */
  protected get forwardedProxyOptions(): ForwardedProxyOptions {
    const {
      allowPlainPkce,
      authorizationResponseIss,
      enableCimd,
      extraAuthorizationParams,
    } = this.config;
    return Object.fromEntries(
      Object.entries({
        allowPlainPkce,
        authorizationResponseIss,
        enableCimd,
        extraAuthorizationParams,
      }).filter(([, value]) => value !== undefined),
    );
  }

  /**
   * Get the proxy, creating it lazily if needed.
   */
  protected get proxy(): OAuthProxy {
    if (!this._proxy) {
      this._proxy = this.createProxy();
    }
    return this._proxy;
  }

  private _proxy: OAuthProxy | undefined;

  constructor(config: AuthProviderConfig) {
    this.config = config;
    // Note: proxy is created lazily to allow subclass constructors to run first
  }

  /**
   * Authenticate function to be used by FastMCP.
   * Extracts Bearer token, validates it, and returns session with upstream access token.
   */
  async authenticate(
    request: IncomingMessage | undefined,
  ): Promise<TSession | undefined> {
    if (!request) {
      // stdio transport - no HTTP authentication
      return undefined;
    }

    const authHeader = request.headers?.authorization;
    // RFC 6750 section 2.1 separates the scheme from the credentials with one
    // or more spaces. Slicing a fixed length off only handles one of them, so
    // a client that writes two would have a leading space on its token.
    const match = /^Bearer\s+(\S+)$/i.exec(authHeader ?? "");
    if (!match) {
      return undefined;
    }

    const token = match[1];
    const upstreamTokens = await this.proxy.loadUpstreamTokens(token);

    if (!upstreamTokens) {
      return undefined;
    }

    const claims = (await this.proxy.loadTokenClaims(token)) ?? undefined;

    return this.createSession(upstreamTokens, claims);
  }

  /**
   * Get the OAuth configuration object for FastMCP ServerOptions.
   */
  getOAuthConfig(): {
    authorizationServer: ReturnType<
      OAuthProxy["getAuthorizationServerMetadata"]
    >;
    enabled: true;
    protectedResource: {
      authorizationServers: string[];
      resource: string;
      scopesSupported: string[];
    };
    proxy: OAuthProxy;
  } {
    return {
      authorizationServer: this.proxy.getAuthorizationServerMetadata(),
      enabled: true,
      protectedResource: {
        authorizationServers: [this.config.baseUrl],
        resource: this.config.baseUrl,
        scopesSupported: this.config.scopes ?? this.getDefaultScopes(),
      },
      proxy: this.proxy,
    };
  }

  /**
   * Get the OAuthProxy instance (for advanced use cases).
   */
  getProxy(): OAuthProxy {
    return this.proxy;
  }

  /** Create the underlying OAuthProxy with provider-specific configuration */
  protected abstract createProxy(): OAuthProxy;

  /**
   * Create a session object from upstream tokens.
   * Override in subclasses to add provider-specific session data.
   */
  protected createSession(
    upstreamTokens: UpstreamTokenSet,
    claims?: Record<string, unknown>,
  ): TSession {
    // Count from when the token was issued, not from this request. Stored
    // tokens may carry `issuedAt` as a string; fall back to now if unreadable.
    const issuedAt = new Date(upstreamTokens.issuedAt).getTime() || Date.now();
    return {
      accessToken: upstreamTokens.accessToken,
      ...(claims && Object.keys(claims).length > 0 ? { claims } : {}),
      expiresAt: upstreamTokens.expiresIn
        ? Math.floor(issuedAt / 1000) + upstreamTokens.expiresIn
        : undefined,
      idToken: upstreamTokens.idToken,
      refreshToken: upstreamTokens.refreshToken,
      scopes: upstreamTokens.scope,
    } as TSession;
  }

  /** Get the authorization endpoint for this provider */
  protected abstract getAuthorizationEndpoint(): string;

  /** Default scopes for this provider */
  protected abstract getDefaultScopes(): string[];

  /** Get the token endpoint for this provider */
  protected abstract getTokenEndpoint(): string;

  /**
   * Read the claims of the upstream ID token, for the provider-specific
   * fields of a session. Its signature is not checked: the token came
   * straight from the upstream token endpoint over TLS, which OpenID Connect
   * Core 3.1.3.7 accepts in place of it, as `ClaimsExtractor` does too. This
   * does not depend on `customClaimsPassthrough`, which only decides what
   * lands in `session.claims`.
   */
  protected readIdTokenClaims(
    upstreamTokens: UpstreamTokenSet,
  ): Record<string, unknown> | undefined {
    const parts = upstreamTokens.idToken?.split(".");
    if (parts?.length !== 3) {
      return undefined;
    }

    try {
      const payload: unknown = JSON.parse(
        Buffer.from(parts[1], "base64url").toString("utf-8"),
      );

      return typeof payload === "object" &&
        payload !== null &&
        !Array.isArray(payload)
        ? (payload as Record<string, unknown>)
        : undefined;
    } catch {
      return undefined;
    }
  }
}
