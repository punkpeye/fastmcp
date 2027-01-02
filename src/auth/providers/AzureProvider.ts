/**
 * Microsoft Azure/Entra ID OAuth Provider
 * Pre-configured OAuth provider for Microsoft Identity Platform
 */

import type { UpstreamTokenSet } from "../types.js";

import { OAuthProxy } from "../OAuthProxy.js";
import {
  AuthProvider,
  type AuthProviderConfig,
  type OAuthSession,
} from "./AuthProvider.js";

/**
 * Azure-specific configuration
 */
export interface AzureProviderConfig extends AuthProviderConfig {
  /** Tenant ID or 'common', 'organizations', 'consumers' (default: 'common') */
  tenantId?: string;
}

/**
 * Azure-specific session with additional user info
 */
export interface AzureSession extends OAuthSession {
  /**
   * The user principal name, from the `upn` claim of the ID token, when the
   * token has one. For v2.0 tokens Entra ID documents `upn` as an optional
   * claim, which the app registration may have to request.
   */
  upn?: string;
}

/**
 * Microsoft Azure AD / Entra ID OAuth 2.0 Provider
 * Callback URL: {baseUrl}/oauth/callback
 */
export class AzureProvider extends AuthProvider<AzureSession> {
  private tenantId: string;

  constructor(config: AzureProviderConfig) {
    super(config);
    this.tenantId = config.tenantId ?? "common";
  }

  protected createProxy(): OAuthProxy {
    return new OAuthProxy({
      ...this.forwardedProxyOptions,
      // Entra ID only issues a refresh_token for `offline_access`. Without
      // one, the session ends when the upstream access token expires (about
      // one hour) and cannot be renewed.
      additionalUpstreamScopes: ["offline_access"],
      // No fallback default: framework users must explicitly list the URIs
      // they trust. A previous default of ["http://localhost:*", "https://*"]
      // enabled CWE-601 open-redirect / code-theft via /oauth/authorize.
      allowedRedirectUriPatterns: this.config.allowedRedirectUriPatterns,
      baseUrl: this.config.baseUrl,
      consentRequired: this.config.consentRequired ?? true,
      encryptionKey: this.config.encryptionKey,
      jwtSigningKey: this.config.jwtSigningKey,
      scopes: this.config.scopes ?? this.getDefaultScopes(),
      tokenStorage: this.config.tokenStorage,
      upstreamAuthorizationEndpoint: this.getAuthorizationEndpoint(),
      upstreamClientId: this.config.clientId,
      upstreamClientSecret: this.config.clientSecret,
      upstreamTokenEndpoint: this.getTokenEndpoint(),
    });
  }

  protected createSession(
    upstreamTokens: UpstreamTokenSet,
    claims?: Record<string, unknown>,
  ): AzureSession {
    const session = super.createSession(upstreamTokens, claims);
    const { upn } = this.readIdTokenClaims(upstreamTokens) ?? {};

    return typeof upn === "string" ? { ...session, upn } : session;
  }

  protected getAuthorizationEndpoint(): string {
    return `https://login.microsoftonline.com/${this.tenantId}/oauth2/v2.0/authorize`;
  }

  protected getDefaultScopes(): string[] {
    return ["openid", "profile", "email"];
  }

  protected getTokenEndpoint(): string {
    return `https://login.microsoftonline.com/${this.tenantId}/oauth2/v2.0/token`;
  }
}
