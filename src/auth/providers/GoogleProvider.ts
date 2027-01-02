/**
 * Google OAuth Provider
 * Pre-configured OAuth provider for Google Identity Platform
 */

import type { UpstreamTokenSet } from "../types.js";

import { OAuthProxy } from "../OAuthProxy.js";
import {
  AuthProvider,
  type AuthProviderConfig,
  type OAuthSession,
} from "./AuthProvider.js";

/**
 * Google-specific session with additional user info
 */
export interface GoogleSession extends OAuthSession {
  /**
   * The user's email address, from the ID token. Set only when Google says
   * the address is verified, and when the `email` scope was granted (it is
   * one of the default scopes).
   */
  email?: string;
}

/**
 * Google OAuth 2.0 Provider
 * Callback URL: {baseUrl}/oauth/callback
 */
export class GoogleProvider extends AuthProvider<GoogleSession> {
  constructor(config: AuthProviderConfig) {
    super(config);
  }

  protected createProxy(): OAuthProxy {
    return new OAuthProxy({
      ...this.forwardedProxyOptions,
      // No fallback default: framework users must explicitly list the URIs
      // they trust. A previous default of ["http://localhost:*", "https://*"]
      // enabled CWE-601 open-redirect / code-theft via /oauth/authorize.
      allowedRedirectUriPatterns: this.config.allowedRedirectUriPatterns,
      baseUrl: this.config.baseUrl,
      consentRequired: this.config.consentRequired ?? true,
      encryptionKey: this.config.encryptionKey,
      // Google only issues a refresh_token for `access_type=offline`. Without
      // one, the session ends when the upstream access token expires (one
      // hour) and cannot be renewed.
      extraAuthorizationParams: {
        access_type: "offline",
        ...this.config.extraAuthorizationParams,
      },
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
  ): GoogleSession {
    const session = super.createSession(upstreamTokens, claims);
    const { email, email_verified } =
      this.readIdTokenClaims(upstreamTokens) ?? {};

    // An address Google has not verified may belong to someone else.
    return typeof email === "string" && email_verified === true
      ? { ...session, email }
      : session;
  }

  protected getAuthorizationEndpoint(): string {
    return "https://accounts.google.com/o/oauth2/v2/auth";
  }

  protected getDefaultScopes(): string[] {
    return ["openid", "profile", "email"];
  }

  protected getTokenEndpoint(): string {
    return "https://oauth2.googleapis.com/token";
  }
}
