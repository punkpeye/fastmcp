/**
 * OAuth 2.1 Proxy Implementation
 * Provides DCR-compatible interface for non-DCR OAuth providers
 */

import { createHash, randomBytes } from "crypto";
import { z } from "zod";

import type { StoredUpstreamCode } from "./OAuthProxyStateStore.js";
import type {
  AuthorizationParams,
  DCRRequest,
  DCRResponse,
  OAuthError,
  OAuthProxyConfig,
  OAuthTransaction,
  ProxyDCRClient,
  RefreshRequest,
  TokenEndpointAuthMethod,
  TokenRequest,
  TokenResponse,
  TokenStorage,
  UpstreamTokenSet,
} from "./types.js";

import { OAuthProxyStateStore } from "./OAuthProxyStateStore.js";
import {
  DEFAULT_ACCESS_TOKEN_TTL,
  DEFAULT_ACCESS_TOKEN_TTL_NO_REFRESH,
  DEFAULT_AUTHORIZATION_CODE_TTL,
  DEFAULT_REFRESH_TOKEN_TTL,
  DEFAULT_TRANSACTION_TTL,
  DEFAULT_UPSTREAM_REQUEST_TIMEOUT_MS,
  TOKEN_ENDPOINT_AUTH_METHODS,
} from "./types.js";
import { resolveCimdClient } from "./utils/cimd.js";
import { ClaimsExtractor } from "./utils/claimsExtractor.js";
import { ConsentManager } from "./utils/consent.js";
import { equalsConstantTime } from "./utils/constantTime.js";
import { JWTIssuer } from "./utils/jwtIssuer.js";
import { PKCEUtils } from "./utils/pkce.js";
import { isRegisteredRedirectUri } from "./utils/redirectUri.js";
import {
  EncryptedTokenStorage,
  MemoryTokenStorage,
} from "./utils/tokenStore.js";

/**
 * The longest delay a Node.js timer accepts. Node fires a longer one after
 * 1 ms, and `AbortSignal.timeout` throws for `Infinity`.
 */
const MAX_TIMER_DELAY_MS = 2_147_483_647;

/** The ports a URL leaves out, by scheme. */
const DEFAULT_PORTS: Record<string, string | undefined> = {
  "ftp:": "21",
  "http:": "80",
  "https:": "443",
  "ws:": "80",
  "wss:": "443",
};

/** Transaction IDs and consent cookies contain 32 random bytes in base64url. */
const GENERATED_ID = /^[\w-]{43}$/;

/** RFC 6749 Appendix A.7 and A.8 use NQSCHAR for both error fields. */
const OAUTH_ERROR_TEXT = /^[\x20-\x21\x23-\x5b\x5d-\x7e]+$/;

/**
 * The most a client registration may store, in bytes of JSON. Registration is
 * open to anyone and a registration is kept for good, so this is what one
 * anonymous request can make the server hold. Real registrations are a few
 * hundred bytes.
 */
const MAX_CLIENT_REGISTRATION_BYTES = 32 * 1024;

/**
 * Authorization request parameters owned by the proxy. Entries in
 * `extraAuthorizationParams` with these keys are ignored so configuration
 * can never override the security-critical core of the upstream request.
 */
const RESERVED_AUTHORIZATION_PARAMS: ReadonlySet<string> = new Set([
  "client_id",
  "code_challenge",
  "code_challenge_method",
  "redirect_uri",
  "response_type",
  "scope",
  "state",
]);

/**
 * The client a token request came from, and whether it proved it.
 *
 * `authenticated` is true only when the client presented the secret it was
 * issued. Anyone can register through DCR, so a valid secret proves only that
 * the caller is *some* client: every grant is still checked against the client
 * it was issued to.
 */
type TokenEndpointClient = {
  authenticated: boolean;
  client: ProxyDCRClient;
};

/**
 * Which client a passthrough-mode upstream refresh token was issued to. Swap
 * mode keeps this in its token mapping; passthrough hands the client the
 * upstream token itself, so the proxy records it separately.
 */
const passthroughRefreshBindingSchema = z.object({
  clientAuthenticated: z.boolean(),
  clientId: z.string(),
});

/**
 * OAuth 2.1 Proxy
 * Acts as transparent intermediary between MCP clients and upstream OAuth providers
 */
export class OAuthProxy {
  private claimsExtractor: ClaimsExtractor | null = null;
  private cleanupInterval: NodeJS.Timeout | null = null;
  private config: OAuthProxyConfig;
  private consentManager: ConsentManager;
  private jwtIssuer?: JWTIssuer;
  /**
   * The fallback storage this proxy created for itself, if any. Keep a
   * reference so `destroy()` can stop its cleanup timer even when the storage
   * is wrapped for encryption. Caller-supplied storage has its own lifetime.
   */
  private ownedTokenStorage: MemoryTokenStorage | null = null;
  /**
   * Keyed by proxy-issued client_id for authorize/token-exchange lookups and
   * for the defence-in-depth callback checks. A DCR registration never changes
   * after it is written, so caching it locally cannot go stale; it is also
   * persisted, so another instance can hydrate it.
   *
   * A CIMD client is not a registration but a snapshot of a document that can
   * change under us, so it is cached with an `expiresAt` and re-resolved once
   * that passes.
   */
  private registeredClientsByClientId: Map<string, ProxyDCRClient> = new Map();
  private stateStore: OAuthProxyStateStore;
  private tokenStorage: TokenStorage;

  constructor(config: OAuthProxyConfig) {
    // Spreading an unset option over its default would drop the default, and
    // turn consent or token swap off for a caller that only meant to pass an
    // option along.
    const givenOptions = Object.fromEntries(
      Object.entries(config).filter(([, value]) => value != null),
    ) as unknown as OAuthProxyConfig;

    this.config = {
      allowPlainPkce: true,
      authorizationCodeTtl: DEFAULT_AUTHORIZATION_CODE_TTL,
      authorizationResponseIss: true,
      consentRequired: true,
      enableCimd: false,
      enableTokenSwap: true, // Enabled by default for security
      redirectPath: "/oauth/callback",
      transactionTtl: DEFAULT_TRANSACTION_TTL,
      upstreamRequestTimeoutMs: DEFAULT_UPSTREAM_REQUEST_TIMEOUT_MS,
      upstreamTokenEndpointAuthMethod: "client_secret_basic",
      ...givenOptions,
    };

    // Set up token storage with encryption by default (matches Python's secure defaults)
    let storage = config.tokenStorage;

    if (!storage) {
      this.ownedTokenStorage = new MemoryTokenStorage();
      storage = this.ownedTokenStorage;
    }

    // Wrap storage with encryption if not already encrypted
    // Check if it's already an EncryptedTokenStorage instance
    const isAlreadyEncrypted =
      storage.constructor.name === "EncryptedTokenStorage";

    if (!isAlreadyEncrypted && config.encryptionKey !== false) {
      // Auto-generate encryption key if not provided
      const encryptionKey =
        typeof config.encryptionKey === "string"
          ? config.encryptionKey
          : this.generateSigningKey();

      storage = new EncryptedTokenStorage(storage, encryptionKey);
    }

    this.tokenStorage = storage;
    this.stateStore = new OAuthProxyStateStore({
      registeredClientsByClientId: this.registeredClientsByClientId,
      tokenStorage: this.tokenStorage,
    });
    this.consentManager = new ConsentManager(
      config.consentSigningKey || this.generateSigningKey(),
    );

    // Initialize JWT issuer if token swap is enabled
    if (this.config.enableTokenSwap) {
      // Auto-generate signing key if not provided
      const signingKey = this.config.jwtSigningKey || this.generateSigningKey();

      this.jwtIssuer = new JWTIssuer({
        audience: this.config.baseUrl,
        issuer: this.config.baseUrl,
        signingKey: signingKey,
      });
    }

    // Initialize claims extractor (enabled by default)
    const claimsConfig =
      config.customClaimsPassthrough !== undefined
        ? config.customClaimsPassthrough
        : true; // Default: enabled

    if (claimsConfig !== false) {
      this.claimsExtractor = new ClaimsExtractor(claimsConfig);
    }

    // Start periodic cleanup
    this.startCleanup();
  }

  /**
   * OAuth authorization endpoint
   */
  async authorize(
    params: AuthorizationParams,
    request?: Request,
  ): Promise<Response> {
    // Validate parameters
    if (!params.client_id || !params.redirect_uri || !params.response_type) {
      throw new OAuthProxyError(
        "invalid_request",
        "Missing required parameters",
      );
    }

    if (params.response_type !== "code") {
      throw new OAuthProxyError(
        "unsupported_response_type",
        "Only 'code' response type is supported",
      );
    }

    // RFC 6749 §5.2 - reject unknown clients with invalid_client.
    // MCP clients receive a proxy-issued client_id during DCR (not the upstream
    // provider's credentials), so we look up by that proxy client_id.
    const registeredClient = await this.resolveClient(
      params.client_id,
      params.redirect_uri,
    );

    if (!registeredClient) {
      throw new OAuthProxyError("invalid_client", "Unknown client_id");
    }

    // RFC 6749 §3.1.2.3 / RFC 6819 §4.1.5 - the redirect_uri MUST be one
    // that was registered by this specific client. Skipping this check is
    // CWE-601: an attacker can steal an authorization code by passing their
    // own URL as redirect_uri.
    if (
      !isRegisteredRedirectUri(
        params.redirect_uri,
        registeredClient.redirectUris,
      )
    ) {
      throw new OAuthProxyError(
        "invalid_request",
        "redirect_uri is not registered for this client",
      );
    }

    // Registrations are kept, so one made when the allow-list or its matching
    // let more through would otherwise go on being usable after either has
    // been tightened.
    if (!this.validateRedirectUri(params.redirect_uri)) {
      throw new OAuthProxyError(
        "invalid_request",
        "redirect_uri is no longer allowed",
      );
    }

    // Validate PKCE if provided
    if (params.code_challenge && !params.code_challenge_method) {
      throw new OAuthProxyError(
        "invalid_request",
        "code_challenge_method required when code_challenge is present",
      );
    }

    // RFC 7636 §4.4.1: a method this proxy cannot verify MUST be refused
    // here. The token endpoint knows no transformation for it, so the code
    // could never be redeemed.
    if (
      params.code_challenge &&
      params.code_challenge_method !== "S256" &&
      params.code_challenge_method !== "plain"
    ) {
      throw new OAuthProxyError(
        "invalid_request",
        `code_challenge_method '${params.code_challenge_method}' is not supported; use S256`,
      );
    }

    // With `plain` the challenge is the verifier, so anyone who sees this
    // request can replay a stolen code (RFC 7636 §7.2). Refuse it here rather
    // than at the token endpoint so the client fails before a user is sent
    // through an upstream consent screen for a doomed transaction.
    if (
      params.code_challenge_method === "plain" &&
      !this.config.allowPlainPkce
    ) {
      throw new OAuthProxyError(
        "invalid_request",
        "code_challenge_method 'plain' is not supported; use S256",
      );
    }

    // A public client — resolved from a metadata document, or registered with
    // token_endpoint_auth_method "none" — holds no secret, so PKCE is the only
    // thing binding the authorization code to whoever asked for it. `plain`
    // puts the verifier in the same request as the challenge, binding nothing,
    // so S256 is the only method accepted here — regardless of
    // `allowPlainPkce`, which exists for legacy DCR clients that predate this
    // requirement. Both OAuth 2.1 and the MCP authorization spec require this
    // of public clients.
    if (isPublicClient(registeredClient)) {
      const kind = describeUnauthenticatedClient(registeredClient);

      if (!params.code_challenge) {
        throw new OAuthProxyError(
          "invalid_request",
          `code_challenge is required for ${kind}`,
        );
      }

      if (params.code_challenge_method !== "S256") {
        throw new OAuthProxyError(
          "invalid_request",
          `code_challenge_method must be S256 for ${kind}`,
        );
      }
    }

    // The consent screen leaves a cookie in the browser it is shown to, and
    // the request can only be approved and finished from there. Without it
    // anyone could approve their own request and hand a user the rest of the
    // flow, and the user's sign-in would authorize a client they never saw.
    // A browser keeps the one cookie for every request it has open, so the
    // cookie it already holds is used again when `request` carries it.
    const consentBinding = this.config.consentRequired
      ? ((request && this.consentCookieValue(request)) ?? this.generateId())
      : undefined;

    // Create transaction
    const transaction = await this.createTransaction(params, consentBinding);

    // If consent required, show consent screen
    if (consentBinding && !transaction.consentGiven) {
      // Registration stores what it was sent, so this may be anything.
      const clientName: unknown = registeredClient.metadata?.client_name;

      return this.consentManager.createConsentResponse(
        transaction,
        this.getProviderName(),
        {
          clientName: typeof clientName === "string" ? clientName : undefined,
          cookie: this.consentCookie(consentBinding),
        },
      );
    }

    // Redirect to upstream provider
    return this.redirectToUpstream(transaction);
  }

  /**
   * Stop cleanup interval and destroy resources
   */
  destroy(): void {
    if (this.cleanupInterval) {
      clearInterval(this.cleanupInterval);
      this.cleanupInterval = null;
    }

    // Only the storage this proxy created for itself; a caller-supplied one is
    // theirs to destroy.
    this.ownedTokenStorage?.destroy();

    this.registeredClientsByClientId.clear();
  }

  /**
   * Token endpoint - exchange authorization code for tokens
   */
  async exchangeAuthorizationCode(
    request: TokenRequest,
  ): Promise<TokenResponse> {
    if (request.grant_type !== "authorization_code") {
      throw new OAuthProxyError(
        "unsupported_grant_type",
        "Only authorization_code grant type is supported",
      );
    }

    // RFC 6749 §3.2.1 - identify the client and check its secret before the
    // code is touched: a caller that fails authentication must not be able to
    // spend a code it presents. Only proxy-issued client_ids (obtained via
    // DCR) and, when enabled, resolved CIMD clients are accepted.
    const { authenticated, client } = await this.authenticateClient(request);

    // Consume the code atomically: whoever takes it owns this exchange, so two
    // concurrent requests — on this instance or another one sharing the
    // storage — cannot both redeem it (RFC 6749 §4.1.2).
    const consumed = await this.stateStore.consumeClientCode(request.code);
    if (!consumed) {
      throw new OAuthProxyError(
        "invalid_grant",
        "Invalid or expired authorization code",
      );
    }

    // Put a tombstone back — whether the code was live or already spent — so
    // later attempts get the precise "already used" error rather than looking
    // like an unknown code. It replaces the record instead of amending it, so
    // the upstream code or tokens stop being stored once consumed,
    // and a spent code can never be resurrected.
    await this.stateStore.markClientCodeSpent(request.code, consumed.expiresAt);

    if (consumed.status === "spent") {
      throw new OAuthProxyError(
        "invalid_grant",
        "Authorization code already used",
      );
    }

    const clientCode = consumed.clientCode;

    // RFC 6749 §5.2: a code issued to another client is an invalid grant. The
    // caller authenticated as itself, so this is not a client failure — and
    // the code stays spent: presented by the wrong client, it has leaked.
    if (clientCode.clientId !== client.clientId) {
      throw new OAuthProxyError(
        "invalid_grant",
        "Authorization code was issued to another client",
      );
    }

    // RFC 6749 §4.1.3: the token request repeats the authorization request's
    // redirect_uri, and the two must match. OAuth 2.1 §10.2 lets a client
    // leave it out because PKCE binds the code instead, so a code issued
    // without a code_challenge still needs it. Older persisted codes have no
    // recorded redirect URI, so keep them redeemable until they expire.
    if (clientCode.redirectUri !== undefined) {
      if (request.redirect_uri) {
        if (request.redirect_uri !== clientCode.redirectUri) {
          throw new OAuthProxyError(
            "invalid_grant",
            "redirect_uri does not match the authorization request",
          );
        }
      } else if (!clientCode.codeChallenge) {
        throw new OAuthProxyError(
          "invalid_request",
          "redirect_uri is required for a code issued without PKCE",
        );
      }
    }

    // Without client authentication, PKCE is all that binds the code to
    // whoever asked for it, so an unauthenticated exchange must redeem an
    // S256-bound code. `authorize()` already insists on that from public
    // clients, so for them this is defence in depth against a code issued
    // under other rules — by an older version, or before the client_id
    // resolved to a CIMD document. For a registration that predates recorded
    // auth methods it is the rule itself: such a client may leave out its
    // secret only for a code PKCE protects.
    if (
      !authenticated &&
      (!clientCode.codeChallenge || clientCode.codeChallengeMethod !== "S256")
    ) {
      throw new OAuthProxyError(
        "invalid_grant",
        `S256 PKCE is required for ${describeUnauthenticatedClient(client)}`,
      );
    }

    // Validate PKCE if used
    const codeVerifier = request.code_verifier;
    if (clientCode.codeChallenge) {
      if (!codeVerifier) {
        throw new OAuthProxyError(
          "invalid_request",
          "code_verifier required for PKCE",
        );
      }

      // Codes are persisted, so one issued while `plain` was still allowed can
      // outlive the config change that disallowed it. Refuse it rather than
      // honour a mode this proxy no longer accepts.
      if (
        clientCode.codeChallengeMethod === "plain" &&
        !this.config.allowPlainPkce
      ) {
        throw new OAuthProxyError(
          "invalid_grant",
          "code_challenge_method 'plain' is not supported; use S256",
        );
      }

      const valid = PKCEUtils.validateChallenge(
        codeVerifier,
        clientCode.codeChallenge,
        clientCode.codeChallengeMethod,
      );

      if (!valid) {
        throw new OAuthProxyError("invalid_grant", "Invalid PKCE verifier");
      }
    } else if (codeVerifier) {
      // RFC 9700 §4.8.2: a verifier requires a challenge at authorization.
      throw new OAuthProxyError(
        "invalid_request",
        "code_verifier provided without a code_challenge",
      );
    }

    // A deferred exchange is S256-bound, so the verifier was checked above.
    const upstreamTokens =
      "upstreamTokens" in clientCode
        ? clientCode.upstreamTokens
        : await this.exchangeUpstreamCode(clientCode.upstreamCode.code, {
            clientCodeVerifier: codeVerifier!,
            scope: clientCode.upstreamCode.scope,
          });

    // Return tokens based on token swap setting
    if (this.config.enableTokenSwap && this.jwtIssuer) {
      // Token swap pattern: issue short-lived JWTs and store upstream tokens
      return await this.issueSwappedTokens(
        clientCode.clientId,
        upstreamTokens,
        authenticated,
      );
    } else {
      // Pass-through pattern: return upstream tokens directly
      const response: TokenResponse = {
        access_token: upstreamTokens.accessToken,
        expires_in: upstreamTokens.expiresIn || 3600,
        token_type: upstreamTokens.tokenType,
      };

      if (upstreamTokens.refreshToken) {
        await this.savePassthroughRefreshBinding(
          upstreamTokens.refreshToken,
          { clientAuthenticated: authenticated, clientId: client.clientId },
          upstreamTokens.refreshExpiresIn,
        );

        response.refresh_token = upstreamTokens.refreshToken;
      }

      if (upstreamTokens.idToken) {
        response.id_token = upstreamTokens.idToken;
      }

      if (upstreamTokens.scope.length > 0) {
        response.scope = upstreamTokens.scope.join(" ");
      }

      return response;
    }
  }

  /**
   * Token endpoint - refresh access token
   */
  async exchangeRefreshToken(request: RefreshRequest): Promise<TokenResponse> {
    if (request.grant_type !== "refresh_token") {
      throw new OAuthProxyError(
        "unsupported_grant_type",
        "Only refresh_token grant type is supported",
      );
    }

    // RFC 6749 §6: authenticate the client, then make sure the refresh token
    // was issued to it. Done before the token is looked at, so a caller that
    // fails authentication learns nothing about it and cannot spend it.
    const caller = await this.authenticateClient(request);

    // Check for swap mode
    if (this.config.enableTokenSwap && this.jwtIssuer) {
      return await this.handleSwapModeRefresh(request, caller);
    }

    // Passthrough mode: forward refresh token directly to upstream
    return await this.handlePassthroughRefresh(request, caller);
  }

  /**
   * Get OAuth discovery metadata
   */
  getAuthorizationServerMetadata(): {
    authorizationEndpoint: string;
    authorizationResponseIssParameterSupported?: boolean;
    clientIdMetadataDocumentSupported?: boolean;
    codeChallengeMethodsSupported?: string[];
    dpopSigningAlgValuesSupported?: string[];
    grantTypesSupported?: string[];
    introspectionEndpoint?: string;
    issuer: string;
    jwksUri?: string;
    opPolicyUri?: string;
    opTosUri?: string;
    registrationEndpoint?: string;
    responseModesSupported?: string[];
    responseTypesSupported: string[];
    revocationEndpoint?: string;
    scopesSupported?: string[];
    serviceDocumentation?: string;
    tokenEndpoint: string;
    tokenEndpointAuthMethodsSupported?: string[];
    tokenEndpointAuthSigningAlgValuesSupported?: string[];
    uiLocalesSupported?: string[];
  } {
    return {
      authorizationEndpoint: this.getEndpointUrl("/oauth/authorize"),
      ...(this.config.authorizationResponseIss
        ? { authorizationResponseIssParameterSupported: true as const }
        : {}),
      ...(this.config.enableCimd
        ? { clientIdMetadataDocumentSupported: true as const }
        : {}),
      codeChallengeMethodsSupported: this.config.allowPlainPkce
        ? ["S256", "plain"]
        : ["S256"],
      grantTypesSupported: ["authorization_code", "refresh_token"],
      issuer: this.config.baseUrl,
      registrationEndpoint: this.getEndpointUrl("/oauth/register"),
      responseTypesSupported: ["code"],
      scopesSupported: this.config.scopes || [],
      tokenEndpoint: this.getEndpointUrl("/oauth/token"),
      // Public clients use PKCE instead of a secret: CIMD clients never
      // receive one, and DCR clients may register with "none".
      tokenEndpointAuthMethodsSupported: [
        "none",
        "client_secret_basic",
        "client_secret_post",
      ],
    };
  }

  /**
   * Get the configured OAuth callback path, including the default.
   */
  getRedirectPath(): string {
    return this.config.redirectPath!;
  }

  /**
   * Handle OAuth callback from upstream provider
   */
  async handleCallback(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const code = url.searchParams.get("code") ?? "";
    const state = url.searchParams.get("state");
    const error = url.searchParams.get("error");
    const description = url.searchParams.get("error_description") || undefined;

    if (error) {
      // Some stores normalize keys. Check the stored ID before spending it.
      if (
        !state ||
        url.searchParams.getAll("state").length !== 1 ||
        !GENERATED_ID.test(state) ||
        !OAUTH_ERROR_TEXT.test(error) ||
        (description && !OAUTH_ERROR_TEXT.test(description)) ||
        (await this.stateStore.getTransaction(state))?.id !== state
      ) {
        throw new OAuthProxyError(error, description);
      }
    } else if (!code || !state) {
      throw new OAuthProxyError(
        "invalid_request",
        "Missing code or state parameter",
      );
    }

    // Consume the transaction: a callback is single-use, so taking it here
    // prevents the same state from being replayed against this or any other
    // instance sharing the storage.
    const transaction = await this.stateStore.consumeTransaction(state);
    if (
      error &&
      (transaction?.id !== state ||
        transaction.expiresAt.getTime() <= Date.now())
    ) {
      throw new OAuthProxyError(error, description);
    }
    if (!transaction) {
      throw new OAuthProxyError("invalid_request", "Invalid or expired state");
    }

    // Every MCP client reaches the provider through this proxy's one upstream
    // client, so the provider cannot tell them apart: consent here is all that
    // stops a user's sign-in from authorizing a client they never approved.
    // The `state` alone proves nothing — whoever started the request knows it
    // and can send a user straight to the provider with it — so the request
    // must have been approved, and in the browser now finishing it.
    if (
      this.config.consentRequired &&
      !(transaction.consentGiven && this.isConsentBoundTo(request, transaction))
    ) {
      throw new OAuthProxyError(
        "access_denied",
        "This authorization request was not approved in this browser",
      );
    }

    // Defense-in-depth: the transaction's stored callback URL must still be
    // registered. Guards against any code path that could persist an
    // unvalidated URI, and against registration being revoked mid-flow.
    if (!(await this.isTransactionCallbackRegistered(transaction))) {
      throw new OAuthProxyError(
        "invalid_request",
        "Transaction callback URL is not registered",
      );
    }

    if (error) {
      return this.redirectToClient(transaction, {
        error,
        error_description: description,
      });
    }

    let clientCode: string;
    try {
      // A forwarded challenge needs the verifier from the client's token request.
      clientCode = await this.generateAuthorizationCode(
        transaction,
        transaction.forwardPkce
          ? { code, scope: transaction.scope }
          : await this.exchangeUpstreamCode(code, transaction),
      );
    } catch (error) {
      return this.redirectToClient(
        transaction,
        this.toAuthorizationError(error),
      );
    }

    return this.redirectToClient(transaction, { code: clientCode });
  }

  /**
   * Handle consent form submission
   */
  async handleConsent(request: Request): Promise<Response> {
    const formData = await request.formData();
    const transactionId = formData.get("transaction_id");
    const action = formData.get("action");

    if (typeof transactionId !== "string" || !transactionId) {
      throw new OAuthProxyError("invalid_request", "Missing transaction_id");
    }

    // Require the choice to be explicit. Anything else used to fall through to
    // the approve branch, so a submission that lost the field — or never sent
    // one — granted access the user never clicked for.
    if (action !== "approve" && action !== "deny") {
      throw new OAuthProxyError(
        "invalid_request",
        "action must be 'approve' or 'deny'",
      );
    }

    const transaction = await this.stateStore.getTransaction(transactionId);
    if (!transaction) {
      throw new OAuthProxyError(
        "invalid_request",
        "Invalid or expired transaction",
      );
    }

    // Only the browser the consent screen was shown to may answer it. The
    // transaction ID is on that screen for anyone who requests it, so on its
    // own it would let a client approve itself, or have a page submit the
    // form from a user's browser.
    if (!this.isConsentBoundTo(request, transaction)) {
      throw new OAuthProxyError(
        "invalid_request",
        "Consent must be given in the browser that requested it",
      );
    }

    if (action === "deny") {
      // User denied consent
      await this.stateStore.deleteTransaction(transactionId);
      // Defense-in-depth: never redirect to an unregistered URI.
      if (!(await this.isTransactionCallbackRegistered(transaction))) {
        throw new OAuthProxyError(
          "invalid_request",
          "Transaction callback URL is not registered",
        );
      }
      return this.redirectToClient(transaction, {
        error: "access_denied",
        error_description: "User denied authorization",
      });
    }

    // User approved, mark consent and redirect to upstream
    const approvedTransaction = {
      ...transaction,
      consentGiven: true,
    };
    await this.stateStore.saveTransaction(approvedTransaction);

    return this.redirectToUpstream(approvedTransaction);
  }

  /**
   * Load custom claims from a FastMCP JWT
   */
  async loadTokenClaims(
    fastmcpToken: string,
  ): Promise<null | Record<string, unknown>> {
    if (
      !this.jwtIssuer ||
      !this.claimsExtractor ||
      !(await this.loadUpstreamTokens(fastmcpToken))
    ) {
      return null;
    }

    const result = await this.jwtIssuer.verify(fastmcpToken);
    if (!result.valid || !result.claims) {
      return null;
    }

    return this.claimsExtractor.extractProxyClaims(result.claims);
  }

  /**
   * Load upstream tokens from a FastMCP JWT
   */
  async loadUpstreamTokens(
    fastmcpToken: string,
  ): Promise<null | UpstreamTokenSet> {
    if (!this.jwtIssuer) {
      return null;
    }

    // Verify FastMCP JWT
    const result = await this.jwtIssuer.verify(fastmcpToken);
    if (!result.valid || !result.claims?.jti) {
      return null;
    }

    // Only an access token is a bearer credential. A refresh token has a
    // mapping of its own, so without this check it would authenticate a
    // request too.
    if (result.claims.token_use !== "access") {
      return null;
    }

    // Look up token mapping
    const mapping = (await this.tokenStorage.get(
      `mapping:${result.claims.jti}`,
    )) as {
      scope?: string[];
      upstreamTokenKey: string;
    } | null;

    if (!mapping) {
      return null;
    }

    // Retrieve upstream tokens
    const upstreamTokens = (await this.tokenStorage.get(
      `upstream:${mapping.upstreamTokenKey}`,
    )) as null | UpstreamTokenSet;

    if (!upstreamTokens || !Array.isArray(mapping.scope)) {
      return upstreamTokens;
    }

    // Every token issued from one grant shares this record, and its scope is
    // the grant's, not this token's: a refresh may have issued this token
    // with less. A token carries no more than it was issued with, and no
    // more than the grant now holds.
    return {
      ...upstreamTokens,
      scope: mapping.scope.filter((scope) =>
        upstreamTokens.scope.includes(scope),
      ),
    };
  }

  /**
   * RFC 7591 Dynamic Client Registration
   */
  async registerClient(registration: DCRRequest): Promise<DCRResponse> {
    // A JSON body can carry null for a field the client has no value for. Read
    // it as absent: a stored registration holding null does not parse when it
    // is read back, and clients refuse a response that echoes one.
    const request = Object.fromEntries(
      Object.entries(registration).filter(([, value]) => value !== null),
    ) as unknown as DCRRequest;

    // Validate required fields
    if (!request.redirect_uris || request.redirect_uris.length === 0) {
      throw new OAuthProxyError(
        "invalid_client_metadata",
        "redirect_uris is required",
      );
    }

    // RFC 7591 §2: jwks and jwks_uri MUST NOT both be present.
    if (request.jwks != null && request.jwks_uri != null) {
      throw new OAuthProxyError(
        "invalid_client_metadata",
        "jwks and jwks_uri must not both be present",
      );
    }

    const metadata: ProxyDCRClient["metadata"] = {
      client_name: request.client_name,
      client_uri: request.client_uri,
      contacts: request.contacts,
      jwks: request.jwks,
      jwks_uri: request.jwks_uri,
      logo_uri: request.logo_uri,
      policy_uri: request.policy_uri,
      scope: request.scope,
      software_id: request.software_id,
      software_version: request.software_version,
      tos_uri: request.tos_uri,
    };

    // Checked before the redirect URIs are, so that an oversized list is
    // refused rather than walked.
    if (
      Buffer.byteLength(
        JSON.stringify({ metadata, redirect_uris: request.redirect_uris }),
      ) > MAX_CLIENT_REGISTRATION_BYTES
    ) {
      throw new OAuthProxyError(
        "invalid_client_metadata",
        `Client metadata must not exceed ${MAX_CLIENT_REGISTRATION_BYTES} bytes`,
      );
    }

    // Validate redirect URIs
    for (const uri of request.redirect_uris) {
      if (!this.validateRedirectUri(uri)) {
        throw new OAuthProxyError(
          "invalid_redirect_uri",
          `Invalid redirect URI: ${uri}`,
        );
      }
    }

    // RFC 7591 §2: the default is client_secret_basic. Recorded, because it
    // decides what the token endpoint demands of this client. A method the
    // token endpoint cannot verify is refused here rather than accepted and
    // then never checked.
    const tokenEndpointAuthMethod =
      request.token_endpoint_auth_method || "client_secret_basic";

    if (!isTokenEndpointAuthMethod(tokenEndpointAuthMethod)) {
      throw new OAuthProxyError(
        "invalid_client_metadata",
        `Unsupported token_endpoint_auth_method: ${tokenEndpointAuthMethod}. Supported: ${TOKEN_ENDPOINT_AUTH_METHODS.join(", ")}`,
      );
    }

    // Generate proxy-specific credentials for this MCP client.
    // We deliberately do NOT return the upstream provider's client_id/secret here:
    // exposing those would (a) leak credentials to every MCP client and (b) let a
    // client bypass the proxy and talk directly to the upstream provider.
    const proxyClientId = randomBytes(16).toString("hex");
    // A public client is issued no secret: it could not keep one, and one it
    // was never meant to use would only be mistaken for an authenticator.
    const proxyClientSecret =
      tokenEndpointAuthMethod === "none"
        ? undefined
        : randomBytes(32).toString("base64url");

    const client: ProxyDCRClient = {
      callbackUrl: request.redirect_uris[0],
      clientId: proxyClientId,
      clientSecret: proxyClientSecret,
      metadata,
      redirectUris: request.redirect_uris,
      registeredAt: new Date(),
      tokenEndpointAuthMethod,
    };

    await this.stateStore.saveRegisteredClient(client);
    this.stateStore.cacheRegisteredClient(client);

    // Return RFC 7591 compliant response with proxy-issued credentials.
    const response: DCRResponse = {
      client_id: proxyClientId,
      client_id_issued_at: Math.floor(Date.now() / 1000),
      // Echo back optional metadata
      client_name: request.client_name,
      client_secret: proxyClientSecret,
      // RFC 7591 §3.2.1: required alongside a secret, and only then.
      client_secret_expires_at: proxyClientSecret ? 0 : undefined, // 0: never
      client_uri: request.client_uri,
      contacts: request.contacts,
      grant_types: request.grant_types || [
        "authorization_code",
        "refresh_token",
      ],
      jwks: request.jwks,
      jwks_uri: request.jwks_uri,
      logo_uri: request.logo_uri,
      policy_uri: request.policy_uri,
      redirect_uris: request.redirect_uris,
      response_types: request.response_types || ["code"],
      scope: request.scope,
      software_id: request.software_id,
      software_version: request.software_version,
      token_endpoint_auth_method: tokenEndpointAuthMethod,
      tos_uri: request.tos_uri,
    };

    return response;
  }

  /**
   * RFC 6749 §2.3 / §3.2.1: identify the client behind a token request and,
   * when it presents a secret, authenticate it.
   *
   * A client registered with a secret method must present its secret. A
   * public client must not present one: it was issued none. A registration
   * that predates recorded auth methods may do either — it was issued a
   * secret whatever it asked for — and is treated as unauthenticated when it
   * leaves it out, which the grants then hold it to.
   *
   * Throws `invalid_client` on any failure. Nothing here touches grant state,
   * so a caller that fails cannot spend a code or refresh token.
   */
  private async authenticateClient(request: {
    client_id?: string;
    client_secret?: string;
  }): Promise<TokenEndpointClient> {
    if (!request.client_id) {
      throw new OAuthProxyError("invalid_client", "client_id is required");
    }

    const client = await this.resolveClient(request.client_id);

    if (!client) {
      throw new OAuthProxyError("invalid_client", "Unknown client_id");
    }

    // An empty secret identifies rather than authenticates: it is how a public
    // client sends HTTP Basic (`client_id:`).
    if (request.client_secret) {
      if (
        !client.clientSecret ||
        !secretsMatch(request.client_secret, client.clientSecret)
      ) {
        throw new OAuthProxyError(
          "invalid_client",
          "Client authentication failed",
        );
      }

      return { authenticated: true, client };
    }

    if (
      client.tokenEndpointAuthMethod === "client_secret_basic" ||
      client.tokenEndpointAuthMethod === "client_secret_post"
    ) {
      throw new OAuthProxyError(
        "invalid_client",
        "Client authentication failed: client_secret is required",
      );
    }

    return { authenticated: false, client };
  }

  /**
   * Calculate access token TTL from upstream tokens
   */
  private calculateAccessTokenTtl(upstreamTokens: UpstreamTokenSet): number {
    if (upstreamTokens.expiresIn > 0) {
      return upstreamTokens.expiresIn;
    } else if (this.config.accessTokenTtl) {
      return this.config.accessTokenTtl;
    } else if (upstreamTokens.refreshToken) {
      return DEFAULT_ACCESS_TOKEN_TTL;
    } else {
      return DEFAULT_ACCESS_TOKEN_TTL_NO_REFRESH;
    }
  }

  /**
   * Periodic maintenance hook. Expiry is enforced by the token storage.
   */
  private cleanup(): void {
    // Transactions and codes live in the token storage with a TTL derived from
    // their expiry, so sweeping them is the storage's job. Failures here must
    // not become unhandled rejections: this runs on a timer, and a transient
    // backend error would otherwise take the process down.
    void this.tokenStorage.cleanup().catch((error: unknown) => {
      console.error(
        "[FastMCP] OAuth proxy token storage cleanup failed:",
        error instanceof Error ? error.message : String(error),
      );
    });
  }

  /**
   * The cookie that ties consent requests to the browser they were shown to.
   * A browser holds one, shared by every request it has open, and it lasts as
   * long as a request does. `Lax` lets it travel with the provider's redirect
   * back to the callback, which is a cross-site navigation. Over HTTPS the
   * `__Host-` prefix keeps another host on the same site from setting it.
   */
  private consentCookie(value: string): string {
    return [
      `${this.consentCookieName()}=${value}`,
      "Path=/",
      `Max-Age=${this.config.transactionTtl || 600}`,
      "HttpOnly",
      "SameSite=Lax",
      ...(this.isServedOverHttps() ? ["Secure"] : []),
    ].join("; ");
  }

  private consentCookieName(): string {
    return `${this.isServedOverHttps() ? "__Host-" : ""}fastmcp-consent`;
  }

  /**
   * The consent cookie `request` carries, if it carries a well-formed one.
   *
   * Only the spaces and tabs that may surround a cookie are dropped. Trimming
   * all white space would take a cookie whose name begins with, say, a
   * no-break space for this one, and a browser does not hold such a name to
   * the `__Host-` rules.
   */
  private consentCookieValue(request: Request): string | undefined {
    const name = this.consentCookieName();

    for (const pair of (request.headers.get("cookie") ?? "").split(";")) {
      const separator = pair.indexOf("=");

      if (
        separator !== -1 &&
        withoutOptionalWhitespace(pair.slice(0, separator)) === name
      ) {
        const value = withoutOptionalWhitespace(pair.slice(separator + 1));

        return GENERATED_ID.test(value) ? value : undefined;
      }
    }

    return undefined;
  }

  /**
   * Create a new OAuth transaction
   */
  private async createTransaction(
    params: AuthorizationParams,
    consentBinding?: string,
  ): Promise<OAuthTransaction> {
    const transactionId = this.generateId();
    const proxyPkce = PKCEUtils.generatePair("S256");

    const transaction: OAuthTransaction = {
      clientCallbackUrl: params.redirect_uri,
      clientCodeChallenge: params.code_challenge || "",
      clientCodeChallengeMethod: params.code_challenge_method || "plain",
      clientId: params.client_id,
      ...(consentBinding && { consentBinding: sha256(consentBinding) }),
      createdAt: new Date(),
      expiresAt: new Date(
        Date.now() + (this.config.transactionTtl || 600) * 1000,
      ),
      ...(this.config.forwardPkce &&
        params.code_challenge &&
        params.code_challenge_method === "S256" && { forwardPkce: true }),
      id: transactionId,
      proxyCodeChallenge: proxyPkce.challenge,
      proxyCodeVerifier: proxyPkce.verifier,
      scope: params.scope ? params.scope.split(" ") : this.config.scopes || [],
      state: params.state ?? "",
    };

    await this.stateStore.saveTransaction(transaction);

    return transaction;
  }

  /**
   * Exchange authorization code with upstream provider
   */
  private async exchangeUpstreamCode(
    code: string,
    exchange:
      | { clientCodeVerifier: string; scope: string[] }
      | Pick<OAuthTransaction, "proxyCodeVerifier" | "scope">,
  ): Promise<UpstreamTokenSet> {
    const forwardsPkce = "clientCodeVerifier" in exchange;
    const useBasicAuth =
      this.config.upstreamTokenEndpointAuthMethod === "client_secret_basic";

    const bodyParams: Record<string, string> = {
      code,
      code_verifier: forwardsPkce
        ? exchange.clientCodeVerifier
        : exchange.proxyCodeVerifier,
      grant_type: "authorization_code",
      redirect_uri: this.getEndpointUrl(this.config.redirectPath!),
    };

    // Include client credentials in body only for client_secret_post
    if (!useBasicAuth) {
      bodyParams.client_id = this.config.upstreamClientId;
      bodyParams.client_secret = this.config.upstreamClientSecret;
    }

    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
    };

    // Add Basic Auth header for client_secret_basic
    if (useBasicAuth) {
      headers["Authorization"] = this.getBasicAuthHeader();
    }

    const tokenResponse = await this.fetchUpstream(bodyParams, headers);

    // A deferred exchange answers the client's token request, where an
    // upstream invalid_client would read as the client's own credentials
    // failing and make it drop its registration.
    const toError = (error: string, description?: string) =>
      forwardsPkce
        ? new OAuthProxyError(
            "invalid_grant",
            `Upstream token exchange failed (${description ? `${error}: ${description}` : error})`,
          )
        : new OAuthProxyError(error, description);

    if (!tokenResponse.ok) {
      let errorCode = "server_error";
      let errorDescription: string | undefined;
      try {
        const error = (await this.parseTokenResponseBody(tokenResponse)) as {
          error?: string;
          error_description?: string;
        };
        errorCode = error.error || "server_error";
        errorDescription = error.error_description;
      } catch {
        errorDescription = `Upstream returned HTTP ${tokenResponse.status} ${tokenResponse.statusText}`;
      }
      throw toError(errorCode, errorDescription);
    }

    const tokens = await this.parseTokenResponse(tokenResponse, toError);
    await this.verifyUpstreamAccessToken(
      tokens.access_token,
      forwardsPkce ? "invalid_grant" : "access_denied",
    );

    return {
      accessToken: tokens.access_token,
      expiresIn: tokens.expires_in ?? 0,
      idToken: tokens.id_token,
      issuedAt: new Date(),
      refreshExpiresIn: tokens.refresh_expires_in,
      refreshToken: tokens.refresh_token,
      scope: tokens.scope ? tokens.scope.split(" ") : exchange.scope,
      tokenType: tokens.token_type || "Bearer",
    };
  }

  /**
   * Extract JTI from a JWT token
   */
  private async extractJti(token: string): Promise<string> {
    if (!this.jwtIssuer) {
      throw new Error("JWT issuer not initialized");
    }

    const result = await this.jwtIssuer.verify(token);
    if (!result.valid || !result.claims?.jti) {
      throw new Error("Failed to extract JTI from token");
    }

    return result.claims.jti;
  }

  /**
   * Extract custom claims from upstream tokens
   * Combines claims from access token and ID token (if present)
   */
  private async extractUpstreamClaims(
    upstreamTokens: UpstreamTokenSet,
  ): Promise<null | Record<string, unknown>> {
    if (!this.claimsExtractor) {
      return null;
    }

    const allClaims: Record<string, unknown> = {};

    // Extract from access token (if JWT format)
    const accessClaims = await this.claimsExtractor.extract(
      upstreamTokens.accessToken,
      "access",
    );
    if (accessClaims) {
      Object.assign(allClaims, accessClaims);
    }

    // Extract from ID token (if present and JWT format)
    if (upstreamTokens.idToken) {
      const idClaims = await this.claimsExtractor.extract(
        upstreamTokens.idToken,
        "id",
      );
      if (idClaims) {
        // Access token claims take precedence over ID token claims
        for (const [key, value] of Object.entries(idClaims)) {
          if (!(key in allClaims)) {
            allClaims[key] = value;
          }
        }
      }
    }

    return Object.keys(allClaims).length > 0 ? allClaims : null;
  }

  /**
   * POST to the upstream token endpoint with a bounded wait.
   *
   * Maps an abort of the configured timeout signal to a clean OAuth error
   * instead of letting the raw `TimeoutError`/`AbortError` propagate.
   */
  private async fetchUpstream(
    bodyParams: Record<string, string>,
    headers: Record<string, string>,
  ): Promise<Response> {
    let tokenResponse: Response;
    try {
      tokenResponse = await fetch(this.config.upstreamTokenEndpoint, {
        body: new URLSearchParams(bodyParams),
        headers,
        method: "POST",
        signal: AbortSignal.timeout(
          Math.min(
            this.config.upstreamRequestTimeoutMs ??
              DEFAULT_UPSTREAM_REQUEST_TIMEOUT_MS,
            MAX_TIMER_DELAY_MS,
          ),
        ),
      });
    } catch (error) {
      if (
        error instanceof Error &&
        (error.name === "AbortError" || error.name === "TimeoutError")
      ) {
        throw new OAuthProxyError("server_error", "Upstream request timed out");
      }
      throw error;
    }
    return tokenResponse;
  }

  /**
   * Generate authorization code for client
   */
  private async generateAuthorizationCode(
    transaction: OAuthTransaction,
    upstream: StoredUpstreamCode | UpstreamTokenSet,
  ): Promise<string> {
    const code = this.generateId();

    await this.stateStore.saveClientCode({
      clientId: transaction.clientId,
      code,
      codeChallenge: transaction.clientCodeChallenge,
      codeChallengeMethod: transaction.clientCodeChallengeMethod,
      createdAt: new Date(),
      expiresAt: new Date(
        Date.now() + (this.config.authorizationCodeTtl || 300) * 1000,
      ),
      redirectUri: transaction.clientCallbackUrl,
      transactionId: transaction.id,
      ...("accessToken" in upstream
        ? { upstreamTokens: upstream }
        : { upstreamCode: upstream }),
    });

    return code;
  }

  /**
   * Generate secure random ID
   */
  private generateId(): string {
    return randomBytes(32).toString("base64url");
  }

  /**
   * Generate signing key for consent cookies
   */
  private generateSigningKey(): string {
    return randomBytes(32).toString("hex");
  }

  /**
   * Generate Basic auth header value for upstream token endpoint
   * Per RFC 6749 Section 2.3.1, credentials must be URL-encoded before base64 encoding
   */
  private getBasicAuthHeader(): string {
    const encodedClientId = encodeURIComponent(this.config.upstreamClientId);
    const encodedClientSecret = encodeURIComponent(
      this.config.upstreamClientSecret,
    );
    return `Basic ${Buffer.from(`${encodedClientId}:${encodedClientSecret}`).toString("base64")}`;
  }

  /** Join endpoint paths without changing the configured issuer identifier. */
  private getEndpointUrl(path: string): string {
    return `${this.config.baseUrl.replace(/\/+$/, "")}${path}`;
  }

  /**
   * Get provider name for display
   */
  private getProviderName(): string {
    const url = new URL(this.config.upstreamAuthorizationEndpoint);
    return url.hostname;
  }

  /**
   * Handle passthrough mode refresh - forward refresh token directly to upstream
   */
  private async handlePassthroughRefresh(
    request: RefreshRequest,
    caller: TokenEndpointClient,
  ): Promise<TokenResponse> {
    // The upstream refresh token was issued to the proxy's own upstream
    // client, on behalf of every MCP client, so the upstream cannot tell whose
    // it is — and the proxy attaches its upstream credentials to whatever it
    // forwards. Client authentication alone would not help: anyone can
    // register a client. Only the record of which client this token went to
    // stops a stolen one being redeemed here.
    const bindingKey = this.passthroughRefreshKey(request.refresh_token);
    const binding = passthroughRefreshBindingSchema.safeParse(
      await this.tokenStorage.get(bindingKey),
    );

    if (!binding.success) {
      throw new OAuthProxyError(
        "invalid_grant",
        "Invalid or expired refresh token",
      );
    }

    if (binding.data.clientId !== caller.client.clientId) {
      throw new OAuthProxyError(
        "invalid_grant",
        "Refresh token was issued to another client",
      );
    }

    if (binding.data.clientAuthenticated && !caller.authenticated) {
      throw new OAuthProxyError(
        "invalid_client",
        "Client authentication failed: client_secret is required",
      );
    }

    const useBasicAuth =
      this.config.upstreamTokenEndpointAuthMethod === "client_secret_basic";

    const bodyParams: Record<string, string> = {
      grant_type: "refresh_token",
      refresh_token: request.refresh_token,
      ...(request.scope && { scope: request.scope }),
    };

    // Include client credentials in body only for client_secret_post
    if (!useBasicAuth) {
      bodyParams.client_id = this.config.upstreamClientId;
      bodyParams.client_secret = this.config.upstreamClientSecret;
    }

    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
    };

    // Add Basic Auth header for client_secret_basic
    if (useBasicAuth) {
      headers["Authorization"] = this.getBasicAuthHeader();
    }

    // Exchange refresh token with upstream provider
    const tokenResponse = await this.fetchUpstream(bodyParams, headers);

    if (!tokenResponse.ok) {
      let errorCode = unnamedRefreshError(tokenResponse.status);
      let errorDescription: string | undefined;
      try {
        const error = (await this.parseTokenResponseBody(tokenResponse)) as {
          error?: string;
          error_description?: string;
        };
        errorCode = error.error || errorCode;
        errorDescription = error.error_description;
      } catch {
        errorDescription = `Upstream returned HTTP ${tokenResponse.status} ${tokenResponse.statusText}`;
      }
      throw this.toRefreshError(errorCode, errorDescription);
    }

    const tokens = await this.parseTokenResponse(
      tokenResponse,
      (code, description) => this.toRefreshError(code, description),
    );
    await this.verifyUpstreamAccessToken(tokens.access_token, "invalid_grant");

    // The client goes on to use either the rotated token or, when the upstream
    // did not rotate, the one it already holds; bind whichever that is. A
    // fresh lifetime matches swap mode, where every refresh issues a new
    // refresh token with its own.
    await this.savePassthroughRefreshBinding(
      tokens.refresh_token || request.refresh_token,
      {
        clientAuthenticated: caller.authenticated,
        clientId: caller.client.clientId,
      },
      tokens.refresh_expires_in,
    );

    // Only once the new binding is written: a failure in between must not
    // leave the client holding a token the proxy no longer recognises.
    if (
      tokens.refresh_token &&
      tokens.refresh_token !== request.refresh_token
    ) {
      await this.tokenStorage.delete(bindingKey);
    }

    return {
      access_token: tokens.access_token,
      expires_in: tokens.expires_in || 3600,
      id_token: tokens.id_token,
      refresh_token: tokens.refresh_token,
      scope: tokens.scope,
      token_type: tokens.token_type || "Bearer",
    };
  }

  /**
   * Handle swap mode refresh - verify FastMCP JWT and issue new tokens
   */
  private async handleSwapModeRefresh(
    request: RefreshRequest,
    caller: TokenEndpointClient,
  ): Promise<TokenResponse> {
    if (!this.jwtIssuer) {
      throw new Error("JWT issuer not initialized");
    }

    const verifyResult = await this.jwtIssuer.verify(request.refresh_token);
    if (!verifyResult.valid || !verifyResult.claims) {
      throw new OAuthProxyError(
        "invalid_grant",
        "Invalid or expired refresh token",
      );
    }

    // An access token verifies under the same key and has a mapping of its
    // own, so without this a one-hour bearer token could be swapped for a
    // refresh token. Tokens issued before `token_use` existed carry neither
    // value and are refused, so their holders sign in again.
    if (verifyResult.claims.token_use !== "refresh") {
      throw new OAuthProxyError("invalid_grant", "Not a refresh token");
    }

    const jti = verifyResult.claims.jti;
    if (!jti) {
      throw new OAuthProxyError("invalid_grant", "Refresh token missing JTI");
    }

    // RFC 6749 §6: the token must have been issued to the client presenting
    // it. Checked against the signed claim before the mapping is claimed, so
    // another client presenting a stolen token cannot spend it either.
    if (verifyResult.claims.client_id !== caller.client.clientId) {
      throw new OAuthProxyError(
        "invalid_grant",
        "Refresh token was issued to another client",
      );
    }

    // Claim the mapping atomically: whoever takes it owns this rotation, so two
    // concurrent refreshes — on this instance or another one sharing the
    // storage — cannot both redeem the same single-use refresh token.
    const mapping = (await this.takeMapping(jti)) as {
      clientAuthenticated?: boolean;
      clientId: string;
      expiresAt?: Date | string;
      scope: string[];
      upstreamTokenKey: string;
    } | null;

    if (!mapping) {
      throw new OAuthProxyError(
        "invalid_grant",
        "Refresh token already used or expired",
      );
    }

    try {
      // Defence in depth: the mapping is the proxy's own record of the holder.
      if (mapping.clientId !== caller.client.clientId) {
        throw new OAuthProxyError(
          "invalid_grant",
          "Refresh token was issued to another client",
        );
      }

      // A token issued to a client that authenticated is only redeemed by one
      // that does, or leaving out the secret would turn it back into a bearer
      // token. Only an explicit `false` waives it.
      if (mapping.clientAuthenticated !== false && !caller.authenticated) {
        throw new OAuthProxyError(
          "invalid_client",
          "Client authentication failed: client_secret is required",
        );
      }

      const upstreamTokens = (await this.tokenStorage.get(
        `upstream:${mapping.upstreamTokenKey}`,
      )) as null | UpstreamTokenSet;

      if (!upstreamTokens) {
        throw new OAuthProxyError(
          "invalid_grant",
          "Upstream tokens not found or expired",
        );
      }

      if (!upstreamTokens.refreshToken) {
        throw new OAuthProxyError(
          "invalid_grant",
          "No upstream refresh token available",
        );
      }

      const refreshedUpstreamTokens = await this.refreshUpstreamTokens(
        upstreamTokens.refreshToken,
        request.scope,
      );

      // What the grant holds: what the upstream says it does, or, when its
      // answer names no scope, what it held before.
      if (refreshedUpstreamTokens.scope.length === 0) {
        refreshedUpstreamTokens.scope = upstreamTokens.scope;
      }

      // OIDC Core §12.2: a refresh response may leave out the ID token. Keep
      // the one from before, so the claims taken from it are not lost.
      refreshedUpstreamTokens.idToken ??= upstreamTokens.idToken;

      // RFC 6749 §6: a refresh may ask for less than the grant holds, and the
      // access token it gets back carries only that. The grant keeps its
      // scope, so a later refresh that asks for nothing gets all of it again.
      // A request naming a scope the grant does not hold cannot be read as a
      // narrowing — a provider may report its scopes under other names than
      // the client asked for them by — and is answered with what the grant
      // holds, as a request for more is.
      const requestedScope = [
        ...new Set(request.scope?.split(" ").filter(Boolean)),
      ];
      const accessTokenScope =
        requestedScope.length > 0 &&
        requestedScope.every((scope) =>
          refreshedUpstreamTokens.scope.includes(scope),
        )
          ? requestedScope
          : refreshedUpstreamTokens.scope;

      const refreshTokenTtl =
        refreshedUpstreamTokens.refreshExpiresIn ??
        this.config.refreshTokenTtl ??
        DEFAULT_REFRESH_TOKEN_TTL;
      const accessTokenTtl = this.calculateAccessTokenTtl(
        refreshedUpstreamTokens,
      );
      const upstreamStorageTtl = Math.max(accessTokenTtl, refreshTokenTtl, 1);

      await this.tokenStorage.save(
        `upstream:${mapping.upstreamTokenKey}`,
        refreshedUpstreamTokens,
        upstreamStorageTtl,
      );

      return await this.issueSwappedTokensForRefresh(
        mapping.clientId,
        refreshedUpstreamTokens,
        mapping.upstreamTokenKey,
        caller.authenticated,
        accessTokenScope,
      );
    } catch (error) {
      // No tokens reached the client, so hand the refresh token back rather
      // than logging the user out over a transient upstream failure — or over
      // a caller that failed the checks above, which must not be able to spend
      // a token it could not redeem. Restoring cannot allow a double
      // redemption: any concurrent attempt was already rejected, and a
      // rotation that throws returns nothing the caller can use, even when it
      // failed partway through issuance.
      try {
        await this.restoreMapping(jti, mapping);
      } catch (restoreError) {
        // Surface the failure that actually broke the refresh, not this one.
        console.error(
          `Failed to restore refresh token mapping ${jti}:`,
          restoreError,
        );
      }

      throw error;
    }
  }

  /**
   * Whether `request` comes from the browser the transaction's consent screen
   * was shown to: it carries the cookie that screen set. A transaction that
   * never had a consent screen is bound to no browser.
   */
  private isConsentBoundTo(
    request: Request,
    transaction: OAuthTransaction,
  ): boolean {
    const presented = this.consentCookieValue(request);

    return Boolean(
      presented &&
      transaction.consentBinding &&
      equalsConstantTime(sha256(presented), transaction.consentBinding),
    );
  }

  /** Whether browsers reach this proxy over HTTPS, going by its `baseUrl`. */
  private isServedOverHttps(): boolean {
    return /^https:/i.test(this.config.baseUrl);
  }

  /**
   * Issue swapped tokens (JWT pattern)
   * Issues short-lived FastMCP JWTs and stores upstream tokens securely
   */
  private async issueSwappedTokens(
    clientId: string,
    upstreamTokens: UpstreamTokenSet,
    clientAuthenticated: boolean,
  ): Promise<TokenResponse> {
    if (!this.jwtIssuer) {
      throw new Error("JWT issuer not initialized");
    }

    // Extract custom claims from upstream tokens
    const customClaims = await this.extractUpstreamClaims(upstreamTokens);

    // Determine access token TTL (hierarchical: upstream → config → default)
    let accessTokenTtl: number;
    if (upstreamTokens.expiresIn > 0) {
      accessTokenTtl = upstreamTokens.expiresIn;
    } else if (this.config.accessTokenTtl) {
      accessTokenTtl = this.config.accessTokenTtl;
    } else if (upstreamTokens.refreshToken) {
      accessTokenTtl = DEFAULT_ACCESS_TOKEN_TTL;
    } else {
      accessTokenTtl = DEFAULT_ACCESS_TOKEN_TTL_NO_REFRESH;
    }

    // Determine refresh token TTL early (needed for upstream storage TTL)
    // Use upstream's refresh_expires_in if provided, otherwise fall back to config/default
    const refreshTokenTtl = upstreamTokens.refreshToken
      ? (upstreamTokens.refreshExpiresIn ??
        this.config.refreshTokenTtl ??
        DEFAULT_REFRESH_TOKEN_TTL)
      : 0;

    // Store upstream tokens with longest-lived token TTL (min 1s for safety)
    const upstreamStorageTtl = Math.max(accessTokenTtl, refreshTokenTtl, 1);
    const upstreamTokenKey = this.generateId();
    await this.tokenStorage.save(
      `upstream:${upstreamTokenKey}`,
      upstreamTokens,
      upstreamStorageTtl,
    );

    // Issue FastMCP access token with custom claims
    const accessToken = this.jwtIssuer.issueAccessToken(
      clientId,
      upstreamTokens.scope,
      customClaims || undefined,
      accessTokenTtl,
    );

    // Decode JWT to get JTI
    const accessJti = await this.extractJti(accessToken);

    // Store token mapping
    await this.tokenStorage.save(
      `mapping:${accessJti}`,
      {
        clientId,
        createdAt: new Date(),
        expiresAt: new Date(Date.now() + accessTokenTtl * 1000),
        jti: accessJti,
        scope: upstreamTokens.scope,
        upstreamTokenKey,
      },
      accessTokenTtl,
    );

    const response: TokenResponse = {
      access_token: accessToken,
      expires_in: accessTokenTtl,
      scope: upstreamTokens.scope.join(" "),
      token_type: "Bearer",
    };

    // Issue refresh token if upstream provided one
    if (upstreamTokens.refreshToken) {
      const refreshToken = this.jwtIssuer.issueRefreshToken(
        clientId,
        upstreamTokens.scope,
        customClaims || undefined,
        refreshTokenTtl,
      );
      const refreshJti = await this.extractJti(refreshToken);

      // Store refresh token mapping
      await this.tokenStorage.save(
        `mapping:${refreshJti}`,
        {
          clientAuthenticated,
          clientId,
          createdAt: new Date(),
          expiresAt: new Date(Date.now() + refreshTokenTtl * 1000),
          jti: refreshJti,
          scope: upstreamTokens.scope,
          upstreamTokenKey,
        },
        refreshTokenTtl,
      );

      response.refresh_token = refreshToken;
    }

    return response;
  }

  /**
   * Issue swapped tokens for refresh flow
   */
  private async issueSwappedTokensForRefresh(
    clientId: string,
    upstreamTokens: UpstreamTokenSet,
    upstreamTokenKey: string,
    clientAuthenticated: boolean,
    // The access token may carry less than the grant: see the refresh.
    accessTokenScope: string[] = upstreamTokens.scope,
  ): Promise<TokenResponse> {
    if (!this.jwtIssuer) {
      throw new Error("JWT issuer not initialized");
    }

    const customClaims = await this.extractUpstreamClaims(upstreamTokens);

    const accessTokenTtl = this.calculateAccessTokenTtl(upstreamTokens);
    const refreshTokenTtl = upstreamTokens.refreshToken
      ? (upstreamTokens.refreshExpiresIn ??
        this.config.refreshTokenTtl ??
        DEFAULT_REFRESH_TOKEN_TTL)
      : 0;

    const accessToken = this.jwtIssuer.issueAccessToken(
      clientId,
      accessTokenScope,
      customClaims || undefined,
      accessTokenTtl,
    );

    const accessJti = await this.extractJti(accessToken);
    await this.tokenStorage.save(
      `mapping:${accessJti}`,
      {
        clientId,
        createdAt: new Date(),
        expiresAt: new Date(Date.now() + accessTokenTtl * 1000),
        jti: accessJti,
        scope: accessTokenScope,
        upstreamTokenKey,
      },
      accessTokenTtl,
    );

    const response: TokenResponse = {
      access_token: accessToken,
      expires_in: accessTokenTtl,
      scope: accessTokenScope.join(" "),
      token_type: "Bearer",
    };

    if (upstreamTokens.refreshToken) {
      // RFC 6749 §6: the new refresh token has the scope of the one it
      // replaces, whatever the access token was narrowed to.
      const refreshToken = this.jwtIssuer.issueRefreshToken(
        clientId,
        upstreamTokens.scope,
        customClaims || undefined,
        refreshTokenTtl,
      );
      const refreshJti = await this.extractJti(refreshToken);

      // A client that authenticated keeps having to: the flag only rises.
      // `handleSwapModeRefresh` refuses an unauthenticated caller when the
      // previous token was issued to an authenticated one.
      await this.tokenStorage.save(
        `mapping:${refreshJti}`,
        {
          clientAuthenticated,
          clientId,
          createdAt: new Date(),
          expiresAt: new Date(Date.now() + refreshTokenTtl * 1000),
          jti: refreshJti,
          scope: upstreamTokens.scope,
          upstreamTokenKey,
        },
        refreshTokenTtl,
      );

      response.refresh_token = refreshToken;
    }

    return response;
  }

  /**
   * Defence in depth for the callback and consent-denial redirects: the
   * transaction's stored callback URL must still be registered for its client.
   *
   * Resolution goes through {@link resolveClient}, so a CIMD registration whose
   * cached copy lapsed mid-flow is re-fetched rather than mistaken for one that
   * was revoked.
   */
  private async isTransactionCallbackRegistered(
    transaction: OAuthTransaction,
  ): Promise<boolean> {
    const registeredClient = await this.resolveClient(
      transaction.clientId,
      transaction.clientCallbackUrl,
    );

    return (
      registeredClient !== null &&
      isRegisteredRedirectUri(
        transaction.clientCallbackUrl,
        registeredClient.redirectUris,
      )
    );
  }

  /**
   * Whether a redirect URI matches a pattern.
   *
   * The pattern is a glob over the URI as it is written, and the host the URI
   * really leads to must match the pattern's host as well: `*` runs past the
   * end of a host, so the text of `https://*.example.com/*` could otherwise be
   * found in the path of a URI on any host at all. The URI's host is the one
   * a browser goes to, which a backslash or a tab can make other than it is
   * written. The pattern's runs from after `://` to the first `/` or `#`.
   *
   * A `?` there may stand for a character, as in `localhost:30??`, or start
   * the query, as in `https://app.example.com?source=*`, where the host ends.
   * A URI may match the pattern read any of these ways, if its host matches
   * the host that reading gives.
   */
  private matchesPattern(uri: string, pattern: string, parsed: URL): boolean {
    // `://` only marks a host when it follows a scheme. Anywhere else it is
    // part of a path or a query, and the pattern names no host.
    const scheme = /^[a-z*?][a-z\d+.\-*?]*:\/\//i.exec(pattern);

    if (!scheme) {
      return globToRegExp(pattern).test(uri);
    }

    const hostStart = scheme[0].length;
    const length = pattern.slice(hostStart).search(/[/#]/);
    const hostEnd = length === -1 ? pattern.length : hostStart + length;

    if (
      globToRegExp(pattern).test(uri) &&
      leadsToHost(parsed, pattern.slice(hostStart, hostEnd))
    ) {
      return true;
    }

    // Read again with a `?` in that stretch starting the query, each in turn:
    // one before it may still stand for a character.
    for (let query = hostStart; query < hostEnd; query++) {
      if (
        pattern[query] === "?" &&
        new RegExp(
          `^${globSource(pattern.slice(0, query))}\\?${globSource(pattern.slice(query + 1))}$`,
        ).test(uri) &&
        leadsToHost(parsed, pattern.slice(hostStart, query))
      ) {
        return true;
      }
    }

    return false;
  }

  /**
   * Parse token response that can be either JSON or URL-encoded
   * GitHub Apps return URL-encoded format, most providers return JSON
   *
   * `toError` turns a refusal in the body into the error for the client.
   */
  private async parseTokenResponse(
    response: Response,
    toError = (code: string, description?: string) =>
      new OAuthProxyError(code, description),
  ): Promise<{
    access_token: string;
    expires_in?: number;
    id_token?: string;
    refresh_expires_in?: number;
    refresh_token?: string;
    scope?: string;
    token_type?: string;
  }> {
    // Define Zod schema for token response validation
    const tokenResponseSchema = z
      .object({
        access_token: z.string().min(1, "access_token cannot be empty"),
        expires_in: z.coerce.number().int().positive().optional(),
        id_token: z.string().optional(),
        // Keycloak sends 0 for an offline token, which has no fixed lifetime.
        // Read it as absent, so the configured lifetime applies.
        refresh_expires_in: z.preprocess(
          (value) => (Object.is(value, 0) || value === "0" ? undefined : value),
          z.coerce.number().int().positive().optional(),
        ),
        refresh_token: z.string().optional(),
        // GitHub names the refresh token lifetime `refresh_token_expires_in`
        // instead of the `refresh_expires_in` Keycloak and Azure use. Reading
        // only the latter made a GitHub refresh token look expired after the
        // proxy's 30-day default, months before GitHub stops honouring it.
        refresh_token_expires_in: z.coerce.number().int().positive().optional(),
        // GitHub separates scopes with commas; RFC 6749 allows commas inside
        // a scope token, so other providers must keep them unchanged.
        // Twitch sends a JSON array of scopes instead of a string.
        scope: z
          .union([
            z.string(),
            z.array(z.string()).transform((scopes) => scopes.join(" ")),
          ])
          .transform((scope) =>
            this.config.upstreamTokenEndpoint ===
            "https://github.com/login/oauth/access_token"
              ? scope.split(/[ ,]+/).filter(Boolean).join(" ")
              : scope,
          )
          .optional(),
        token_type: z.string().optional(),
      })
      .transform(({ refresh_token_expires_in, ...tokens }) => ({
        ...tokens,
        refresh_expires_in:
          tokens.refresh_expires_in ?? refresh_token_expires_in,
      }));

    const payload = await this.parseTokenResponseBody(response);
    if (payload instanceof URLSearchParams) {
      const params = payload;

      const rawData = {
        access_token: params.get("access_token") || "",
        expires_in: params.get("expires_in")
          ? parseInt(params.get("expires_in")!)
          : undefined,
        id_token: params.get("id_token") || undefined,
        refresh_expires_in: params.get("refresh_expires_in")
          ? parseInt(params.get("refresh_expires_in")!)
          : undefined,
        refresh_token: params.get("refresh_token") || undefined,
        refresh_token_expires_in: params.get("refresh_token_expires_in")
          ? parseInt(params.get("refresh_token_expires_in")!)
          : undefined,
        scope: params.get("scope") || undefined,
        token_type: params.get("token_type") || undefined,
      };

      return tokenResponseSchema.parse(rawData);
    }

    this.rejectUpstreamError(payload, toError);
    // A provider may send null for a field it has no value for, as Notion does
    // for `refresh_token`. Read it as absent.
    return tokenResponseSchema.parse(
      Object.fromEntries(
        Object.entries(payload ?? {}).filter(([, value]) => value !== null),
      ),
    );
  }

  private async parseTokenResponseBody(response: Response): Promise<unknown> {
    const type = response.headers.get("content-type")?.toLowerCase() ?? "";
    const formType = "application/x-www-form-urlencoded";
    const isForm = response.ok
      ? type.includes(formType)
      : withoutOptionalWhitespace(type.split(";", 1)[0]) === formType;
    if (!isForm) {
      const payload: unknown = await response.json();
      return response.ok ? payload : withoutErrorObject(payload);
    }

    const text = await response.text();
    const params = new URLSearchParams(text);
    const error = params.get("error");
    if (!response.ok) {
      // A provider can send JSON even when it declares a form.
      try {
        return withoutErrorObject(JSON.parse(text));
      } catch (cause) {
        if (!error) throw cause;
      }
    }
    if (error) {
      return {
        error,
        error_description: params.get("error_description") ?? undefined,
      };
    }
    return params;
  }

  /**
   * Storage key for the client binding of a passthrough-mode upstream refresh
   * token. Keyed by its hash: storage keys are not encrypted, and the token
   * itself is a live upstream credential.
   */
  private passthroughRefreshKey(refreshToken: string): string {
    return `passthrough-refresh:${sha256(refreshToken)}`;
  }

  private redirectToClient(
    transaction: OAuthTransaction,
    params: { code: string } | Pick<OAuthError, "error_description" | "error">,
  ): Response {
    const url = new URL(transaction.clientCallbackUrl);
    for (const [name, value] of Object.entries(params)) {
      if (value !== undefined) url.searchParams.set(name, value);
    }
    // RFC 6749 section 4.1.2: `state` is returned only if the client sent it.
    if (transaction.state) {
      url.searchParams.set("state", transaction.state);
    }
    if (this.config.authorizationResponseIss) {
      url.searchParams.set("iss", this.config.baseUrl);
    }
    return new Response(null, {
      headers: { Location: url.toString() },
      status: 302,
    });
  }

  /**
   * Redirect to upstream OAuth provider
   */
  private redirectToUpstream(transaction: OAuthTransaction): Response {
    const authUrl = new URL(this.config.upstreamAuthorizationEndpoint);

    // Provider-specific extras (e.g. Google's access_type=offline) go first
    // so the proxy-controlled core parameters below always win on conflict.
    if (this.config.extraAuthorizationParams) {
      for (const [key, value] of Object.entries(
        this.config.extraAuthorizationParams,
      )) {
        if (!RESERVED_AUTHORIZATION_PARAMS.has(key)) {
          authUrl.searchParams.set(key, value);
        }
      }
    }

    authUrl.searchParams.set("client_id", this.config.upstreamClientId);
    authUrl.searchParams.set(
      "redirect_uri",
      this.getEndpointUrl(this.config.redirectPath!),
    );
    authUrl.searchParams.set("response_type", "code");
    authUrl.searchParams.set("state", transaction.id);

    const scope = new Set(
      transaction.scope.concat(this.config.additionalUpstreamScopes ?? []),
    );

    if (scope.size > 0) {
      authUrl.searchParams.set("scope", [...scope].join(" "));
    }

    authUrl.searchParams.set(
      "code_challenge",
      transaction.forwardPkce
        ? transaction.clientCodeChallenge
        : transaction.proxyCodeChallenge,
    );
    authUrl.searchParams.set("code_challenge_method", "S256");

    return new Response(null, {
      headers: {
        Location: authUrl.toString(),
      },
      status: 302,
    });
  }

  /**
   * Refresh upstream tokens with provider
   */
  private async refreshUpstreamTokens(
    upstreamRefreshToken: string,
    requestedScope?: string,
  ): Promise<UpstreamTokenSet> {
    const useBasicAuth =
      this.config.upstreamTokenEndpointAuthMethod === "client_secret_basic";

    const bodyParams: Record<string, string> = {
      grant_type: "refresh_token",
      refresh_token: upstreamRefreshToken,
      ...(requestedScope && { scope: requestedScope }),
    };

    // Include client credentials in body only for client_secret_post
    if (!useBasicAuth) {
      bodyParams.client_id = this.config.upstreamClientId;
      bodyParams.client_secret = this.config.upstreamClientSecret;
    }

    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
    };

    // Add Basic Auth header for client_secret_basic
    if (useBasicAuth) {
      headers["Authorization"] = this.getBasicAuthHeader();
    }

    // Exchange refresh token with upstream provider
    const tokenResponse = await this.fetchUpstream(bodyParams, headers);

    if (!tokenResponse.ok) {
      let errorCode = unnamedRefreshError(tokenResponse.status);
      let errorDescription: string | undefined = "Upstream refresh failed";
      try {
        const error = (await this.parseTokenResponseBody(tokenResponse)) as {
          error?: string;
          error_description?: string;
        };
        errorCode = error.error || errorCode;
        errorDescription = error.error_description || "Upstream refresh failed";
      } catch {
        errorDescription = `Upstream returned HTTP ${tokenResponse.status} ${tokenResponse.statusText}`;
      }
      throw this.toRefreshError(errorCode, errorDescription);
    }

    const tokens = await this.parseTokenResponse(
      tokenResponse,
      (code, description) => this.toRefreshError(code, description),
    );
    await this.verifyUpstreamAccessToken(tokens.access_token, "invalid_grant");

    // Handle token rotation: if upstream doesn't return new refresh token,
    // preserve the original one
    return {
      accessToken: tokens.access_token,
      expiresIn: tokens.expires_in ?? 0,
      idToken: tokens.id_token,
      issuedAt: new Date(),
      refreshExpiresIn: tokens.refresh_expires_in,
      refreshToken: tokens.refresh_token || upstreamRefreshToken,
      scope: tokens.scope ? tokens.scope.split(" ") : [],
      tokenType: tokens.token_type || "Bearer",
    };
  }

  /**
   * RFC 6749 §5.2: a provider refuses a token request by naming the error in
   * the response body. The status that carries it is not fixed — GitHub, whose
   * own branch exists above, answers every refusal with 200 — so a refusal is
   * recognised here, from the body, rather than left to fail the token schema
   * parse. Without this the upstream's own diagnosis (`bad_verification_code`,
   * `invalid_grant`, …) is replaced by a `ZodError`, which the routes answer as
   * `server_error`.
   *
   * The upstream's code is kept as the `OAuthProxyError` code, and its
   * description when it sent one, so the client is told what the provider
   * actually refused.
   */
  private rejectUpstreamError(
    payload: unknown,
    toError: (code: string, description?: string) => OAuthProxyError,
  ): void {
    if (!payload || typeof payload !== "object") {
      return;
    }

    const { error, error_description } = payload as {
      error?: unknown;
      error_description?: unknown;
    };

    // Providers that succeed simply omit it; an empty one is not a refusal.
    if (typeof error !== "string" || error === "") {
      return;
    }

    throw toError(
      error,
      typeof error_description === "string" ? error_description : undefined,
    );
  }

  /**
   * Resolve the client behind a `client_id`: a stored registration if there is
   * one, otherwise — when CIMD is enabled — the client's metadata document.
   *
   * A resolved CIMD client is cached like a DCR registration but carries the
   * `expiresAt` the resolver stamped on it, so the store drops it once it
   * lapses and the next call re-fetches the document. Every lookup goes
   * through here, so a lapse always means "re-resolve", never "unknown
   * client" mid-flow. A document that cannot be read for now is
   * `server_error`, as for an upstream timeout: `invalid_client` would make the
   * client drop its tokens.
   */
  private async resolveClient(
    clientId: string,
    requestedRedirectUri?: string,
  ): Promise<null | ProxyDCRClient> {
    const registeredClient =
      await this.stateStore.getRegisteredClientByClientId(clientId);

    if (registeredClient || !this.config.enableCimd) {
      return registeredClient;
    }

    const resolved = await resolveCimdClient(
      clientId,
      requestedRedirectUri,
      (uri) => this.validateRedirectUri(uri),
    ).catch(() => {
      throw new OAuthProxyError(
        "server_error",
        "Client metadata document could not be fetched",
      );
    });

    if (resolved) {
      await this.stateStore.saveRegisteredClient(resolved);
      this.stateStore.cacheRegisteredClient(resolved);
    }

    return resolved;
  }

  /**
   * Put a claimed refresh-token mapping back after a rotation failed, keeping
   * whatever lifetime it had left.
   *
   * A mapping that is already expired, or that carries no usable expiry, is
   * dropped instead. Inventing a TTL here would extend the lifetime of a
   * credential in a security path, and every mapping this proxy writes records
   * `expiresAt`.
   */
  private async restoreMapping(
    jti: string,
    mapping: { expiresAt?: Date | string },
  ): Promise<void> {
    if (!mapping.expiresAt) {
      return;
    }

    const expiresAt = new Date(mapping.expiresAt).getTime();

    if (Number.isNaN(expiresAt)) {
      return;
    }

    const ttl = Math.ceil((expiresAt - Date.now()) / 1000);

    if (ttl <= 0) {
      return;
    }

    await this.tokenStorage.save(`mapping:${jti}`, mapping, ttl);
  }

  /**
   * Record which client a passthrough-mode upstream refresh token was handed
   * to. It lives as long as the upstream says the token does, or as the
   * configured refresh-token lifetime when it does not say.
   */
  private async savePassthroughRefreshBinding(
    refreshToken: string,
    binding: z.infer<typeof passthroughRefreshBindingSchema>,
    refreshExpiresIn: number | undefined,
  ): Promise<void> {
    await this.tokenStorage.save(
      this.passthroughRefreshKey(refreshToken),
      binding,
      refreshExpiresIn ??
        this.config.refreshTokenTtl ??
        DEFAULT_REFRESH_TOKEN_TTL,
    );
  }

  /**
   * Start periodic cleanup of expired transactions and codes
   */
  private startCleanup(): void {
    this.cleanupInterval = setInterval(() => {
      this.cleanup();
    }, 60000); // Run every minute
    this.cleanupInterval.unref?.();
  }

  /**
   * Atomically claim a token mapping, mirroring `OAuthProxyStateStore`: at most
   * one caller — across all processes sharing the storage — can receive a given
   * mapping, which is what makes single use enforceable. Falls back to a
   * non-atomic get + delete for storages that do not implement `take`.
   */
  private async takeMapping(jti: string): Promise<null | unknown> {
    const key = `mapping:${jti}`;

    if (this.tokenStorage.take) {
      return await this.tokenStorage.take(key);
    }

    const stored = await this.tokenStorage.get(key);

    if (stored === null) {
      return null;
    }

    await this.tokenStorage.delete(key);

    return stored;
  }

  /**
   * The authorization response error for a failure after the provider returned
   * its code. Token endpoint codes such as `invalid_grant` aren't valid there
   * (RFC 6749 section 4.1.2.1), so anything but `access_denied` becomes
   * `server_error`, with the original code kept in the description.
   */
  private toAuthorizationError(
    error: unknown,
  ): Pick<OAuthError, "error_description" | "error"> {
    if (!(error instanceof OAuthProxyError)) {
      return { error: "server_error" };
    }
    const code =
      error.code === "access_denied" ? "access_denied" : "server_error";
    const description = [
      error.code === code ? undefined : error.code,
      error.description,
    ]
      .filter(Boolean)
      .join(": ");
    return {
      error: code,
      error_description: OAUTH_ERROR_TEXT.test(description)
        ? description
        : undefined,
    };
  }

  /**
   * The answer to a client's refresh request that the upstream refused.
   *
   * `invalid_client` and `unauthorized_client` are about the proxy's own
   * upstream credentials, but the client would read them as its registration
   * being refused and drop it. Its refresh token is still good, so this is
   * `server_error`, as for an upstream timeout, and not `invalid_grant`.
   */
  private toRefreshError(code: string, description?: string): OAuthProxyError {
    return code === "invalid_client" || code === "unauthorized_client"
      ? new OAuthProxyError(
          "server_error",
          `Upstream token refresh failed (${description ? `${code}: ${description}` : code})`,
        )
      : new OAuthProxyError(code, description);
  }

  /**
   * Validate a redirect URI against the configured allow-list.
   *
   * Behaviour by configuration value:
   *   - `undefined` (not set): allow localhost/127.0.0.1 only — safe default
   *     that covers the common MCP use-case of dynamic loopback ports without
   *     opening the proxy to arbitrary redirect URIs.
   *   - `[]` (empty array): reject every URI — opt-in strict mode for deployments
   *     that want full control and will configure patterns explicitly.
   *   - `["pattern", ...]`: accept URIs matching any of the glob patterns.
   *
   * Prior versions defaulted to `["https://*", "http://localhost:*"]` which
   * matched any https URL, enabling CWE-601 open-redirect / authorization-code
   * theft. Do not loosen the default beyond loopback addresses.
   */
  private validateRedirectUri(uri: string): boolean {
    let parsed: URL;

    try {
      parsed = new URL(uri); // syntactic check — throws on malformed input
    } catch {
      return false;
    }

    // Reject any userinfo (`user:pass@`) in the redirect URI. Patterns are
    // matched against the raw URI string, but the callback is later resolved
    // with `new URL(...)`, whose authority is the part after the last `@`.
    // A URI such as `http://localhost:80@evil.com/cb` therefore matches the
    // loopback-only default pattern `http://localhost:*` yet redirects the
    // authorization code to `evil.com`. A legitimate redirect URI never
    // carries credentials, so dropping them here closes that bypass without
    // affecting the port/path wildcards the patterns rely on.
    if (parsed.username !== "" || parsed.password !== "") {
      return false;
    }

    // RFC 6749 §3.1.2 forbids fragments. The href retains the delimiter
    // even for an empty fragment.
    if (parsed.href.includes("#")) {
      return false;
    }

    const patterns = this.config.allowedRedirectUriPatterns;

    // Explicitly set to empty array → strict mode, reject everything.
    if (Array.isArray(patterns) && patterns.length === 0) {
      return false;
    }

    // Not configured → localhost-only default (covers MCP dynamic loopback ports).
    const effectivePatterns = patterns ?? [
      "http://localhost:*",
      "http://127.0.0.1:*",
      "http://localhost/*",
      "http://127.0.0.1/*",
    ];

    return effectivePatterns.some((pattern) =>
      this.matchesPattern(uri, pattern, parsed),
    );
  }

  /**
   * Run the configured `tokenVerifier` over an access token the upstream has
   * just issued, before it is stored or handed to a client.
   *
   * RFC 6749 names the refusal differently at each endpoint: `access_denied`
   * for an authorization response (§4.1.2.1), `invalid_grant` for a token
   * response (§5.2).
   */
  private async verifyUpstreamAccessToken(
    accessToken: string,
    errorCode: "access_denied" | "invalid_grant",
  ): Promise<void> {
    const result = await this.config.tokenVerifier?.verify(accessToken);

    if (result && !result.valid) {
      throw new OAuthProxyError(
        errorCode,
        "Upstream access token failed verification",
      );
    }
  }
}

/**
 * A provider may refuse a token request with the error object of its own API
 * instead of an OAuth error, as Facebook does:
 * `{"error":{"message":"…","type":"OAuthException","code":100}}`. Its message
 * becomes the description, and no code is left, so the caller's own applies.
 */
const withoutErrorObject = (payload: unknown): unknown => {
  const error = (payload as { error?: unknown } | null)?.error;

  if (typeof error !== "object" || error === null) {
    return payload;
  }

  const { message } = error as { message?: unknown };

  return {
    error_description: typeof message === "string" ? message : undefined,
  };
};

/**
 * A client that holds no secret: one resolved from a Client ID Metadata
 * Document, or one registered with `token_endpoint_auth_method: "none"`.
 *
 * A registration that predates recorded auth methods is not one of these. It
 * was issued a secret and may still use it, so it is held to the public-client
 * rules only when it leaves that secret out.
 */
const isPublicClient = (client: ProxyDCRClient): boolean =>
  client.source === "cimd" || client.tokenEndpointAuthMethod === "none";

/**
 * The error code for a refused refresh whose response names none. A 5xx or a
 * 429 says nothing about the grant, and `invalid_grant` would make the client
 * drop a refresh token that is still good.
 */
const unnamedRefreshError = (status: number): string =>
  status === 429 || status >= 500 ? "server_error" : "invalid_grant";

/** How an error message names a client that has not authenticated. */
const describeUnauthenticatedClient = (client: ProxyDCRClient): string => {
  if (client.source === "cimd") {
    return "Client ID Metadata Document clients";
  }

  if (client.tokenEndpointAuthMethod === "none") {
    return 'clients registered with token_endpoint_auth_method "none"';
  }

  return "clients that do not authenticate with their client_secret";
};

/**
 * Whether the host `uri` leads to matches the host of a redirect URI pattern.
 *
 * The pattern's host name is written the way the URL parser writes the URI's,
 * so that it may be spelled as its author would: `bücher.example`, `127.1`
 * or `[0:0:0:0:0:0:0:1]`. A wildcard that ends a host name does not run on
 * into a longer one: `https://app.example.com*` is `app.example.com` with any
 * path, not `app.example.com.elsewhere.example`. A host of `*` alone is any
 * host.
 */
const leadsToHost = (uri: URL, host: string): boolean => {
  // The port follows the last `:`, unless that is inside an IPv6 address.
  const portStart = host.lastIndexOf(":");
  const hasPort = portStart > host.lastIndexOf("]");
  const name = writeHostName(
    uri.protocol,
    hasPort ? host.slice(0, portStart) : host,
  );
  // The wildcards that end a name match no `.`, so they cannot reach into
  // another domain. A `*` alone is any host.
  const trailing = /[*?]*$/.exec(name)![0];
  const nameSource = /^\*+$/.test(name)
    ? ".*"
    : globSource(name.slice(0, name.length - trailing.length)) +
      trailing.replace(/\*/g, "[^.]*").replace(/\?/g, "[^.]");
  const expected = new RegExp(
    `^${nameSource}${hasPort ? globSource(host.slice(portStart)) : ""}$`,
  );
  const candidates = [uri.host.toLowerCase()];
  const defaultPort = DEFAULT_PORTS[uri.protocol];

  // A URI may spell out the port its scheme implies, which is then dropped.
  if (uri.port === "" && defaultPort) {
    candidates.push(`${uri.hostname.toLowerCase()}:${defaultPort}`);
  }

  return candidates.some((candidate) => expected.test(candidate));
};

/**
 * A pattern's host name as the URL parser writes the host of a URI with
 * `protocol`, wildcards and all. A name the parser does not take is used as
 * written, and so is one it would turn into another wildcard, as it would a
 * percent-encoded `*`.
 */
const writeHostName = (protocol: string, name: string): string => {
  // A `?` standing for a character, or what would end or precede a host,
  // would be read as something else.
  if (/[?#/\\@]/.test(name)) {
    return name.toLowerCase();
  }

  try {
    const { hostname } = new URL(`${protocol}//${name}`);

    if (hostname.split("*").length === name.split("*").length) {
      return hostname.toLowerCase();
    }
  } catch {
    // Compared as written.
  }

  return name.toLowerCase();
};

/** A glob as regular expression source: `*` is any run, `?` any one character. */
const globSource = (glob: string): string =>
  glob.replace(/[.*+?^${}()|[\]\\]/g, (char) =>
    char === "*" ? ".*" : char === "?" ? "." : "\\" + char,
  );

/** A glob as a pattern for a whole string. */
const globToRegExp = (glob: string): RegExp =>
  new RegExp(`^${globSource(glob)}$`);

const isTokenEndpointAuthMethod = (
  value: string,
): value is TokenEndpointAuthMethod =>
  (TOKEN_ENDPOINT_AUTH_METHODS as readonly string[]).includes(value);

const sha256 = (value: string): string =>
  createHash("sha256").update(value).digest("base64url");

/** Drops the spaces and tabs HTTP allows around a header's parts, and no more. */
const withoutOptionalWhitespace = (value: string): string =>
  value.replace(/^[ \t]+|[ \t]+$/g, "");

/**
 * Constant-time secret comparison (CWE-208). Comparing digests keeps both
 * sides the same length, so the comparison neither short-circuits on a length
 * mismatch nor reveals how long the expected secret is.
 */
const secretsMatch = (presented: string, expected: string): boolean =>
  equalsConstantTime(sha256(presented), sha256(expected));

/**
 * OAuth Proxy Error
 */
export class OAuthProxyError extends Error {
  constructor(
    public code: string,
    public description?: string,
    public statusCode: number = 400,
  ) {
    super(code);
    this.name = "OAuthProxyError";
  }

  toJSON(): OAuthError {
    return {
      error: this.code,
      error_description: this.description,
    };
  }

  toResponse(): Response {
    return new Response(JSON.stringify(this.toJSON()), {
      headers: { "Content-Type": "application/json" },
      status: this.statusCode,
    });
  }
}
