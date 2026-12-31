/**
 * Client ID Metadata Documents (CIMD) — MCP authorization spec SEP-991.
 *
 * A client presents an HTTPS URL as its `client_id`; the authorization
 * server fetches that URL on demand to read the client's metadata instead
 * of requiring a prior POST /oauth/register call.
 */

import type { DCRClientMetadata, ProxyDCRClient } from "../types.js";

import { cancelResponseBody } from "../../cancelResponseBody.js";
import { isRegisteredRedirectUri } from "./redirectUri.js";

const CIMD_FETCH_TIMEOUT_MS = 5000;

/**
 * How long a resolved document may be reused before it is fetched again.
 * A CIMD document is live — the client can rotate its redirect URIs or stop
 * publishing altogether — so a resolution is a short-lived snapshot, not a
 * registration.
 */
const CIMD_CLIENT_TTL_MS = 15 * 60 * 1000;

/** Max response size accepted, enforced while streaming (not after buffering). */
const CIMD_MAX_RESPONSE_BYTES = 65536;

/**
 * Resolves a CIMD `client_id` into the same shape Dynamic Client
 * Registration produces, stamped with an `expiresAt` so callers re-read the
 * document instead of trusting the snapshot forever. Callers should look up
 * `client_id` in their existing client registry first and only call this on
 * a miss.
 *
 * Anything that isn't a valid, self-consistent CIMD document resolves to
 * `null` so callers can fall through to the ordinary "Unknown client_id"
 * error. Throws when the document could not be read for now: that says
 * nothing about the client, which would drop its tokens on `invalid_client`.
 *
 * @param clientId The `client_id` presented by the client.
 * @param requestedRedirectUri The `redirect_uri` from the current request,
 *   if any; when present it must match one of the document's `redirect_uris`.
 * @param validateRedirectUri The proxy's redirect-URI allow-list check —
 *   every URI in the document must pass it, exactly as DCR requires.
 */
export async function resolveCimdClient(
  clientId: string,
  requestedRedirectUri: string | undefined,
  validateRedirectUri: (uri: string) => boolean,
): Promise<null | ProxyDCRClient> {
  let url: URL;

  try {
    url = new URL(clientId);
  } catch {
    return null;
  }

  // CIMD requires an HTTPS URL with no query string.
  if (url.protocol !== "https:" || url.search) {
    return null;
  }

  // draft-ietf-oauth-client-id-metadata-document section 3 also rules out
  // userinfo, a fragment, "." or ".." path segments and a bare "/" path.
  // These checks run on the string as presented, because the URL parser
  // hides some of them: it resolves dot segments, drops an empty userinfo,
  // reports an empty fragment or query as "", strips tabs and newlines, and
  // adds the "//" that "https:host/path" lacks.
  if (
    !/^https:\/\/[^/\\]/i.test(clientId) ||
    hasSpaceOrControl(clientId) ||
    /[?#]/.test(clientId) ||
    url.pathname === "/" ||
    hasUserinfo(clientId) ||
    hasDotSegment(clientId)
  ) {
    return null;
  }

  if (isPrivateOrLoopbackHost(url.hostname)) {
    return null;
  }

  const response = await fetch(clientId, {
    // Not followed: a redirect is refused below as any other non-2xx answer.
    // "error" would make it look like a network failure.
    redirect: "manual",
    signal: AbortSignal.timeout(CIMD_FETCH_TIMEOUT_MS),
  });

  if (!response.ok) {
    await cancelResponseBody(response);
    if (response.status >= 500 || [408, 429].includes(response.status)) {
      throw new Error(
        `Client metadata request failed with HTTP ${response.status}`,
      );
    }
    return null;
  }

  const text = await readBoundedText(response);

  if (text === null) {
    return null;
  }

  let parsed: unknown;

  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }

  if (typeof parsed !== "object" || parsed === null) {
    return null;
  }

  const doc = parsed as Record<string, unknown>;

  // The document must self-identify by the exact URL it was fetched from,
  // or any HTTPS host could vouch for any other client_id.
  if (doc.client_id !== clientId) {
    return null;
  }

  if (!isStringArray(doc.redirect_uris) || doc.redirect_uris.length === 0) {
    return null;
  }

  const redirectUris = doc.redirect_uris;

  if (
    requestedRedirectUri &&
    !isRegisteredRedirectUri(requestedRedirectUri, redirectUris)
  ) {
    return null;
  }

  if (!redirectUris.every((uri) => validateRedirectUri(uri))) {
    return null;
  }

  // The proxy treats a CIMD client as public (no secret, PKCE only), so it
  // can only serve one that may use "none". A client that declares only other
  // methods must be refused with invalid_client rather than let through
  // without the authentication it asked for (CIMD draft, section 5).
  if (!allowsNoneAuthMethod(doc)) {
    return null;
  }

  const metadata: DCRClientMetadata = {
    client_name: optionalString(doc.client_name),
    client_uri: optionalString(doc.client_uri),
    logo_uri: optionalString(doc.logo_uri),
    policy_uri: optionalString(doc.policy_uri),
    scope: optionalString(doc.scope),
    tos_uri: optionalString(doc.tos_uri),
  };

  return {
    callbackUrl: redirectUris[0],
    clientId,
    // CIMD is a public-client mechanism secured by PKCE; there is no secret.
    clientSecret: undefined,
    expiresAt: new Date(Date.now() + CIMD_CLIENT_TTL_MS),
    metadata,
    redirectUris,
    registeredAt: new Date(),
    source: "cimd",
  };
}

/**
 * Whether a CIMD document lets its client authenticate at the token endpoint
 * with "none". `token_endpoint_auth_methods_supported` takes precedence over
 * `token_endpoint_auth_method`, and a document that names neither means
 * "none" (CIMD draft, section 5). A JSON null counts as not named.
 */
function allowsNoneAuthMethod(doc: Record<string, unknown>): boolean {
  if (doc.token_endpoint_auth_methods_supported != null) {
    return (
      isStringArray(doc.token_endpoint_auth_methods_supported) &&
      doc.token_endpoint_auth_methods_supported.includes("none")
    );
  }

  if (doc.token_endpoint_auth_method != null) {
    return doc.token_endpoint_auth_method === "none";
  }

  return true;
}

/** Expands a (possibly `::`-abbreviated) IPv6 address into 8 16-bit groups. */
function expandIPv6(host: string): null | number[] {
  const sides = host.split("::");

  if (sides.length > 2) {
    return null;
  }

  const head = sides[0] ? sides[0].split(":") : [];
  const tail = sides.length === 2 && sides[1] ? sides[1].split(":") : [];

  if (sides.length === 1 && head.length !== 8) {
    return null;
  }

  const missing = 8 - head.length - tail.length;

  if (missing < 0) {
    return null;
  }

  const parts = [...head, ...Array<string>(missing).fill("0"), ...tail];

  if (parts.length !== 8) {
    return null;
  }

  const groups = parts.map((g) => Number.parseInt(g || "0", 16));
  return groups.every((g) => !Number.isNaN(g)) ? groups : null;
}

/**
 * Whether the path of an https URL string has a "." or ".." segment, in any
 * spelling the URL parser treats as one (`%2e` included, `\` as a separator).
 */
function hasDotSegment(clientId: string): boolean {
  return splitAuthorityAndPath(clientId)
    .path.split(/[/\\]/)
    .some((segment) => /^(?:\.|%2e){1,2}$/i.test(segment));
}

/**
 * Whether a string has a space or an ASCII control character. Neither may
 * appear in a URI, and the URL parser strips some of them.
 */
function hasSpaceOrControl(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);

    if (code <= 0x20 || code === 0x7f) {
      return true;
    }
  }

  return false;
}

/** Whether an https URL string has a userinfo component, even an empty one. */
function hasUserinfo(clientId: string): boolean {
  return splitAuthorityAndPath(clientId).authority.includes("@");
}

function ipv4FromGroups(high: number, low: number): string {
  return `${high >> 8}.${high & 0xff}.${low >> 8}.${low & 0xff}`;
}

/**
 * Rejects hosts that are, by literal form, loopback/link-local/private-range
 * addresses (IPv4 and IPv6, including IPv4-mapped IPv6). Defends against a
 * CIMD `client_id` pointing the proxy's outbound fetch at internal
 * infrastructure (CWE-918 SSRF) — e.g. a cloud metadata endpoint.
 *
 * Literal-form only, not DNS-resolution-based: one layer of defence, not a
 * complete SSRF mitigation (does not defend against DNS rebinding).
 */
function isPrivateOrLoopbackHost(hostname: string): boolean {
  // A trailing dot names the same host (`localhost.`), and every name under
  // `.localhost` resolves to loopback (RFC 6761, section 6.3).
  const host = hostname
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.$/, "");

  if (host === "localhost" || host.endsWith(".localhost")) {
    return true;
  }

  if (host.includes(":")) {
    return isPrivateOrLoopbackIPv6(host);
  }

  return (
    /^0\./.test(host) || // 0.0.0.0/8, "this network"
    /^127\./.test(host) || // 127.0.0.0/8, all of it loopback
    // 100.64.0.0/10, shared (CGNAT) space — Alibaba Cloud's metadata
    // endpoint is 100.100.100.200.
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(host) ||
    /^169\.254\./.test(host) ||
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host)
  );
}

function isPrivateOrLoopbackIPv6(host: string): boolean {
  const groups = expandIPv6(host);

  if (!groups) {
    return false;
  }

  if (groups.every((g) => g === 0)) {
    return true; // :: (unspecified)
  }

  if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) {
    return true; // ::1 (loopback)
  }

  const [first] = groups;

  if ((first & 0xffc0) === 0xfe80) {
    return true; // fe80::/10 (link-local)
  }

  if ((first & 0xfe00) === 0xfc00) {
    return true; // fc00::/7 (unique-local)
  }

  // IPv4-mapped (::ffff:a.b.c.d), IPv4-compatible (::a.b.c.d), and
  // IPv4-translated (::ffff:0:a.b.c.d, RFC 2765): check the embedded IPv4
  // address against the same rules.
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    ((groups[4] === 0 && (groups[5] === 0 || groups[5] === 0xffff)) ||
      (groups[4] === 0xffff && groups[5] === 0))
  ) {
    return isPrivateOrLoopbackHost(ipv4FromGroups(groups[6], groups[7]));
  }

  // NAT64 well-known prefix (64:ff9b::/96, RFC 6052): check embedded IPv4.
  if (
    groups[0] === 0x0064 &&
    groups[1] === 0xff9b &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0
  ) {
    return isPrivateOrLoopbackHost(ipv4FromGroups(groups[6], groups[7]));
  }

  // NAT64 local-use prefix (64:ff9b:1::/48, RFC 8215).
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0x0001) {
    return true;
  }

  // 6to4 (2002::/16, RFC 3056): IPv4 is embedded in groups 1 and 2.
  if (groups[0] === 0x2002) {
    return isPrivateOrLoopbackHost(ipv4FromGroups(groups[1], groups[2]));
  }

  // Teredo (2001:0000::/32, RFC 4380): server IPv4 is in groups 2..3 and
  // client IPv4 is bitwise-inverted in groups 6..7.
  if (groups[0] === 0x2001 && groups[1] === 0) {
    return (
      isPrivateOrLoopbackHost(ipv4FromGroups(groups[2], groups[3])) ||
      isPrivateOrLoopbackHost(
        ipv4FromGroups(groups[6] ^ 0xffff, groups[7] ^ 0xffff),
      )
    );
  }

  return false;
}

function isStringArray(value: unknown): value is string[] {
  return (
    Array.isArray(value) && value.every((item) => typeof item === "string")
  );
}

function optionalString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

/**
 * Reads a fetch `Response` body up to `CIMD_MAX_RESPONSE_BYTES`, aborting
 * the stream (rather than buffering it fully first) once the cap is
 * exceeded. Returns `null` if there is no body or the cap is hit, and throws
 * if reading fails.
 */
async function readBoundedText(response: Response): Promise<null | string> {
  const contentLength = response.headers.get("content-length");

  if (contentLength && Number(contentLength) > CIMD_MAX_RESPONSE_BYTES) {
    await cancelResponseBody(response);
    return null;
  }

  const reader = response.body?.getReader();

  if (!reader) {
    return null;
  }

  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  for (;;) {
    const { done, value } = await reader.read();

    if (done) {
      break;
    }

    totalBytes += value.byteLength;

    if (totalBytes > CIMD_MAX_RESPONSE_BYTES) {
      await reader.cancel().catch(() => {});
      return null;
    }

    chunks.push(value);
  }

  return Buffer.concat(chunks).toString("utf-8");
}

/**
 * Splits a client_id that starts with "https://" and has no query or
 * fragment into its authority and path, with `\` counted as a separator as
 * the URL parser does.
 */
function splitAuthorityAndPath(clientId: string): {
  authority: string;
  path: string;
} {
  const rest = clientId.slice("https://".length);
  const pathStart = rest.search(/[/\\]/);

  if (pathStart === -1) {
    return { authority: rest, path: "" };
  }

  return {
    authority: rest.slice(0, pathStart),
    path: rest.slice(pathStart),
  };
}
