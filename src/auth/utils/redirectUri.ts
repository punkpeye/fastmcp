const LOOPBACK_HOSTNAMES = new Set(["[::1]", "127.0.0.1", "localhost"]);

/** RFC 8252 §7.3: a loopback redirect URI matches with any port. */
export function isRegisteredRedirectUri(
  requested: string,
  registeredUris: readonly string[],
): boolean {
  if (registeredUris.includes(requested)) {
    return true;
  }

  return registeredUris.some((registered) => {
    let req: URL;
    let reg: URL;

    try {
      req = new URL(requested);
      reg = new URL(registered);
    } catch {
      return false;
    }

    if (reg.protocol !== "http:" || !LOOPBACK_HOSTNAMES.has(reg.hostname)) {
      return false;
    }

    req.port = reg.port;
    return req.href === reg.href;
  });
}
