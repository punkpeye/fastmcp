import { describe, expect, it } from "vitest";

import { isRegisteredRedirectUri } from "./redirectUri.js";

describe("isRegisteredRedirectUri", () => {
  it.each([
    [
      "the same URI",
      "https://app.example.com/cb",
      "https://app.example.com/cb",
    ],
    [
      "a port on a port-less localhost URI (Claude Code)",
      "http://localhost:53124/callback",
      "http://localhost/callback",
    ],
    [
      "a port on a port-less 127.0.0.1 URI (Codex)",
      "http://127.0.0.1:61234/callback",
      "http://127.0.0.1/callback",
    ],
    [
      "another port than the registered one (GitHub Copilot CLI)",
      "http://127.0.0.1:60692/",
      "http://127.0.0.1:33418/",
    ],
    ["a port on [::1]", "http://[::1]:5000/cb", "http://[::1]/cb"],
    [
      "a port with the same query",
      "http://localhost:5000/cb?client=x",
      "http://localhost/cb?client=x",
    ],
  ])("accepts %s", (_, requested, registered) => {
    expect(isRegisteredRedirectUri(requested, [registered])).toBe(true);
  });

  it.each([
    [
      "another port on a non-loopback host",
      "https://app.example.com:8443/cb",
      "https://app.example.com/cb",
    ],
    [
      "another path",
      "http://localhost:53124/other",
      "http://localhost/callback",
    ],
    [
      "localhost for a registered 127.0.0.1",
      "http://localhost:53124/callback",
      "http://127.0.0.1/callback",
    ],
    [
      "https for a registered http loopback",
      "https://localhost:53124/callback",
      "http://localhost/callback",
    ],
    [
      "another query",
      "http://localhost:5000/cb?client=y",
      "http://localhost/cb?client=x",
    ],
    [
      "userinfo that leads to another host",
      "http://localhost:80@evil.com/callback",
      "http://localhost/callback",
    ],
    ["an unparseable URI", "not a uri", "http://localhost/callback"],
  ])("refuses %s", (_, requested, registered) => {
    expect(isRegisteredRedirectUri(requested, [registered])).toBe(false);
  });
});
