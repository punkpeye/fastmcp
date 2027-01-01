import {
  link,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rename,
  rm,
  writeFile,
} from "fs/promises";
import { tmpdir } from "os";
import { join } from "path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { OAuthProxy } from "../OAuthProxy.js";
import { DiskStore } from "./diskStore.js";
import { PKCEUtils } from "./pkce.js";

vi.mock("fs/promises", async (importOriginal) => {
  const fs = await importOriginal<typeof import("fs/promises")>();
  return {
    ...fs,
    link: vi.fn(fs.link),
    mkdir: vi.fn(fs.mkdir),
    readFile: vi.fn(fs.readFile),
    rename: vi.fn(fs.rename),
    rm: vi.fn(fs.rm),
  };
});

const UNAVAILABLE = new Error("Token storage is temporarily unavailable");

const fileError = (code: string) =>
  Object.assign(new Error(`${code}: synthetic failure, open '/a/path'`), {
    code,
  });

const stubPlatform = (platform: NodeJS.Platform) => {
  vi.stubGlobal("process", { ...process, platform });
};

describe("DiskStore entries that exist but cannot be accessed", () => {
  let directory: string;
  let store: DiskStore;

  beforeEach(async () => {
    directory = await mkdtemp(join(tmpdir(), "fastmcp-diskstore-unreadable-"));
    store = new DiskStore({ directory });
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.spyOn(console, "warn").mockImplementation(() => {});
    stubPlatform("linux");
    await store.save("key", "value", 3600);
  });

  afterEach(async () => {
    store.destroy();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    await rm(directory, { force: true, recursive: true });
  });

  describe.each(["EMFILE", "EBUSY", "EACCES", "EIO"])("%s", (code) => {
    it("makes get() reject instead of reporting the entry as missing", async () => {
      vi.mocked(readFile).mockRejectedValueOnce(fileError(code));

      await expect(store.get("key")).rejects.toThrow(UNAVAILABLE);

      expect(await store.get("key")).toBe("value");
    });

    it.each([
      ["claim", mkdir],
      ["move", rename],
      ["read", readFile],
    ])(
      "makes take() reject and keep an entry it cannot %s",
      async (_step, operation) => {
        vi.mocked(operation as typeof rename).mockRejectedValueOnce(
          fileError(code),
        );

        await expect(store.take("key")).rejects.toThrow(UNAVAILABLE);

        expect(await readdir(directory)).toEqual(["key.json"]);
        expect(await store.take("key")).toBe("value");
      },
    );

    it("makes take() return the value once if its file cannot be deleted", async () => {
      vi.mocked(rm).mockRejectedValueOnce(fileError(code));

      expect(await store.take("key")).toBe("value");
      expect(await store.take("key")).toBeNull();
    });
  });

  it("keeps a value saved while take() fails to read the previous one", async () => {
    vi.mocked(readFile).mockImplementationOnce(async () => {
      await store.save("key", "next");
      throw fileError("EMFILE");
    });

    await expect(store.take("key")).rejects.toThrow(UNAVAILABLE);

    expect(await readdir(directory)).toEqual(["key.json"]);
    expect(await store.take("key")).toBe("next");
  });

  it("keeps an entry take() cannot read on a filesystem without hard links", async () => {
    vi.mocked(link).mockRejectedValueOnce(fileError("EPERM"));
    vi.mocked(readFile).mockRejectedValueOnce(fileError("EIO"));

    await expect(store.take("key")).rejects.toThrow(UNAVAILABLE);

    expect(await readdir(directory)).toEqual(["key.json"]);
    expect(await store.take("key")).toBe("value");
  });

  it.each(["{", "null"])(
    "still reports a corrupted file containing %j as missing",
    async (content) => {
      await writeFile(join(directory, "key.json"), content);

      expect(await store.get("key")).toBeNull();
      expect(await store.take("key")).toBeNull();
    },
  );

  it.each(["EBUSY", "EPERM", "EACCES"])(
    "waits on Windows while another program has the file open (%s)",
    async (code) => {
      stubPlatform("win32");

      vi.mocked(readFile).mockRejectedValueOnce(fileError(code));
      expect(await store.get("key")).toBe("value");

      vi.mocked(mkdir).mockRejectedValueOnce(fileError(code));
      vi.mocked(rename).mockRejectedValueOnce(fileError(code));
      vi.mocked(readFile).mockRejectedValueOnce(fileError(code));
      expect(await store.take("key")).toBe("value");
    },
  );

  // The refresh reads the token's mapping first and the upstream tokens next.
  it.each([
    ["token mapping", 0],
    ["upstream tokens", 1],
  ])(
    "keeps a client's refresh token valid when its %s cannot be read",
    async (_file, readsBefore) => {
      const callback = "https://client.example.com/callback";
      const pkce = PKCEUtils.generatePair("S256");
      const upstream = vi.fn(async () =>
        Response.json({
          access_token: "upstream-access-token",
          expires_in: 3600,
          refresh_token: "upstream-refresh-token",
          scope: "read",
          token_type: "Bearer",
        }),
      );
      vi.stubGlobal("fetch", upstream);
      const proxy = new OAuthProxy({
        allowedRedirectUriPatterns: [callback],
        baseUrl: "https://proxy.example.com",
        consentRequired: false,
        tokenStorage: store,
        upstreamAuthorizationEndpoint: "https://provider.com/authorize",
        upstreamClientId: "upstream-client-id",
        upstreamClientSecret: "upstream-client-secret",
        upstreamTokenEndpoint: "https://provider.com/token",
      });
      const locationParam = (response: Response, name: string) =>
        new URL(response.headers.get("Location")!).searchParams.get(name)!;

      const { client_id, client_secret } = await proxy.registerClient({
        redirect_uris: [callback],
      });
      const authorization = await proxy.authorize({
        client_id,
        code_challenge: pkce.challenge,
        code_challenge_method: "S256",
        redirect_uri: callback,
        response_type: "code",
      });
      const callbackUrl = new URL("https://proxy.example.com/oauth/callback");
      callbackUrl.searchParams.set("code", "upstream-code");
      callbackUrl.searchParams.set(
        "state",
        locationParam(authorization, "state"),
      );
      const { refresh_token } = await proxy.exchangeAuthorizationCode({
        client_id,
        client_secret,
        code: locationParam(
          await proxy.handleCallback(new Request(callbackUrl)),
          "code",
        ),
        code_verifier: pkce.verifier,
        grant_type: "authorization_code",
        redirect_uri: callback,
      });
      const refresh = () =>
        proxy.exchangeRefreshToken({
          client_id,
          client_secret,
          grant_type: "refresh_token",
          refresh_token: refresh_token!,
        });

      const fs =
        await vi.importActual<typeof import("fs/promises")>("fs/promises");
      for (let i = 0; i < readsBefore; i++) {
        vi.mocked(readFile).mockImplementationOnce(fs.readFile);
      }
      vi.mocked(readFile).mockRejectedValueOnce(fileError("EMFILE"));

      // Not `invalid_grant`, on which a client discards its refresh token
      await expect(refresh()).rejects.toThrow(UNAVAILABLE);
      await expect(refresh()).resolves.toMatchObject({ token_type: "Bearer" });

      proxy.destroy();
    },
  );
});
