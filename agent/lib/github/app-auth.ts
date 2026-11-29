import { createSign } from "node:crypto";
import { factoryRepo } from "../constants.js";

/**
 * Self-managed GitHub App credentials: the factory's GitHub surface without
 * Vercel Connect.
 *
 * @remarks
 * Selected with {@link GITHUB_AUTH_ENV} set to `app`. The app's id and
 * private key stay in the app runtime; what the rest of the factory sees is
 * the same as with Connect: installation tokens minted per lease, scoped to
 * the factory repository and to a permission set (`TOKEN_SCOPES` in
 * `lease.ts`), never handed to a sandbox. GitHub's own token endpoint takes
 * `repositories` and `permissions`, which is what Connect's
 * `authorizationDetails` narrowed with, so the ladder in `lease.ts` keeps
 * its meaning: a request that names a permission the installation lacks is
 * refused, and the next rung is tried.
 */

/** Set to `app` to use a self-managed GitHub App instead of Vercel Connect. */
export const GITHUB_AUTH_ENV = "FACTORY_GITHUB_AUTH";

export type GitHubAuthMode = "connect" | "app";

/** The auth mode. Anything but `app` is `connect`, the template's default. */
export const githubAuthMode = (): GitHubAuthMode =>
  process.env[GITHUB_AUTH_ENV]?.trim().toLowerCase() === "app"
    ? "app"
    : "connect";

const API = "https://api.github.com";
const PERMISSION_NAME = /^[a-z_]+$/;

/** What talking to GitHub needs. Injected by tests. */
export interface AppAuthDependencies {
  readonly env?: NodeJS.ProcessEnv;
  readonly fetch?: typeof fetch;
  /** Clock in epoch milliseconds, for the JWT and the caches. */
  readonly now?: () => number;
}

/** The app's id and private key, from the environment. */
export const appSecrets = (
  env: NodeJS.ProcessEnv = process.env
): { appId: string; privateKey: string } => {
  const appId = env.GITHUB_APP_ID?.trim();
  // A key pasted into a .env file usually has its line breaks escaped.
  const privateKey = env.GITHUB_APP_PRIVATE_KEY?.replaceAll("\\n", "\n").trim();
  if (!(appId && privateKey)) {
    throw new Error(
      `${GITHUB_AUTH_ENV}=app needs GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY (the app's PEM private key).`
    );
  }
  return { appId, privateKey };
};

const base64url = (input: string | Buffer): string =>
  Buffer.from(input).toString("base64url");

/**
 * A JWT that authenticates as the app itself, for the two calls that need
 * it: finding the installation and minting its tokens.
 *
 * @remarks
 * Backdated a minute against clock drift and valid for nine, inside
 * GitHub's ten-minute limit.
 */
export const appJwt = (
  appId: string,
  privateKey: string,
  now: number
): string => {
  const issuedAt = Math.floor(now / 1000) - 60;
  const header = base64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const payload = base64url(
    JSON.stringify({ exp: issuedAt + 9 * 60, iat: issuedAt, iss: appId })
  );
  const signature = createSign("RSA-SHA256")
    .update(`${header}.${payload}`)
    .sign(privateKey);
  return `${header}.${payload}.${base64url(signature)}`;
};

/**
 * Turns `["contents:read", "issues:write"]` into GitHub's
 * `{ contents: "read", issues: "write" }`.
 *
 * @throws On an entry that is not `<permission>:<read|write>`.
 */
export const permissionObject = (
  permissions: readonly string[]
): Record<string, "read" | "write"> => {
  const result: Record<string, "read" | "write"> = {};
  for (const entry of permissions) {
    const [name, level, ...rest] = entry.split(":");
    if (
      !name ||
      rest.length > 0 ||
      !PERMISSION_NAME.test(name) ||
      (level !== "read" && level !== "write")
    ) {
      throw new Error(`"${entry}" is not a <permission>:<read|write> pair.`);
    }
    result[name] = level;
  }
  return result;
};

const request = async (
  dependencies: AppAuthDependencies,
  path: string,
  init: { body?: unknown; method?: "GET" | "POST" }
): Promise<unknown> => {
  const env = dependencies.env ?? process.env;
  const now = (dependencies.now ?? Date.now)();
  const { appId, privateKey } = appSecrets(env);
  const response = await (dependencies.fetch ?? fetch)(`${API}${path}`, {
    body: init.body === undefined ? undefined : JSON.stringify(init.body),
    headers: {
      accept: "application/vnd.github+json",
      authorization: `Bearer ${appJwt(appId, privateKey, now)}`,
      "content-type": "application/json",
      "user-agent": "eve-software-factory",
      "x-github-api-version": "2022-11-28",
    },
    method: init.method ?? "GET",
    signal: AbortSignal.timeout(30_000),
  });
  if (!response.ok) {
    // GitHub's error body names the refused permission; it never carries a
    // token, but it is bounded all the same.
    const detail = (await response.text()).slice(0, 500);
    throw new Error(
      `GitHub ${init.method ?? "GET"} ${path} failed with ${response.status}: ${detail}`
    );
  }
  return await response.json();
};

let installationIdCache: number | undefined;
let slugCache: string | undefined;

/** Clears the cached installation id and slug. For tests. */
export const resetAppAuthCache = (): void => {
  installationIdCache = undefined;
  slugCache = undefined;
};

/**
 * The id of the app's installation on the factory repository, or
 * `GITHUB_APP_INSTALLATION_ID` when set. Cached for the life of the process.
 */
export const installationId = async (
  dependencies: AppAuthDependencies = {}
): Promise<number> => {
  const configured = (dependencies.env ?? process.env)
    .GITHUB_APP_INSTALLATION_ID;
  if (configured) {
    const id = Number(configured);
    if (!Number.isSafeInteger(id) || id <= 0) {
      throw new Error("GITHUB_APP_INSTALLATION_ID must be a positive integer.");
    }
    return id;
  }
  if (installationIdCache !== undefined) {
    return installationIdCache;
  }
  const body = (await request(
    dependencies,
    `/repos/${factoryRepo.owner}/${factoryRepo.repo}/installation`,
    {}
  )) as { id?: unknown };
  if (typeof body.id !== "number") {
    throw new Error("GitHub returned no installation id for the repository.");
  }
  installationIdCache = body.id;
  return body.id;
};

/**
 * Mints an installation token.
 *
 * @param options.repository - Limit the token to the factory repository.
 * @param options.permissions - Limit it to these permissions; `null` for
 * every permission the app holds.
 */
export const mintAppToken = async (
  options: {
    readonly permissions: readonly string[] | null;
    readonly repository: boolean;
  },
  dependencies: AppAuthDependencies = {}
): Promise<string> => {
  const id = await installationId(dependencies);
  const body = (await request(
    dependencies,
    `/app/installations/${id}/access_tokens`,
    {
      body: {
        ...(options.repository ? { repositories: [factoryRepo.repo] } : {}),
        ...(options.permissions === null
          ? {}
          : { permissions: permissionObject(options.permissions) }),
      },
      method: "POST",
    }
  )) as { token?: unknown };
  if (typeof body.token !== "string" || body.token === "") {
    throw new Error("GitHub returned no installation token.");
  }
  return body.token;
};

/** The app's slug (its `@mention` handle), from `GET /app`. Cached. */
export const appSlug = async (
  dependencies: AppAuthDependencies = {}
): Promise<string> => {
  if (slugCache !== undefined) {
    return slugCache;
  }
  const body = (await request(dependencies, "/app", {})) as {
    slug?: unknown;
  };
  if (typeof body.slug !== "string" || body.slug === "") {
    throw new Error("GitHub returned no slug for the app.");
  }
  slugCache = body.slug;
  return body.slug;
};
