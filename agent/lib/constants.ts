import { connect } from "@vercel/connect/eve";

/**
 * Reads a required environment variable, so misconfiguration fails fast
 * instead of surfacing mid-request.
 *
 * @remarks
 * Call it at module load when the value is needed for discovery (connector
 * UIDs, channel credentials), or inside a handler when a missing value
 * should not prevent the rest of the agent from loading.
 *
 * @param example - An example value, included in the error message.
 * @throws When the variable is unset or empty.
 */
export function requireEnv(name: string, example: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(
      `${name} environment variable is not set (e.g. '${example}').`
    );
  }
  return value;
}

/**
 * How the factory authenticates to Linear: `connect` (Vercel Connect, the
 * default) or `token` (`FACTORY_LINEAR_AUTH=token`, a self-managed OAuth
 * app's access token).
 */
export const linearAuthMode = (): "connect" | "token" =>
  process.env.FACTORY_LINEAR_AUTH?.trim().toLowerCase() === "token"
    ? "token"
    : "connect";

/**
 * Whether route auth accepts Vercel OIDC tokens. On by default; set
 * `FACTORY_VERCEL_OIDC=off` off Vercel, where eve's guidance is to leave
 * `vercelOidc()` out of the walk unless Vercel-issued tokens should get in.
 */
export const acceptVercelOidc = (): boolean =>
  process.env.FACTORY_VERCEL_OIDC?.trim().toLowerCase() !== "off";

/**
 * The repository the factory works on, as `owner/repo`.
 *
 * @remarks
 * Required at module load so a missing value fails discovery instead of
 * producing a factory with no target. Every surface reads this one constant:
 * the repository `gh` is pinned to, the scope of every leased token, the
 * station sandboxes' clone, and the push URL.
 */
export const FACTORY_REPO = requireEnv("FACTORY_REPO", "acme/widgets");

// GitHub's own naming rules: owner is alphanumeric with inner hyphens, repo
// adds dots and underscores. Catching a malformed value here fails discovery
// with a clear message instead of a cryptic clone error on a station's first
// session.
const FACTORY_REPO_PATTERN =
  /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\/[A-Za-z0-9._-]+$/;

if (!FACTORY_REPO_PATTERN.test(FACTORY_REPO)) {
  throw new Error(
    `FACTORY_REPO must reference an existing GitHub repository in owner/repo format (e.g. 'acme/widgets'), got '${FACTORY_REPO}'.`
  );
}

const [factoryOwner = "", factoryRepoName = ""] = FACTORY_REPO.split("/");

/**
 * {@link FACTORY_REPO} split into the `owner` / `repo` fields GitHub tools
 * take, validated at module load.
 */
export const factoryRepo = { owner: factoryOwner, repo: factoryRepoName };

/**
 * The GitHub label that hands an issue to the factory. Overridable with the
 * `FACTORY_LABEL` environment variable.
 *
 * @remarks
 * Applying it requires triage permission on the repository, so the trigger is
 * maintainer-initiated even though the resulting run is unattended.
 */
export const FACTORY_LABEL = process.env.FACTORY_LABEL ?? "factory";

/**
 * Branch-name prefix for the factory's own feature branches. Overridable
 * with the `FACTORY_BRANCH_PREFIX` environment variable.
 *
 * @remarks
 * The implementer names its branches `factory/<type>-<slug>`; the GitHub
 * channel uses the prefix to recognize the factory's own pull requests, so
 * the red-CI fix loop never runs on branches people pushed. The implementer's
 * instructions carry the default prefix as prose, so an override should keep
 * them in sync (`agent/subagents/implementer/instructions.md`).
 */
export const FACTORY_BRANCH_PREFIX =
  process.env.FACTORY_BRANCH_PREFIX ?? "factory/";

/**
 * Shared Linear authorization via Vercel Connect: the single source of truth
 * for the Linear connector, so the Linear MCP connection and any tool
 * calling the GraphQL API directly share one Linear installation and one set
 * of scopes.
 *
 * @remarks
 * - App-scoped (`principalType: "app"`), so no per-user consent flow is
 *   required; tokens are minted for the installation itself.
 * - Tokens are requested per call via `ctx.getToken(linearAuth)`, cached per
 *   step by eve, and never exposed to the model.
 * - The connector UID comes from the `LINEAR_CONNECTOR` environment variable
 *   (e.g. `linear/foreman-agent`); the module throws at load time if it
 *   is not set.
 * - With `FACTORY_LINEAR_AUTH=token` there is no Connect: the token is a
 *   self-managed Linear OAuth app's `actor=app` access token from
 *   `LINEAR_AGENT_ACCESS_TOKEN`, the same one the Linear channel reads, read
 *   per call so a rotated token takes effect without a restart.
 */
export const linearAuth =
  linearAuthMode() === "token"
    ? {
        getToken: async () => ({
          token: requireEnv("LINEAR_AGENT_ACCESS_TOKEN", "lin_oauth_..."),
        }),
        principalType: "app" as const,
      }
    : connect({
        connector: requireEnv("LINEAR_CONNECTOR", "linear/foreman-agent"),
        principalType: "app",
        tokenParams: {
          scopes: ["read", "write", "issues:create", "comments:create"],
        },
      });
