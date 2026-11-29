import { connectGitHubCredentials } from "@vercel/connect/eve";
import type { GitHubChannelCredentials } from "eve/channels/github";
import {
  appSecrets,
  appSlug,
  githubAuthMode,
  mintAppToken,
} from "./app-auth.js";

/**
 * Vercel Connect connector UID for the factory's GitHub App installation.
 *
 * @remarks
 * One connector serves every GitHub surface: the channel (webhooks, replies)
 * and the tokens leased to `gh` and `git` commands (`lease.ts`). The
 * fallback is this template's own connector UID; deployments set
 * `GITHUB_CONNECTOR` to their own. Unused when `FACTORY_GITHUB_AUTH=app`.
 */
export const GITHUB_CONNECTOR =
  process.env.GITHUB_CONNECTOR ?? "github/foreman-agent";

/**
 * Credentials for a self-managed GitHub App (`FACTORY_GITHUB_AUTH=app`).
 *
 * @remarks
 * The channel verifies webhooks with `GITHUB_WEBHOOK_SECRET`, which eve
 * reads when `webhookSecret` is a function returning it. The installation
 * token is the app's plain one (every permission, every repository the
 * installation covers), the same rung Connect's credentials give, and like
 * those it is only the last rung: the channel and the leases ask for
 * narrowed tokens first.
 */
const selfManagedCredentials = (): GitHubChannelCredentials => ({
  appId: () => appSecrets().appId,
  appSlug: () => appSlug(),
  installationToken: () =>
    mintAppToken({ permissions: null, repository: false }),
  privateKey: () => appSecrets().privateKey,
  webhookSecret: () => {
    const secret = process.env.GITHUB_WEBHOOK_SECRET;
    if (!secret) {
      throw new Error(
        "FACTORY_GITHUB_AUTH=app needs GITHUB_WEBHOOK_SECRET, the GitHub App's webhook secret."
      );
    }
    return secret;
  },
});

/**
 * The GitHub App credentials shared by the channel and the git helpers:
 * Connect-managed by default, self-managed with `FACTORY_GITHUB_AUTH=app`.
 *
 * @remarks
 * Tokens are resolved lazily per use and never exposed to the model. The
 * channel uses these credentials directly; `gh` and `git` commands are
 * leased narrower tokens from the same app (`agent/lib/github/lease.ts`)
 * and fall back to this one only when narrowing is refused and the
 * deployer opted into that fallback.
 */
export const githubCredentials: GitHubChannelCredentials =
  githubAuthMode() === "app"
    ? selfManagedCredentials()
    : connectGitHubCredentials(GITHUB_CONNECTOR);
