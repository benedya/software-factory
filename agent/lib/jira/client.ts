import type { JiraConfig } from "./config.js";

/**
 * The few Jira REST calls the channel makes, as the factory's Jira account.
 *
 * @remarks
 * API v2 is used on purpose: it reads and writes text as wiki markup, which
 * the factory's Markdown converts to with a few rules, where v3 would need
 * every comment built as an Atlassian Document Format tree. Every request
 * goes to the configured site only, refuses redirects, and times out.
 * Issue keys reach a URL only after the channel checked them against
 * `JIRA_ISSUE_KEY`.
 */

export const JIRA_TIMEOUT_MS = 10_000;

/** Longest comment Jira stores. */
export const MAX_COMMENT_CHARS = 32_000;

/** Longest description handed to the run. */
export const MAX_DESCRIPTION_CHARS = 20_000;

export interface JiraIssue {
  readonly description: string;
  readonly issueType: string | null;
  readonly key: string;
  readonly labels: readonly string[];
  readonly priority: string | null;
  readonly reporter: string | null;
  readonly status: string | null;
  readonly summary: string;
}

export interface JiraClient {
  /** Posts a comment. Never throws: a lost comment must not fail a run. */
  readonly addComment: (issueKey: string, body: string) => Promise<boolean>;
  /** The issue, or null when Jira says it does not exist or is not visible. */
  readonly getIssue: (issueKey: string) => Promise<JiraIssue | null>;
  /** The factory account's own id, read once per process. */
  readonly myAccountId: () => Promise<string | null>;
}

export type Fetch = (input: string, init: RequestInit) => Promise<Response>;

const ISSUE_FIELDS =
  "summary,description,labels,issuetype,priority,reporter,status";

const named = (value: unknown, key: "displayName" | "name"): string | null => {
  if (typeof value !== "object" || value === null) {
    return null;
  }
  const found = (value as Record<string, unknown>)[key];
  return typeof found === "string" && found !== "" ? found : null;
};

/** Reads the fields the channel uses out of an issue response. */
export const issueFromResponse = (
  issueKey: string,
  body: unknown
): JiraIssue => {
  const fields =
    typeof body === "object" && body !== null
      ? ((body as { fields?: Record<string, unknown> }).fields ?? {})
      : {};
  const description =
    typeof fields.description === "string" ? fields.description : "";
  return {
    description: description.slice(0, MAX_DESCRIPTION_CHARS),
    issueType: named(fields.issuetype, "name"),
    key: issueKey,
    labels: Array.isArray(fields.labels)
      ? fields.labels.filter(
          (entry): entry is string => typeof entry === "string"
        )
      : [],
    priority: named(fields.priority, "name"),
    reporter: named(fields.reporter, "displayName"),
    status: named(fields.status, "name"),
    summary: typeof fields.summary === "string" ? fields.summary : issueKey,
  };
};

const accountIds = new Map<string, Promise<string | null>>();

/** Forgets the cached account ids; for tests. */
export const resetJiraAccountCache = (): void => accountIds.clear();

export const createJiraClient = (
  config: JiraConfig,
  fetchImpl: Fetch = fetch
): JiraClient => {
  const authorization = `Basic ${Buffer.from(`${config.email}:${config.apiToken}`).toString("base64")}`;
  const request = (path: string, init: RequestInit = {}) =>
    fetchImpl(`${config.baseUrl}${path}`, {
      ...init,
      headers: {
        accept: "application/json",
        authorization,
        ...(init.body === undefined
          ? {}
          : { "content-type": "application/json" }),
      },
      redirect: "error",
      signal: AbortSignal.timeout(JIRA_TIMEOUT_MS),
    });

  return {
    async addComment(issueKey, body) {
      try {
        const response = await request(
          `/rest/api/2/issue/${encodeURIComponent(issueKey)}/comment`,
          {
            body: JSON.stringify({ body: body.slice(0, MAX_COMMENT_CHARS) }),
            method: "POST",
          }
        );
        if (!response.ok) {
          console.warn("[factory] Jira comment was refused", {
            issueKey,
            status: response.status,
          });
        }
        return response.ok;
      } catch (error) {
        console.warn("[factory] Jira comment failed", {
          error: error instanceof Error ? error.message : String(error),
          issueKey,
        });
        return false;
      }
    },

    async getIssue(issueKey) {
      const response = await request(
        `/rest/api/2/issue/${encodeURIComponent(issueKey)}?fields=${ISSUE_FIELDS}`
      );
      if (response.status === 404) {
        return null;
      }
      if (!response.ok) {
        throw new Error(`Jira answered ${response.status} reading ${issueKey}`);
      }
      return issueFromResponse(issueKey, await response.json());
    },

    myAccountId() {
      const cacheKey = `${config.baseUrl} ${config.email}`;
      let cached = accountIds.get(cacheKey);
      if (cached === undefined) {
        cached = request("/rest/api/2/myself")
          .then(async (response) => {
            if (!response.ok) {
              throw new Error(`Jira answered ${response.status} on /myself`);
            }
            const body = (await response.json()) as { accountId?: unknown };
            return typeof body.accountId === "string" ? body.accountId : null;
          })
          .catch((error: unknown) => {
            // Not cached, so the next comment asks again.
            accountIds.delete(cacheKey);
            throw error;
          });
        accountIds.set(cacheKey, cached);
      }
      return cached;
    },
  };
};
