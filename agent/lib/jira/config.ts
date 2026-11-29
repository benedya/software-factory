import { MIN_INTAKE_TOKEN_LENGTH } from "../intake/ticket.js";

/**
 * The Jira channel's configuration, read from the environment.
 *
 * @remarks
 * Every value is the deployer's. The channel is off (its route answers
 * `503 jira_not_configured`) until the site, the account it comments as, and
 * the webhook secret are all set, so a half-configured deployment never
 * starts a run it could not report back on.
 */
export interface JiraConfig {
  /** The factory's Jira account's API token. */
  readonly apiToken: string;
  /** The Jira site, for example `https://acme.atlassian.net`, no trailing slash. */
  readonly baseUrl: string;
  /** The email address of the Jira account the factory comments as. */
  readonly email: string;
  /** The label that hands an issue to the factory. */
  readonly label: string;
  /** Project keys the factory takes issues from; empty means every project. */
  readonly projects: readonly string[];
  /** Shared secret that authenticates Jira's webhook requests. */
  readonly webhookSecret: string;
}

export const DEFAULT_JIRA_LABEL = "software-factory";

const PROJECT_KEY = /^[A-Z][A-Z0-9_]{0,49}$/;
// Jira labels hold no spaces.
const LABEL = /^\S{1,255}$/;

/**
 * The site's origin, when `value` is a plain HTTPS origin.
 *
 * @remarks
 * Comments are posted with the factory account's credentials, so the URL
 * must be one the deployer could only have meant as a Jira site: HTTPS, no
 * user info, no path, query, or fragment.
 */
export const jiraOrigin = (value: string | undefined): string | null => {
  if (!value) {
    return null;
  }
  let url: URL;
  try {
    url = new URL(value.trim());
  } catch {
    return null;
  }
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    (url.pathname !== "/" && url.pathname !== "") ||
    url.search ||
    url.hash
  ) {
    return null;
  }
  return url.origin;
};

/** Parses `FACTORY_JIRA_PROJECTS`; an entry that is not a project key is dropped. */
export const parseProjects = (value: string | undefined): string[] =>
  (value ?? "")
    .split(",")
    .map((entry) => entry.trim().toUpperCase())
    .filter((entry) => PROJECT_KEY.test(entry));

/**
 * Reads the Jira configuration.
 *
 * @returns The configuration, or null when the channel is not configured:
 * a required value is missing, the site URL is not a plain HTTPS origin,
 * the label holds whitespace, or the webhook secret is shorter than 32
 * characters.
 */
export const jiraConfig = (
  env: Readonly<Record<string, string | undefined>> = process.env
): JiraConfig | null => {
  const baseUrl = jiraOrigin(env.FACTORY_JIRA_BASE_URL);
  const email = env.FACTORY_JIRA_EMAIL?.trim();
  const apiToken = env.FACTORY_JIRA_API_TOKEN?.trim();
  const webhookSecret = env.FACTORY_JIRA_WEBHOOK_SECRET;
  const label = env.FACTORY_JIRA_LABEL?.trim() || DEFAULT_JIRA_LABEL;
  if (
    baseUrl === null ||
    !email ||
    !apiToken ||
    !webhookSecret ||
    webhookSecret.length < MIN_INTAKE_TOKEN_LENGTH ||
    !LABEL.test(label)
  ) {
    return null;
  }
  return {
    apiToken,
    baseUrl,
    email,
    label,
    projects: parseProjects(env.FACTORY_JIRA_PROJECTS),
    webhookSecret,
  };
};
