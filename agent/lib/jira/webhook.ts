import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { extractBearerToken } from "eve/channels/auth";
import { secretMatches } from "../intake/ticket.js";

/**
 * Jira webhook handling: who may call, and which events start or continue
 * a run.
 *
 * @remarks
 * Kept apart from the channel (`agent/channels/jira.ts`) so every decision
 * here can be tested without a running agent. Nothing in a payload is
 * trusted beyond the issue key, and the channel reads the issue back from
 * Jira's API before it acts, so a payload can only point at an issue, never
 * describe one.
 */

/** Largest webhook body the channel reads. Jira sends whole issues. */
export const MAX_WEBHOOK_BYTES = 1024 * 1024;

/** A Jira issue key: a project key, a hyphen, and a number. */
export const JIRA_ISSUE_KEY = /^[A-Z][A-Z0-9_]{0,49}-[1-9]\d{0,9}$/;

const SIGNATURE = /^sha256=([0-9a-f]{64})$/i;

/**
 * Whether the request comes from Jira.
 *
 * @remarks
 * Two forms, one secret. A Jira Cloud admin webhook with a secret signs the
 * body in `X-Hub-Signature` (`sha256=<hex HMAC-SHA256>`). A Jira Automation
 * "Send web request" action cannot sign, so it sends the secret itself as
 * `Authorization: Bearer <secret>`. A signature header that is present and
 * wrong fails the request; it never falls through to the bearer.
 */
export const verifyJiraRequest = (
  raw: string,
  headers: Headers,
  secret: string
): boolean => {
  const signature = headers.get("x-hub-signature");
  if (signature !== null) {
    const [, hex] = signature.trim().match(SIGNATURE) ?? [];
    if (hex === undefined) {
      return false;
    }
    return timingSafeEqual(
      Buffer.from(hex, "hex"),
      createHmac("sha256", secret).update(raw).digest()
    );
  }
  const bearer = extractBearerToken(headers.get("authorization"));
  return bearer !== null && secretMatches(bearer, secret);
};

/** What a webhook asks the channel to do. */
export type JiraEvent =
  | { readonly issueKey: string; readonly kind: "label" }
  | {
      readonly authorAccountId: string | null;
      readonly authorName: string | null;
      readonly body: string;
      readonly commentId: string;
      readonly issueKey: string;
      readonly kind: "comment";
    }
  | { readonly kind: "ignored"; readonly reason: string };

type Json = Record<string, unknown>;

const COMMENT_ID = /^\d{1,20}$/;
const WHITESPACE = /\s+/;

const isObject = (value: unknown): value is Json =>
  typeof value === "object" && value !== null && !Array.isArray(value);

// Own properties only: a changelog item is read for `toString`, which every
// object inherits.
const own = (value: Json, key: string): unknown =>
  Object.hasOwn(value, key) ? value[key] : undefined;

const ownString = (value: Json, key: string): string | null => {
  const found = own(value, key);
  return typeof found === "string" ? found : null;
};

const ownObject = (value: Json, key: string): Json | null => {
  const found = own(value, key);
  return isObject(found) ? found : null;
};

const labelsIn = (value: string | null): string[] =>
  (value ?? "").split(WHITESPACE).filter(Boolean);

/**
 * Plain text from a comment body: a string (API v2, wiki markup) as it is,
 * or the text nodes of an Atlassian Document Format tree (API v3).
 */
export const commentText = (body: unknown, depth = 0): string => {
  if (typeof body === "string") {
    return body;
  }
  if (!isObject(body) || depth > 50) {
    return "";
  }
  const text = ownString(body, "text") ?? "";
  if (ownString(body, "type") === "mention") {
    const attrs = ownObject(body, "attrs");
    const id = attrs ? ownString(attrs, "id") : null;
    return id ? `[~accountid:${id}]` : text;
  }
  const content = own(body, "content");
  const inner = Array.isArray(content)
    ? content.map((node) => commentText(node, depth + 1))
    : [];
  const joiner = ownString(body, "type") === "doc" ? "\n" : "";
  return text + inner.join(joiner);
};

const labelAdded = (payload: Json, label: string): boolean => {
  const changelog = ownObject(payload, "changelog");
  const items = changelog ? own(changelog, "items") : undefined;
  if (!Array.isArray(items)) {
    return false;
  }
  return items.some((item) => {
    if (!isObject(item)) {
      return false;
    }
    const field = ownString(item, "fieldId") ?? ownString(item, "field");
    return (
      field === "labels" &&
      labelsIn(ownString(item, "toString")).includes(label) &&
      !labelsIn(ownString(item, "fromString")).includes(label)
    );
  });
};

const currentLabels = (issue: Json): string[] | null => {
  const fields = ownObject(issue, "fields");
  const labels = fields ? own(fields, "labels") : undefined;
  return Array.isArray(labels)
    ? labels.filter((entry): entry is string => typeof entry === "string")
    : null;
};

const commentEvent = (payload: Json, issueKey: string): JiraEvent => {
  const comment = ownObject(payload, "comment");
  const commentId = comment ? ownString(comment, "id") : null;
  if (comment === null || commentId === null || !COMMENT_ID.test(commentId)) {
    return { kind: "ignored", reason: "no_comment" };
  }
  const author = ownObject(comment, "author");
  return {
    authorAccountId: author ? ownString(author, "accountId") : null,
    authorName: author ? ownString(author, "displayName") : null,
    body: commentText(own(comment, "body")),
    commentId,
    issueKey,
    kind: "comment",
  };
};

/**
 * Sorts a webhook payload into the one thing it asks for.
 *
 * @remarks
 * - `jira:issue_updated` starts a run only when its changelog shows the
 *   label being added, so the edits Jira reports on every issue change
 *   start nothing.
 * - `jira:issue_created` starts a run when the issue was created with the
 *   label.
 * - `comment_created` is a reply that may continue a run; the channel
 *   decides whether it does.
 * - A payload with no `webhookEvent` is a Jira Automation request: the rule
 *   that sends it is what decided the label was added, and the payload only
 *   has to name the issue.
 * - Everything else is ignored.
 */
export const classifyWebhook = (payload: unknown, label: string): JiraEvent => {
  if (!isObject(payload)) {
    return { kind: "ignored", reason: "not_an_object" };
  }
  const issue = ownObject(payload, "issue");
  const issueKey = issue ? ownString(issue, "key") : null;
  if (issue === null || issueKey === null || !JIRA_ISSUE_KEY.test(issueKey)) {
    return { kind: "ignored", reason: "no_issue" };
  }
  const event = ownString(payload, "webhookEvent");
  switch (event) {
    case "comment_created":
      return commentEvent(payload, issueKey);
    case "jira:issue_updated":
      return labelAdded(payload, label)
        ? { issueKey, kind: "label" }
        : { kind: "ignored", reason: "label_not_added" };
    case "jira:issue_created":
      return currentLabels(issue)?.includes(label)
        ? { issueKey, kind: "label" }
        : { kind: "ignored", reason: "label_not_added" };
    case null: {
      const labels = currentLabels(issue);
      return labels === null || labels.includes(label)
        ? { issueKey, kind: "label" }
        : { kind: "ignored", reason: "label_not_added" };
    }
    default:
      return { kind: "ignored", reason: "event_not_handled" };
  }
};

/** Whether an issue's project is one the factory takes issues from. */
export const projectAllowed = (
  issueKey: string,
  projects: readonly string[]
): boolean =>
  projects.length === 0 || projects.includes(issueKey.split("-")[0] ?? "");

const FACTORY_COMMAND = /^\/factory(?:\s|$)/i;

/**
 * Whether a comment is addressed to the factory: it mentions the factory's
 * Jira account, or it starts with `/factory`.
 *
 * @remarks
 * Any comment on the issue would otherwise steer the run, including a
 * conversation between people that has nothing to do with it.
 */
export const addressesFactory = (
  body: string,
  factoryAccountId: string | null
): boolean =>
  FACTORY_COMMAND.test(body.trim()) ||
  (factoryAccountId !== null &&
    body.includes(`[~accountid:${factoryAccountId}]`));

/** The channel address an issue's session lives at. */
export const jiraAddress = (issueKey: string): string => `jira:${issueKey}`;

const WEBHOOK_IDENTIFIER = /^[\w.:-]{1,200}$/;

/**
 * The idempotency key for a delivery.
 *
 * @remarks
 * Jira resends a webhook it could not deliver with the same
 * `X-Atlassian-Webhook-Identifier`, which is the best key. Without it (a
 * Jira Automation request) a comment is keyed on its id and a label event
 * on a digest of the body, so a retried request is still the same delivery.
 */
export const deliveryKey = (
  event: Exclude<JiraEvent, { kind: "ignored" }>,
  webhookIdentifier: string | null,
  raw: string
): string => {
  if (
    webhookIdentifier !== null &&
    WEBHOOK_IDENTIFIER.test(webhookIdentifier)
  ) {
    return `jira:${webhookIdentifier}`;
  }
  return event.kind === "comment"
    ? `jira:comment:${event.commentId}`
    : `jira:label:${event.issueKey}:${createHash("sha256").update(raw).digest("hex").slice(0, 32)}`;
};
