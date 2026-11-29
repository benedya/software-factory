import { publicError } from "../intake/ticket.js";
import { toJiraMarkup } from "./render.js";

/**
 * The comments the Jira channel posts as a run settles.
 *
 * @remarks
 * Kept apart from the channel so what Jira is told can be tested without a
 * session. A failure is reported as a code and an id to quote, never the
 * runtime's own message: anyone who can read the issue reads the comment.
 */

/** Durable per-session channel state. Plain JSON only. */
export interface JiraState {
  /** Whether the last failure was already reported, so it is said once. */
  failureReported: boolean;
  issueKey: string;
  /** Keys of the comments already posted, newest last, so one is never posted twice. */
  posted: string[];
}

export const INITIAL_JIRA_STATE: JiraState = {
  failureReported: false,
  issueKey: "",
  posted: [],
};

/** How many posted keys a session remembers. */
const POSTED_KEYS = 50;

export interface JiraComment {
  readonly body: string;
  readonly key: string;
}

const failureNote = (error: unknown): string => {
  const reported = publicError(error);
  const reference =
    reported === null
      ? ""
      : ` (code ${reported.code}${reported.id ? `, id ${reported.id}` : ""})`;
  return `The software factory run failed${reference}. An operator can look it up in the factory's logs. Remove and re-add the label to try again.`;
};

/** The comment for a settled turn, or null when there is nothing to say. */
export const turnSettledComment = (
  sessionId: string,
  data: { error?: unknown; outcome: string; turnId: string },
  result: string | null
): JiraComment | null => {
  const key = `${sessionId}:${data.turnId}:settled`;
  switch (data.outcome) {
    case "completed":
      return {
        body:
          result === null
            ? "The software factory finished without leaving a message."
            : toJiraMarkup(result),
        key,
      };
    case "failed":
      return { body: failureNote(data.error), key };
    case "cancelled":
      return { body: "The software factory run was cancelled.", key };
    default:
      return null;
  }
};

/**
 * The comment for a run that stopped to ask for something.
 *
 * @remarks
 * A Jira run is unattended, so nothing it can ask is answerable from Jira.
 * The prompt itself is left out: it is written for an approver and can
 * quote commands and internals.
 */
export const interactionOpenedComment = (
  sessionId: string,
  data: { interactionId: string }
): JiraComment => ({
  body: "The software factory run stopped to ask for an approval that cannot be given from Jira, so it will not finish on its own. An operator can look it up in the factory's logs.",
  key: `${sessionId}:${data.interactionId}:opened`,
});

/** The comment for a session that ended in failure, unless already said. */
export const sessionEndedComment = (
  sessionId: string,
  data: { error?: unknown; outcome: string },
  state: JiraState
): JiraComment | null =>
  data.outcome === "failed" && !state.failureReported
    ? { body: failureNote(data.error), key: `${sessionId}:ended` }
    : null;

/**
 * Posts `comment` unless it was already posted, and records it.
 *
 * @returns Whether a comment was sent.
 */
export const postOnce = async (
  state: JiraState,
  comment: JiraComment | null,
  post: (issueKey: string, body: string) => Promise<boolean>
): Promise<boolean> => {
  if (
    comment === null ||
    state.issueKey === "" ||
    state.posted.includes(comment.key)
  ) {
    return false;
  }
  state.posted = [...state.posted, comment.key].slice(-POSTED_KEYS);
  return await post(state.issueKey, comment.body);
};

/**
 * Reports a settled turn on the issue and records whether it failed, so the
 * session's end does not say the same failure again.
 */
export const reportTurnSettled = async (
  state: JiraState,
  sessionId: string,
  data: { error?: unknown; outcome: string; turnId: string },
  result: string | null,
  post: (issueKey: string, body: string) => Promise<boolean>
): Promise<void> => {
  await postOnce(state, turnSettledComment(sessionId, data, result), post);
  state.failureReported = data.outcome === "failed";
};
