import { defineChannel, POST } from "eve/channels";
import { readLimitedText } from "../lib/intake/ticket.js";
import { createJiraClient } from "../lib/jira/client.js";
import {
  INITIAL_JIRA_STATE,
  interactionOpenedComment,
  type JiraState,
  postOnce,
  reportTurnSettled,
  sessionEndedComment,
} from "../lib/jira/comments.js";
import { jiraConfig } from "../lib/jira/config.js";
import { renderJiraComment, renderJiraIssue } from "../lib/jira/render.js";
import { JIRA_TASK } from "../lib/jira/task.js";
import {
  addressesFactory,
  classifyWebhook,
  deliveryKey,
  jiraAddress,
  MAX_WEBHOOK_BYTES,
  projectAllowed,
  verifyJiraRequest,
} from "../lib/jira/webhook.js";
import { replyText } from "../lib/session-reply.js";
import { autonomousForJira } from "../lib/trust.js";

const json = (body: unknown, status: number): Response =>
  Response.json(body, { headers: { "cache-control": "no-store" }, status });

const ignored = (reason: string): Response =>
  json({ ignored: true, ok: true, reason }, 200);

const comment = (issueKey: string, body: string): Promise<boolean> => {
  const config = jiraConfig();
  return config === null
    ? Promise.resolve(false)
    : createJiraClient(config).addComment(issueKey, body);
};

/**
 * Jira channel: an issue labeled for the factory runs through the pipeline,
 * and the result comes back as a comment on the issue.
 *
 * @remarks
 * - `POST /jira/v1/webhook` takes a Jira Cloud webhook (signed in
 *   `X-Hub-Signature` with `FACTORY_JIRA_WEBHOOK_SECRET`) or a Jira
 *   Automation request (the same secret as a bearer). Anything else is a 401.
 * - The payload only names the issue. The channel reads the issue back from
 *   Jira with the factory's own account and acts only when it still carries
 *   the label, so a payload cannot describe an issue that is not there.
 * - Adding the label starts a run (or a new turn, when the issue already
 *   has one). A comment continues the issue's run only when the issue still
 *   has the label, a run exists, the comment is not the factory's own, and
 *   it mentions the factory's account or starts with `/factory`.
 * - Every run is unattended under `autonomousForJira`, built from the issue
 *   key alone: nothing in Jira can choose who the run acts as. The policies
 *   treat it as an intake ticket (no GitHub thread; read, label, close or
 *   reopen, draft PR).
 * - Each settled turn posts its final message on the issue, converted to
 *   Jira markup; a failure posts a code and an id, never the runtime's
 *   message.
 * - `turnPolicy: "queue"` keeps a comment from steering a pipeline that is
 *   already running: it waits for the turn to end.
 */
export default defineChannel<JiraState, { state: JiraState }>({
  audience: () => "private",
  context: (state) => ({ state }),
  events: {
    async "interaction.opened"(event, ctx) {
      await postOnce(
        ctx.channel.state,
        interactionOpenedComment(ctx.session.id, event.data),
        comment
      );
    },
    async "session.ended"(event, ctx) {
      await postOnce(
        ctx.channel.state,
        sessionEndedComment(ctx.session.id, event.data, ctx.channel.state),
        comment
      );
    },
    async "turn.settled"(event, ctx) {
      const { outcome, turnId } = event.data;
      await reportTurnSettled(
        ctx.channel.state,
        ctx.session.id,
        event.data,
        outcome === "completed" ? replyText(ctx.view, turnId) : null,
        comment
      );
    },
  },
  routes: [
    POST("/jira/v1/webhook", async (request, { from, resolveSession }) => {
      const config = jiraConfig();
      if (config === null) {
        return json({ code: "jira_not_configured", ok: false }, 503);
      }
      const raw = await readLimitedText(request, MAX_WEBHOOK_BYTES);
      if (raw === null) {
        return json({ code: "payload_too_large", ok: false }, 413);
      }
      if (!verifyJiraRequest(raw, request.headers, config.webhookSecret)) {
        return json({ code: "unauthorized", ok: false }, 401);
      }
      let payload: unknown;
      try {
        payload = JSON.parse(raw);
      } catch {
        return json({ code: "invalid_json", ok: false }, 400);
      }

      const event = classifyWebhook(payload, config.label);
      if (event.kind === "ignored") {
        return ignored(event.reason);
      }
      if (!projectAllowed(event.issueKey, config.projects)) {
        return ignored("project_not_allowed");
      }
      const address = jiraAddress(event.issueKey);
      const client = createJiraClient(config);

      try {
        if (event.kind === "comment") {
          if (!(await resolveSession(address))) {
            return ignored("no_run_for_issue");
          }
          const self = await client.myAccountId();
          if (self !== null && event.authorAccountId === self) {
            return ignored("own_comment");
          }
          if (!addressesFactory(event.body, self)) {
            return ignored("not_addressed_to_factory");
          }
        }
        const issue = await client.getIssue(event.issueKey);
        if (issue === null) {
          return ignored("issue_not_found");
        }
        if (!issue.labels.includes(config.label)) {
          return ignored("label_missing");
        }

        const message =
          event.kind === "label"
            ? renderJiraIssue(issue)
            : renderJiraComment(issue, event.authorName, event.body);
        const delivery = await from(address).send(message, {
          auth: autonomousForJira(issue.key),
          context: [JIRA_TASK],
          idempotencyKey: deliveryKey(
            event,
            request.headers.get("x-atlassian-webhook-identifier"),
            raw
          ),
          state: { issueKey: issue.key },
          title: `${issue.key}: ${issue.summary}`.slice(0, 300),
        });
        return json(
          {
            deliveryId: delivery.deliveryId,
            ok: true,
            sessionId: delivery.sessionId,
          },
          202
        );
      } catch (error) {
        // A 5xx makes Jira deliver the webhook again later.
        console.warn("[factory] Jira webhook could not be handled", {
          error: error instanceof Error ? error.message : String(error),
          issueKey: event.issueKey,
        });
        return json({ code: "jira_unavailable", ok: false }, 502);
      }
    }),
  ],
  state: INITIAL_JIRA_STATE,
  turnPolicy: "queue",
});
