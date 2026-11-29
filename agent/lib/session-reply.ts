import { reply, type SessionView } from "eve/events";

/**
 * The text of a turn's reply, the parts joined by new lines.
 *
 * @remarks
 * Shared by the channels that report a run's final message somewhere else:
 * the intake API (in its status read and callbacks) and Jira (as a comment).
 *
 * @returns The text, or null when the reply holds no text.
 */
export const replyText = (view: SessionView, turnId: string): string | null => {
  const text = reply(view, turnId)
    .filter((part) => part.kind === "text" && typeof part.value === "string")
    .map((part) => part.value as string)
    .join("\n");
  return text === "" ? null : text;
};
