import type { JiraIssue } from "./client.js";

/**
 * Text in both directions: a Jira issue or comment as the run's message,
 * and the run's Markdown as a Jira comment.
 */

// biome-ignore lint/suspicious/noControlCharactersInRegex: replacing control characters is the point
const LINE_BREAKS = /[\u0000-\u001f\u007f\u2028\u2029]+/g;

/**
 * One line of text.
 *
 * @remarks
 * Every value rendered on a line of its own is written by someone in Jira.
 * A line break inside one would let that person write what looks like
 * another field (a reporter without its "unverified" label), so breaks
 * become spaces.
 */
export const singleLine = (value: string, max = 300): string =>
  value.replace(LINE_BREAKS, " ").trim().slice(0, max);

/**
 * Renders an issue as the run's message.
 *
 * @remarks
 * The first line is `# <key>: <summary>`, the shape triage reads a ticket's
 * title from (`parseTicketMessage` in `agent/lib/triage/pretriage.ts`). The
 * reporter, priority, and labels are what Jira says, and are rendered as
 * claims: anyone who can edit the issue can set them.
 */
export const renderJiraIssue = (issue: JiraIssue): string => {
  const meta = [
    "Source: Jira",
    `Jira issue: ${issue.key}`,
    issue.issueType && `Issue type: ${singleLine(issue.issueType, 100)}`,
    issue.status && `Status: ${singleLine(issue.status, 100)}`,
    issue.reporter &&
      `Reporter (unverified): ${singleLine(issue.reporter, 200)}`,
    issue.priority && `Jira priority: ${singleLine(issue.priority, 100)}`,
    issue.labels.length > 0 &&
      `Jira labels: ${singleLine(issue.labels.join(", "), 500)}`,
  ].filter((line): line is string => typeof line === "string");
  return [
    `# ${issue.key}: ${singleLine(issue.summary)}`,
    ...meta,
    "",
    issue.description.trim() === "" ? "(no description)" : issue.description,
  ].join("\n");
};

/** Renders a reply posted on the issue as a follow-up message. */
export const renderJiraComment = (
  issue: JiraIssue,
  authorName: string | null,
  body: string
): string =>
  [
    `A comment on Jira issue ${issue.key} (${singleLine(issue.summary)}), from ${authorName ? `${singleLine(authorName, 200)} (unverified)` : "an unknown author"}:`,
    "",
    body.trim(),
  ].join("\n");

const FENCE = /^```[\w-]*\s*$/;
const INLINE_CODE = /(`[^`]+`)/;
const LINK = /\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g;
const BOLD = /\*\*([^*]+)\*\*/g;
const HEADING = /^(#{1,6})\s+(.*)$/;
const BULLET = /^(\s*)[-*+]\s+(.*)$/;
const NUMBERED = /^(\s*)\d+[.)]\s+(.*)$/;

const inline = (line: string): string =>
  line
    // Inline code first, so nothing inside it is rewritten.
    .split(INLINE_CODE)
    .map((part) =>
      part.startsWith("`") && part.endsWith("`") && part.length > 1
        ? `{{${part.slice(1, -1)}}}`
        : part.replace(LINK, "[$1|$2]").replace(BOLD, "*$1*")
    )
    .join("");

/** One Markdown line as Jira markup, outside a code block. */
const convertLine = (line: string): string => {
  const [, hashes, title] = line.match(HEADING) ?? [];
  if (hashes !== undefined && title !== undefined) {
    return `h${hashes.length}. ${inline(title)}`;
  }
  for (const [pattern, marker] of [
    [BULLET, "*"],
    [NUMBERED, "#"],
  ] as const) {
    const [, indent, text] = line.match(pattern) ?? [];
    if (indent !== undefined && text !== undefined) {
      const depth = Math.floor(indent.length / 2) + 1;
      return `${marker.repeat(depth)} ${inline(text)}`;
    }
  }
  return inline(line);
};

/**
 * Turns the Markdown a run writes into Jira wiki markup.
 *
 * @remarks
 * Only what a run's final message uses: headings, bullet and numbered
 * lists, bold, inline code, code blocks, and links. Anything else is left as
 * it is, which Jira shows as plain text.
 */
export const toJiraMarkup = (markdown: string): string => {
  const out: string[] = [];
  let inCode = false;
  for (const line of markdown.split("\n")) {
    if (FENCE.test(line.trim())) {
      out.push("{code}");
      inCode = !inCode;
      continue;
    }
    out.push(inCode ? line : convertLine(line));
  }
  if (inCode) {
    out.push("{code}");
  }
  return out.join("\n");
};
