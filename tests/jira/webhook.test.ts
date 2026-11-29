import { createHmac } from "node:crypto";
import { describe, expect, test } from "vitest";
import {
  DEFAULT_JIRA_LABEL,
  jiraConfig,
  jiraOrigin,
} from "#lib/jira/config.js";
import {
  addressesFactory,
  classifyWebhook,
  commentText,
  deliveryKey,
  jiraAddress,
  projectAllowed,
  verifyJiraRequest,
} from "#lib/jira/webhook.js";

const SECRET = "jira-webhook-secret-0123456789abcdef";
const LABEL = "software-factory";

const sign = (body: string, secret = SECRET) =>
  `sha256=${createHmac("sha256", secret).update(body).digest("hex")}`;

describe("verifyJiraRequest", () => {
  const body = '{"issue":{"key":"PROJ-1"}}';

  test("a body signed with the secret is accepted", () => {
    const headers = new Headers({ "x-hub-signature": sign(body) });
    expect(verifyJiraRequest(body, headers, SECRET)).toBe(true);
  });

  test("a signature over another body or with another secret is refused", () => {
    expect(
      verifyJiraRequest(
        body,
        new Headers({ "x-hub-signature": sign(`${body} `) }),
        SECRET
      )
    ).toBe(false);
    expect(
      verifyJiraRequest(
        body,
        new Headers({ "x-hub-signature": sign(body, `${SECRET}x`) }),
        SECRET
      )
    ).toBe(false);
  });

  test("a malformed signature is refused, with anything trailing it", () => {
    for (const value of [
      "sha256=zz",
      `${sign(body)}00`,
      sign(body).replace("sha256=", "sha1="),
      "",
    ]) {
      expect(
        verifyJiraRequest(
          body,
          new Headers({ "x-hub-signature": value }),
          SECRET
        )
      ).toBe(false);
    }
  });

  test("a wrong signature does not fall through to a correct bearer", () => {
    const headers = new Headers({
      authorization: `Bearer ${SECRET}`,
      "x-hub-signature": "sha256=00",
    });
    expect(verifyJiraRequest(body, headers, SECRET)).toBe(false);
  });

  test("Jira Automation's bearer form takes the secret itself", () => {
    expect(
      verifyJiraRequest(
        body,
        new Headers({ authorization: `Bearer ${SECRET}` }),
        SECRET
      )
    ).toBe(true);
    expect(
      verifyJiraRequest(
        body,
        new Headers({ authorization: "Bearer wrong" }),
        SECRET
      )
    ).toBe(false);
  });

  test("no credential at all is refused", () => {
    expect(verifyJiraRequest(body, new Headers(), SECRET)).toBe(false);
  });
});

const updated = (items: unknown[], key = "PROJ-12") => ({
  changelog: { items },
  issue: { fields: {}, key },
  webhookEvent: "jira:issue_updated",
});

describe("classifyWebhook", () => {
  test("adding the label to an issue starts a run", () => {
    expect(
      classifyWebhook(
        updated([
          {
            field: "labels",
            fieldId: "labels",
            fromString: "backend",
            toString: `backend ${LABEL}`,
          },
        ]),
        LABEL
      )
    ).toEqual({ issueKey: "PROJ-12", kind: "label" });
  });

  test("an edit that keeps the label, or removes it, starts nothing", () => {
    for (const item of [
      { field: "labels", fromString: LABEL, toString: `${LABEL} backend` },
      { field: "labels", fromString: LABEL, toString: "" },
      { field: "summary", fromString: "a", toString: LABEL },
    ]) {
      expect(classifyWebhook(updated([item]), LABEL)).toEqual({
        kind: "ignored",
        reason: "label_not_added",
      });
    }
  });

  test("a label that only contains the factory label's name is not it", () => {
    expect(
      classifyWebhook(
        updated([
          { field: "labels", fromString: "", toString: `${LABEL}-later` },
        ]),
        LABEL
      ).kind
    ).toBe("ignored");
  });

  test("a changelog item without its own toString is not read through the prototype", () => {
    expect(
      classifyWebhook(updated([{ field: "labels", fromString: "" }]), LABEL)
        .kind
    ).toBe("ignored");
  });

  test("an issue created with the label starts a run", () => {
    expect(
      classifyWebhook(
        {
          issue: { fields: { labels: [LABEL] }, key: "PROJ-3" },
          webhookEvent: "jira:issue_created",
        },
        LABEL
      )
    ).toEqual({ issueKey: "PROJ-3", kind: "label" });
    expect(
      classifyWebhook(
        {
          issue: { fields: { labels: [] }, key: "PROJ-3" },
          webhookEvent: "jira:issue_created",
        },
        LABEL
      ).kind
    ).toBe("ignored");
  });

  test("a Jira Automation payload only has to name the issue", () => {
    expect(classifyWebhook({ issue: { key: "OPS-7" } }, LABEL)).toEqual({
      issueKey: "OPS-7",
      kind: "label",
    });
    expect(
      classifyWebhook(
        { issue: { fields: { labels: ["other"] }, key: "OPS-7" } },
        LABEL
      ).kind
    ).toBe("ignored");
  });

  test("an issue key that is not a Jira key is ignored", () => {
    for (const key of [
      "proj-1",
      "PROJ-0",
      "PROJ-1/../../myself",
      "PROJ",
      "PROJ-1 ",
      12,
    ]) {
      expect(classifyWebhook({ issue: { key } }, LABEL)).toEqual({
        kind: "ignored",
        reason: "no_issue",
      });
    }
  });

  test("a new comment is read with its author and text", () => {
    expect(
      classifyWebhook(
        {
          comment: {
            author: { accountId: "acc-1", displayName: "Dana" },
            body: "/factory use the v2 endpoint",
            id: "10042",
          },
          issue: { key: "PROJ-12" },
          webhookEvent: "comment_created",
        },
        LABEL
      )
    ).toEqual({
      authorAccountId: "acc-1",
      authorName: "Dana",
      body: "/factory use the v2 endpoint",
      commentId: "10042",
      issueKey: "PROJ-12",
      kind: "comment",
    });
  });

  test("a comment with an id that is not a number is ignored", () => {
    expect(
      classifyWebhook(
        {
          comment: { body: "hi", id: "x".repeat(300) },
          issue: { key: "PROJ-12" },
          webhookEvent: "comment_created",
        },
        LABEL
      )
    ).toEqual({ kind: "ignored", reason: "no_comment" });
  });

  test("other events and non-objects are ignored", () => {
    expect(
      classifyWebhook(
        { issue: { key: "PROJ-1" }, webhookEvent: "jira:issue_deleted" },
        LABEL
      ).kind
    ).toBe("ignored");
    expect(classifyWebhook([], LABEL).kind).toBe("ignored");
    expect(classifyWebhook(null, LABEL).kind).toBe("ignored");
  });
});

describe("commentText", () => {
  test("reads an Atlassian Document Format body, mentions included", () => {
    expect(
      commentText({
        content: [
          {
            content: [
              { attrs: { id: "acc-factory" }, type: "mention" },
              { text: " please retry", type: "text" },
            ],
            type: "paragraph",
          },
          { content: [{ text: "Thanks", type: "text" }], type: "paragraph" },
        ],
        type: "doc",
      })
    ).toBe("[~accountid:acc-factory] please retry\nThanks");
  });

  test("a non-text body is empty", () => {
    expect(commentText(42)).toBe("");
    expect(commentText(null)).toBe("");
  });
});

describe("addressesFactory", () => {
  test("a mention of the factory's account or a /factory prefix addresses it", () => {
    expect(addressesFactory("[~accountid:acc-f] go ahead", "acc-f")).toBe(true);
    expect(addressesFactory("  /factory go ahead", null)).toBe(true);
    expect(addressesFactory("/FACTORY", null)).toBe(true);
  });

  test("anything else does not", () => {
    expect(addressesFactory("looks good to me", "acc-f")).toBe(false);
    expect(addressesFactory("[~accountid:acc-other] ping", "acc-f")).toBe(
      false
    );
    expect(addressesFactory("/factoryreset", null)).toBe(false);
    expect(addressesFactory("see /factory docs", null)).toBe(false);
  });
});

describe("projectAllowed and addresses", () => {
  test("an empty list allows every project; otherwise the key's project must be listed", () => {
    expect(projectAllowed("PROJ-1", [])).toBe(true);
    expect(projectAllowed("PROJ-1", ["PROJ", "OPS"])).toBe(true);
    expect(projectAllowed("PROJX-1", ["PROJ"])).toBe(false);
  });

  test("an issue's session address is keyed on the issue", () => {
    expect(jiraAddress("PROJ-1")).toBe("jira:PROJ-1");
  });
});

describe("deliveryKey", () => {
  const label = { issueKey: "PROJ-1", kind: "label" } as const;
  const comment = {
    authorAccountId: null,
    authorName: null,
    body: "x",
    commentId: "10042",
    issueKey: "PROJ-1",
    kind: "comment",
  } as const;

  test("Jira's webhook identifier is the key when it is present", () => {
    expect(deliveryKey(label, "a1b2-c3", "{}")).toBe("jira:a1b2-c3");
  });

  test("without one, a comment is keyed on its id and a label on the body", () => {
    expect(deliveryKey(comment, null, "{}")).toBe("jira:comment:10042");
    expect(deliveryKey(label, null, "{}")).toBe(deliveryKey(label, null, "{}"));
    expect(deliveryKey(label, null, "{}")).not.toBe(
      deliveryKey(label, null, '{"a":1}')
    );
  });

  test("an identifier with unexpected characters is not used", () => {
    expect(deliveryKey(comment, "bad id\n", "{}")).toBe("jira:comment:10042");
  });

  test("every key fits eve's 256-character limit", () => {
    expect(
      deliveryKey(label, "a".repeat(200), "{}").length
    ).toBeLessThanOrEqual(256);
  });
});

describe("jiraConfig", () => {
  const complete = {
    FACTORY_JIRA_API_TOKEN: "token",
    FACTORY_JIRA_BASE_URL: "https://acme.atlassian.net/",
    FACTORY_JIRA_EMAIL: "factory@acme.test",
    FACTORY_JIRA_WEBHOOK_SECRET: SECRET,
  };

  test("a complete configuration is read, with defaults", () => {
    expect(jiraConfig(complete)).toEqual({
      apiToken: "token",
      baseUrl: "https://acme.atlassian.net",
      email: "factory@acme.test",
      label: DEFAULT_JIRA_LABEL,
      projects: [],
      webhookSecret: SECRET,
    });
  });

  test("projects and the label can be set", () => {
    expect(
      jiraConfig({
        ...complete,
        FACTORY_JIRA_LABEL: "ai",
        FACTORY_JIRA_PROJECTS: "proj, OPS,not a key",
      })
    ).toMatchObject({ label: "ai", projects: ["PROJ", "OPS"] });
  });

  test.each([
    ["no site", { FACTORY_JIRA_BASE_URL: undefined }],
    ["an http site", { FACTORY_JIRA_BASE_URL: "http://acme.atlassian.net" }],
    ["no email", { FACTORY_JIRA_EMAIL: "" }],
    ["no token", { FACTORY_JIRA_API_TOKEN: undefined }],
    ["a short secret", { FACTORY_JIRA_WEBHOOK_SECRET: "short" }],
    ["a label with a space", { FACTORY_JIRA_LABEL: "software factory" }],
  ])("%s leaves the channel off", (_name, change) => {
    expect(jiraConfig({ ...complete, ...change })).toBeNull();
  });

  test("the site must be a plain HTTPS origin", () => {
    expect(jiraOrigin("https://acme.atlassian.net")).toBe(
      "https://acme.atlassian.net"
    );
    for (const value of [
      "https://user:pw@acme.atlassian.net",
      "https://acme.atlassian.net/jira",
      "https://acme.atlassian.net/?x=1",
      "not a url",
    ]) {
      expect(jiraOrigin(value)).toBeNull();
    }
  });
});
