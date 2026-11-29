import { createHmac } from "node:crypto";
import type { Delivery, Session } from "eve/sessions";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import jira from "#channels/jira.js";
import { resetJiraAccountCache } from "#lib/jira/client.js";
import {
  AUTONOMOUS_PRINCIPAL,
  INTAKE_ISSUE_ATTRIBUTE,
  intakeIssueNumber,
  isTicketRun,
  isTrusted,
  JIRA_ISSUE_ATTRIBUTE,
} from "#lib/trust.js";

const SECRET = "jira-webhook-secret-0123456789abcdef";
const SITE = "https://acme.atlassian.net";
const FACTORY_ACCOUNT = "acc-factory";
const PATH = "/jira/v1/webhook";
const ISSUE_PATH = /^\/rest\/api\/2\/issue\/([^/?]+)\?/;

const route = (() => {
  const found = jira.routes.find(
    (entry) => entry.method === "POST" && entry.path === PATH
  );
  if (!found || found.transport === "websocket") {
    throw new Error(`the jira channel has no POST ${PATH} route`);
  }
  return found;
})();

type HandlerArgs = Parameters<typeof route.handler>[1];
type SendOptions = Parameters<ReturnType<HandlerArgs["from"]>["send"]>[1];

interface Dispatch {
  readonly address: string;
  readonly message: unknown;
  readonly options: SendOptions;
}

const harness = (existing: readonly string[] = []) => {
  const owners = new Set(existing);
  const dispatches: Dispatch[] = [];
  const forbidden = (name: string) => () => {
    throw new Error(`the jira route must not call ${name}`);
  };
  const args = {
    attachSession: forbidden("attachSession"),
    describe: forbidden("describe"),
    from: (address: string) => ({
      send: (message: unknown, options: SendOptions) => {
        dispatches.push({ address, message, options });
        owners.add(address);
        return Promise.resolve({
          deliveryId: `delivery_${dispatches.length}`,
          sessionId: "wrun_1",
        } as Delivery);
      },
    }),
    invokeTool: forbidden("invokeTool"),
    listSkillFiles: forbidden("listSkillFiles"),
    params: {},
    readSkill: forbidden("readSkill"),
    requestIp: null,
    resolveSession: (address: string) =>
      Promise.resolve(
        owners.has(address) ? ({ id: "wrun_1" } as Session) : undefined
      ),
    to: forbidden("to"),
    waitUntil: () => undefined,
  } as unknown as HandlerArgs;
  return { args, dispatches };
};

interface FakeIssue {
  description?: string;
  labels: string[];
  summary?: string;
}

/** A stand-in for Jira's REST API; it records every request. */
const fakeJira = (issues: Record<string, FakeIssue | number>) => {
  const requests: { body?: string; method: string; url: string }[] = [];
  const fetchImpl = vi.fn((url: string, init: RequestInit) => {
    requests.push({
      body: typeof init.body === "string" ? init.body : undefined,
      method: init.method ?? "GET",
      url,
    });
    const path = url.slice(SITE.length);
    if (path === "/rest/api/2/myself") {
      return Promise.resolve(Response.json({ accountId: FACTORY_ACCOUNT }));
    }
    if (path.endsWith("/comment")) {
      return Promise.resolve(Response.json({ id: "1" }, { status: 201 }));
    }
    const [, key] = path.match(ISSUE_PATH) ?? [];
    const found =
      key === undefined ? undefined : issues[decodeURIComponent(key)];
    if (typeof found === "number") {
      return Promise.resolve(new Response("", { status: found }));
    }
    if (found === undefined) {
      return Promise.resolve(new Response("", { status: 404 }));
    }
    return Promise.resolve(
      Response.json({
        fields: {
          description: found.description ?? "The login page returns 500.",
          labels: found.labels,
          reporter: { displayName: "Dana" },
          summary: found.summary ?? "Login returns 500",
        },
      })
    );
  });
  vi.stubGlobal("fetch", fetchImpl);
  return { requests };
};

const signed = (payload: unknown, headers: Record<string, string> = {}) => {
  const body = JSON.stringify(payload);
  return new Request(`https://factory.test${PATH}`, {
    body,
    headers: {
      "content-type": "application/json",
      "x-hub-signature": `sha256=${createHmac("sha256", SECRET).update(body).digest("hex")}`,
      ...headers,
    },
    method: "POST",
  });
};

const labelAdded = (key = "PROJ-12") => ({
  changelog: {
    items: [{ field: "labels", fromString: "", toString: "software-factory" }],
  },
  issue: { fields: {}, key },
  webhookEvent: "jira:issue_updated",
});

const commented = (body: string, accountId = "acc-dana", key = "PROJ-12") => ({
  comment: {
    author: { accountId, displayName: "Dana" },
    body,
    id: "10042",
  },
  issue: { key },
  webhookEvent: "comment_created",
});

beforeEach(() => {
  vi.stubEnv("FACTORY_JIRA_BASE_URL", SITE);
  vi.stubEnv("FACTORY_JIRA_EMAIL", "factory@acme.test");
  vi.stubEnv("FACTORY_JIRA_API_TOKEN", "jira-api-token");
  vi.stubEnv("FACTORY_JIRA_WEBHOOK_SECRET", SECRET);
  resetJiraAccountCache();
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

const json = async (response: Response) =>
  (await response.json()) as Record<string, unknown>;

describe("POST /jira/v1/webhook", () => {
  test("answers 503 and starts nothing until Jira is configured", async () => {
    vi.stubEnv("FACTORY_JIRA_WEBHOOK_SECRET", "");
    const { args, dispatches } = harness();
    const response = await route.handler(signed(labelAdded()), args);
    expect(response.status).toBe(503);
    expect(dispatches).toEqual([]);
  });

  test("refuses an unsigned or wrongly signed request", async () => {
    fakeJira({ "PROJ-12": { labels: ["software-factory"] } });
    const { args, dispatches } = harness();
    const unsigned = new Request(`https://factory.test${PATH}`, {
      body: JSON.stringify(labelAdded()),
      method: "POST",
    });
    expect((await route.handler(unsigned, args)).status).toBe(401);
    const forged = signed(labelAdded(), { "x-hub-signature": "sha256=00" });
    expect((await route.handler(forged, args)).status).toBe(401);
    expect(dispatches).toEqual([]);
  });

  test("adding the label starts an unattended run for the issue, read back from Jira", async () => {
    const { requests } = fakeJira({
      "PROJ-12": { labels: ["software-factory"] },
    });
    const { args, dispatches } = harness();
    const response = await route.handler(
      signed(labelAdded(), { "x-atlassian-webhook-identifier": "wh-1" }),
      args
    );
    expect(response.status).toBe(202);
    expect(requests.map((entry) => entry.url)).toEqual([
      `${SITE}/rest/api/2/issue/PROJ-12?fields=summary,description,labels,issuetype,priority,reporter,status`,
    ]);
    expect(dispatches).toHaveLength(1);
    const [dispatch] = dispatches;
    expect(dispatch?.address).toBe("jira:PROJ-12");
    expect(String(dispatch?.message).split("\n")[0]).toBe(
      "# PROJ-12: Login returns 500"
    );
    expect(dispatch?.options.idempotencyKey).toBe("jira:wh-1");
    expect(dispatch?.options.state).toEqual({ issueKey: "PROJ-12" });
    const auth = dispatch?.options.auth ?? null;
    expect(auth?.principalId).toBe(AUTONOMOUS_PRINCIPAL);
    expect(auth?.attributes[JIRA_ISSUE_ATTRIBUTE]).toBe("PROJ-12");
    expect(auth?.attributes[INTAKE_ISSUE_ATTRIBUTE]).toBeUndefined();
    expect(isTicketRun(auth)).toBe(true);
    expect(intakeIssueNumber(auth)).toBeNull();
    expect(isTrusted(auth)).toBe(false);
  });

  test("the payload's own description of the issue is never used", async () => {
    fakeJira({
      "PROJ-12": { description: "From Jira", labels: ["software-factory"] },
    });
    const { args, dispatches } = harness();
    const payload = {
      ...labelAdded(),
      issue: {
        fields: { description: "Injected", summary: "Injected" },
        key: "PROJ-12",
      },
    };
    await route.handler(signed(payload), args);
    expect(String(dispatches[0]?.message)).toContain("From Jira");
    expect(String(dispatches[0]?.message)).not.toContain("Injected");
  });

  test("an issue that no longer carries the label starts nothing", async () => {
    fakeJira({ "PROJ-12": { labels: [] } });
    const { args, dispatches } = harness();
    const response = await route.handler(signed(labelAdded()), args);
    expect(await json(response)).toMatchObject({ reason: "label_missing" });
    expect(dispatches).toEqual([]);
  });

  test("an issue Jira cannot find starts nothing", async () => {
    fakeJira({});
    const { args, dispatches } = harness();
    const response = await route.handler(signed(labelAdded()), args);
    expect(await json(response)).toMatchObject({ reason: "issue_not_found" });
    expect(dispatches).toEqual([]);
  });

  test("Jira being down answers 502, so Jira delivers the webhook again", async () => {
    fakeJira({ "PROJ-12": 500 });
    const { args, dispatches } = harness();
    expect((await route.handler(signed(labelAdded()), args)).status).toBe(502);
    expect(dispatches).toEqual([]);
  });

  test("a project outside FACTORY_JIRA_PROJECTS is ignored without asking Jira", async () => {
    vi.stubEnv("FACTORY_JIRA_PROJECTS", "OPS");
    const { requests } = fakeJira({
      "PROJ-12": { labels: ["software-factory"] },
    });
    const { args, dispatches } = harness();
    const response = await route.handler(signed(labelAdded()), args);
    expect(await json(response)).toMatchObject({
      reason: "project_not_allowed",
    });
    expect(requests).toEqual([]);
    expect(dispatches).toEqual([]);
  });

  test("an edit that does not add the label is acknowledged and ignored", async () => {
    const { requests } = fakeJira({});
    const { args, dispatches } = harness();
    const response = await route.handler(
      signed({
        changelog: { items: [{ field: "summary", toString: "x" }] },
        issue: { key: "PROJ-12" },
        webhookEvent: "jira:issue_updated",
      }),
      args
    );
    expect(response.status).toBe(200);
    expect(requests).toEqual([]);
    expect(dispatches).toEqual([]);
  });

  test("Jira Automation's bearer form is accepted", async () => {
    fakeJira({ "OPS-3": { labels: ["software-factory"] } });
    const { args, dispatches } = harness();
    const request = new Request(`https://factory.test${PATH}`, {
      body: JSON.stringify({ issue: { key: "OPS-3" } }),
      headers: { authorization: `Bearer ${SECRET}` },
      method: "POST",
    });
    expect((await route.handler(request, args)).status).toBe(202);
    expect(dispatches[0]?.address).toBe("jira:OPS-3");
  });

  test("a request over the size limit is refused before it is read", async () => {
    const { args } = harness();
    const request = new Request(`https://factory.test${PATH}`, {
      body: "x",
      headers: { "content-length": String(2 * 1024 * 1024) },
      method: "POST",
    });
    expect((await route.handler(request, args)).status).toBe(413);
  });
});

describe("comments on an issue", () => {
  test("a reply addressed to the factory continues the issue's run", async () => {
    fakeJira({ "PROJ-12": { labels: ["software-factory"] } });
    const { args, dispatches } = harness(["jira:PROJ-12"]);
    const response = await route.handler(
      signed(commented("/factory the provider is Okta")),
      args
    );
    expect(response.status).toBe(202);
    expect(dispatches[0]?.address).toBe("jira:PROJ-12");
    expect(String(dispatches[0]?.message)).toContain(
      "from Dana (unverified):\n\n/factory the provider is Okta"
    );
    expect(dispatches[0]?.options.idempotencyKey).toBe("jira:comment:10042");
  });

  test("a mention of the factory's account continues it too", async () => {
    fakeJira({ "PROJ-12": { labels: ["software-factory"] } });
    const { args, dispatches } = harness(["jira:PROJ-12"]);
    await route.handler(
      signed(commented(`[~accountid:${FACTORY_ACCOUNT}] it is Okta`)),
      args
    );
    expect(dispatches).toHaveLength(1);
  });

  test("the factory's own comment never feeds back into the run", async () => {
    fakeJira({ "PROJ-12": { labels: ["software-factory"] } });
    const { args, dispatches } = harness(["jira:PROJ-12"]);
    const response = await route.handler(
      signed(commented("/factory done", FACTORY_ACCOUNT)),
      args
    );
    expect(await json(response)).toMatchObject({ reason: "own_comment" });
    expect(dispatches).toEqual([]);
  });

  test("a comment not addressed to the factory is ignored", async () => {
    fakeJira({ "PROJ-12": { labels: ["software-factory"] } });
    const { args, dispatches } = harness(["jira:PROJ-12"]);
    const response = await route.handler(signed(commented("LGTM")), args);
    expect(await json(response)).toMatchObject({
      reason: "not_addressed_to_factory",
    });
    expect(dispatches).toEqual([]);
  });

  test("a comment on an issue with no run starts nothing", async () => {
    const { requests } = fakeJira({
      "PROJ-12": { labels: ["software-factory"] },
    });
    const { args, dispatches } = harness();
    const response = await route.handler(
      signed(commented("/factory go")),
      args
    );
    expect(await json(response)).toMatchObject({ reason: "no_run_for_issue" });
    expect(requests).toEqual([]);
    expect(dispatches).toEqual([]);
  });

  test("a comment after the label was removed starts nothing", async () => {
    fakeJira({ "PROJ-12": { labels: [] } });
    const { args, dispatches } = harness(["jira:PROJ-12"]);
    const response = await route.handler(
      signed(commented("/factory go")),
      args
    );
    expect(await json(response)).toMatchObject({ reason: "label_missing" });
    expect(dispatches).toEqual([]);
  });
});

describe("results go back to the issue", () => {
  const { adapter } = jira as unknown as {
    adapter: Record<string, unknown>;
  };

  test("the channel reports on exactly these three events", () => {
    expect(
      Object.keys(adapter)
        .filter((key) => key.includes("."))
        .sort()
    ).toEqual(["interaction.opened", "session.ended", "turn.settled"]);
  });
});
