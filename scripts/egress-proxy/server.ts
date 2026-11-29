import { timingSafeEqual } from "node:crypto";
import { lookup } from "node:dns/promises";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { join } from "node:path";
import tls from "node:tls";
import type { SandboxNetworkPolicy, SandboxNetworkRule } from "eve/sandbox";
import { loadAuthority } from "./certs.ts";
import { applyRules, decide, interceptable, validatePolicy } from "./policy.ts";

/**
 * The factory's egress proxy for local Docker sandboxes: what Vercel
 * Sandbox's firewall does for the factory, as one Node process.
 *
 * @remarks
 * Sandboxes sit on an internal Docker network whose only way out is this
 * proxy (`HTTPS_PROXY`). For each connection it looks up the policy for the
 * source address (set per sandbox by the app through the admin API, or the
 * default policy), refuses hosts the policy does not allow, tunnels the
 * rest, and decrypts only GitHub's hosts while a lease's rules are on them,
 * so the placeholder in a request can be swapped for the real token on the
 * way out. The token reaches this process through the admin API and is
 * never sent to the sandbox.
 *
 * Destinations that resolve to a private, loopback, or link-local address
 * are refused in every mode, so a sandbox cannot reach the app, this
 * proxy's admin port, or anything else on the host's networks.
 *
 * Configuration (environment):
 * - `EGRESS_PROXY_TOKEN` (required, 32+ characters): bearer token for the
 *   admin API.
 * - `EGRESS_PROXY_PORT` (3128), `EGRESS_PROXY_ADMIN_PORT` (3129).
 * - `EGRESS_PROXY_STATE` (`/state`): the CA and the default policy.
 * - `EGRESS_PROXY_SANDBOX_SUBNET`: CIDR of the sandbox network; admin
 *   requests from it are refused.
 */

const { env } = process;
const TOKEN = env.EGRESS_PROXY_TOKEN ?? "";
const MAPPED_V4 = /^::ffff:/;
const CONNECT_TARGET = /^([a-z0-9.-]+):(\d{1,5})$/i;
const SOURCE_PATH = /^\/v1\/sources\/([0-9a-f.:]+)$/i;
if (TOKEN.length < 32) {
  throw new Error("EGRESS_PROXY_TOKEN must be set to at least 32 characters.");
}
const PROXY_PORT = Number(env.EGRESS_PROXY_PORT ?? 3128);
const ADMIN_PORT = Number(env.EGRESS_PROXY_ADMIN_PORT ?? 3129);
const STATE = env.EGRESS_PROXY_STATE ?? "/state";
const MAX_BODY = 256 * 1024;
const MAX_TTL_MS = 30 * 60 * 1000;

const blocked = new net.BlockList();
for (const [address, prefix] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.168.0.0", 16],
  ["224.0.0.0", 3],
] as const) {
  blocked.addSubnet(address, prefix, "ipv4");
}
for (const [address, prefix] of [
  ["::", 128],
  ["::1", 128],
  ["fc00::", 7],
  ["fe80::", 10],
  ["ff00::", 8],
] as const) {
  blocked.addSubnet(address, prefix, "ipv6");
}

const sandboxSubnet = new net.BlockList();
if (env.EGRESS_PROXY_SANDBOX_SUBNET) {
  const [address = "", prefix = ""] =
    env.EGRESS_PROXY_SANDBOX_SUBNET.split("/");
  sandboxSubnet.addSubnet(
    address,
    Number(prefix),
    net.isIPv6(address) ? "ipv6" : "ipv4"
  );
}

const normalize = (address: string | undefined): string =>
  (address ?? "").replace(MAPPED_V4, "");

const isBlocked = (address: string): boolean => {
  const plain = normalize(address);
  return blocked.check(plain, net.isIPv6(plain) ? "ipv6" : "ipv4");
};

// --- Policies -----------------------------------------------------------

const DEFAULT_FILE = join(STATE, "default-policy.json");
let defaultPolicy: SandboxNetworkPolicy = "deny-all";
const sources = new Map<
  string,
  { expiresAt: number; policy: SandboxNetworkPolicy }
>();

const policyFor = (source: string): SandboxNetworkPolicy => {
  const entry = sources.get(source);
  if (entry && entry.expiresAt > Date.now()) {
    return entry.policy;
  }
  if (entry) {
    sources.delete(source);
  }
  return defaultPolicy;
};

/** Resolves a host to one public address, or null when it must be refused. */
const resolvePublic = async (host: string): Promise<string | null> => {
  if (net.isIP(host)) {
    return null;
  }
  const addresses = await lookup(host, { all: true });
  if (addresses.length === 0 || addresses.some((a) => isBlocked(a.address))) {
    return null;
  }
  return addresses[0]?.address ?? null;
};

const log = (source: string, verdict: string, target: string): void => {
  console.log(`${new Date().toISOString()} ${source} ${verdict} ${target}`);
};

// --- Proxy --------------------------------------------------------------

const authority = await loadAuthority(join(STATE, "ca"));

const flatHeaders = (
  headers: http.IncomingHttpHeaders
): Record<string, string> => {
  const result: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    if (value !== undefined) {
      result[name.toLowerCase()] = Array.isArray(value)
        ? value.join(", ")
        : value;
    }
  }
  return result;
};

const HOP_HEADERS = [
  "proxy-authorization",
  "proxy-connection",
  "connection",
  "keep-alive",
  "upgrade",
];

/**
 * Serves requests decrypted from one CONNECT tunnel, applying the rules
 * that were in force for its source when the request arrived.
 */
const intercept = (
  client: net.Socket,
  head: Buffer,
  host: string,
  address: string,
  source: string
): void => {
  authority.leaf(host).then(
    ({ cert, key }) => {
      if (head.length > 0) {
        client.unshift(head);
      }
      const secure = new tls.TLSSocket(client, {
        ALPNProtocols: ["http/1.1"],
        cert,
        isServer: true,
        key,
      });
      secure.on("error", () => client.destroy());
      const inner = http.createServer((request, response) => {
        // The policy is read per request, so a lease that ended mid-tunnel
        // stops applying at once.
        const decision = decide(policyFor(source), host);
        if (!decision.allowed) {
          log(source, "deny", host);
          response
            .writeHead(403)
            .end("Blocked by the factory egress policy.\n");
          return;
        }
        const headers = applyRules(decision.rules as SandboxNetworkRule[], {
          headers: flatHeaders(request.headers),
          method: request.method ?? "GET",
          path: request.url ?? "/",
        });
        for (const name of HOP_HEADERS) {
          delete headers[name];
        }
        headers.host = host;
        const upstream = https.request(
          {
            headers,
            host: address,
            method: request.method,
            path: request.url,
            port: 443,
            servername: host,
          },
          (reply) => {
            response.writeHead(reply.statusCode ?? 502, reply.headers);
            reply.pipe(response);
          }
        );
        upstream.on("error", () => {
          if (!response.headersSent) {
            response.writeHead(502);
          }
          response.end();
        });
        request.pipe(upstream);
      });
      inner.emit("connection", secure);
    },
    () => client.destroy()
  );
};

const proxy = http.createServer((request, response) => {
  // Plain HTTP through the proxy (apt's archives). Rules are never applied
  // here: a credential is not sent over plain HTTP.
  const source = normalize(request.socket.remoteAddress);
  let url: URL;
  try {
    url = new URL(request.url ?? "");
  } catch {
    response.writeHead(400).end();
    return;
  }
  const host = url.hostname.toLowerCase();
  if (url.protocol !== "http:" || !decide(policyFor(source), host).allowed) {
    log(source, "deny", host);
    response.writeHead(403).end("Blocked by the factory egress policy.\n");
    return;
  }
  resolvePublic(host).then(
    (address) => {
      if (address === null) {
        log(source, "deny-address", host);
        response.writeHead(403).end("Blocked by the factory egress policy.\n");
        return;
      }
      log(source, "http", host);
      const headers = flatHeaders(request.headers);
      for (const name of HOP_HEADERS) {
        delete headers[name];
      }
      const upstream = http.request(
        {
          headers,
          host: address,
          method: request.method,
          path: `${url.pathname}${url.search}`,
          port: url.port || 80,
        },
        (reply) => {
          response.writeHead(reply.statusCode ?? 502, reply.headers);
          reply.pipe(response);
        }
      );
      upstream.on("error", () => response.writeHead(502).end());
      request.pipe(upstream);
    },
    () => response.writeHead(502).end()
  );
});

proxy.on(
  "connect",
  (request: http.IncomingMessage, client: net.Socket, head: Buffer) => {
    const source = normalize(client.remoteAddress);
    const target = request.url ?? "";
    const refuse = (verdict: string) => {
      log(source, verdict, target);
      client.end("HTTP/1.1 403 Forbidden\r\n\r\n");
    };
    const match = CONNECT_TARGET.exec(target);
    // biome-ignore lint/suspicious/noUnnecessaryConditions: exec returns null when the target does not match
    if (match === null) {
      refuse("deny-malformed");
      return;
    }
    const host = String(match[1]).toLowerCase();
    const port = Number(match[2]);
    if (port < 1 || port > 65_535) {
      refuse("deny-malformed");
      return;
    }
    const decision = decide(policyFor(source), host);
    if (!decision.allowed) {
      refuse("deny");
      return;
    }
    client.on("error", () => client.destroy());
    resolvePublic(host).then(
      (address) => {
        if (address === null) {
          refuse("deny-address");
          return;
        }
        // Decrypt only while there are rules to apply, and only GitHub's
        // hosts on 443; everything else is a plain tunnel.
        const rules =
          decision.rules.length > 0 && port === 443 && interceptable(host);
        log(source, rules ? "intercept" : "tunnel", target);
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (rules) {
          intercept(client, head, host, address, source);
          return;
        }
        const upstream = net.connect(port, address, () => {
          if (head.length > 0) {
            upstream.write(head);
          }
          upstream.pipe(client);
          client.pipe(upstream);
        });
        upstream.on("error", () => client.destroy());
        client.on("close", () => upstream.destroy());
      },
      () => refuse("deny-dns")
    );
  }
);

// --- Admin API ----------------------------------------------------------

const authorized = (header: string | undefined): boolean => {
  const given = Buffer.from(header ?? "");
  const wanted = Buffer.from(`Bearer ${TOKEN}`);
  return given.length === wanted.length && timingSafeEqual(given, wanted);
};

const readBody = (request: http.IncomingMessage): Promise<unknown> =>
  new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY) {
        reject(new Error("The request body is too large."));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(new Error("The request body is not JSON."));
      }
    });
    request.on("error", reject);
  });

const json = (
  response: http.ServerResponse,
  status: number,
  body: unknown
): void => {
  response
    .writeHead(status, { "content-type": "application/json" })
    .end(JSON.stringify(body));
};

const ok = (response: http.ServerResponse): void =>
  json(response, 200, { ok: true });

/** `/v1/sources/:address`: a policy for one sandbox, with a time limit. */
const handleSource = async (
  request: http.IncomingMessage,
  response: http.ServerResponse,
  source: string
): Promise<boolean> => {
  if (request.method === "DELETE") {
    sources.delete(source);
    ok(response);
    return true;
  }
  if (request.method !== "PUT") {
    return false;
  }
  const body = (await readBody(request)) as {
    policy?: unknown;
    ttlMs?: unknown;
  };
  const policy = validatePolicy(body.policy);
  const ttl =
    typeof body.ttlMs === "number" && body.ttlMs > 0
      ? Math.min(body.ttlMs, MAX_TTL_MS)
      : MAX_TTL_MS;
  sources.set(source, { expiresAt: Date.now() + ttl, policy });
  ok(response);
  return true;
};

const route = async (
  request: http.IncomingMessage,
  response: http.ServerResponse
): Promise<boolean> => {
  const { pathname } = new URL(request.url ?? "/", "http://admin");
  const key = `${request.method} ${pathname}`;
  if (key === "GET /v1/ca.pem") {
    response
      .writeHead(200, { "content-type": "application/x-pem-file" })
      .end(authority.certificate);
    return true;
  }
  if (key === "GET /v1/health") {
    ok(response);
    return true;
  }
  if (key === "PUT /v1/default") {
    const policy = validatePolicy(await readBody(request));
    defaultPolicy = policy;
    await writeFile(DEFAULT_FILE, JSON.stringify(policy));
    ok(response);
    return true;
  }
  // biome-ignore lint/suspicious/noUnnecessaryConditions: exec returns null when the path does not match
  const source = SOURCE_PATH.exec(pathname)?.[1];
  if (source !== undefined && net.isIP(source)) {
    return await handleSource(request, response, source);
  }
  return false;
};

const admin = http.createServer(async (request, response) => {
  const caller = normalize(request.socket.remoteAddress);
  if (
    sandboxSubnet.check(caller, net.isIPv6(caller) ? "ipv6" : "ipv4") ||
    !authorized(request.headers.authorization)
  ) {
    json(response, 401, { error: "unauthorized" });
    return;
  }
  try {
    if (!(await route(request, response))) {
      json(response, 404, { error: "not found" });
    }
  } catch (error) {
    json(response, 400, {
      error: error instanceof Error ? error.message : "bad request",
    });
  }
});

await mkdir(STATE, { recursive: true });
try {
  defaultPolicy = validatePolicy(
    JSON.parse(await readFile(DEFAULT_FILE, "utf8"))
  );
} catch {
  // No saved default yet: deny until the app sets one.
}

proxy.listen(PROXY_PORT, () => console.log(`egress proxy on :${PROXY_PORT}`));
admin.listen(ADMIN_PORT, () =>
  console.log(`egress proxy admin on :${ADMIN_PORT}`)
);
