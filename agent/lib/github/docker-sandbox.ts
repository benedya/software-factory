import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type { SandboxNetworkPolicy } from "eve/sandbox";
import { basePolicy } from "./egress.js";
import type { LeaseSandbox } from "./lease.js";

const exec = promisify(execFile);

/**
 * Local Docker sandboxes with the factory's firewall, in place of Vercel
 * Sandbox (`FACTORY_SANDBOX_PROVIDER=docker`).
 *
 * @remarks
 * eve's Docker provider can only allow or deny all egress, and the factory
 * needs two things more: an allowlist (`egress.ts`) and credential leases
 * whose token is swapped in outside the sandbox (`lease.ts`). Both come from
 * the egress proxy (`scripts/egress-proxy/`):
 *
 * - Every factory container is moved onto an internal Docker network
 *   ({@link DOCKER_NETWORK_ENV}) with no route out, and its `HTTPS_PROXY`
 *   points at the proxy, which is the only thing on that network that
 *   reaches the internet. Bypassing the proxy variables gets a process
 *   nothing.
 * - `setNetworkPolicy` here sends the policy to the proxy's admin API,
 *   keyed by the container's address on that network. The base policy is
 *   the proxy's default for every sandbox; a lease's policy is set for its
 *   one container, with a time limit, and taken off when the lease ends.
 * - The proxy decrypts only GitHub's hosts, only while a lease's rules are
 *   on them, with a CA every factory sandbox trusts. The CA is limited to
 *   `github.com` by a name constraint, and its key stays in the proxy.
 *
 * The container is identified by its hostname, which Docker sets to the
 * container id, and checked against `docker inspect` (an eve sandbox
 * container, on the factory network). A sandbox that rewrites its hostname
 * only misdirects its own leases: the token rule lands on another
 * container's address, where nothing holds the placeholder, and its own
 * leased command goes out without a credential.
 */

/** Set to `docker` to run factory sandboxes in local Docker containers. */
export const SANDBOX_PROVIDER_ENV = "FACTORY_SANDBOX_PROVIDER";

export type SandboxProvider = "vercel" | "docker";

/** The sandbox provider. Anything but `docker` is `vercel`. */
export const sandboxProvider = (): SandboxProvider =>
  process.env[SANDBOX_PROVIDER_ENV]?.trim().toLowerCase() === "docker"
    ? "docker"
    : "vercel";

/** The internal Docker network sandboxes live on. */
export const DOCKER_NETWORK_ENV = "FACTORY_DOCKER_NETWORK";
/** The proxy as sandboxes reach it, `http://host:port`. */
export const PROXY_URL_ENV = "FACTORY_EGRESS_PROXY_URL";
/** The proxy's admin API as the app reaches it. */
export const PROXY_ADMIN_URL_ENV = "FACTORY_EGRESS_PROXY_ADMIN_URL";
/** Bearer token for the admin API, shared with the proxy. */
export const PROXY_TOKEN_ENV = "FACTORY_EGRESS_PROXY_TOKEN";

const TRAILING_SLASHES = /\/+$/;
const CONTAINER_ID = /^[0-9a-f]{12,64}$/;

const dockerNetwork = (): string =>
  process.env[DOCKER_NETWORK_ENV] ?? "factory-sandbox";
const proxyUrl = (): string =>
  process.env[PROXY_URL_ENV] ?? "http://egress-proxy:3128";
const adminUrl = (): string =>
  (process.env[PROXY_ADMIN_URL_ENV] ?? "http://127.0.0.1:3129").replace(
    TRAILING_SLASHES,
    ""
  );

/** Where a factory sandbox keeps the proxy's CA certificate. */
export const CA_PATH = "/usr/local/share/ca-certificates/factory-egress.crt";

/**
 * Environment every factory Docker container starts with: the proxy, for
 * every client that honors the usual variables, and the CA for Node, which
 * does not read the system store.
 */
export const dockerSandboxEnv = (): Record<string, string> => ({
  ALL_PROXY: proxyUrl(),
  all_proxy: proxyUrl(),
  HTTP_PROXY: proxyUrl(),
  HTTPS_PROXY: proxyUrl(),
  http_proxy: proxyUrl(),
  https_proxy: proxyUrl(),
  NO_PROXY: "",
  NODE_EXTRA_CA_CERTS: CA_PATH,
  no_proxy: "",
});

/** Removes the proxy variables, for the template build, which has no proxy. */
export const UNPROXIED =
  "unset ALL_PROXY HTTPS_PROXY HTTP_PROXY NO_PROXY all_proxy http_proxy https_proxy no_proxy NODE_EXTRA_CA_CERTS;";

/** What the adapter needs from a sandbox handle eve returns. */
export interface DockerSandboxHandle {
  readonly run: LeaseSandbox["run"];
  readonly writeTextFile: LeaseSandbox["writeTextFile"];
}

const admin = async (
  method: "DELETE" | "GET" | "PUT",
  path: string,
  body?: unknown
): Promise<string> => {
  const token = process.env[PROXY_TOKEN_ENV];
  if (!token) {
    throw new Error(
      `${PROXY_TOKEN_ENV} is not set; the Docker sandboxes need the egress proxy (scripts/egress-proxy).`
    );
  }
  const response = await fetch(`${adminUrl()}${path}`, {
    body: body === undefined ? undefined : JSON.stringify(body),
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
    },
    method,
    signal: AbortSignal.timeout(10_000),
  });
  const text = await response.text();
  if (!response.ok) {
    throw new Error(
      `The egress proxy refused ${method} ${path} (${response.status}): ${text.slice(0, 300)}`
    );
  }
  return text;
};

const docker = async (args: readonly string[]): Promise<string> =>
  (await exec("docker", [...args], { timeout: 30_000 })).stdout.trim();

interface Inspected {
  readonly Config?: { readonly Labels?: Record<string, string> };
  readonly Id?: string;
  readonly NetworkSettings?: {
    readonly Networks?: Record<string, { readonly IPAddress?: string }>;
  };
}

const inspect = async (id: string): Promise<Inspected> => {
  const [entry] = JSON.parse(
    await docker(["container", "inspect", id])
  ) as Inspected[];
  if (entry?.Config?.Labels?.["eve.sandbox"] !== "1") {
    throw new Error(`Container ${id} is not an eve sandbox.`);
  }
  return entry;
};

/** The container id, from the hostname Docker gave the container. */
const containerId = async (sandbox: DockerSandboxHandle): Promise<string> => {
  const result = await sandbox.run({ command: "cat /etc/hostname" });
  const id = result.stdout.trim();
  if (result.exitCode !== 0 || !CONTAINER_ID.test(id)) {
    throw new Error(
      "Could not identify the sandbox container from its hostname."
    );
  }
  return id;
};

/**
 * Puts the container on the factory network and nothing else.
 *
 * @returns The container's address there.
 */
const isolate = async (id: string): Promise<string> => {
  const network = dockerNetwork();
  let entry = await inspect(id);
  const networks = Object.keys(entry.NetworkSettings?.Networks ?? {});
  if (!networks.includes(network)) {
    await docker(["network", "connect", network, id]);
  }
  await Promise.all(
    networks
      .filter((name) => name !== network)
      .map((other) => docker(["network", "disconnect", "--force", other, id]))
  );
  entry = await inspect(id);
  const names = Object.keys(entry.NetworkSettings?.Networks ?? {});
  const address = entry.NetworkSettings?.Networks?.[network]?.IPAddress;
  if (names.length !== 1 || !address) {
    throw new Error(
      `Sandbox container ${id} could not be held to the ${network} network (it is on ${names.join(", ") || "none"}).`
    );
  }
  return address;
};

const isBase = (policy: SandboxNetworkPolicy): boolean =>
  JSON.stringify(policy) === JSON.stringify(basePolicy());

/** How long a lease's policy may outlive its command, if never taken off. */
const LEASE_POLICY_TTL_MS = 15 * 60 * 1000;

/**
 * A lease-capable view of a Docker sandbox handle: `name` is the container
 * id, which keys the lease queue, and `setNetworkPolicy` goes to the proxy.
 *
 * @remarks
 * Called per use, because eve hands out a fresh handle each time and a
 * restarted container can come back with another address.
 */
export const dockerLeaseSandbox = async <T extends DockerSandboxHandle>(
  sandbox: T
): Promise<T & LeaseSandbox> => {
  const id = await containerId(sandbox);
  const address = await isolate(id);
  const setNetworkPolicy = async (policy: SandboxNetworkPolicy) => {
    if (isBase(policy)) {
      await admin("PUT", "/v1/default", policy);
      await admin("DELETE", `/v1/sources/${address}`);
      return;
    }
    await admin("PUT", `/v1/sources/${address}`, {
      policy,
      ttlMs: LEASE_POLICY_TTL_MS,
    });
  };
  // A proxy, not a copy: eve's handle keeps state its methods reach through
  // `this`, so every other member is the handle's own, bound to it.
  return new Proxy(sandbox, {
    get(target, property) {
      if (property === "name") {
        return id;
      }
      if (property === "setNetworkPolicy") {
        return setNetworkPolicy;
      }
      const value = Reflect.get(target, property, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
    has(target, property) {
      return (
        property === "name" ||
        property === "setNetworkPolicy" ||
        Reflect.has(target, property)
      );
    },
  }) as T & LeaseSandbox;
};

/**
 * Readies a freshly opened Docker sandbox: the factory network, the base
 * policy as the proxy's default, the proxy's CA in the system store, and
 * apt pointed at the proxy (sudo drops the proxy variables).
 *
 * @throws When the container cannot be isolated or the CA installed. A
 * sandbox that would run with open egress or without the CA does not open.
 */
export const prepareDockerSandbox = async <T extends DockerSandboxHandle>(
  sandbox: T
): Promise<T & LeaseSandbox> => {
  const leased = await dockerLeaseSandbox(sandbox);
  await admin("PUT", "/v1/default", basePolicy());
  const certificate = await admin("GET", "/v1/ca.pem");
  await sandbox.writeTextFile({
    content: certificate,
    path: "/tmp/factory-egress.crt",
  });
  const proxy = proxyUrl();
  const result = await sandbox.run({
    command: [
      'if [ "$(id -u)" = 0 ]; then SUDO=""; else SUDO="sudo -n"; fi',
      `cmp -s /tmp/factory-egress.crt ${CA_PATH} || { $SUDO install -m 0644 /tmp/factory-egress.crt ${CA_PATH} && $SUDO update-ca-certificates >/dev/null; }`,
      `printf 'Acquire::http::Proxy "%s";\\nAcquire::https::Proxy "%s";\\n' '${proxy}' '${proxy}' | $SUDO tee /etc/apt/apt.conf.d/90factory-proxy >/dev/null`,
      "rm -f /tmp/factory-egress.crt",
    ].join(" && "),
  });
  if (result.exitCode !== 0) {
    throw new Error(
      `Installing the egress proxy's CA in the sandbox failed (exit ${result.exitCode}): ${String(
        result.stderr || result.stdout
      )
        .trim()
        .slice(-1000)}`
    );
  }
  return leased;
};

/**
 * Turns whatever `ctx.getSandbox()` returned into a lease-capable sandbox:
 * the handle itself on Vercel, the proxy-backed view on Docker.
 */
export const leaseSandbox = async <T extends object>(
  sandbox: T
): Promise<T & LeaseSandbox> => {
  if (sandboxProvider() === "docker") {
    return (await dockerLeaseSandbox(sandbox as T & DockerSandboxHandle)) as T &
      LeaseSandbox;
  }
  if (!("setNetworkPolicy" in sandbox && "name" in sandbox)) {
    throw new Error(
      "The sandbox has no network policy; the factory needs Vercel Sandbox or FACTORY_SANDBOX_PROVIDER=docker."
    );
  }
  return sandbox as T & LeaseSandbox;
};
