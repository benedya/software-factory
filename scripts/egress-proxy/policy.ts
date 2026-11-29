import type {
  SandboxNetworkMatcher,
  SandboxNetworkPolicy,
  SandboxNetworkRule,
} from "eve/sandbox";

/**
 * The egress proxy's policy engine: the part of Vercel Sandbox's firewall
 * the factory relies on, for local Docker sandboxes.
 *
 * @remarks
 * Pure functions only, so the test suite can hold them against the
 * policies `egress.ts` and `lease.ts` produce. The server (`server.ts`)
 * looks a request's source up, asks {@link decide} whether the host is
 * reachable and with which rules, and applies {@link applyRules} to each
 * request it intercepts.
 *
 * Supported: `"allow-all"`, `"deny-all"`, and `{ allow }` as a host list or
 * a host-to-rules map, with `"*"` for every other host; rules that match on
 * headers, path, and method, and `transform` that sets headers. Anything
 * else (`subnets`, `queryString`, `forwardURL`) is refused by
 * {@link validatePolicy}, because a firewall that silently ignores part of
 * a policy enforces something nobody wrote.
 */

/** Hosts whose requests the proxy may intercept to apply rules. */
export const INTERCEPT_SUFFIX = "github.com";

/** Whether the proxy may decrypt traffic to `host` (GitHub's own hosts). */
export const interceptable = (host: string): boolean =>
  host === INTERCEPT_SUFFIX || host.endsWith(`.${INTERCEPT_SUFFIX}`);

const HOSTNAME =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** A plain lowercase DNS hostname, the only kind of host a policy names. */
export const isHostname = (host: string): boolean => HOSTNAME.test(host);

/** Most rules a policy may hold, and most bytes of one regex. */
const MAX_RULES = 64;
const MAX_PATTERN = 1024;

const checkMatcher = (matcher: unknown, where: string): void => {
  if (typeof matcher !== "object" || matcher === null) {
    throw new Error(`${where} must be a matcher object.`);
  }
  const keys = Object.keys(matcher);
  const [kind] = keys;
  if (
    keys.length !== 1 ||
    !["exact", "startsWith", "regex"].includes(kind ?? "")
  ) {
    throw new Error(
      `${where} must set exactly one of exact, startsWith, or regex.`
    );
  }
  const value = (matcher as Record<string, unknown>)[kind ?? ""];
  if (typeof value !== "string" || value.length > MAX_PATTERN) {
    throw new Error(
      `${where} must be a string of at most ${MAX_PATTERN} characters.`
    );
  }
  if (kind === "regex") {
    // Compiling throws on an invalid pattern; the test result is unused.
    new RegExp(value).test("");
  }
};

const HEADER_NAME = /^[a-z0-9-]+$/;
const LINE_BREAK = /[\r\n]/;

const unsupported = (what: string, keys: readonly string[]): void => {
  if (keys.length > 0) {
    throw new Error(
      `${what} uses ${keys.join(", ")}, which the local egress proxy does not support.`
    );
  }
};

const checkTransform = (transform: unknown, host: string): void => {
  if (!Array.isArray(transform)) {
    throw new Error(`A rule for ${host} must carry a transform list.`);
  }
  for (const step of transform) {
    const { headers, ...other } = (step ?? {}) as Record<string, unknown>;
    if (
      Object.keys(other).length > 0 ||
      typeof headers !== "object" ||
      headers === null
    ) {
      throw new Error(`A transform for ${host} may only set headers.`);
    }
    for (const [name, value] of Object.entries(headers)) {
      if (
        !HEADER_NAME.test(name) ||
        typeof value !== "string" ||
        LINE_BREAK.test(value)
      ) {
        throw new Error(`A transform for ${host} sets an invalid header.`);
      }
    }
  }
};

const checkHeaderMatchers = (headers: unknown, host: string): void => {
  if (!Array.isArray(headers)) {
    throw new Error(`The header matchers for ${host} must be a list.`);
  }
  for (const header of headers) {
    const { key, value } = (header ?? {}) as Record<string, unknown>;
    if (key !== undefined) {
      checkMatcher(key, `A header key matcher for ${host}`);
    }
    if (value !== undefined) {
      checkMatcher(value, `A header value matcher for ${host}`);
    }
  }
};

const checkMatch = (match: unknown, host: string): void => {
  if (match === undefined) {
    return;
  }
  const { headers, method, path, ...rest } = match as Record<string, unknown>;
  unsupported(`A rule for ${host}`, Object.keys(rest));
  if (path !== undefined) {
    checkMatcher(path, `The path matcher for ${host}`);
  }
  if (
    method !== undefined &&
    !(Array.isArray(method) && method.every((m) => typeof m === "string"))
  ) {
    throw new Error(
      `The method matcher for ${host} must be a list of strings.`
    );
  }
  if (headers !== undefined) {
    checkHeaderMatchers(headers, host);
  }
};

const checkRule = (rule: unknown, host: string): void => {
  if (typeof rule !== "object" || rule === null) {
    throw new Error(`A rule for ${host} must be an object.`);
  }
  const { match, transform, ...rest } = rule as Record<string, unknown>;
  unsupported(`A rule for ${host}`, Object.keys(rest));
  if (!interceptable(host)) {
    throw new Error(
      `Rules are only supported on ${INTERCEPT_SUFFIX} and its subdomains, not ${host}.`
    );
  }
  checkTransform(transform, host);
  checkMatch(match, host);
};

const checkHosts = (hosts: readonly unknown[]): void => {
  for (const host of hosts) {
    if (typeof host !== "string" || !(host === "*" || isHostname(host))) {
      throw new Error(
        `"${String(host).slice(0, 80)}" is not a hostname or "*".`
      );
    }
  }
};

const checkRuleMap = (allow: Record<string, unknown>): void => {
  let count = 0;
  for (const [host, rules] of Object.entries(allow)) {
    if (!Array.isArray(rules)) {
      throw new Error(`The rules for ${host} must be a list.`);
    }
    count += rules.length;
    for (const rule of rules) {
      checkRule(rule, host);
    }
  }
  if (count > MAX_RULES) {
    throw new Error(
      `The policy holds ${count} rules; the limit is ${MAX_RULES}.`
    );
  }
};

/**
 * Checks that a policy is one the proxy can enforce exactly.
 *
 * @throws Naming the first part it cannot.
 */
export const validatePolicy = (policy: unknown): SandboxNetworkPolicy => {
  if (policy === "allow-all" || policy === "deny-all") {
    return policy;
  }
  if (typeof policy !== "object" || policy === null || Array.isArray(policy)) {
    throw new Error(
      "A policy is allow-all, deny-all, or an object with allow."
    );
  }
  const { allow, ...rest } = policy as Record<string, unknown>;
  unsupported("The policy", Object.keys(rest));
  if (allow === undefined) {
    return { allow: [] };
  }
  if (Array.isArray(allow)) {
    checkHosts(allow);
  } else {
    checkHosts(Object.keys(allow as object));
    checkRuleMap(allow as Record<string, unknown>);
  }
  return policy as SandboxNetworkPolicy;
};

/** What a policy says about one host. */
export type HostDecision =
  | { readonly allowed: false }
  | { readonly allowed: true; readonly rules: readonly SandboxNetworkRule[] };

/**
 * Whether `host` is reachable under `policy`, and which rules apply.
 *
 * @remarks
 * A host named in the policy takes its own rules over `"*"`'s; matching is
 * exact, as in `egress.ts`, so `github.com` does not cover `api.github.com`.
 */
export const decide = (
  policy: SandboxNetworkPolicy,
  host: string
): HostDecision => {
  if (policy === "allow-all") {
    return { allowed: true, rules: [] };
  }
  if (policy === "deny-all" || policy.allow === undefined) {
    return { allowed: false };
  }
  const name = host.toLowerCase();
  if (Array.isArray(policy.allow)) {
    return policy.allow.includes(name) || policy.allow.includes("*")
      ? { allowed: true, rules: [] }
      : { allowed: false };
  }
  const map = policy.allow as Readonly<
    Record<string, readonly SandboxNetworkRule[]>
  >;
  let rules: readonly SandboxNetworkRule[] | undefined;
  if (Object.hasOwn(map, name)) {
    rules = map[name];
  } else if (Object.hasOwn(map, "*")) {
    rules = map["*"];
  }
  return rules === undefined ? { allowed: false } : { allowed: true, rules };
};

const matches = (matcher: SandboxNetworkMatcher, text: string): boolean => {
  if ("exact" in matcher) {
    return text === matcher.exact;
  }
  if ("startsWith" in matcher) {
    return text.startsWith(matcher.startsWith);
  }
  return new RegExp(matcher.regex).test(text);
};

/** One intercepted request, as the rules see it. */
export interface InterceptedRequest {
  /** Header names lowercased; repeated headers joined with `, `. */
  readonly headers: Readonly<Record<string, string>>;
  readonly method: string;
  /** The request target: path and query. */
  readonly path: string;
}

/** Whether a rule's `match` holds for a request. No `match` holds always. */
export const ruleMatches = (
  rule: SandboxNetworkRule,
  request: InterceptedRequest
): boolean => {
  const { match } = rule;
  if (match === undefined) {
    return true;
  }
  if (
    match.method &&
    !match.method.some((m) => m.toUpperCase() === request.method.toUpperCase())
  ) {
    return false;
  }
  if (match.path && !matches(match.path, request.path)) {
    return false;
  }
  for (const wanted of match.headers ?? []) {
    const found = Object.entries(request.headers).some(
      ([key, value]) =>
        (wanted.key === undefined || matches(wanted.key, key)) &&
        (wanted.value === undefined || matches(wanted.value, value))
    );
    if (!found) {
      return false;
    }
  }
  return true;
};

/**
 * The headers to send upstream: the request's own, with every matching
 * rule's transforms applied in order. A request no rule matches passes
 * through untouched, as at Vercel's firewall.
 */
export const applyRules = (
  rules: readonly SandboxNetworkRule[],
  request: InterceptedRequest
): Record<string, string> => {
  const headers: Record<string, string> = { ...request.headers };
  for (const rule of rules) {
    if (!("transform" in rule && ruleMatches(rule, request))) {
      continue;
    }
    for (const step of rule.transform) {
      for (const [name, value] of Object.entries(step.headers ?? {})) {
        headers[name.toLowerCase()] = value;
      }
    }
  }
  return headers;
};
