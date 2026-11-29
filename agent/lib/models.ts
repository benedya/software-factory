import { deepseek } from "@ai-sdk/deepseek";
import type { DecisionModel } from "eve/ai";
import { anthropic } from "eve/models/anthropic";
import { openai } from "eve/models/openai";
import { languageDecisionModel } from "./language-decision.js";

// One place to change every agent's model. Ids are Vercel AI Gateway strings
// (<provider>/<model>), so routing, credentials, and fallbacks stay on the
// gateway and no provider SDK is wired in. Each agent.ts reads its entry
// through agentModel(<agent>) instead of hardcoding a string.
export const MODELS = {
  analyst: "openai/gpt-6.1-terra-fast",
  classifier: "openai/gpt-6.1-terra-fast",
  decision: "google/gemini-decision-1",
  implementer: "anthropic/claude-fable-5.2",
  orchestrator: "anthropic/claude-opus-5.5-fast",
  researcher: "anthropic/claude-opus-5.5",
  reviewer: "openai/gpt-6.1-sol-fast",
} as const;

export type FactoryModel = keyof typeof MODELS;
export type FactoryAgent = Exclude<FactoryModel, "decision">;

/**
 * Set to `direct` to call model providers (Anthropic, OpenAI, DeepSeek)
 * directly instead of through AI Gateway. The value is read when agent.ts loads, so a build made in one
 * mode keeps it: rebuild after switching.
 */
export const MODEL_PROVIDER_ENV = "FACTORY_MODEL_PROVIDER";

export type ModelProvider = "gateway" | "direct";

export const modelProvider = (): ModelProvider =>
  process.env[MODEL_PROVIDER_ENV]?.trim().toLowerCase() === "direct"
    ? "direct"
    : "gateway";

type Vendor = "anthropic" | "deepseek" | "openai";

interface DirectModel {
  readonly id: string;
  readonly vendor: Vendor;
}

/**
 * The direct-provider equivalents of {@link MODELS}, by native model id, in
 * presets picked with `FACTORY_MODEL_PRESET`: `mixed` (the default:
 * Anthropic and OpenAI, the gateway's split) or `deepseek` (DeepSeek only,
 * the pro model where judgment matters and flash for the quick calls).
 * Override one model with `FACTORY_MODEL_<AGENT>=<vendor>:<model id>`, for
 * example `FACTORY_MODEL_REVIEWER=openai:gpt-6.1-sol-fast`. There is no
 * direct Gemini helper, so the decision model always runs behind the
 * language-model adapter.
 */
const PRESETS = {
  deepseek: {
    analyst: { id: "deepseek-flash", vendor: "deepseek" },
    classifier: { id: "deepseek-flash", vendor: "deepseek" },
    decision: { id: "deepseek-flash", vendor: "deepseek" },
    implementer: { id: "deepseek-v4-pro", vendor: "deepseek" },
    orchestrator: { id: "deepseek-v4-pro", vendor: "deepseek" },
    researcher: { id: "deepseek-v4-pro", vendor: "deepseek" },
    reviewer: { id: "deepseek-v4-pro", vendor: "deepseek" },
  },
  mixed: {
    analyst: { id: "gpt-6.1-terra-fast", vendor: "openai" },
    classifier: { id: "gpt-6.1-terra-fast", vendor: "openai" },
    decision: { id: "gpt-6.1-terra-fast", vendor: "openai" },
    implementer: { id: "claude-fable-5-2", vendor: "anthropic" },
    orchestrator: { id: "claude-opus-5-5", vendor: "anthropic" },
    researcher: { id: "claude-opus-5-5", vendor: "anthropic" },
    reviewer: { id: "gpt-6.1-sol-fast", vendor: "openai" },
  },
} as const satisfies Record<string, Record<FactoryModel, DirectModel>>;

const preset = (): Record<FactoryModel, DirectModel> => {
  const name = process.env.FACTORY_MODEL_PRESET?.trim().toLowerCase();
  if (!name) {
    return PRESETS.mixed;
  }
  if (name === "mixed" || name === "deepseek") {
    return PRESETS[name];
  }
  throw new Error(
    `FACTORY_MODEL_PRESET must be mixed or deepseek, got "${name.slice(0, 40)}".`
  );
};

const DIRECT_SPEC =
  /^(anthropic|deepseek|openai):([A-Za-z0-9][A-Za-z0-9._-]*)$/;

/**
 * Context window assumed for a direct model, which the gateway catalog does
 * not list, by vendor. Conservative on purpose: compaction keys on it, and
 * a window set too large fails a turn instead of compacting it.
 */
const DEFAULT_CONTEXT_TOKENS: Record<Vendor, number> = {
  anthropic: 200_000,
  deepseek: 128_000,
  openai: 200_000,
};

const directModel = (name: FactoryModel): DirectModel => {
  const variable = `FACTORY_MODEL_${name.toUpperCase()}`;
  const value = process.env[variable]?.trim();
  if (!value) {
    return preset()[name];
  }
  const match = DIRECT_SPEC.exec(value);
  // biome-ignore lint/suspicious/noUnnecessaryConditions: exec returns null when nothing matches.
  if (!match) {
    throw new Error(
      `${variable} must be <anthropic|deepseek|openai>:<model id>, got "${value.slice(0, 80)}".`
    );
  }
  return { id: match[2], vendor: match[1] as Vendor };
};

const instance = ({ id, vendor }: DirectModel) => {
  if (vendor === "anthropic") {
    return anthropic(id);
  }
  // DEEPSEEK_API_KEY; the chat API, which carries tool calls.
  return vendor === "deepseek" ? deepseek.chat(id) : openai(id);
};

const contextTokens = (vendor: Vendor): number => {
  const value = process.env.FACTORY_MODEL_CONTEXT_TOKENS?.trim();
  if (!value) {
    return DEFAULT_CONTEXT_TOKENS[vendor];
  }
  const tokens = Number(value);
  if (!Number.isSafeInteger(tokens) || tokens < 8000) {
    throw new Error(
      "FACTORY_MODEL_CONTEXT_TOKENS must be an integer of at least 8000."
    );
  }
  return tokens;
};

const vendorOf = (name: FactoryAgent): string =>
  modelProvider() === "direct"
    ? directModel(name).vendor
    : (MODELS[name].split("/")[0] ?? "");

/** Opt-in to running the implementer and the reviewer on one vendor. */
const SAME_VENDOR_ENV = "FACTORY_ALLOW_SAME_VENDOR_REVIEW";

let sameVendorWarned = false;

/**
 * Holds the implementer and the reviewer to different vendors, unless
 * {@link SAME_VENDOR_ENV} is `1`, which is logged once: a review by the
 * same vendor's model shares the implementer's idiom and blind spots.
 */
const checkReviewIndependence = (): void => {
  if (vendorOf("implementer") !== vendorOf("reviewer")) {
    return;
  }
  if (process.env[SAME_VENDOR_ENV]?.trim() !== "1") {
    throw new Error(
      `The implementer and the reviewer must run on different model vendors; set ${SAME_VENDOR_ENV}=1 to accept one vendor for both.`
    );
  }
  if (!sameVendorWarned) {
    sameVendorWarned = true;
    console.warn(
      `[models] The implementer and the reviewer both run on ${vendorOf("reviewer")} (${SAME_VENDOR_ENV}=1): the review is not independent.`
    );
  }
};

/**
 * The `model` settings for an agent's `defineAgent`: the gateway id, or a
 * direct provider model with an explicit context window.
 *
 * @throws When the implementer and the reviewer would run on one vendor
 * without the opt-in, which would cost the review its independence.
 */
export const agentModel = (name: FactoryAgent) => {
  if (name === "implementer" || name === "reviewer") {
    checkReviewIndependence();
  }
  if (modelProvider() === "gateway") {
    return { model: MODELS[name] };
  }
  const direct = directModel(name);
  return {
    model: instance(direct),
    modelContextWindowTokens: contextTokens(direct.vendor),
  };
};

let decisionCache: DecisionModel | undefined;

/** The decision model behind `decide()`: the gateway id, or a direct model behind the adapter. */
export const decisionModel = (): DecisionModel => {
  if (modelProvider() === "gateway") {
    return MODELS.decision;
  }
  if (decisionCache === undefined) {
    const direct = directModel("decision");
    decisionCache = languageDecisionModel(
      instance(direct),
      `${direct.vendor}/${direct.id}`
    );
  }
  return decisionCache;
};
