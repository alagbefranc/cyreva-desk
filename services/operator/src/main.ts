/**
 * The AI operator's process. It needs the address of the Cyreva API and a
 * token of kind ai_operator, and, for the real model, the provider's key in
 * ANTHROPIC_API_KEY. It has no database address and takes none.
 */
import { createApi } from "./api-client.ts";
import { claudeModel } from "./claude-model.ts";
import { readConfig } from "./config.ts";
import { FAKE_MODEL_ID, cannedModel } from "./fake-model.ts";
import { createOperator } from "./loop.ts";
import { TIMING, type Log } from "./task.ts";

const log: Log = (entry) => process.stdout.write(`${JSON.stringify({ time: new Date().toISOString(), ...entry })}\n`);

const read = readConfig(process.env);
if ("problems" in read) {
  for (const p of read.problems) process.stderr.write(`operator: ${p}\n`);
  process.exit(1);
}
const { config } = read;

if (config.modelKind === "fake") {
  log({ event: "fake_model", note: "CYREVA_OPERATOR_MODEL_KIND=fake: canned answers, no model is called. Not for a clinic." });
}
const model =
  config.modelKind === "fake"
    ? cannedModel()
    : claudeModel({ model: config.model, effort: config.effort, timeoutMs: TIMING.modelCallMs, maxRetries: 2 });

// The model ids that are recorded by name; whatever else a provider's response claims is recorded as "other".
const modelIds = config.modelKind === "fake" ? [FAKE_MODEL_ID] : [config.model, ...config.fallbackModels];

const operator = createOperator({ api: createApi({ baseUrl: config.apiUrl, token: config.token }), model, log, modelIds });
operator.start();
log({ event: "started", modelKind: config.modelKind, model: config.modelKind === "fake" ? "fake" : config.model });

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => {
    log({ event: "stopping" });
    void operator.stop().then(() => process.exit(0));
    // A task in flight has its own time limit; do not outwait it for ever.
    setTimeout(() => process.exit(0), 10_000).unref();
  });
}
