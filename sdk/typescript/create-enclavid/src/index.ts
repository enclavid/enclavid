#!/usr/bin/env node
// `npm create enclavid`: a policy project made of one of the templates this
// package carries. At a terminal it asks for what the command line leaves
// out; a script names both the directory and the template.
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import {
  cancel,
  intro,
  isCancel,
  log,
  note,
  outro,
  select,
  text,
  type CANCEL_SYMBOL,
} from "@clack/prompts";
import { create, refusal, templates, type Template } from "./create.js";
import {
  configPath,
  mapNamespaces,
  NAMESPACES,
  readAlone,
  REGISTRY,
  WASI,
  WKG_RELEASES,
  wkgShortfall,
} from "./wkg.js";

const TEMPLATES = join(dirname(fileURLToPath(import.meta.url)), "..", "templates");

/// Where a project goes when the visitor names no other.
const FIRST_DIR = "my-policy";

function usage(available: Template[]): string {
  return `Usage: npm create enclavid@latest [directory] -- [--template <name>]

Templates: ${available.map((t) => t.name).join(", ")}`;
}

async function main() {
  const { values, positionals } = parseArgs({
    options: {
      template: { type: "string", short: "t" },
      help: { type: "boolean", short: "h" },
    },
    allowPositionals: true,
  });
  const available = templates(TEMPLATES);
  if (values.help) {
    console.log(usage(available));
    return;
  }
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    const [dir] = positionals;
    if (!dir || !values.template) {
      throw new Error(`name the directory and the template\n\n${usage(available)}`);
    }
    create(TEMPLATES, values.template, dir);
    mapRegistry(
      (message) => console.log(message),
      (message) => console.warn(message),
    );
    checkWkg((message) => console.warn(message));
    const steps = nextSteps(dir).replace(/^/gm, "  ");
    console.log(`Made ${dir}. Next:\n\n${steps}\n\n${afterwards()}`);
    return;
  }

  intro("An enclavid policy");
  const dir =
    positionals[0] ??
    answered(
      await text({
        message: "Where should it go?",
        placeholder: FIRST_DIR,
        defaultValue: FIRST_DIR,
        validate: (value) => refusal(value || FIRST_DIR),
      }),
    );
  const template =
    values.template ??
    answered(
      await select({
        message: "Which template?",
        options: available.map((t) => ({ value: t.name, label: t.name, hint: t.description })),
      }),
    );
  create(TEMPLATES, template, dir);
  mapRegistry(
    (message) => log.info(message),
    (message) => log.warn(message),
  );
  checkWkg((message) => log.warn(message));
  note(nextSteps(dir), "Next");
  outro(afterwards());
}

/// What a prompt was answered with; a cancel ends the command.
function answered<T>(value: T | typeof CANCEL_SYMBOL): T {
  if (isCancel(value)) {
    cancel("Nothing made.");
    process.exit(1);
  }
  return value;
}

/// Map the namespaces a project fetches from in the config wkg reads, and say
/// what came of it: a config left as it is says which lines it needs.
function mapRegistry(info: (message: string) => void, warn: (message: string) => void) {
  const path = configPath();
  const alone = readAlone();
  try {
    const { added, elsewhere } = mapNamespaces(path, alone);
    const mapped = Object.entries(added).map(([namespace, registry]) => `${namespace} to ${registry}`);
    if (mapped.length > 0) {
      info(`For wkg to find the project's WIT, ${path} now maps ${mapped.join(" and ")}.`);
    }
    for (const [namespace, registry] of Object.entries(elsewhere)) {
      warn(`${path} maps ${namespace} to ${registry}, so wkg fetches enclavid's WIT from there.`);
    }
  } catch (e) {
    const why = e instanceof Error ? e.message.split("\n")[0] : String(e);
    const needed = [...NAMESPACES.map((namespace) => [namespace, REGISTRY]), ...(alone ? [WASI] : [])];
    const lines = needed.map(([namespace, registry]) => `  ${namespace} = "${registry}"`).join("\n");
    warn(`${path} is left as it is: ${why}. wkg finds the project's WIT once it holds, under [namespace_registries]:\n${lines}`);
  }
}

/// Say so when the wkg on the path can't fetch the project's WIT. The project
/// is made all the same: wkg is needed by its install, not to make it.
function checkWkg(warn: (message: string) => void) {
  const shortfall = wkgShortfall();
  if (shortfall) {
    warn(`${shortfall}, and \`install\` fetches the policy's WIT with it: ${WKG_RELEASES}`);
  }
}

/// What to run next, with the package manager this was run with.
function nextSteps(dir: string): string {
  const agent = process.env.npm_config_user_agent?.split("/")[0];
  const manager = agent && ["pnpm", "yarn", "bun"].includes(agent) ? agent : "npm";
  const cd = /\s/.test(dir) ? `"${dir}"` : dir;
  return [`cd ${cd}`, `${manager} install`, `${manager} run playground`].join("\n");
}

function afterwards(): string {
  return `\`run playground\` builds the policy and runs it on the playground, which asks for no account.
AGENTS.md says how a policy works and how to change one; README.md, how to build and push it.`;
}

main().catch((e: unknown) => {
  console.error(`error: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
});
