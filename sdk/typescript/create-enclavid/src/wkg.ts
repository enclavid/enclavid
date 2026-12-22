// Where wkg finds enclavid's WIT. A project fetches the packages its world
// imports with `wkg fetch`, and wkg knows a namespace's registry only from its
// config, so a project is made with enclavid's namespaces mapped in the config
// wkg reads. What else the file says, it keeps as written.
import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { parse, type TomlTable } from "smol-toml";

/// The oldest wkg a project's `wkg fetch` works with.
export const WKG_LEAST = [0, 16, 3];

/// Where wkg is got.
export const WKG_RELEASES = "https://github.com/bytecodealliance/wasm-pkg-tools/releases";

/// What keeps the wkg on the path from fetching a project's WIT: there is
/// none, or it is older than `WKG_LEAST`. Nothing, when it will do, or when
/// it names no version to tell.
export function wkgShortfall(
  version: () => SpawnSyncReturns<string> = () =>
    spawnSync("wkg", ["--version"], { encoding: "utf8" }),
): string | undefined {
  const least = WKG_LEAST.join(".");
  const ran = version();
  if (ran.error || ran.status !== 0) return `no wkg ${least} or later is on the path`;
  const found = /(\d+)\.(\d+)\.(\d+)/.exec(ran.stdout);
  if (!found) return undefined;
  const parts = found.slice(1).map(Number);
  const first = parts.findIndex((part, i) => part !== WKG_LEAST[i]);
  if (first >= 0 && parts[first] < WKG_LEAST[first]) {
    return `wkg ${found[0]} is older than ${least}`;
  }
  return undefined;
}

/// The registry enclavid's packages are found through.
export const REGISTRY = "enclavid.com";

/// The namespaces enclavid's packages are in: the platform's and the
/// plugins'.
export const NAMESPACES = ["enclavid"];

/// The namespace a project's `wasi:random` is in, and the registry wkg maps it
/// to by itself, past any default registry its config names.
export const WASI = ["wasi", "wasi.dev"] as const;

/// Whether wkg reads its config alone, without the mappings it has of its
/// own: so it reads the file `WKG_CONFIG_FILE` names.
export function readAlone(env: NodeJS.ProcessEnv = process.env): boolean {
  return Boolean(env.WKG_CONFIG_FILE);
}

/// The table of wkg's config that maps a namespace to its registry.
const TABLE = "namespace_registries";

/// The config file wkg reads: the one `WKG_CONFIG_FILE` names, else
/// `wasm-pkg/config.toml` in the user's config directory, as wkg finds it —
/// `%APPDATA%` on Windows, `$XDG_CONFIG_HOME` or `~/.config` elsewhere.
export function configPath(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
  home: string = homedir(),
): string {
  if (env.WKG_CONFIG_FILE) return env.WKG_CONFIG_FILE;
  const dir =
    platform === "win32"
      ? env.APPDATA || join(home, "AppData", "Roaming")
      : env.XDG_CONFIG_HOME && isAbsolute(env.XDG_CONFIG_HOME)
        ? env.XDG_CONFIG_HOME
        : join(home, ".config");
  return join(dir, "wasm-pkg", "config.toml");
}

/// What mapping namespaces in a config came to.
export type Mapped = {
  /// The namespaces it maps now, as it did not before, each to its registry.
  added: Record<string, string>;
  /// enclavid's namespaces it maps to another registry, left so.
  elsewhere: Record<string, string>;
};

/// Map each of enclavid's namespaces the wkg config at `path` maps to no
/// registry to enclavid's, making the file when there is none. A config wkg
/// reads `alone` gets `wasi` mapped as wkg maps it by itself, when it maps it
/// to nothing and names no default registry. The lines go in after the
/// table's header, or in a table of their own at the end, and the file is
/// written only when, read again, it says what it said before and those lines
/// besides. A file that cannot take them so is left as it is, and this throws.
export function mapNamespaces(path: string, alone = false): Mapped {
  const before = existsSync(path) ? readFileSync(path, "utf8") : "";
  const config = parse(before);
  const table = config[TABLE];
  if (table !== undefined && !isTable(table)) {
    throw new Error(`its ${TABLE} is not a table`);
  }
  const added: Record<string, string> = {};
  const elsewhere: Record<string, string> = {};
  for (const namespace of NAMESPACES) {
    const mapping = table?.[namespace];
    if (mapping === undefined) {
      added[namespace] = REGISTRY;
    } else if (registryOf(mapping) !== REGISTRY) {
      elsewhere[namespace] = registryOf(mapping) ?? JSON.stringify(mapping);
    }
  }
  const [wasi, wasiRegistry] = WASI;
  if (alone && config.default_registry === undefined && table?.[wasi] === undefined) {
    added[wasi] = wasiRegistry;
  }
  const mappings = Object.entries(added);
  if (mappings.length === 0) return { added, elsewhere };

  const eol = before.includes("\r\n") ? "\r\n" : "\n";
  const lines = mappings.map(([namespace, registry]) => `${namespace} = "${registry}"${eol}`).join("");
  const expected = { ...table, ...added };
  const after = [underHeader(before, eol, lines), atEnd(before, eol, lines)].find(
    (text) => text !== undefined && says(text, config, expected),
  );
  if (after === undefined) {
    throw new Error(`its ${TABLE} is written in a way the lines cannot be added to`);
  }
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, after);
  return { added, elsewhere };
}

/// `text` with `lines` after its `[namespace_registries]` header, if it has
/// one.
function underHeader(text: string, eol: string, lines: string): string | undefined {
  const header = /^[ \t]*\[[ \t]*namespace_registries[ \t]*\][ \t]*(?:#[^\r\n]*)?(?:\r?\n|$)/m.exec(text);
  if (!header) return undefined;
  const end = header.index + header[0].length;
  const ended = header[0].endsWith("\n") ? "" : eol;
  return text.slice(0, end) + ended + lines + text.slice(end);
}

/// `text` with a `[namespace_registries]` table of `lines` at its end.
function atEnd(text: string, eol: string, lines: string): string {
  const gap = text === "" ? "" : text.endsWith("\n") ? eol : eol + eol;
  return `${text}${gap}[${TABLE}]${eol}${lines}`;
}

/// Whether `text` reads as `config` with `table` as its table of namespaces.
function says(text: string, config: TomlTable, table: TomlTable): boolean {
  let read: TomlTable;
  try {
    read = parse(text);
  } catch {
    return false;
  }
  const { [TABLE]: now, ...rest } = read;
  const { [TABLE]: _, ...restBefore } = config;
  return isTable(now) && isDeepStrictEqual({ ...now }, table) && isDeepStrictEqual(rest, restBefore);
}

/// The registry a namespace's mapping names: its own, or that of its table.
function registryOf(mapping: unknown): string | undefined {
  if (typeof mapping === "string") return mapping;
  if (isTable(mapping) && typeof mapping.registry === "string") return mapping.registry;
  return undefined;
}

function isTable(value: unknown): value is TomlTable {
  return typeof value === "object" && value !== null && !Array.isArray(value) && !(value instanceof Date);
}
