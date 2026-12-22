import { strict as assert } from "node:assert";
import type { SpawnSyncReturns } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { parse } from "smol-toml";
import { configPath, mapNamespaces, readAlone, REGISTRY, wkgShortfall } from "./wkg.js";

/// Where a config goes, in a directory of its own: holding `text`, or none
/// yet.
function config(text?: string): string {
  const path = join(mkdtempSync(join(tmpdir(), "wkg-config-")), "wasm-pkg", "config.toml");
  if (text !== undefined) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text);
  }
  return path;
}

/// What the config at `path` says, as plain data.
function read(path: string): unknown {
  return JSON.parse(JSON.stringify(parse(readFileSync(path, "utf8"))));
}

const MAPPED = { enclavid: REGISTRY };

test("the config is the one wkg reads", () => {
  const home = "/home/me";
  const file = join("wasm-pkg", "config.toml");
  assert.equal(configPath({}, "darwin", home), join(home, ".config", file));
  assert.equal(configPath({ XDG_CONFIG_HOME: "/xdg" }, "linux", home), join("/xdg", file));
  assert.equal(configPath({ XDG_CONFIG_HOME: "xdg" }, "linux", home), join(home, ".config", file));
  assert.equal(configPath({ APPDATA: "/appdata" }, "win32", home), join("/appdata", file));
  assert.equal(configPath({}, "win32", home), join(home, "AppData", "Roaming", file));
  assert.equal(configPath({ WKG_CONFIG_FILE: "/mine.toml", XDG_CONFIG_HOME: "/xdg" }, "linux", home), "/mine.toml");
});

test("a config there is none of is made, mapping enclavid's namespaces", () => {
  const path = config();
  assert.deepEqual(mapNamespaces(path), { added: MAPPED, elsewhere: {} });
  assert.deepEqual(read(path), { namespace_registries: MAPPED });
});

test("a config without the table keeps every line and gains the table at its end", () => {
  const before = `# mine
default_registry = "ghcr.io"

[registry."ghcr.io".oci]
auth = { username = "me", password = "secret" }`;
  const path = config(before);
  mapNamespaces(path);
  const after = readFileSync(path, "utf8");
  assert.ok(after.startsWith(before), after);
  assert.deepEqual(read(path), {
    default_registry: "ghcr.io",
    registry: { "ghcr.io": { oci: { auth: { username: "me", password: "secret" } } } },
    namespace_registries: MAPPED,
  });
});

test("the table a config has gains the namespaces it lacks under its header", () => {
  const before = `default_registry = "ghcr.io"

[namespace_registries] # each namespace's registry
wasi = "wasi.dev" # kept

[registry."ghcr.io".oci]
auth = { username = "me", password = "secret" }
`;
  const path = config(before);
  assert.deepEqual(mapNamespaces(path), { added: MAPPED, elsewhere: {} });
  assert.equal(
    readFileSync(path, "utf8"),
    before.replace("# each namespace's registry\n", `# each namespace's registry\nenclavid = "${REGISTRY}"\n`),
  );
});

test("a config written with CRLF gains its lines with CRLF", () => {
  const before = '[namespace_registries]\r\nwasi = "wasi.dev"\r\n';
  const path = config(before);
  mapNamespaces(path);
  assert.equal(
    readFileSync(path, "utf8"),
    `[namespace_registries]\r\nenclavid = "${REGISTRY}"\r\nwasi = "wasi.dev"\r\n`,
  );
});

test("a table its sub-tables alone define gains a header of its own", () => {
  const before = '[namespace_registries.acme]\nregistry = "acme.dev"\nmetadata = { preferredProtocol = "oci" }\n';
  const path = config(before);
  assert.deepEqual(mapNamespaces(path), { added: MAPPED, elsewhere: {} });
  assert.ok(readFileSync(path, "utf8").startsWith(before));
  assert.deepEqual(read(path), {
    namespace_registries: {
      acme: { registry: "acme.dev", metadata: { preferredProtocol: "oci" } },
      ...MAPPED,
    },
  });
});

test("a namespace the config maps elsewhere is kept so", () => {
  const before = '[namespace_registries]\nenclavid = "localhost:5001"\n';
  const path = config(before);
  assert.deepEqual(mapNamespaces(path), { added: {}, elsewhere: { enclavid: "localhost:5001" } });
  assert.equal(readFileSync(path, "utf8"), before);
});

test("a config that maps it already is not written", () => {
  const before = `[namespace_registries]
enclavid = { registry = "${REGISTRY}", metadata = { preferredProtocol = "oci" } }
`;
  const path = config(before);
  assert.deepEqual(mapNamespaces(path), { added: {}, elsewhere: {} });
  assert.equal(readFileSync(path, "utf8"), before);
});

test("a config the lines cannot go in without changing more is left as it is", () => {
  for (const before of [
    'namespace_registries = { wasi = "wasi.dev" }\n',
    'namespace_registries.wasi = "wasi.dev"\n',
    'namespace_registries = "wasi.dev"\n',
    'default_registry = "ghcr.io\n',
  ]) {
    const path = config(before);
    assert.throws(() => mapNamespaces(path), before);
    assert.equal(readFileSync(path, "utf8"), before);
  }
});

test("wkg reads alone the config WKG_CONFIG_FILE names", () => {
  assert.equal(readAlone({ WKG_CONFIG_FILE: "/mine.toml" }), true);
  assert.equal(readAlone({}), false);
});

test("a config wkg reads alone gains wasi's registry too", () => {
  const path = config();
  assert.deepEqual(mapNamespaces(path, true), { added: { ...MAPPED, wasi: "wasi.dev" }, elsewhere: {} });
  assert.deepEqual(read(path), { namespace_registries: { ...MAPPED, wasi: "wasi.dev" } });
});

test("a config wkg reads alone keeps wasi where it sends it", () => {
  const cases: [string, unknown][] = [
    ['[namespace_registries]\nwasi = "mirror.example"\n', { namespace_registries: { wasi: "mirror.example", ...MAPPED } }],
    ['default_registry = "ghcr.io"\n', { default_registry: "ghcr.io", namespace_registries: MAPPED }],
  ];
  for (const [before, after] of cases) {
    const path = config(before);
    assert.deepEqual(mapNamespaces(path, true), { added: MAPPED, elsewhere: {} }, before);
    assert.deepEqual(read(path), after, before);
  }
});

/// `wkg --version` as it ran: what it printed and its status, or the error
/// that kept it from running.
function ran(stdout: string, status: number | null = 0, error?: Error) {
  return (): SpawnSyncReturns<string> => ({
    pid: 0,
    output: [],
    stdout,
    stderr: "",
    status,
    signal: null,
    error,
  });
}

test("a wkg recent enough is no shortfall", () => {
  for (const printed of ["wkg 0.16.3\n", "wkg 0.17.0\n", "wkg 1.0.0\n", "wkg (unknown)\n"]) {
    assert.equal(wkgShortfall(ran(printed)), undefined, printed);
  }
});

test("no wkg, or an older one, is a shortfall", () => {
  const missing = Object.assign(new Error("spawnSync wkg ENOENT"), { code: "ENOENT" });
  assert.equal(wkgShortfall(ran("", null, missing)), "no wkg 0.16.3 or later is on the path");
  assert.equal(wkgShortfall(ran("wkg 0.15.1\n")), "wkg 0.15.1 is older than 0.16.3");
  assert.equal(wkgShortfall(ran("wkg 0.16.2\n")), "wkg 0.16.2 is older than 0.16.3");
});
