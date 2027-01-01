import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import test from "node:test";

import defaultExport, {
  createPaymosGraphController,
  cytoscapePaymos,
  exportPaymosGraphJson,
  getPaymosCytoscapeStylesheet,
  PaymosGraphController,
  register,
  validatePaymosCheckoutUrl,
} from "../dist/esm/index.js";

const require = createRequire(import.meta.url);
const ROOT = resolve(import.meta.dirname, "..");

function walkFiles(dir) {
  const results = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      results.push(...walkFiles(full));
    } else {
      results.push(full);
    }
  }
  return results;
}

test("package.json enforces zero runtime dependencies and optional cytoscape peer", () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
  assert.equal(pkg.name, "cytoscape-paymos");
  assert.match(pkg.version, /^\d+\.\d+\.\d+$/);
  assert.equal(pkg.license, "MIT");
  assert.deepEqual(pkg.dependencies ?? {}, {});
  assert.equal(pkg.peerDependencies.cytoscape, "^3.26.0");
  assert.equal(pkg.peerDependenciesMeta.cytoscape.optional, true);
  assert.equal(pkg.exports["."].import.default, "./dist/esm/index.js");
  assert.equal(pkg.exports["."].require.default, "./dist/cjs/index.cjs");
  assert.equal(pkg.exports["./server"].import.default, "./dist/esm/server.js");
  assert.equal(pkg.exports["./server"].require.default, "./dist/cjs/server.cjs");
});

test(".gitattributes pins tests/fixtures/contract.json -text AFTER *.json text eol=lf", () => {
  const gitattrs = readFileSync(join(ROOT, ".gitattributes"), "utf8");
  const jsonRuleIdx = gitattrs.indexOf("*.json text eol=lf");
  const contractRuleIdx = gitattrs.indexOf("tests/fixtures/contract.json -text");
  assert.ok(jsonRuleIdx >= 0, "Missing *.json text eol=lf rule");
  assert.ok(contractRuleIdx > jsonRuleIdx, "contract.json -text must appear AFTER *.json rule");
});

test("dist contains zero .map files and zero runtime/type imports of cytoscape", () => {
  const files = walkFiles(join(ROOT, "dist"));
  assert.ok(files.length > 0);
  for (const f of files) {
    assert.equal(f.endsWith(".map"), false, `Unexpected source map: ${f}`);
    const content = readFileSync(f, "utf8");
    assert.equal(
      /(?:from\s+["']cytoscape["']|require\(\s*["']cytoscape["']\s*\))/.test(content),
      false,
      `Hard cytoscape import found in ${f}`,
    );
  }
});

test("browser-safe ESM and CJS artifacts contain ZERO node:*, Buffer, or process references", () => {
  const browserFiles = [
    "catalog",
    "checkoutUrl",
    "cytoscapeTypes",
    "graph",
    "index",
    "problemDetails",
    "reconcile",
    "redactor",
    "stylesheet",
    "types",
  ];

  const forbidden = [
    /\bnode:[a-z0-9_/-]+/i,
    /\brequire\(["'](?:crypto|http|https|dns|net|tls|fs|path|url|stream|buffer|os|zlib)["']\)/,
    /\bfrom\s+["'](?:crypto|http|https|dns|net|tls|fs|path|url|stream|buffer|os|zlib)["']/,
    /\bBuffer\b/,
    /\bprocess\b/,
  ];

  for (const mod of browserFiles) {
    const rels = [
      `dist/esm/${mod}.js`,
      `dist/esm/${mod}.d.ts`,
      `dist/cjs/${mod}.js`,
      `dist/cjs/${mod}.d.ts`,
    ];
    if (mod === "index") {
      rels.push("dist/cjs/index.cjs", "dist/cjs/index.d.cts");
    }
    for (const rel of rels) {
      const full = join(ROOT, rel);
      const src = readFileSync(full, "utf8");
      for (const re of forbidden) {
        assert.equal(re.test(src), false, `Forbidden Node token ${re} found in ${rel}`);
      }
    }
  }
});

test("ESM and CJS entrypoints both support direct cytoscape.use(...) and named exports", () => {
  assert.equal(typeof defaultExport, "function");
  assert.equal(defaultExport, register);
  assert.equal(cytoscapePaymos, register);
  assert.equal(typeof createPaymosGraphController, "function");
  assert.equal(typeof PaymosGraphController, "function");
  assert.equal(typeof getPaymosCytoscapeStylesheet, "function");
  assert.equal(typeof exportPaymosGraphJson, "function");
  assert.equal(typeof validatePaymosCheckoutUrl, "function");

  const cjsMain = require("../dist/cjs/index.cjs");
  assert.equal(typeof cjsMain, "function");
  assert.equal(cjsMain.__esModule, true);
  assert.equal(cjsMain.default, cjsMain);
  assert.equal(typeof cjsMain.register, "function");
  assert.equal(typeof cjsMain.cytoscapePaymos, "function");
  assert.equal(typeof cjsMain.getPaymosCytoscapeStylesheet, "function");
  assert.equal(typeof cjsMain.exportPaymosGraphJson, "function");
  assert.equal(typeof cjsMain.validatePaymosCheckoutUrl, "function");

  const cjsServer = require("../dist/cjs/server.cjs");
  assert.equal(typeof cjsServer.PaymosServerClient, "function");
  assert.equal(typeof cjsServer.createPaymosWebhookHandler, "function");
  assert.equal(typeof cjsServer.InMemoryWebhookReplayStore, "function");
  assert.equal(typeof cjsServer.resolveAndPinHost, "function");

  // [M1] Callable CJS declaration shim exports `export = cytoscapePaymos;` with namespace types & values
  const dcts = readFileSync(join(ROOT, "dist", "cjs", "index.d.cts"), "utf8");
  assert.ok(dcts.includes("declare function cytoscapePaymos(cytoscape: _mod.CytoscapeStaticLike): void;"));
  assert.ok(dcts.includes("export = cytoscapePaymos;"));
  assert.ok(dcts.includes("export type CytoscapePaymosCore<"));
  assert.ok(dcts.includes("export const getPaymosCytoscapeStylesheet: typeof _mod.getPaymosCytoscapeStylesheet;"));
});
