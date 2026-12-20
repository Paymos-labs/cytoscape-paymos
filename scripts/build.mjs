import { execFileSync } from "node:child_process";
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const ts = require("typescript");
const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const distDir = resolve(rootDir, "dist");
const tscBin = require.resolve("typescript/bin/tsc");

rmSync(distDir, { recursive: true, force: true });

execFileSync(process.execPath, [tscBin, "-p", resolve(rootDir, "tsconfig.esm.json")], {
  cwd: rootDir,
  stdio: "inherit",
});

execFileSync(process.execPath, [tscBin, "-p", resolve(rootDir, "tsconfig.cjs.json")], {
  cwd: rootDir,
  stdio: "inherit",
});

mkdirSync(resolve(distDir, "esm"), { recursive: true });
mkdirSync(resolve(distDir, "cjs"), { recursive: true });

writeFileSync(resolve(distDir, "esm", "package.json"), '{\n  "type": "module"\n}\n', "utf8");
writeFileSync(resolve(distDir, "cjs", "package.json"), '{\n  "type": "commonjs"\n}\n', "utf8");

// Emit explicit .cjs / .d.cts CommonJS entry shims matching package.json exports.
// `index.cjs` is directly callable (`cytoscape.use(require("cytoscape-paymos"))`) while also
// exposing `__esModule: true`, `.default`, and every named export cleanly for TS & CJS consumers.
writeFileSync(
  resolve(distDir, "cjs", "index.cjs"),
  [
    '"use strict";',
    'const mod = require("./index.js");',
    "function cytoscapePaymos(cytoscape) {",
    "  return mod.default(cytoscape);",
    "}",
    'Object.defineProperty(cytoscapePaymos, "__esModule", { value: true });',
    'Object.defineProperty(cytoscapePaymos, "default", { enumerable: true, value: cytoscapePaymos });',
    "for (const key of Object.keys(mod)) {",
    '  if (key === "__esModule" || key === "default") continue;',
    "  const desc = Object.getOwnPropertyDescriptor(mod, key);",
    "  if (desc) {",
    "    Object.defineProperty(cytoscapePaymos, key, desc);",
    "  }",
    "}",
    "module.exports = cytoscapePaymos;",
    "",
  ].join("\n"),
  "utf8",
);
function generateCallableCjsDts(indexDtsPath) {
  const program = ts.createProgram([indexDtsPath], {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.Node16,
    moduleResolution: ts.ModuleResolutionKind.Node16,
    skipLibCheck: true,
    noEmit: true,
  });
  const checker = program.getTypeChecker();
  const sourceFile = program.getSourceFile(indexDtsPath);
  if (!sourceFile) {
    throw new Error(`Unable to load emitted declaration file: ${indexDtsPath}`);
  }
  const moduleSymbol = checker.getSymbolAtLocation(sourceFile);
  if (!moduleSymbol) {
    throw new Error(`Unable to resolve module exports from: ${indexDtsPath}`);
  }

  const exports = checker
    .getExportsOfModule(moduleSymbol)
    .filter((sym) => sym.name !== "default" && sym.name !== "__esModule")
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  const lines = [
    'import type * as _mod from "./index.js";',
    "",
    "declare function cytoscapePaymos(cytoscape: _mod.CytoscapeStaticLike): void;",
    "declare namespace cytoscapePaymos {",
    "  export const __esModule: true;",
    "  const _default: typeof cytoscapePaymos;",
    "  export { _default as default };",
  ];

  for (const sym of exports) {
    const target = (sym.flags & ts.SymbolFlags.Alias) !== 0 ? checker.getAliasedSymbol(sym) : sym;
    const isType = (target.flags & ts.SymbolFlags.Type) !== 0;
    const isValue = (target.flags & ts.SymbolFlags.Value) !== 0;
    const name = sym.name;

    if (isType) {
      const decl = target.declarations?.find(
        (d) =>
          ts.isInterfaceDeclaration(d) ||
          ts.isTypeAliasDeclaration(d) ||
          ts.isClassDeclaration(d),
      );
      const tps = decl?.typeParameters;
      if (tps && tps.length > 0) {
        const sf = decl.getSourceFile();
        const paramsText = tps.map((tp) => tp.getText(sf)).join(", ");
        const argsText = tps.map((tp) => tp.name.text).join(", ");
        lines.push(`  export type ${name}<${paramsText}> = _mod.${name}<${argsText}>;`);
      } else {
        lines.push(`  export type ${name} = _mod.${name};`);
      }
    }
    if (isValue) {
      lines.push(`  export const ${name}: typeof _mod.${name};`);
    }
  }

  lines.push("}", "export = cytoscapePaymos;", "");
  return lines.join("\n");
}

writeFileSync(
  resolve(distDir, "cjs", "index.d.cts"),
  generateCallableCjsDts(resolve(distDir, "cjs", "index.d.ts")),
  "utf8",
);
writeFileSync(
  resolve(distDir, "cjs", "server.cjs"),
  '"use strict";\nmodule.exports = require("./server.js");\n',
  "utf8",
);
writeFileSync(
  resolve(distDir, "cjs", "server.d.cts"),
  'export * from "./server.js";\n',
  "utf8",
);

function walkFiles(dir) {
  const found = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      found.push(...walkFiles(full));
    } else {
      found.push(full);
    }
  }
  return found;
}

const allDistFiles = walkFiles(distDir);
const mapFiles = allDistFiles.filter((file) => file.endsWith(".map"));
if (mapFiles.length > 0) {
  throw new Error(`Unexpected source or declaration map files in dist/: ${mapFiles.join(", ")}`);
}

// 1. Verify ZERO runtime/type imports of `cytoscape` in ALL emitted JS/CJS/.d.ts/.d.cts files
//    so `cytoscape-paymos` remains 100% zero-dependency with structural Cytoscape.js 3.x types.
const CYTOSCAPE_IMPORT_RE = /\b(?:require\s*\(|from\s+|import\s*\(?)\s*["']cytoscape(?:\/|["'])/;
for (const file of allDistFiles.filter(
  (f) => f.endsWith(".js") || f.endsWith(".cjs") || f.endsWith(".d.ts") || f.endsWith(".d.cts"),
)) {
  const src = readFileSync(file, "utf8");
  if (CYTOSCAPE_IMPORT_RE.test(src)) {
    throw new Error(`Unexpected cytoscape import in emitted artifact: ${file}`);
  }
}

// 2. Verify ZERO node:*, Buffer, or process references in ALL browser-safe entrypoint modules!
const BROWSER_MODULES = new Set([
  "index.js",
  "index.cjs",
  "index.d.ts",
  "index.d.cts",
  "catalog.js",
  "catalog.d.ts",
  "checkoutUrl.js",
  "checkoutUrl.d.ts",
  "cytoscapeTypes.js",
  "cytoscapeTypes.d.ts",
  "graph.js",
  "graph.d.ts",
  "problemDetails.js",
  "problemDetails.d.ts",
  "reconcile.js",
  "reconcile.d.ts",
  "redactor.js",
  "redactor.d.ts",
  "stylesheet.js",
  "stylesheet.d.ts",
  "types.js",
  "types.d.ts",
]);

const NODE_BUILTIN_RE = /\b(?:require\s*\(|from\s+|import\s*\(?)\s*["']node:/;
const NODE_GLOBAL_RE = /\b(?:Buffer|process)\b/;

for (const file of allDistFiles) {
  const name = basename(file);
  if (!BROWSER_MODULES.has(name)) continue;
  const src = readFileSync(file, "utf8");
  const codeOnly = src
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\/\/[^\n]*/g, "");
  if (NODE_BUILTIN_RE.test(codeOnly)) {
    throw new Error(`Forbidden node:* import in browser-safe entrypoint artifact: ${file}`);
  }
  if (NODE_GLOBAL_RE.test(codeOnly)) {
    throw new Error(`Forbidden Buffer/process reference in browser-safe entrypoint artifact: ${file}`);
  }
}
