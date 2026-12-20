#!/usr/bin/env node
// Static sanity check for the zero-build ES module graph in src/scout/web/static/js.
// Verifies relative import targets exist, imported names are exported, every module
// is reachable from app.js, and index.html loads the single module entrypoint.
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { dirname, join, resolve, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const jsDir = join(root, "src/scout/web/static/js");
const indexHtml = readFileSync(join(root, "src/scout/web/static/index.html"), "utf8");

const files = readdirSync(jsDir).filter((name) => name.endsWith(".js")).sort();
const sources = new Map(files.map((name) => [name, readFileSync(join(jsDir, name), "utf8")]));

function parseModule(source) {
  const imports = [];
  const importRe = /^import\s+\{([^}]*)\}\s+from\s+["']([^"']+)["'];?/gm;
  let match;
  while ((match = importRe.exec(source))) {
    const names = match[1].split(",").map((part) => part.trim()).filter(Boolean).map((part) => {
      const [imported, local] = part.split(/\s+as\s+/).map((s) => s.trim());
      return { imported, local: local || imported };
    });
    imports.push({ names, target: match[2] });
  }
  const exports = new Set();
  for (const match of source.matchAll(/^export\s+\{([^}]*)\};?/gm)) {
    for (const part of match[1].split(",").map((p) => p.trim()).filter(Boolean)) {
      const [local, exported] = part.split(/\s+as\s+/).map((s) => s.trim());
      if (!local) continue;
      exports.add(exported || local);
    }
  }
  return { imports, exports };
}

const modules = new Map();
const errors = [];
for (const [name, source] of sources) {
  const parsed = parseModule(source);
  modules.set(name, parsed);
  if (parsed.imports.length === 0 && name !== "app.js" && name !== "core.js" && name !== "resize.js") {
    errors.push(`${name}: expected explicit imports`);
  }
}

for (const [name, parsed] of modules) {
  for (const spec of parsed.imports) {
    if (!spec.target.startsWith("./")) {
      errors.push(`${name}: non-relative import "${spec.target}" is not allowed in the self-contained UI`);
      continue;
    }
    const targetName = spec.target.slice(2);
    const targetPath = join(jsDir, targetName);
    if (!existsSync(targetPath)) {
      errors.push(`${name}: import target ${spec.target} does not exist`);
      continue;
    }
    const target = modules.get(targetName);
    if (!target) continue;
    for (const item of spec.names) {
      if (!target.exports.has(item.imported)) {
        errors.push(`${name}: imports missing export "${item.imported}" from ${spec.target}`);
      }
    }
  }
}

// Reachability from the single entrypoint.
const seen = new Set();
const stack = ["app.js"];
while (stack.length) {
  const current = stack.pop();
  if (seen.has(current)) continue;
  seen.add(current);
  const parsed = modules.get(current);
  if (!parsed) continue;
  for (const spec of parsed.imports) {
    if (spec.target.startsWith("./")) stack.push(spec.target.slice(2));
  }
}
for (const name of files) {
  if (!seen.has(name)) errors.push(`${name}: not reachable from app.js module graph`);
}

// Single module entry in index.html; the only inline script is the theme pre-paint bootstrap.
const externalScripts = [...indexHtml.matchAll(/<script\b([^>]*)\bsrc=["']([^"']+)["'][^>]*>/g)].map((m) => ({ attrs: m[1], src: m[2] }));
if (externalScripts.length !== 1) {
  errors.push(`index.html: expected exactly 1 external module script, found ${externalScripts.length}`);
} else {
  const [{ attrs, src }] = externalScripts;
  if (!/\btype=["']module["']/.test(attrs)) errors.push("index.html: external script must have type=\"module\"");
  if (src !== "/static/js/app.js") errors.push(`index.html: unexpected entrypoint ${src}`);
}
const scriptTags = [...indexHtml.matchAll(/<script\b[^>]*>/g)].length;
if (scriptTags !== 2) {
  errors.push(`index.html: expected 1 inline nonce script + 1 module script, found ${scriptTags} script tags`);
}
if (externalScripts.length !== 1 || !/\btype=["']module["']/.test(externalScripts[0].attrs)) {
  // detailed errors already recorded above
} else if (/\/static\/js\/(?:[^"']+)\.js/.test(indexHtml.replace(/<script\b[^>]*src=["']\/static\/js\/app\.js["'][^>]*><\/script>/, ""))) {
  errors.push("index.html: still references additional classic JS entrypoints");
}

if (errors.length) {
  console.error("JS module graph check failed:");
  for (const error of errors) console.error(`  - ${error}`);
  process.exit(1);
}
console.log(`JS module graph OK: ${files.length} modules, single entry /static/js/app.js`);
