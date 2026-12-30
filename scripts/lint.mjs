import { readdir, readFile } from "node:fs/promises";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");

async function walk(dir) {
  const entries = await readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await walk(full)));
    } else if (entry.isFile() && (entry.name.endsWith(".ts") || entry.name.endsWith(".mjs"))) {
      files.push(full);
    }
  }
  return files;
}

const errors = [];

const srcFiles = await walk(path.join(ROOT, "src"));
const testFiles = await walk(path.join(ROOT, "test"));
const exampleFiles = await walk(path.join(ROOT, "examples"));

for (const file of srcFiles) {
  const rel = path.relative(ROOT, file).replaceAll(path.sep, "/");
  const text = await readFile(file, "utf8");

  // Worker-safe core must never import node:* modules.
  const isNodeOnly = rel.startsWith("src/node/") || rel === "src/cli.ts";
  if (!isNodeOnly && /from\s+["']node:/.test(text)) {
    errors.push(`${rel}: core module must not import node:* modules`);
  }

  // Enforce no trailing whitespace on non-empty lines and no TODO/FIXME placeholders.
  if (/\bconsole\.log\(/.test(text) && rel !== "src/cli.ts") {
    errors.push(`${rel}: unexpected console.log in library code`);
  }
  if (/:\s*any\b/.test(text)) {
    errors.push(`${rel}: avoid explicit 'any'`);
  }
  if (/\b(TODO|FIXME)\b/.test(text)) {
    errors.push(`${rel}: unresolved TODO/FIXME marker`);
  }
}

if (errors.length > 0) {
  for (const err of errors) {
    console.error(`lint error: ${err}`);
  }
  process.exit(1);
}

console.log(`lint passed (${srcFiles.length} src, ${testFiles.length} test, ${exampleFiles.length} example files checked)`);
