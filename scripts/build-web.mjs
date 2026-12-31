import { cp, mkdir, readdir, readFile, rm } from "node:fs/promises";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const DIST_DIR = path.join(ROOT, "dist");
const WEB_DIR = path.join(ROOT, "web");
const OUT_DIR = path.join(ROOT, "dist-web");
const OUT_LIB_DIR = path.join(OUT_DIR, "lib");

const WEB_ASSETS = [
  "index.html",
  "styles.css",
  "app.js",
  "aj.svg",
  "globe.png",
  "fonts/archivo.woff2",
  "fonts/plex-mono.woff2",
  "fonts/archivo.txt",
  "fonts/plex-mono.txt",
];
const EXCLUDED_FILES = new Set(["cli.js"]);

await rm(OUT_DIR, { recursive: true, force: true });
await mkdir(OUT_LIB_DIR, { recursive: true });

const distEntries = await readdir(DIST_DIR, { withFileTypes: true });
const copiedModules = [];

for (const entry of distEntries) {
  if (!entry.isFile()) continue;
  if (!entry.name.endsWith(".js")) continue;
  if (EXCLUDED_FILES.has(entry.name)) continue;

  const srcPath = path.join(DIST_DIR, entry.name);
  const content = await readFile(srcPath, "utf8");
  if (/from\s+["']node:/.test(content) || /import\s*\(\s*["']node:/.test(content)) {
    throw new Error(`Refusing to copy ${entry.name}: contains node:* import`);
  }

  await cp(srcPath, path.join(OUT_LIB_DIR, entry.name));
  copiedModules.push(entry.name);
}

for (const asset of WEB_ASSETS) {
  await cp(path.join(WEB_DIR, asset), path.join(OUT_DIR, asset));
}

console.log(
  `build-web complete (${copiedModules.length} core modules + ${WEB_ASSETS.length} web assets in dist-web/)`,
);
