import { createHash } from "node:crypto";
import { cp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const PUBLIC_DIR = path.join(ROOT, "public");
const SRC_DIR = path.join(ROOT, "src");
const DIST_DIR = path.join(ROOT, "dist");

const PUBLIC_FILES = ["index.html", "manifest.webmanifest", "icon.svg"];
const SRC_ASSETS = [
  "sw.js",
  "themes.js",
  "crypto.js",
  "cache.js",
  "sanitize.js",
  "virtual_list.js",
  "api.js",
  "ws.js",
  "livekit_adapter.js",
  "avatar_crop.js",
  "toys.js",
  "campsite.js",
  "styles.css",
  "app.js",
];

async function build() {
  if (existsSync(DIST_DIR)) {
    await rm(DIST_DIR, { recursive: true, force: true });
  }
  await mkdir(path.join(DIST_DIR, "src"), { recursive: true });

  for (const file of PUBLIC_FILES) {
    const srcPath = path.join(PUBLIC_DIR, file);
    if (!existsSync(srcPath)) {
      throw new Error(`Missing required public asset: ${srcPath}`);
    }
    await cp(srcPath, path.join(DIST_DIR, file));
  }

  for (const file of SRC_ASSETS) {
    const srcPath = path.join(SRC_DIR, file);
    if (!existsSync(srcPath)) {
      throw new Error(`Missing required source asset: ${srcPath}`);
    }
    if (file === "sw.js") {
      // Service worker must live at origin root to control the full app shell scope.
      await cp(srcPath, path.join(DIST_DIR, "sw.js"));
    } else {
      await cp(srcPath, path.join(DIST_DIR, "src", file));
    }
  }

  const pkgRaw = await readFile(path.join(ROOT, "package.json"), "utf8");
  const pkg = JSON.parse(pkgRaw);

  // Compute deterministic SHA-256 hash over all bundle assets (including unstamped sw.js).
  const hasher = createHash("sha256");
  const hashInputs = [
    ...PUBLIC_FILES.map((file) => ({ rel: file, src: path.join(PUBLIC_DIR, file) })),
    ...SRC_ASSETS.map((file) => ({
      rel: file === "sw.js" ? "sw.js" : `src/${file}`,
      src: path.join(SRC_DIR, file),
    })),
  ].sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));

  for (const item of hashInputs) {
    hasher.update(`${item.rel}\0`);
    hasher.update(await readFile(item.src));
    hasher.update("\0");
  }
  const bundleHash = hasher.digest("hex");
  const stampedCacheName = `campfire-shell-v${pkg.version}-${bundleHash.slice(0, 12)}`;

  // Stamp cache-busting SHA-256 bundle hash into dist/sw.js only (keep src/sw.js untouched).
  const swTemplate = await readFile(path.join(SRC_DIR, "sw.js"), "utf8");
  const cacheNameRe = /const CACHE_NAME = "([^"]+)";/;
  if (!cacheNameRe.test(swTemplate)) {
    throw new Error("Could not locate CACHE_NAME declaration in src/sw.js");
  }
  const stampedSw = swTemplate.replace(cacheNameRe, `const CACHE_NAME = "${stampedCacheName}";`);
  await writeFile(path.join(DIST_DIR, "sw.js"), stampedSw, "utf8");

  // Stamp build metadata without mutating app semantics.
  const manifest = {
    name: pkg.name,
    version: pkg.version,
    bundleHash,
    cacheName: stampedCacheName,
    builtAt: new Date().toISOString(),
    files: [...PUBLIC_FILES, "sw.js", ...SRC_ASSETS.filter((f) => f !== "sw.js").map((f) => `src/${f}`)],
  };
  await writeFile(path.join(DIST_DIR, "build-manifest.json"), JSON.stringify(manifest, null, 2) + "\n", "utf8");

  console.log(`Built ${pkg.name}@${pkg.version} (${stampedCacheName}) -> ${DIST_DIR} (${manifest.files.length} assets)`);
}

build().catch((err) => {
  console.error("[build] Failed:", err);
  process.exitCode = 1;
});
