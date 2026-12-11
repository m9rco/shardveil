import { execSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteRoot = path.resolve(__dirname, "..");
const manifestPath = path.join(siteRoot, "docs", ".vitepress", "generated", "manifest.json");
const distDir = path.join(siteRoot, "docs", ".vitepress", "dist");

if (!fs.existsSync(manifestPath)) {
  throw new Error("manifest.json missing; run `npm run sync` first.");
}

const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
if (!Array.isArray(manifest.pages) || manifest.pages.length === 0) {
  throw new Error("manifest.json has no synced pages.");
}

for (const page of manifest.pages) {
  const mdPath = path.join(siteRoot, "docs", page.relMd);
  if (!fs.existsSync(mdPath)) {
    throw new Error(`Missing synced markdown file: ${mdPath}`);
  }
}

if (process.argv.includes("--verify-build")) {
  console.log("[check-docs] Building bilingual (ZH + EN) VitePress static site...");
  execSync("npx vitepress build docs", { cwd: siteRoot, stdio: "inherit" });

  const expectedHtml = [
    path.join(distDir, "index.html"),
    path.join(distDir, "en", "index.html"),
    ...manifest.pages.map((p) => path.join(distDir, p.relHtml)),
  ];
  for (const htmlFile of expectedHtml) {
    if (!fs.existsSync(htmlFile)) {
      throw new Error(`Expected built HTML missing: ${htmlFile}`);
    }
    const content = fs.readFileSync(htmlFile, "utf8");
    if (content.length < 500) {
      throw new Error(`Built HTML unexpectedly small (${content.length} B): ${htmlFile}`);
    }
    if (content.includes("&lt;div class=\"sv-")) {
      throw new Error(`Found accidental Markdown-escaped raw HTML block in ${htmlFile}`);
    }
  }
  console.log(`[check-docs] Verified ${expectedHtml.length} bilingual built HTML pages in ${distDir}.`);
}
