import { build } from "esbuild";
import { cpSync, mkdirSync, rmSync } from "node:fs";

rmSync("dist", { recursive: true, force: true });
mkdirSync("dist");

await build({
  entryPoints: { background: "src/background.js", content: "src/content.js" },
  bundle: true,
  format: "iife",
  target: "firefox115",
  outdir: "dist",
});

cpSync("src/manifest.json", "dist/manifest.json");
console.log("Build OK -> dist/");