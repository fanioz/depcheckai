#!/usr/bin/env node
import { Command } from "commander";
import fs from "node:fs";
import path from "node:path";
import { analyze, formatResults, removeUnused, type PackageJson } from "./analyzer.js";

const program = new Command();

program
  .name("depcheck-ai")
  .description("AI-powered dependency auditor — find unused, unmaintained, and risky dependencies")
  .version("1.0.0")
  .option("--json", "Output results as JSON", false)
  .option("--path <dir>", "Project directory to analyze", process.cwd())
  .option("--fix", "Auto-remove unused dependencies from package.json", false)
  .action((opts) => {
    const targetPath = path.resolve(opts.path);
    const pkgPath = path.join(targetPath, "package.json");

    if (!fs.existsSync(pkgPath)) {
      console.error("No package.json found at:", pkgPath);
      process.exit(2);
    }

    console.error("Analyzing dependencies...");
    const result = analyze(targetPath);
    console.log(formatResults(result, opts.json));

    if (opts.fix && result.unused.length > 0) {
      const pkg: PackageJson = JSON.parse(fs.readFileSync(pkgPath, "utf-8"));
      removeUnused(targetPath, result.unused, pkg);
      console.error(`Removed ${result.unused.length} unused dependenc${result.unused.length === 1 ? "y" : "ies"} from package.json`);
      console.error("Run \`npm install\` to update your lockfile.");
    }

    const hasIssues = result.unused.length > 0 || result.securityRisks.some((r) => r.score >= 7);
    if (hasIssues) {
      process.exit(1);
    }
  });

program.parse();
