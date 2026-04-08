import fs from "node:fs";
import path from "node:path";
import { execSync } from "node:child_process";

export interface DependencyInfo {
  name: string;
  version: string;
  type: "dependency" | "devDependency";
}

export interface AnalysisResult {
  unused: string[];
  unmaintained: { name: string; reason: string }[];
  securityRisks: { name: string; score: number; reason: string }[];
  sizeImpact: { name: string; size: string }[];
  recommendations: string[];
}

export interface PackageJson {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
}

interface NpmInfo {
  deprecated?: string;
  lastPublish?: string;
  version?: string;
  versions?: string[];
}

function getDeps(pkg: PackageJson): DependencyInfo[] {
  const deps: DependencyInfo[] = [];
  for (const [name, version] of Object.entries(pkg.dependencies ?? {})) {
    deps.push({ name, version, type: "dependency" });
  }
  for (const [name, version] of Object.entries(pkg.devDependencies ?? {})) {
    deps.push({ name, version, type: "devDependency" });
  }
  return deps;
}

function findSourceFiles(dir: string): string[] {
  const files: string[] = [];
  const srcDirs = ["src", "lib", "app", "pages", "components", "routes", "api", "server", "scripts", "test", "tests", "__tests__", "e2e"];

  function walk(p: string) {
    if (!fs.existsSync(p)) return;
    const stat = fs.statSync(p);
    if (stat.isFile() && /\.(js|ts|jsx|tsx|mjs|cjs)$/.test(p)) {
      files.push(p);
      return;
    }
    if (!stat.isDirectory()) return;
    const basename = path.basename(p);
    if (basename === "node_modules" || basename === ".git" || basename === "dist" || basename === "build" || basename === "coverage") return;
    for (const entry of fs.readdirSync(p)) {
      walk(path.join(p, entry));
    }
  }

  // Walk root level and common source directories
  for (const d of srcDirs) {
    walk(path.join(dir, d));
  }
  // Also check root-level files
  for (const f of fs.readdirSync(dir)) {
    const fp = path.join(dir, f);
    if (fs.statSync(fp).isFile() && /\.(js|ts|jsx|tsx|mjs|cjs)$/.test(f)) {
      files.push(fp);
    }
  }
  return files;
}

function extractImports(files: string[]): Set<string> {
  const imports = new Set<string>();
  const patterns = [
    /require\s*\(\s*['"]([^'"]+)['"]\s*\)/g,
    /from\s+['"]([^'"]+)['"]/g,
    /import\s*\(\s*['"]([^'"]+)['"]\s*\)/g,
  ];

  for (const file of files) {
    const content = fs.readFileSync(file, "utf-8");
    for (const pattern of patterns) {
      let match: RegExpExecArray | null;
      while ((match = pattern.exec(content)) !== null) {
        const mod = match[1];
        // Get the package name (first segment for scoped, single segment for unscoped)
        const pkgName = mod.startsWith("@") ? mod.split("/").slice(0, 2).join("/") : mod.split("/")[0];
        imports.add(pkgName);
      }
    }
  }
  return imports;
}

function getNpmInfo(name: string): NpmInfo | null {
  try {
    const raw = execSync(`npm view --json "${name}" 2>/dev/null`, {
      timeout: 10000,
      encoding: "utf-8",
      stdio: ["pipe", "pipe", "pipe"],
    });
    const data = JSON.parse(raw);
    const time = data.time as Record<string, string> | undefined;
    const versions = data.versions as string[] | undefined;
    return {
      deprecated: data.deprecated as string | undefined,
      lastPublish: time?.[data["dist-tags"]?.latest as string] ?? Object.values(time ?? {}).pop(),
      version: data["dist-tags"]?.latest as string | undefined,
      versions,
    };
  } catch {
    return null;
  }
}

function getPackageSize(name: string): string {
  try {
    const raw = execSync(`npm view "${name}" dist.unpackedSize --json 2>/dev/null`, {
      timeout: 10000,
      encoding: "utf-8",
      stdio: ["pipe", "pipe", "pipe"],
    });
    const bytes = parseInt(raw.trim(), 10);
    if (isNaN(bytes)) return "unknown";
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  } catch {
    return "unknown";
  }
}

function daysSince(dateStr: string): number {
  return Math.floor((Date.now() - new Date(dateStr).getTime()) / (1000 * 60 * 60 * 24));
}

function analyzeUnmaintained(deps: DependencyInfo[]): { name: string; reason: string }[] {
  const results: { name: string; reason: string }[] = [];
  for (const dep of deps) {
    const info = getNpmInfo(dep.name);
    if (!info) {
      results.push({ name: dep.name, reason: "Package not found on npm registry" });
      continue;
    }
    if (info.deprecated) {
      results.push({ name: dep.name, reason: `Deprecated: ${info.deprecated}` });
    } else if (info.lastPublish) {
      const days = daysSince(info.lastPublish);
      if (days > 730) {
        results.push({ name: dep.name, reason: `No update in ${Math.floor(days / 365)}y ${days % 365}d (last: ${info.lastPublish.split("T")[0]})` });
      } else if (days > 365) {
        results.push({ name: dep.name, reason: `No update in ${days}d (last: ${info.lastPublish.split("T")[0]})` });
      }
    }
  }
  return results;
}

function scoreSecurityRisks(deps: DependencyInfo[]): { name: string; score: number; reason: string }[] {
  const results: { name: string; score: number; reason: string }[] = [];

  // Check npm audit
  let auditOutput = "";
  try {
    auditOutput = execSync("npm audit --json 2>/dev/null", {
      timeout: 30000,
      encoding: "utf-8",
      stdio: ["pipe", "pipe", "pipe"],
    });
  } catch (e: unknown) {
    auditOutput = (e as { stdout?: string }).stdout ?? "";
  }

  const auditData = JSON.parse(auditOutput || "{}");
  const vulnerabilities = auditData.vulnerabilities as Record<string, { severity?: string; via?: unknown[]; title?: string }> | undefined;

  if (vulnerabilities) {
    for (const [name, vuln] of Object.entries(vulnerabilities)) {
      let score = 0;
      const severity = vuln.severity ?? "low";
      if (severity === "critical") score = 9;
      else if (severity === "high") score = 7;
      else if (severity === "moderate") score = 4;
      else score = 2;

      const via = Array.isArray(vuln.via) ? vuln.via[0] : vuln.via;
      const reason = typeof via === "string" ? via : vuln.title ?? `${severity} severity`;
      results.push({ name, score, reason });
    }
  }

  // Check for known risky patterns
  const riskyPatterns: [RegExp, number, string][] = [
    [/(?:minimist|lodash)$/, 2, "Common supply-chain attack target"],
    [/(?:event-stream)$/, 8, "Known compromised package history"],
    [/(?:flatmap-stream)$/, 9, "Known malicious package"],
    [/(?:crossenv)$/, 7, "Typosquatting of cross-env"],
  ];

  for (const dep of deps) {
    for (const [pattern, score, reason] of riskyPatterns) {
      if (pattern.test(dep.name)) {
        const existing = results.find((r) => r.name === dep.name);
        if (!existing || existing.score < score) {
          results.push({ name: dep.name, score, reason });
        }
      }
    }
  }

  return results.sort((a, b) => b.score - a.score);
}

function analyzeSizes(deps: DependencyInfo[]): { name: string; size: string }[] {
  return deps
    .map((dep) => ({ name: dep.name, size: getPackageSize(dep.name) }))
    .filter((d) => d.size !== "unknown")
    .sort((a, b) => {
      const parseSize = (s: string) => {
        const match = s.match(/([\d.]+)\s*(B|KB|MB)/);
        if (!match) return 0;
        const val = parseFloat(match[1]);
        const unit = match[2];
        if (unit === "MB") return val * 1024;
        if (unit === "KB") return val;
        return val / 1024;
      };
      return parseSize(b.size) - parseSize(a.size);
    });
}

function generateRecommendations(
  unused: string[],
  unmaintained: typeof analyzeUnmaintained extends (...a: never) => infer R ? R : never,
  securityRisks: AnalysisResult["securityRisks"],
): string[] {
  const recs: string[] = [];

  if (unused.length > 0) {
    recs.push(`Remove ${unused.length} unused dependenc${unused.length === 1 ? "y" : "ies"}: ${unused.slice(0, 5).join(", ")}${unused.length > 5 ? ` and ${unused.length - 5} more` : ""}`);
  }

  const deprecated = unmaintained.filter((u) => u.reason.startsWith("Deprecated"));
  if (deprecated.length > 0) {
    recs.push(`${deprecated.length} package${deprecated.length === 1 ? " is" : "s are"} deprecated and should be replaced`);
  }

  const critical = securityRisks.filter((r) => r.score >= 7);
  if (critical.length > 0) {
    recs.push(`URGENT: ${critical.length} critical/high security issue${critical.length === 1 ? "" : "s"} found — run \`npm audit fix\``);
  }

  const stale = unmaintained.filter((u) => !u.reason.startsWith("Deprecated") && !u.reason.startsWith("Package not found"));
  if (stale.length > 0) {
    recs.push(`${stale.length} package${stale.length === 1 ? " appears" : "s appear"} unmaintained — check for alternatives`);
  }

  if (recs.length === 0) {
    recs.push("Dependencies look healthy — no issues found");
  }

  return recs;
}

export function analyze(dir: string): AnalysisResult {
  const pkgPath = path.join(dir, "package.json");
  if (!fs.existsSync(pkgPath)) {
    throw new Error(`No package.json found at ${dir}`);
  }

  const pkg: PackageJson = JSON.parse(fs.readFileSync(pkgPath, "utf-8"));
  const deps = getDeps(pkg);

  if (deps.length === 0) {
    return { unused: [], unmaintained: [], securityRisks: [], sizeImpact: [], recommendations: ["No dependencies found"] };
  }

  const sourceFiles = findSourceFiles(dir);
  const usedImports = extractImports(sourceFiles);
  const depNames = new Set(deps.map((d) => d.name));

  const unused = deps.filter((d) => !usedImports.has(d.name)).map((d) => d.name);
  const unmaintained = analyzeUnmaintained(deps);
  const securityRisks = scoreSecurityRisks(deps);
  const sizeImpact = analyzeSizes(deps);
  const recommendations = generateRecommendations(unused, unmaintained, securityRisks);

  return { unused, unmaintained, securityRisks, sizeImpact, recommendations };
}

export function formatResults(result: AnalysisResult, json: boolean): string {
  if (json) return JSON.stringify(result, null, 2);

  const lines: string[] = [];
  lines.push("");
  lines.push("  depcheckai — Dependency Analysis");
  lines.push("  ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");

  if (result.unused.length > 0) {
    lines.push("");
    lines.push(`  ⚠️  Unused Dependencies (${result.unused.length})`);
    lines.push(`  ${"─".repeat(40)}`);
    for (const name of result.unused) {
      lines.push(`  • ${name}`);
    }
  }

  if (result.unmaintained.length > 0) {
    lines.push("");
    lines.push(`  📦 Unmaintained (${result.unmaintained.length})`);
    lines.push(`  ${"─".repeat(40)}`);
    for (const { name, reason } of result.unmaintained) {
      lines.push(`  • ${name} — ${reason}`);
    }
  }

  if (result.securityRisks.length > 0) {
    lines.push("");
    lines.push(`  🔒 Security Risks (${result.securityRisks.length})`);
    lines.push(`  ${"─".repeat(40)}`);
    for (const { name, score, reason } of result.securityRisks) {
      const icon = score >= 7 ? "🔴" : score >= 4 ? "🟡" : "🟢";
      lines.push(`  ${icon} ${name} (${score}/10) — ${reason}`);
    }
  }

  if (result.sizeImpact.length > 0) {
    lines.push("");
    lines.push(`  📊 Size Impact (top 10)`);
    lines.push(`  ${"─".repeat(40)}`);
    for (const { name, size } of result.sizeImpact.slice(0, 10)) {
      lines.push(`  • ${name} — ${size}`);
    }
  }

  lines.push("");
  lines.push(`  💡 Recommendations`);
  lines.push(`  ${"─".repeat(40)}`);
  for (const rec of result.recommendations) {
    lines.push(`  → ${rec}`);
  }
  lines.push("");

  if (result.unused.length === 0 && result.unmaintained.length === 0 && result.securityRisks.length === 0) {
    lines.push("  ✅ No issues found — dependencies look clean!");
    lines.push("");
  }

  return lines.join("\n");
}

export function removeUnused(dir: string, unused: string[], pkg: PackageJson): void {
  for (const name of unused) {
    if (pkg.dependencies?.[name]) {
      delete pkg.dependencies[name];
    }
    if (pkg.devDependencies?.[name]) {
      delete pkg.devDependencies[name];
    }
  }
  const pkgPath = path.join(dir, "package.json");
  fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2) + "\n");
}
