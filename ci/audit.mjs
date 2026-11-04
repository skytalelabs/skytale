// The action's audit: the change's manifest diff, or every manifest in the
// repository, through the scanner's audit tool over its MCP stdio server.
// Each affected pin becomes a workflow annotation on the line that adds it,
// the totals go to the step summary, and the exit status follows fail-on.
// Plain Node.js, no dependencies: it runs on any runner that runs actions.
import { spawn, execFileSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { pathToFileURL } from "node:url";
import { createInterface } from "node:readline";
import { LockFollowUp } from "./lockdiff.mjs";

// The files whose lines name dependency pins: exactly the formats the
// scanner has a parser for (AUDIT_FORMATS_SUPPORTED). A file it cannot read
// is reported, not guessed at, so listing one it has no parser for buys an
// "unrecognised manifest" line rather than coverage.
export const MANIFESTS = [
  "*requirements*.txt", "constraints.txt", "poetry.lock", "uv.lock",
  "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock", "go.sum",
  "Gemfile.lock", "mix.lock", "pom.xml", "gradle.lockfile", "packages.lock.json",
  "composer.lock", "conan.lock", "vcpkg.json", "Manifest.toml", "pubspec.lock",
  "Package.resolved", "renv.lock", "*.project.freeze", "*.opam.locked",
  "*.spdx.json", "*.cdx.json",
];

const FAIL_ON = ["any", "high", "critical", "exploited", "never"];
const SEVERITY = ["", "low", "moderate", "medium", "high", "critical"];

// As git pathspecs: each name at the top of the tree or in any directory.
const PATHSPECS = MANIFESTS.map((g) => `:(glob)**/${g}`);

const rank = (severity) => Math.max(0, SEVERITY.indexOf((severity || "").toLowerCase()));

const git = (args, opts = {}) =>
  execFileSync("git", args, { encoding: "utf8", maxBuffer: 256 << 20, ...opts });

const tryGit = (args) => {
  try {
    return git(args, { stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch {
    return "";
  }
};

/** The commit the change is judged from: the merge base of `base` and HEAD,
 * fetching `base` when the checkout does not have it. "" when there is none. */
export function judgedFrom(base) {
  if (!base || /^0+$/.test(base)) return "";
  if (!tryGit(["cat-file", "-t", `${base}^{commit}`])) tryGit(["fetch", "--no-tags", "origin", base]);
  if (!tryGit(["cat-file", "-t", `${base}^{commit}`])) return "";
  const mergeBase = tryGit(["merge-base", base, "HEAD"]);
  if (mergeBase) return mergeBase;
  console.log(`::warning::No merge base with ${base} in this checkout (shallow clone?); ` +
    "diffing against it directly. Check out with fetch-depth: 0 for an exact result.");
  return base;
}

/** The id the scanner wraps its key file under, derived from the API key.
 * The scanner reads it from <home>/data/device_id ahead of the machine id,
 * so a home cached between jobs opens on any runner that holds the secret
 * and on none that does not. Written once: a later run keeps its keys. */
export const deviceIdFor = (apiKey) =>
  createHmac("sha256", apiKey).update("skytale-ci device id").digest("hex");

export function bindHome(home, apiKey) {
  const dir = join(home, "data");
  const path = join(dir, "device_id");
  if (existsSync(path)) return false;
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeFileSync(path, deviceIdFor(apiKey) + "\n", { mode: 0o600 });
  return true;
}

/** The audit tool over the scanner's MCP server on stdin and stdout. */
export class Scanner {
  constructor(bin) {
    this.proc = spawn(bin, [], { stdio: ["pipe", "pipe", "inherit"] });
    this.lines = createInterface({ input: this.proc.stdout })[Symbol.asyncIterator]();
    this.nextId = 0;
  }

  async start() {
    await this.request("initialize", {
      protocolVersion: "2025-06-18", capabilities: {},
      clientInfo: { name: "skytale-action", version: "1" },
    });
    this.write({ jsonrpc: "2.0", method: "notifications/initialized", params: {} });
  }

  write(msg) {
    this.proc.stdin.write(JSON.stringify(msg) + "\n");
  }

  async request(method, params) {
    const id = ++this.nextId;
    this.write({ jsonrpc: "2.0", id, method, params });
    for (;;) {
      const { value, done } = await this.lines.next();
      if (done) throw new Error("the scanner exited before it answered");
      const msg = JSON.parse(value);
      if (msg.id !== id) continue;
      if (msg.error) throw new Error(`the scanner refused the call: ${msg.error.message}`);
      return msg.result;
    }
  }

  async audit(args) {
    const result = await this.request("tools/call", { name: "audit", arguments: args });
    const text = result.content.map((c) => c.text || "").join("");
    if (result.isError) throw new Error(text);
    return JSON.parse(text);
  }

  close() {
    this.proc.stdin.end();
  }
}

const exploited = (advisory) => {
  const e = advisory.exploitation || {};
  return Boolean(e.kev || (e.ssvc && e.ssvc.active));
};

/** The affected pins of one report, at the file and line the diff gives,
 * or at `file` line 1 for a whole-file report. */
export function findings(report, file) {
  return (report.pins || []).filter((p) => p.status === "affected").map((p) => {
    const advisories = p.advisories || [];
    const severity = advisories.map((a) => a.severity || "").sort((a, b) => rank(b) - rank(a))[0] || "";
    return {
      file: p.file || file, line: p.line || 1, ecosystem: p.ecosystem, name: p.name,
      version: p.version, severity, exploited: advisories.some(exploited),
      advisories: advisories.map((a) => a.id), more: p.more_advisories || 0,
      fixed: (p.upgrade && p.upgrade.fixed) || "", via: p.via || [],
    };
  });
}

/** Every finding of the change, or of the repository. */
export async function auditAll(scanner, { from, readFile = (f) => readFileSync(f, "utf8"),
  log = console.log }) {
  const out = { findings: [], errors: 0, files: [] };
  const add = (report, file) => {
    out.findings.push(...findings(report, file));
    out.errors += report.summary.error;
  };
  const whole = async (file) => add(await scanner.audit({ manifest: readFile(file), filename: basename(file) }), file);
  if (from) {
    const diff = git(["diff", "--no-color", from, "HEAD", "--", ...PATHSPECS]);
    if (!diff.trim()) return out;
    const report = await scanner.audit({ diff });
    add(report, "");
    const followUp = new LockFollowUp({
      readHead: readFile, log,
      readBase: (path) => tryGit(["show", `${from}:${path}`]),
    });
    for (const f of (report.diff && report.diff.files) || []) {
      out.files.push(f.path);
      // A format read only as a whole document gets its own call, over the
      // entries the change touched when both versions can be compared.
      if (f.note && !f.pins) {
        const args = followUp.call(f.path);
        if (args) add(await scanner.audit(args), f.path);
      }
    }
  } else {
    out.files = git(["ls-files", "--", ...PATHSPECS])
      .split("\n").filter(Boolean);
    for (const file of out.files) await whole(file);
  }
  return out;
}

const escData = (s) => s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const escProp = (s) => escData(s).replace(/:/g, "%3A").replace(/,/g, "%2C");

export function annotation(f) {
  const level = rank(f.severity) >= rank("high") || f.exploited ? "error" : "warning";
  const title = `${f.name} ${f.version} (${f.ecosystem}): ${f.severity || "affected"}` +
    (f.exploited ? ", known exploited" : "");
  const more = f.more ? ` and ${f.more} more` : "";
  const fix = f.fixed ? `upgrade to ${f.fixed}` : "no fixed release";
  const via = f.via.length ? ` Pulled in by ${f.via.join(" > ")}.` : "";
  const where = f.file ? `file=${escProp(f.file)},line=${f.line},` : "";
  return `::${level} ${where}title=${escProp(title)}::` +
    escData(`${f.advisories.join(", ")}${more}: ${fix}.${via}`);
}

export function summary(out, scope) {
  const exploitedCount = out.findings.filter((f) => f.exploited).length;
  const lines = [
    "## Skytale Vulnerability Scanner", "",
    `${scope === "changed" ? "Pins this change adds" : "Every manifest in the repository"}: ` +
      `${out.findings.length} affected (${exploitedCount} known exploited), ` +
      `${out.errors} could not be checked, across ${out.files.length} manifest file(s). ` +
      "Every search left the runner encrypted; no package name was sent.",
  ];
  if (out.findings.length) {
    lines.push("", "| Pin | Where | Severity | Advisories | Upgrade to |", "|---|---|---|---|---|");
    for (const f of out.findings) {
      lines.push(`| ${f.name} ${f.version} (${f.ecosystem}) | ${f.file ? `${f.file}:${f.line}` : "-"} | ` +
        `${f.severity || "-"}${f.exploited ? ", exploited" : ""} | ${f.advisories.join(", ")} | ${f.fixed || "-"} |`);
    }
  }
  return lines.join("\n") + "\n";
}

/** 1 when a finding meets fail-on, 2 when a pin could not be checked, else 0. */
export function exitStatus(out, failOn) {
  if (failOn === "never") return 0;
  const fails = (f) => failOn === "any" || (failOn === "exploited" ? f.exploited
    : rank(f.severity) >= rank(failOn));
  if (out.findings.some(fails)) return 1;
  return out.errors ? 2 : 0;
}

async function main(env) {
  if (!env.SKYTALE_API_KEY) {
    throw new Error("No api-key given. Pass your Skytale API key from a secret: api-key: ${{ secrets.SKYTALE_API_KEY }}"
      + ". Install the scanner on any machine to register a key, then copy the api_key= line of ~/.skytale/config.");
  }
  const failOn = env.SVS_FAIL_ON || "any";
  if (!FAIL_ON.includes(failOn)) throw new Error(`fail-on must be one of ${FAIL_ON.join(", ")}`);
  const scope = env.SVS_SCOPE || (env.SVS_BASE && !/^0+$/.test(env.SVS_BASE) ? "changed" : "all");
  if (!["changed", "all"].includes(scope)) throw new Error("scope must be changed or all");
  let from = "";
  if (scope === "changed") {
    from = judgedFrom(env.SVS_BASE);
    if (!from) throw new Error(`scope changed needs a base commit; ${env.SVS_BASE || "none"} is not one here`);
  }
  bindHome(env.SKYTALE_HOME, env.SKYTALE_API_KEY);
  const scanner = new Scanner(env.SVS_BIN);
  let out;
  try {
    await scanner.start();
    out = await auditAll(scanner, { from });
  } finally {
    scanner.close();
  }
  for (const f of out.findings) console.log(annotation(f));
  const text = summary(out, scope);
  console.log(text);
  if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, text);
  if (env.GITHUB_OUTPUT) {
    appendFileSync(env.GITHUB_OUTPUT, `affected=${out.findings.length}\n` +
      `exploited=${out.findings.filter((f) => f.exploited).length}\n`);
  }
  if (out.errors) console.log(`::warning::${out.errors} pin(s) could not be checked.`);
  return exitStatus(out, failOn);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.env).then((code) => process.exit(code), (err) => {
    console.log(`::error::${escData(err.message)}`);
    process.exit(2);
  });
}
