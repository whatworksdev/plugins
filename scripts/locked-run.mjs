// The lock-verified directory for a cli_tool's checks (locked-dir design 2026-10-29, Test review 2026-10-29).
// No dependencies; imported by whatworks.mjs `verify`.
//
// A cli_tool check (`<bin> --version`) never runs in the project. The plugin:
//   1. re-validates the server's lockedRun (registry, bin, the lock files by exact name, the lock's contents, the checks)
//      and recomputes sha256(canonical lock) == lockHash; any mismatch: nothing is created or installed (exit code 127)
//   2. picks a temp root (os.tmpdir(), realpath) that is outside the project and not a shared writable dir without the
//      sticky bit, creates a fresh 0700 directory there (mkdir, never an existing path or symlink) and writes the files
//      with O_EXCL | O_NOFOLLOW; no .npmrc / pip.conf is ever written or read from it
//   3. installs from the lock with argv and no shell: `npm ci --ignore-scripts` (npm run by the running node, never from
//      PATH) with empty user/global config and the registry pinned; PyPI: `python3 -I -m venv` + `pip install --isolated
//      --require-hashes --no-deps --only-binary :all:` with the index pinned
//   4. every child gets an allow-listed environment (PATH = node's own dir + system dirs, HOME/TMPDIR inside the run
//      directory, the pinned package-manager settings): NODE_OPTIONS, PYTHONPATH, LD_PRELOAD, DYLD_*, BASH_ENV, ... and
//      every user npm_config_* / pip_* / uv_* never reach it
//   5. the binary is only <dir>/node_modules/.bin/<bin> or <dir>/.venv/bin/<bin>, its realpath a regular file inside
//      the installed tree; the only arguments are --version or --help
//   6. only numeric exit codes leave (127 = not run / could not start, 124 = timed out); the directory is removed with
//      a non-following rm at the end
//
// Stated limits (P3): the lock is at most 96 KB and 600 entries, but the bytes npm/pip download are not capped here;
// install 300 s, each check 120 s; two verifies at once get two different random directories; a cut network fails
// the install (127) and the directory is still removed. Install scripts never run, so a tool that needs them fails
// honestly. Windows is not supported (127). WHATWORKS_LOCKED_REGISTRY_TEST (tests only) may point the registry at a
// loopback http://127.0.0.1:<port>/ address and nothing else; the lock's integrity hashes still bind every tarball.

import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, closeSync, constants, existsSync, lstatSync, mkdirSync, openSync, readdirSync, realpathSync, rmSync, statSync, writeSync } from "node:fs";
import { devNull, tmpdir } from "node:os";
import { dirname, isAbsolute, join, sep } from "node:path";

export const OFFICIAL_REGISTRY = { npm: "https://registry.npmjs.org/", pypi: "https://pypi.org/simple/" };
export const LOCK_FILES = { npm: ["package.json", "package-lock.json"], pypi: ["requirements.txt"] };
export const MAX_LOCK_BYTES = 96 * 1024;
const MAX_LOCK_ENTRIES = 600;
const INSTALL_TIMEOUT_MS = 300_000;
const CHECK_TIMEOUT_MS = 120_000;
const BIN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const NPM_NAME = /^(@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/;
const NPM_VERSION = /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/;
const NPM_INTEGRITY = /^sha512-[A-Za-z0-9+/]{86}==$/;
const NPM_PATH = /^node_modules\/(@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*(\/node_modules\/(@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*)*$/;
const SPEC = /^[A-Za-z0-9 ._~^<>=|*@:/+-]{1,200}$/;
const PLATFORM = /^!?[a-z0-9_]{1,20}$/;
const BIN_TARGET = /^[A-Za-z0-9._/@-]{1,200}$/;
const PIP_LINE = /^[a-z0-9][a-z0-9-]*==[0-9][0-9A-Za-z.!+]{0,40} --hash=sha256:[0-9a-f]{64}$/;
const CHECK_FLAGS = new Set(["--version", "--help"]);
const LOCK_KEYS = new Set(["name", "version", "lockfileVersion", "requires", "packages"]);
const ENTRY_KEYS = new Set(["name", "version", "integrity", "dependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta", "optional", "peer", "inBundle", "hasInstallScript", "devOptional", "os", "cpu", "libc", "bin"]);
const SYSTEM_PATH = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

const fail = (reason) => ({ ok: false, reason });
const isObj = (v) => !!v && typeof v === "object" && !Array.isArray(v);
const hex = (s) => createHash("sha256").update(s, "utf8").digest("hex");
const inside = (child, parent) => child === parent || child.startsWith(parent.endsWith(sep) ? parent : parent + sep);

/** Same as the server's canonicalJson (content/recipe.ts): sorted keys, no whitespace. */
export function canonicalJson(v) {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  if (v && typeof v === "object") {
    return `{${Object.entries(v)
      .filter(([, x]) => x !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([k, x]) => `${JSON.stringify(k)}:${canonicalJson(x)}`)
      .join(",")}}`;
  }
  return JSON.stringify(v);
}

/** Same as the server's lockHashOf (content/auto-package/lock.ts): sha256 over [{path, sha256}] in path order. */
export function lockHashOf(files) {
  const sorted = [...files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0)).map((f) => ({ path: f.path, sha256: hex(f.content) }));
  return `sha256:${hex(canonicalJson(sorted))}`;
}

/** A lock file path from the server: only the exact lock file names of its registry (no directory, no `..`, no other file such as .npmrc or pip.conf). */
export function lockPathProblem(path, registry) {
  if (typeof path !== "string" || !path) return "a file path is not a string";
  if (/[\x00-\x1f\x7f]/.test(path)) return "a file path has a control character";
  if (path !== path.normalize("NFC")) return "a file path is not NFC";
  if (isAbsolute(path) || /^[A-Za-z]:/.test(path)) return "a file path is absolute";
  if (path.split(/[\\/]/).includes("..")) return "a file path climbs out (..)";
  if (/[\\/]/.test(path)) return "a file path has a directory";
  if (!LOCK_FILES[registry]?.includes(path)) return `${path.slice(0, 40)} is not a lock file of ${registry}`;
  return null;
}

/**
 * A dependency spec inside the lock: a registry range or tag ("^1.2.0", ">=1 <2", "1.x", "*", "latest") or a registry
 * alias ("npm:name@^1"). Anything with a scheme, path or host (git+https:, git+ssh:, github:, file:, link:,
 * workspace:, http(s) tarball URLs, user/repo shorthand) is not a registry source and is refused.
 */
const REGISTRY_RANGE = /^[A-Za-z0-9 ._~^<>=|*+-]{1,200}$/;
export function registrySpec(s) {
  if (typeof s !== "string" || !SPEC.test(s)) return false;
  if (REGISTRY_RANGE.test(s)) return true;
  const alias = /^npm:((?:@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*)@([A-Za-z0-9 ._~^<>=|*+-]{1,100})$/.exec(s);
  return !!alias && NPM_NAME.test(alias[1]);
}

function npmDeps(v) {
  if (v === undefined) return true;
  return isObj(v) && Object.entries(v).every(([k, s]) => NPM_NAME.test(k) && registrySpec(s));
}

/** Where npm finds dependency `dep` of the lock entry at `path`: its own node_modules, then each parent's, then the top. */
function lockHas(packages, path, dep) {
  let base = path;
  for (;;) {
    if (`${base ? `${base}/` : ""}node_modules/${dep}` in packages) return true;
    if (!base) return false;
    const at = base.lastIndexOf("node_modules/");
    base = at <= 0 ? "" : base.slice(0, at - 1);
  }
}

/** package.json: one exact registry dependency and nothing else (no scripts, overrides, workspaces, config). */
function npmProjectProblem(text) {
  let j;
  try {
    j = JSON.parse(text);
  } catch {
    return "package.json is not JSON";
  }
  if (!isObj(j) || !Object.keys(j).every((k) => ["name", "version", "private", "dependencies"].includes(k))) return "package.json has fields other than name, version, private, dependencies";
  const deps = Object.entries(j.dependencies ?? {});
  if (deps.length !== 1 || !NPM_NAME.test(deps[0][0]) || typeof deps[0][1] !== "string" || !NPM_VERSION.test(deps[0][1])) return "package.json must depend on exactly one package at an exact version";
  return null;
}

/** package-lock.json: registry versions with sha512 integrity only; no resolved URL, link, git, file or tarball source. */
function npmLockProblem(text, rootDeps) {
  let j;
  try {
    j = JSON.parse(text);
  } catch {
    return "package-lock.json is not JSON";
  }
  if (!isObj(j) || !Object.keys(j).every((k) => LOCK_KEYS.has(k)) || (j.lockfileVersion !== 2 && j.lockfileVersion !== 3) || !isObj(j.packages)) return "package-lock.json is not a v2/v3 lock";
  const paths = Object.keys(j.packages);
  if (paths.length - 1 > MAX_LOCK_ENTRIES) return "the lock has too many entries";
  const root = j.packages[""];
  if (!isObj(root) || canonicalJson(root.dependencies ?? {}) !== canonicalJson(rootDeps)) return "the lock's root does not match package.json";
  const rootMissing = Object.keys(rootDeps ?? {}).find((d) => !(`node_modules/${d}` in j.packages));
  if (rootMissing) return `dependency ${rootMissing.slice(0, 60)} is not in the lock`;
  for (const p of paths) {
    if (p === "") continue;
    const e = j.packages[p];
    if (!NPM_PATH.test(p) || !isObj(e)) return `unsupported lock path ${p.slice(0, 60)}`;
    const extra = Object.keys(e).find((k) => !ENTRY_KEYS.has(k));
    if (extra) return `${p.slice(0, 60)}: field ${extra.slice(0, 20)} is not allowed (resolved, link and other sources stay out)`;
    if (typeof e.version !== "string" || !NPM_VERSION.test(e.version)) return `${p.slice(0, 60)}: not a registry version`;
    if (e.name !== undefined && (typeof e.name !== "string" || !NPM_NAME.test(e.name))) return `${p.slice(0, 60)}: bad name`;
    if (e.inBundle !== true && !(typeof e.integrity === "string" && NPM_INTEGRITY.test(e.integrity))) return `${p.slice(0, 60)}: no sha512 integrity`;
    if (e.integrity !== undefined && !(typeof e.integrity === "string" && NPM_INTEGRITY.test(e.integrity))) return `${p.slice(0, 60)}: bad integrity`;
    if (!npmDeps(e.dependencies) || !npmDeps(e.optionalDependencies) || !npmDeps(e.peerDependencies)) return `${p.slice(0, 60)}: unsupported dependency`;
    // Every required dependency (and every non-optional peer) must be in the lock: a missing one would be resolved by
    // npm from the registry outside the lock's integrity, or by Node from a node_modules above the run directory.
    const optionalPeer = (d) => isObj(e.peerDependenciesMeta) && e.peerDependenciesMeta[d]?.optional === true;
    const missing = [...Object.keys(e.dependencies ?? {}), ...Object.keys(e.peerDependencies ?? {}).filter((d) => !optionalPeer(d))].find((d) => !lockHas(j.packages, p, d));
    if (missing) return `${p.slice(0, 60)}: dependency ${missing.slice(0, 60)} is not in the lock`;
    for (const k of ["os", "cpu", "libc"]) if (e[k] !== undefined && !(Array.isArray(e[k]) && e[k].every((x) => typeof x === "string" && PLATFORM.test(x)))) return `${p.slice(0, 60)}: bad ${k}`;
    if (e.bin !== undefined && !(isObj(e.bin) && Object.entries(e.bin).every(([k, t]) => BIN.test(k) && typeof t === "string" && BIN_TARGET.test(t) && !t.split("/").includes("..") && !t.startsWith("/")))) return `${p.slice(0, 60)}: bin points outside its package`;
  }
  return null;
}

/** requirements.txt: `name==version --hash=sha256:<hex>` lines only (no -r, -e, --index-url, --extra-index-url, URL or path). */
function pipLockProblem(text) {
  const lines = text.split("\n").filter((l) => l !== "");
  if (!lines.length || lines.length > MAX_LOCK_ENTRIES) return "requirements.txt is empty or too long";
  const bad = lines.find((l) => !PIP_LINE.test(l));
  return bad === undefined ? null : "requirements.txt has a line that is not `name==version --hash=sha256:...`";
}

/**
 * The server's lockedRun, checked again on this machine (the plugin does not trust the server's gate): shape, file
 * names, size, the recomputed lock hash, the lock's sources, and the checks (`[<bin>, --version|--help]` only).
 */
export function validateLockedRun(lr, criteria = []) {
  if (!isObj(lr)) return fail("no lockedRun");
  const registry = lr.registry;
  if (registry !== "npm" && registry !== "pypi") return fail("unknown registry");
  if (typeof lr.bin !== "string" || !BIN.test(lr.bin)) return fail("bad bin name");
  if (typeof lr.lockHash !== "string" || !/^sha256:[0-9a-f]{64}$/.test(lr.lockHash)) return fail("bad lockHash");
  if (!Array.isArray(lr.files) || lr.files.length !== LOCK_FILES[registry].length) return fail("wrong number of lock files");
  const seen = new Set();
  let size = 0;
  for (const f of lr.files) {
    if (!isObj(f) || typeof f.content !== "string") return fail("a lock file has no text content");
    const problem = lockPathProblem(f.path, registry);
    if (problem) return fail(problem);
    if (seen.has(f.path)) return fail("a lock file appears twice");
    seen.add(f.path);
    size += Buffer.byteLength(f.content, "utf8");
  }
  if (size > MAX_LOCK_BYTES) return fail("the lock is larger than 96 KB");
  const files = lr.files.map((f) => ({ path: f.path, content: f.content }));
  if (lockHashOf(files) !== lr.lockHash) return fail("lock hash mismatch: the lock files do not match the card's lockHash");
  const byName = Object.fromEntries(files.map((f) => [f.path, f.content]));
  if (registry === "npm") {
    const p = npmProjectProblem(byName["package.json"]);
    if (p) return fail(p);
    const l = npmLockProblem(byName["package-lock.json"], JSON.parse(byName["package.json"]).dependencies);
    if (l) return fail(l);
  } else {
    const p = pipLockProblem(byName["requirements.txt"]);
    if (p) return fail(p);
  }
  if (!Array.isArray(lr.checks) || !lr.checks.length || lr.checks.length > 8) return fail("no checks");
  const indexes = new Set();
  const checks = [];
  for (const c of lr.checks) {
    if (!isObj(c) || !Number.isInteger(c.index) || c.index < 0 || c.index >= criteria.length || indexes.has(c.index)) return fail("a check has a bad index");
    if (!Array.isArray(c.argv) || c.argv.length !== 2 || c.argv[0] !== lr.bin || !CHECK_FLAGS.has(c.argv[1])) return fail("a check is not `<bin> --version` or `<bin> --help`");
    indexes.add(c.index);
    checks.push({ index: c.index, args: [c.argv[1]] });
  }
  return { ok: true, run: { registry, bin: lr.bin, lockHash: lr.lockHash, files, checks } };
}

/** The registry the install uses: the official one; tests may point it at a loopback address only. */
export function registryUrl(registry, env = process.env) {
  const t = env.WHATWORKS_LOCKED_REGISTRY_TEST;
  if (typeof t === "string" && /^http:\/\/127\.0\.0\.1:\d{2,5}\/$/.test(t)) return registry === "npm" ? t : `${t}simple/`;
  return OFFICIAL_REGISTRY[registry];
}

const uid = () => (typeof process.getuid === "function" ? process.getuid() : -1);

/** The temp root: realpath of os.tmpdir(), outside the project, owned by this user or root, not shared-writable without the sticky bit. */
export function tempRoot(cwd, raw = tmpdir()) {
  if (typeof raw !== "string" || !isAbsolute(raw)) return fail("the temp directory is not an absolute path");
  let base;
  let st;
  try {
    base = realpathSync(raw);
    st = statSync(base);
  } catch {
    return fail("the temp directory does not exist");
  }
  if (!st.isDirectory()) return fail("the temp directory is not a directory");
  let project;
  try {
    project = realpathSync(cwd);
  } catch {
    project = cwd;
  }
  if (inside(base, project)) return fail("the temp directory is inside the project (TMPDIR)");
  if (inside(project, base)) return fail("the temp directory contains the project (TMPDIR is an ancestor of the working directory)");
  if (st.uid !== uid() && st.uid !== 0) return fail("the temp directory belongs to another user");
  if (st.mode & 0o022 && !(st.mode & 0o1000)) return fail("the temp directory is writable by others without the sticky bit");
  const planted = ancestorConfig(base);
  if (planted) return fail(`the temp directory or a folder above it holds ${planted} (Node or Python would read it from the run directory)`);
  return { ok: true, base };
}

/**
 * Files that Node's module lookup (node_modules in every ancestor), npm (package.json / .npmrc above the prefix) or
 * Python (pyvenv.cfg, pip.conf, sitecustomize / usercustomize) could pick up from a folder ABOVE the run directory.
 */
export const ANCESTOR_MARKERS = ["node_modules", "package.json", "pyvenv.cfg", ".npmrc", "pip.conf", "sitecustomize.py", "sitecustomize", "usercustomize.py", "usercustomize"];

/** The first marker found in `dir` or any ancestor up to the filesystem root, as "<path>", or null. */
export function ancestorConfig(dir) {
  for (let d = dir; ; d = dirname(d)) {
    for (const name of ANCESTOR_MARKERS) {
      try {
        lstatSync(join(d, name));
        return join(d, name);
      } catch {}
    }
    if (dirname(d) === d) return null;
  }
}

/** A new 0700 run directory: mkdir (fails on an existing path or a symlink), then mode, owner and type checked on the path itself. */
export function createRunDir(base, name = randomBytes(16).toString("hex")) {
  const dir = join(base, `whatworks-run-${name}`);
  try {
    mkdirSync(dir, { mode: 0o700 });
  } catch (e) {
    return fail(e?.code === "EEXIST" ? "the run directory already exists (or is a symlink)" : "could not create the run directory");
  }
  chmodSync(dir, 0o700);
  const st = lstatSync(dir);
  if (st.isSymbolicLink() || !st.isDirectory()) return fail("the run directory is not a plain directory");
  if (st.uid !== uid() || (st.mode & 0o777) !== 0o700) return fail("the run directory is not private (0700, this user)");
  if (readdirSync(dir).length) return fail("the run directory is not empty");
  return { ok: true, dir };
}

const writeNew = (file, content) => {
  const fd = openSync(file, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
  try {
    writeSync(fd, content);
  } finally {
    closeSync(fd);
  }
};

/** The lock files (server content, already validated) plus the plugin's own empty config, in a fresh run dir. */
export function writeRunFiles(dir, files) {
  for (const f of files) {
    if (lockPathProblem(f.path, f.path === "requirements.txt" ? "pypi" : "npm")) throw new Error("bad lock path");
    writeNew(join(dir, f.path), f.content);
  }
  const ww = join(dir, ".ww");
  mkdirSync(ww, { mode: 0o700 });
  for (const d of ["home", "tmp", "cache"]) mkdirSync(join(ww, d), { mode: 0o700 });
  writeNew(join(ww, "npmrc-user"), "");
  writeNew(join(ww, "npmrc-global"), "");
  const names = readdirSync(dir).sort();
  const want = [".ww", ...files.map((f) => f.path)].sort();
  if (names.join("\n") !== want.join("\n")) throw new Error("unexpected files in the run directory");
}

/** System tools by absolute path, never from PATH: the running node, the npm next to it, python3 from fixed system places. */
export function systemTools(cwd, execPath = process.execPath) {
  let project;
  try {
    project = realpathSync(cwd);
  } catch {
    project = cwd;
  }
  const outside = (p) => project === sep || !inside(p, project);
  let node;
  try {
    node = realpathSync(execPath);
  } catch {
    return fail("node not found");
  }
  if (!outside(node)) return fail("node runs from inside the project");
  let npmCli = null;
  for (const prefix of [dirname(dirname(node)), dirname(dirname(execPath))]) {
    try {
      const p = realpathSync(join(prefix, "lib/node_modules/npm/bin/npm-cli.js"));
      if (statSync(p).isFile() && outside(p)) {
        npmCli = p;
        break;
      }
    } catch {}
  }
  let python3 = null;
  for (const p of ["/usr/bin/python3", "/usr/local/bin/python3", "/opt/homebrew/bin/python3"]) {
    try {
      if (statSync(p).isFile() && outside(realpathSync(p))) {
        python3 = p;
        break;
      }
    } catch {}
  }
  const path = [dirname(node), ...SYSTEM_PATH];
  if (!path.every((p) => isAbsolute(p) && outside(p))) return fail("PATH would include the project");
  return { ok: true, node, npmCli, python3, path };
}

/** The whole child environment (an allow-list: nothing from the caller's environment is copied). */
export function lockedEnv(dir, registry, pathDirs, reg) {
  const ww = join(dir, ".ww");
  if (!pathDirs.every((p) => isAbsolute(p) && !inside(p, dir))) throw new Error("bad PATH entry");
  const env = { PATH: pathDirs.join(":"), HOME: join(ww, "home"), TMPDIR: join(ww, "tmp"), LANG: "C", LC_ALL: "C" };
  if (registry === "npm") {
    Object.assign(env, {
      npm_config_registry: reg,
      npm_config_userconfig: join(ww, "npmrc-user"),
      npm_config_globalconfig: join(ww, "npmrc-global"),
      npm_config_cache: join(ww, "cache"),
      npm_config_ignore_scripts: "true",
      npm_config_audit: "false",
      npm_config_fund: "false",
      npm_config_update_notifier: "false",
    });
  } else {
    Object.assign(env, { PIP_CONFIG_FILE: devNull, PIP_INDEX_URL: reg, PIP_NO_INPUT: "1", PIP_DISABLE_PIP_VERSION_CHECK: "1", PIP_CACHE_DIR: join(ww, "cache"), PYTHONNOUSERSITE: "1" });
  }
  return env;
}

/** The setup argv lists (shell: false, cwd = the run dir). */
export function installPlan(run, tools, dir, reg) {
  const ww = join(dir, ".ww");
  if (run.registry === "npm") {
    if (!tools.npmCli) return null;
    return [[tools.node, tools.npmCli, "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier", `--registry=${reg}`, `--userconfig=${join(ww, "npmrc-user")}`, `--globalconfig=${join(ww, "npmrc-global")}`, `--cache=${join(ww, "cache")}`]];
  }
  if (!tools.python3) return null;
  return [
    [tools.python3, "-I", "-m", "venv", join(dir, ".venv")],
    [join(dir, ".venv/bin/python"), "-I", "-m", "pip", "install", "--isolated", "--require-hashes", "--no-deps", "--only-binary", ":all:", "--no-input", "--disable-pip-version-check", "--index-url", reg, "-r", "requirements.txt"],
  ];
}

/** The binary: <dir>/node_modules/.bin/<bin> or <dir>/.venv/bin/<bin>; its realpath must be a regular file inside the installed tree. */
export function resolveBin(dir, registry, bin) {
  if (!BIN.test(bin)) return fail("bad bin name");
  const tree = join(dir, registry === "npm" ? "node_modules" : ".venv");
  const p = join(tree, registry === "npm" ? ".bin" : "bin", bin);
  let real;
  let root;
  try {
    lstatSync(p);
    root = realpathSync(tree);
    real = realpathSync(p);
  } catch {
    return fail("the bin was not installed");
  }
  if (!inside(root, dir) || !inside(real, root) || real === root) return fail("the bin points outside the installed tree");
  if (!statSync(real).isFile()) return fail("the bin is not a regular file");
  return { ok: true, path: real };
}

/** rm -r that never follows a symlink (Node's rm unlinks links); returns an error message or null. */
export function removeRunDir(dir) {
  try {
    rmSync(dir, { recursive: true, force: true, maxRetries: 2 });
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
  return existsSync(dir) ? "the run directory is still there" : null;
}

export const code = (r) => (r.error ? (r.error.code === "ETIMEDOUT" ? 124 : 127) : typeof r.status === "number" ? r.status : 127);

/**
 * Run the locked checks. Returns { results: [{ index, exitCode, stdout }], reason?, refusal?, cleanup? }. stdout stays on
 * this machine (the caller sends a hash and the exit codes only).
 * refusal "refused": the lock, a check, the temp directory or the environment was not accepted (a lock hash mismatch
 * among them): the card or the server may be wrong, so the agent must NOT run the checks by hand (couldnt_try).
 * refusal "could-not-run": a sound card that could not run here (install failed, e.g. no network; npm/python3 missing;
 * Windows): the card's manual path in a fresh temporary directory is allowed.
 */
export function runLocked(lockedRun, criteria, { cwd = process.cwd(), env = process.env, log = () => {} } = {}) {
  const v = validateLockedRun(lockedRun, criteria);
  const indexes = Array.isArray(lockedRun?.checks) ? lockedRun.checks.map((c) => c?.index).filter(Number.isInteger) : [];
  const notRun = (reason, refusal = "refused") => ({ reason, refusal, results: indexes.map((index) => ({ index, exitCode: 127, stdout: "" })) });
  if (!v.ok) return notRun(v.reason);
  if (process.platform === "win32") return notRun("the locked run is not supported on Windows", "could-not-run");
  const run = v.run;
  const root = tempRoot(cwd, tmpdir());
  if (!root.ok) return notRun(root.reason);
  const tools = systemTools(cwd);
  if (!tools.ok) return notRun(tools.reason);
  const reg = registryUrl(run.registry, env);
  const made = createRunDir(root.base);
  if (!made.ok) return notRun(made.reason);
  const dir = made.dir;
  let out;
  try {
    writeRunFiles(dir, run.files);
    const childEnv = lockedEnv(dir, run.registry, tools.path, reg);
    const plan = installPlan(run, tools, dir, reg);
    if (!plan) {
      out = notRun(run.registry === "npm" ? "npm was not found next to node" : "python3 was not found in a system location", "could-not-run");
    } else {
      log(`Installing ${run.registry} lock ${run.lockHash.slice(0, 19)}… in a new temporary directory (install scripts off).`);
      let installed = true;
      for (const argv of plan) {
        const r = spawnSync(argv[0], argv.slice(1), { cwd: dir, env: childEnv, shell: false, encoding: "utf8", timeout: INSTALL_TIMEOUT_MS, killSignal: "SIGKILL", maxBuffer: 16 * 1024 * 1024 });
        if (r.error || r.status !== 0) {
          installed = false;
          break;
        }
      }
      const bin = installed ? resolveBin(dir, run.registry, run.bin) : fail("the install failed (network or registry)");
      // A bin that escapes the installed tree is a hostile tree (refused); a failed install or a missing bin could not run.
      if (!bin.ok) out = notRun(bin.reason, /outside|regular file|bad bin/.test(bin.reason) ? "refused" : "could-not-run");
      else {
        out = {
          results: run.checks.map((c) => {
            const r = spawnSync(bin.path, c.args, { cwd: dir, env: childEnv, shell: false, encoding: "utf8", timeout: CHECK_TIMEOUT_MS, killSignal: "SIGKILL", maxBuffer: 4 * 1024 * 1024 });
            return { index: c.index, exitCode: code(r), stdout: r.stdout ?? "" };
          }),
        };
      }
    }
  } catch (e) {
    out = notRun(e instanceof Error ? e.message : String(e));
  } finally {
    const err = removeRunDir(dir);
    if (err) log(`Could not remove the temporary directory ${dir}: ${err}`);
    out = { ...(out ?? notRun("not run")), ...(err ? { cleanup: err } : {}) };
  }
  return out;
}
