// Local-only, dependency-free repo overlap check. No network, logging or state writes.
// Fail OPEN with a warning when a scan is partial: blocking on a slow/huge repo
// would silently disable every product write for users with big projects. This is
// a best-effort privacy aid alongside server secret/path filters and the user's
// approval of the exact text. A false negative risks a paste the user still sees
// and approves; a false positive by timeout costs every write.
import { execFile } from "node:child_process";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from "node:fs";
import { isAbsolute, join, resolve, sep } from "node:path";
import { promisify } from "node:util";

const git = promisify(execFile);
const DEFAULT_LIMITS = Object.freeze({ maxFiles: 5000, maxBytes: 32 * 1024 * 1024, maxFileBytes: 262144, wallMs: 1500 });
const WINDOW = 80;
const BASE = 257;
let power = 1;
for (let i = 1; i < WINDOW; i++) power = Math.imul(power, BASE) >>> 0;
const normalise = (text) => text.trim().replace(/\s+/g, " ");
const lines = (text) => text.split(/\r\n?|\n/).map(normalise);
const skipped = (path) => /(?:^|\/)(?:package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$|\.lock$|\.min\.js$|\.map$/.test(path);

// Constant-width rolling hash: O(body length + total scanned bytes), with real
// substring verification on hash hits. Distinct shingles avoid duplicate work.
function windows(text, visit) {
  if (text.length < WINDOW) return false;
  let hash = 0;
  for (let i = 0; i < WINDOW; i++) hash = (Math.imul(hash, BASE) + text.charCodeAt(i)) >>> 0;
  for (let start = 0; ; start++) {
    if (visit(hash, start)) return true;
    if (start + WINDOW >= text.length) return false;
    hash = (Math.imul(hash - Math.imul(text.charCodeAt(start), power), BASE) + text.charCodeAt(start + WINDOW)) >>> 0;
  }
}

/**
 * Compare only working-tree tracked files under cwd; all content stays in memory.
 * now is a clock function; limits overrides exist only for deterministic tests.
 * incomplete contains limit names (files/bytes/time), no-repo, or read/git-list.
 */
export async function checkRepoOverlap(text, { cwd, now = Date.now, limits = {} } = {}) {
  const started = now();
  if (text.length < 40) return { block: false };
  const cap = { ...DEFAULT_LIMITS, ...limits };
  const incomplete = new Set();
  let listing;
  try {
    ({ stdout: listing } = await git("git", ["ls-files", "-z"], {
      cwd, encoding: "buffer", timeout: Math.max(1, cap.wallMs), maxBuffer: 16 * 1024 * 1024,
    }));
  } catch (error) {
    if (error.killed || error.code === "ETIMEDOUT") return { block: false, incomplete: ["time"] };
    if (error.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER") return { block: false, incomplete: ["git-list"] };
    return { block: false, incomplete: ["no-repo"] };
  }
  if (!listing.length) return { block: false, incomplete: ["no-repo"] };

  const bodyLines = new Set(lines(text).filter((line) => line.length >= 12));
  const shingles = new Map();
  const body = normalise(text);
  windows(body, (hash, start) => {
    if (!shingles.has(hash)) shingles.set(hash, new Set());
    shingles.get(hash).add(body.slice(start, start + WINDOW));
    return false;
  });
  const root = resolve(cwd ?? process.cwd());
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  let filesRead = 0, bytesRead = 0;
  for (let offset = 0; offset < listing.length;) {
    const hit = [];
    if (filesRead >= cap.maxFiles) hit.push("files");
    if (bytesRead >= cap.maxBytes) hit.push("bytes");
    if (now() - started >= cap.wallMs) hit.push("time");
    if (hit.length) { for (const limit of hit) incomplete.add(limit); break; }

    const end = listing.indexOf(0, offset);
    if (end < 0) { incomplete.add("git-list"); break; }
    const pathBytes = listing.subarray(offset, end);
    offset = end + 1;
    let path;
    try { path = decoder.decode(pathBytes); } catch { continue; }
    const parts = path.split("/");
    if (isAbsolute(path) || parts.some((part) => part === ".." || part.toLowerCase() === ".git") || skipped(path)) continue;
    const file = resolve(root, path);
    if (!file.startsWith(root + sep)) continue;
    let fd;
    let buffer;
    try {
      // Do not follow tracked symlinks or replaced parent directories, including
      // links outside the project. Submodules/directories are not regular files.
      let parent = root;
      if (parts.slice(0, -1).some((part) => { parent = join(parent, part); return !lstatSync(parent).isDirectory(); })) continue;
      if (!lstatSync(file).isFile()) continue;
      fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      const stat = fstatSync(fd);
      if (!stat.isFile() || stat.size > cap.maxFileBytes) continue;
      if (stat.size > cap.maxBytes - bytesRead) { incomplete.add("bytes"); break; }
      filesRead++;
      buffer = Buffer.alloc(stat.size);
      let read = 0;
      while (read < buffer.length) {
        const count = readSync(fd, buffer, read, buffer.length - read, read);
        if (!count) break;
        read += count;
        bytesRead += count;
      }
      buffer = buffer.subarray(0, read);
    } catch { incomplete.add("read"); continue; }
    finally { if (fd !== undefined) closeSync(fd); }
    if (buffer.subarray(0, 8192).includes(0)) continue;
    const content = buffer.toString("utf8");
    let sum = 0;
    for (const line of new Set(lines(content))) {
      if (!bodyLines.has(line)) continue;
      if (line.length >= 40) return { block: true, reason: "line", matchedChars: line.length };
      sum += line.length;
    }
    const collapsed = normalise(content);
    if (windows(collapsed, (hash, start) => {
      const candidates = shingles.get(hash);
      if (!candidates) return false;
      for (const candidate of candidates) if (collapsed.startsWith(candidate, start)) return true;
      return false;
    })) return { block: true, reason: "run", matchedChars: WINDOW };
    if (sum >= 120) return { block: true, reason: "lines-sum", matchedChars: sum };
  }
  return incomplete.size ? { block: false, incomplete: [...incomplete] } : { block: false };
}
