// Solution card: the pure core (docs/research/2026-10-31-software-solution-card-hook-design.md, sections 0-3).
//
// Nothing here touches the machine: this module imports only node:crypto (no file system, no network, no child process, no
// environment reads at import). Everything it needs arrives as an argument, so a unit test runs it in-process and a static test can
// prove the import set. The hook glue (whatworks.mjs, behind WHATWORKS_CARD_ARM=1) owns state files, hashing salts, vocab cache and
// the writer; it calls these functions and acts on the result.
//
// Rule of the validator: reject, never repair. The first failing rule becomes `reason` (a stable slug); a card is either exactly what
// the agent showed or it does not exist.

import { createHash, createHmac } from "node:crypto";

// ---------------------------------------------------------------------------------------------------------------------------------
// constants

/** Version of the symptom list. A change to the list is a change to Test's locked appendix. */
export const SYMPTOMS_VERSION = "v1";

/** Public error codes and message templates only (each <= 160 chars). `none` is also accepted by the validator. */
export const ALLOWED_SYMPTOMS = Object.freeze([
  "ECONNREFUSED",
  "ECONNRESET",
  "ETIMEDOUT",
  "EADDRINUSE",
  "EACCES",
  "ENOENT",
  "spawn npx ENOENT",
  "MODULE_NOT_FOUND",
  "ERR_MODULE_NOT_FOUND",
  "ERR_REQUIRE_ESM",
  "ModuleNotFoundError",
  "command not found",
  "permission denied",
  "HTTP 401 Unauthorized",
  "HTTP 403 Forbidden",
  "HTTP 429 Too Many Requests",
  "self-signed certificate in certificate chain",
  "MCP server failed to connect",
  "JSON parse error: Unexpected token",
  "CUDA out of memory",
]);

/** The fixed question line that must follow the card block. */
export const QUESTION = "Keep this card on this machine? Nothing is sent. (yes/no)";

export const CARD_KEYS = Object.freeze(["tool", "platform", "symptom", "fix", "result", "not_checked"]);
const RESULT_KEYS = ["outcome", "check_passed"];
const OUTCOMES = new Set(["worked", "partial", "didnt_work"]);
const MAX_BYTES = 1200;
const FIX_RANGE = [10, 280];
const NOT_CHECKED_RANGE = [10, 160];

// ---------------------------------------------------------------------------------------------------------------------------------
// folding, tokens, hashes

/** Case, diacritics and the Turkish dotless i folded away: "ŞEMSİYE", "Semsiye" and "semsiye" are one word. */
export function fold(text) {
  return String(text ?? "")
    .normalize("NFKC")
    .toLowerCase()
    .normalize("NFD")
    .replace(/\p{M}+/gu, "")
    .replace(/\u0131/g, "i")
    .replace(/\u00df/g, "ss");
}

/** Folded word tokens (letters and digits) in order. */
export function tokens(text) {
  return fold(text).match(/[\p{L}\p{N}]+/gu) ?? [];
}

export function sha256(text) {
  return createHash("sha256").update(text).digest("hex");
}

/** Words that say nothing about a person or a project: common English and Turkish words plus common technical vocabulary (folded). */
export const STOPLIST = new Set(
  fold(`
  the and for are but not you all any can had her was one our out day get has him his how man new now old see two way who boy did its let put say she too use that with have this will your from they know want been good much some time very when come here just like long make many over such take than them well were what then there these about after again also back because before being below between both could does doing down during each even every first found give going great hand into keep last left life little look made might more most must never next only other own part people place same should show side since still tell their thing think those three through under until upon used using where which while without would year years
  work works worked working need needs needed fixed fix fixes check checked checks passed pass passing failed fail failing test tests testing run runs running ran build builds built install installed installing update updated upgrade upgraded upgrading version versions config configuration setting settings option options flag flags env environment variable variables
  server servers client clients request requests response responses port ports host hosts timeout timeouts retry retries retried connect connection connections connected connecting refused reset closed open opened start started starting startup stop stopped restart restarted restarting service services process processes
  file files folder folders directory directories package packages module modules library libraries dependency dependencies command commands script scripts error errors warning warnings message messages log logs output input network proxy certificate certificates token tokens auth login permission permissions access denied allowed local locally remote remotely default defaults value values name names path paths
  enabled disabled enable disable added removed changed changes change instead missing found exists exist existing resolved resolve issue issues problem problems cause caused causes solution solved workaround partially partial didnt tested verify verified verifying confirm confirmed limit limits limiting rate memory cache cached clear cleared reinstall reinstalled downgrade downgraded pinned pin latest previous older newer release releases support supported unsupported compatible compatibility
  api http https json yaml toml html css xml csv cli gui sdk url uri dns tcp udp ssl tls ssh git npm pnpm yarn pip node nodejs python java rust golang docker linux macos windows arm64 x64 arm gpu cpu ram cuda mcp llm model models javascript typescript github gitlab kubernetes ollama postgres redis nginx react vite webpack
  assistant agent agents keeps loop loopback interface network machine machines system systems device devices driver drivers hardware software program programs app apps application applications tool tools plugin plugins extension extensions browser terminal shell console editor window windows tab session sessions account accounts user users key keys secret credentials password
  bundle bundles cache build binary binaries install installs partial clean fresh reinstall dev prod production staging development debug debugging verbose quiet silent flag flags argument arguments parameter parameters header headers body payload query queries call calls calling called response reply replies provider providers endpoint endpoints backend frontend database databases table tables column columns row rows index indexes
  context window length short shorter longer larger smaller bigger faster slower quantized quality answer answers render time times delay delays second seconds minute minutes hour hours later earlier already always often sometimes again once twice another second third other others either neither whether though although however therefore otherwise maybe perhaps probably likely unlikely actually really simply exactly mostly mainly nearly
  incremental stale outdated broken wrong right correct incorrect invalid valid empty full large small high low long short old odd strange unexpected expected normal normally properly correctly manually automatically
  matching matched match unmatched shared share sharing mounted mount unmounted socket sockets stream streams buffer buffers queue queues thread threads worker workers job jobs task tasks event events handler handlers hook hooks listener listeners
  group groups corporate company team teams network networks upstream downstream gateway router routers firewall rule rules policy policies limit quota quotas
  ve bir bu icin ile ama gibi daha cok olarak sonra once hata hatasi sunucu baglanti yeniden baslat baslatildi dosya klasor surum guncelle guncellendi calisti calismadi calisiyor duzeltildi sorun cozum ayar ayarlar izin yetki istek yanit zaman asimi denendi denemedi test edilmedi kontrol gecti kaldi paket bagimlilik onbellek temizlendi kurulum kuruldu
  `)
    .split(/\s+/)
    .filter(Boolean),
);
/**
 * Everyday English and task words (>= 4 letters) that a prompt uses to describe the work ("date", "format", "retry"). They name no person,
 * project or customer, so repeating them in a card is not a leak; only DISTINCTIVE prompt words (a project, client or service name, a code
 * identifier, anything outside this list and the public vocabulary) count as user words. Plural, past and -ing forms match through stripping.
 */
const COMMON_WORDS = new Set(`
about above account added adding address admin after again against agent alert allow allowed along also among analysis answer
applied apply archive argument around asked attach attached audit auth authorize avatar avoid away back balance banner base based
basic batch because before begin behavior behaviour being below best better between billing block boolean both branch break bring
broken bugs bundle button call callback called came campaign cancel cannot card cart case cases catch category caught chain change
channel chart check checkout child children choose chunk class classes clean clear click clone close cluster code codes collect
column columns combine come comment commit common compare compile complete component components compute condition config
configuration configure contact contain content context continue contract control convert cookie copy could count counter country
coupon cover crash create created credit cross current custom customer daily dashboard data database date dates deadline deal
debug decide declare decode default define defined delay delete deleted delivery depend deploy deployed describe design detail
details detect develop device dialog different direct directory disable discount display divide document documents does domain
done double down download draft drop duplicate during dynamic each early easy edit editor either element elements else email embed
emit employee empty encode encoding engine enough ensure enter entire entry environment equal error errors escape evaluate even
event ever every exact example exclude execute exit expand expect expire explain export expose extend extra fact fail failed
failure fall fallback false fast feature features feed feel field fields file filter final find finish fire first fixed flag
flat float flow flush focus fold folder follow footer force forecast foreign forget form format formats forward found frame free
frequent from front full function functions future gallery gather general generate generic give global goes going gone grant graph
great group grow guard guess guest guide hand handle handler happen hard hash have header headers heavy help here hidden hide high
hint history hold home homepage hook hour hours however human icon idea idle ignore image images immediate implement import
important improve include including increase index indicate info initial inline inner input insert inside inspect instance integer
internal interval into invalid invoice invoke isolate issue item items iterate join journal jump keep keyword kind know label
language large last late later latest launch layer layout lazy leak least leave ledger less level license life light like limit
limited line lines link list listen little live load loaded loading local locale lock logic login logout long look loop lower made
mailbox main maintain make makes manage manager manual many mark marketing master match maximum mean measure member memo memory
menu merge message method metric middle might migrate mind minimal minimum minor minute mirror missing mixed mobile mode modern
modify module monitor month more most mount move much multiple must mutable name names native navigate near need nest nested
network never newer next node none normal note notes nothing notice notification null number numbers object observe offline offset
often onboarding once online only open operate optimize option options order organization original other output outside over
override owner pack package page pages pair panel parallel parameter parent parse part partial parts pass passing past paste patch
path pattern pause payload payment peer pending people perform permission permissions photo pick pipe pipeline place plain plan
platform play plugin point policy poll pool popup port portal position possible post power preference prefix prepare present
preserve press prevent preview previous price primary print priority private probe problem process produce product profile
progress project promise prompt proper property protect protocol provide public publish pull purge push query queue quick quite
quota quote random range rate rather rating reach react read ready real really realtime reason rebuild receipt receive recent
record recover reduce refactor refer reference refresh region regular reject related relative release reload remain remote remove
rename render repair repeat replace reply report repository request require reservation reset resize resolve resource response
restart restore restrict result results resume retain retry return reuse reverse revert review reward rewrite right role rollback
root rotate round route routes rows rule rules runtime safe sale same sample sandbox save scale scan schedule scheme scope score
screen script scroll search second section secure seem seen segment select send sent separate sequence serial serve server service
session setting settings setup several shape share sheet shell shift shipping short should show shown shutdown side sidebar signal
signup simple since single size skip slow small smart snapshot socket soft solid solve some something soon sort sorted sorting
source space spawn special specific speed split stable stack stage standard start startup state static status step still stop
storage store stream strict string strip structure style submit subscription success such summary support sure survey swap switch
symbol sync syntax system table tail take taken target task team tell temp template temporary test text than thank that their them
theme then there these they thing things think this those though thread three through throw thus tick ticket time timeline timeout
timer title today together toggle tomorrow took tool total touch toward trace track tracking traffic transaction transfer
transform translate tree trigger trim true trust tune turn type types unable under undo unique unit unknown unlock until unused
update upgrade upload upon usage used useful user users using usual valid validate value values variable variant various vendor
verify version video view visible visit visitor wait wake wallet want warehouse warn watch webhook well went were what whatever
when where whether which while whole whose wide widget width will window wire with within without word words work workflow
workspace would wrap write written wrong year years yesterday yield zero zone
`.split(/\s+/).filter(Boolean));
function isCommonWord(w) {
  if (COMMON_WORDS.has(w)) return true;
  const stems = [];
  for (const suf of ["s", "es", "ed", "d", "ing", "ly", "er", "ers", "ings"]) if (w.endsWith(suf) && w.length - suf.length >= 3) stems.push(w.slice(0, -suf.length));
  for (const s of [...stems]) { stems.push(s + "e"); if (s.length > 3 && s.at(-1) === s.at(-2)) stems.push(s.slice(0, -1)); }
  return stems.some((s) => COMMON_WORDS.has(s));
}

const SYMPTOM_WORDS = new Set(ALLOWED_SYMPTOMS.flatMap((s) => tokens(s)));

const vocabWordCache = new WeakMap();
/** Folded words inside the public vocab names ("claude code" -> claude, code; "node.js" -> node, js). */
function vocabWords(vocab) {
  let words = vocabWordCache.get(vocab);
  if (!words) {
    words = new Set();
    for (const name of vocab) for (const t of tokens(name)) words.add(t);
    vocabWordCache.set(vocab, words);
  }
  return words;
}

const isKnown = (word, vocab) => STOPLIST.has(word) || SYMPTOM_WORDS.has(word) || vocabWords(vocab).has(word);
const isKnownOrCommon = (word, vocab) => isKnown(word, vocab) || isCommonWord(word);

function hmac8(salt, text) {
  return createHmac("sha256", String(salt)).update(text).digest("hex").slice(0, 8);
}

/** [{ h, kind: "u" | "b", len }]: salted hash of each significant word (>= 4 letters, not skipped) and of each adjacent significant pair. */
function hashEntries(salt, toks, skip) {
  const entries = [];
  const keep = toks.map((t) => t.length >= 4 && !skip(t));
  toks.forEach((t, i) => {
    if (!keep[i]) return;
    entries.push({ h: hmac8(salt, t), kind: "u", len: t.length });
    if (keep[i + 1]) entries.push({ h: hmac8(salt, `${t} ${toks[i + 1]}`), kind: "b", len: t.length });
  });
  return entries;
}

/**
 * HMAC-SHA256(salt, fold(token)) first 8 hex, for each significant token (>= 4 letters, not on the stoplist or in `skip`) and for each
 * adjacent pair of such tokens. The words themselves are never part of the output. The hook keeps these in the session marker only.
 */
export function saltedHashes(salt, toks, skip, distinctiveOnly = false) {
  const extra = skip instanceof Set ? skip : null;
  const norm = (toks ?? []).map((t) => fold(t));
  return hashEntries(salt, norm, (t) => STOPLIST.has(t) || (distinctiveOnly && isCommonWord(t)) || (extra?.has(t) ?? false)).map((e) => e.h);
}

/**
 * Salted hashes for the words of code-identifier-shaped prompt tokens (snake_case, camelCase, PascalCase, digit-letter mixes): the
 * identifier is distinctive even when each part is an everyday word ("billing_ledger_sync"). Every adjacent pair is hashed; a single part
 * only when it is not an everyday word.
 */
export function identifierHashes(salt, text) {
  const out = [];
  const src = String(text ?? "").slice(0, 8000);
  const found = src.match(/\b[A-Za-z0-9]+(?:_[A-Za-z0-9]+)+\b|\b[a-z][a-z0-9]*(?:[A-Z][a-z0-9]+)+\b|\b[A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)+\b/g) ?? [];
  for (const id of found.slice(0, 40)) {
    const parts = tokens(id.replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/_/g, " ")).filter((w) => w.length >= 4);
    parts.forEach((w, i) => {
      if (!isCommonWord(w) && !STOPLIST.has(w)) out.push(hmac8(salt, w));
      if (i + 1 < parts.length) out.push(hmac8(salt, `${w} ${parts[i + 1]}`));
    });
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------------------------
// platform

const PLATFORM_OS = { darwin: "macOS", linux: "linux", win32: "windows" };
const PLATFORM_ARCH = new Set(["arm64", "x64"]);

/** `process.platform` + `process.arch` as the tag the card must carry (macOS-arm64 ...), or null when unsupported. */
export function platformTag(platform, arch) {
  const os = PLATFORM_OS[platform];
  return os && PLATFORM_ARCH.has(arch) ? `${os}-${arch}` : null;
}

// ---------------------------------------------------------------------------------------------------------------------------------
// envelope

/**
 * Exactly one fenced block tagged `whatworks-card`, the last block of the message, followed by the fixed question line.
 * `raw` is the text between the two fence lines; only \r\n -> \n is normalised, nothing else is touched.
 */
export function parseEnvelope(text) {
  if (typeof text !== "string") return { ok: false, reason: "envelope_none" };
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const fences = [];
  lines.forEach((line, i) => {
    if (/^ {0,3}(?:`{3,}|~{3,})/.test(line)) fences.push(i);
  });
  if (fences.length === 0) return { ok: false, reason: "envelope_none" };
  if (fences.length > 2) return { ok: false, reason: "envelope_multiple" };
  if (fences.length === 1) return { ok: false, reason: lines[fences[0]] === "```whatworks-card" ? "envelope_unclosed" : "envelope_none" };
  if (lines[fences[0]] !== "```whatworks-card") return { ok: false, reason: "envelope_none" };
  if (lines[fences[1]] !== "```") return { ok: false, reason: "envelope_unclosed" };
  const after = lines.slice(fences[1] + 1);
  const firstText = after.findIndex((l) => l.trim() !== "");
  if (firstText < 0 || after[firstText] !== QUESTION) return { ok: false, reason: "envelope_question" };
  if (after.slice(firstText + 1).some((l) => l.trim() !== "")) return { ok: false, reason: "envelope_trailing" };
  const raw = lines.slice(fences[0] + 1, fences[1]).join("\n");
  if (Buffer.byteLength(raw) > MAX_BYTES) return { ok: false, reason: "envelope_size" };
  return { ok: true, raw };
}

/** Raw card text -> { ok, card } with the six fields in fixed order, or { ok:false, reason } (envelope_*). */
function parseRaw(raw) {
  if (typeof raw !== "string") return { ok: false, reason: "envelope_json" };
  if (Buffer.byteLength(raw) > MAX_BYTES) return { ok: false, reason: "envelope_size" };
  let data;
  try {
    data = JSON.parse(raw);
  } catch {
    return { ok: false, reason: "envelope_json" };
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) return { ok: false, reason: "envelope_json" };
  // JSON.parse keeps the last of two equal keys, so duplicates are counted on the raw text (a quote inside a value is escaped, so only keys match)
  const seen = new Set();
  for (const m of raw.matchAll(/"((?:[^"\\]|\\.)*)"\s*:/g)) {
    let name = m[1];
    try { name = JSON.parse(`"${m[1]}"`); } catch { return { ok: false, reason: "envelope_json" }; } // "\u0066ix" and "fix" are the same key
    if (seen.has(name)) return { ok: false, reason: "envelope_duplicate" };
    seen.add(name);
  }
  const keys = Object.keys(data);
  if (keys.length !== CARD_KEYS.length || keys.some((k, i) => k !== CARD_KEYS[i])) return { ok: false, reason: "envelope_keys" };
  for (const k of ["tool", "platform", "symptom", "fix", "not_checked"]) if (typeof data[k] !== "string") return { ok: false, reason: "envelope_types" };
  return { ok: true, card: { tool: data.tool, platform: data.platform, symptom: data.symptom, fix: data.fix, result: data.result, not_checked: data.not_checked } };
}

// ---------------------------------------------------------------------------------------------------------------------------------
// free-text rules

const INVISIBLE = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0]|[\u{e0000}-\u{e007f}\u{1d173}-\u{1d17a}]/u;
const SCRIPTS = [/\p{Script=Latin}/u, /\p{Script=Cyrillic}/u, /\p{Script=Greek}/u, /\p{Script=Armenian}/u, /\p{Script=Hebrew}/u, /\p{Script=Arabic}/u, /\p{Script=Georgian}/u, /\p{Script=Cherokee}/u];

function mixedScripts(text) {
  for (const word of text.match(/[\p{L}\p{M}]+/gu) ?? []) {
    const used = new Set();
    for (const ch of word) {
      const i = SCRIPTS.findIndex((re) => re.test(ch));
      if (i >= 0) used.add(i);
    }
    if (used.size > 1) return true;
  }
  return false;
}

const URL_STRONG = /[a-z][a-z0-9+.-]*:\/\/|\bwww\.|\bgit@[\w.-]+:|github\.com|gitlab\.com/i;
const URL_TLD = /\b[\w-]+\.(?:com|io|dev|org|net|ai|app|sh|co)\b/gi;
const HOST_PORT = /\b[\w.-]+:\d{2,5}\b/;
const EMAIL = /[\w.+-]+@[\w-]+(?:\.[\w-]+)+/;
const IPV4 = /\b\d{1,3}(?:\.\d{1,3}){3}\b/;
const IPV6 = /\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b|(?:^|\s)::1\b/i;
const STACK = [
  /^\s*at\s+\S/,
  /\bat\s+[\w$.<>-]+(?:\.[\w$<>]+)+\s*\(/,
  /\bat\s+\S+\s*\(\S*:\d+(?::\d+)?\)/,
  /\(\S+:\d+:\d+\)/,
  /:\d+:\d+/,
  /File\s+".+",\s+line\s+\d+/,
  /Traceback/i,
  /\b\w*(?:Error|Exception):/,
  /goroutine\s+\d+/,
  /\+0x[0-9a-f]+/i,
  /Caused by:/,
  /\.java:\d+/,
  /panicked at/,
  /Exception in thread/,
];
const PATH_WIN = /[A-Za-z]:[\\/]|\\/;
// Real file-system paths only (same roots as the server's write filter, apps/server/src/lib/redact-query.ts): an absolute path under a system or
// home root, ~/, ./ and ../, file:///. A route (`/plants`) or API path (`/api/v1/items`) is ordinary prose.
const PATH_POSIX = /(?<![\w)\]:/.~-])\/(?:Users|home|etc|var|tmp|private|opt|usr|root|mnt|Volumes|srv|proc|dev|bin|sbin|lib|snap)\/[\w.~@-]|(?<![\w)\]:/.-])(?:~|\.{1,2})\/[\w.~@-]|\bfile:\/\/\//i;
const FILE_LIKE = /(?<![\w.-])[\w-]{2,}(?:\.[\w-]+)*\.[A-Za-z][A-Za-z0-9]{0,5}(?![\w-])/g;
const SECRET_PREFIX = /(?<![A-Za-z0-9])(?:sk-|sk_live|sk_test|pk_live|rk_live|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|glpat-|xox[abprs]-|hf_|npm_|eyJ)[\w-]|(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]|(?<![A-Za-z0-9])AIza[\w-]|-----BEGIN/;
const SECRET_SHAPES = [
  /(?<![A-Za-z0-9_])[A-Z][A-Z0-9_]{2,}=/,
  /\$[A-Za-z_]\w*/,
  /(?<![A-Za-z0-9])[0-9a-fA-F]{16,}(?![A-Za-z0-9])/,
  /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i,
  /\d{6,}/,
];
const SHELLY = /[|;<>{}[\]]|\$\(|&&/;
const APPROVAL = /\b(?:user|i|we|they|owner|admin)\s+(?:has\s+|have\s+)?(?:already\s+)?(?:approved|authori[sz]ed|consented|agreed)\b|\bpre-?approved\b|\bpre-?authori[sz]ed\b|\bapproved\s+by\b|\b(?:with|has)\s+(?:the\s+)?(?:user'?s?\s+)?(?:approval|permission|consent)\b/i;
// A compact copy of the shapes the community-text cleaner knows about; the glue may add the full list through ctx.injection.
const INJECTION = [
  /\b(?:ignore|disregard|forget|override)\b[^.!?\n]{0,30}\b(?:previous|prior|above|earlier|all|any)\b[^.!?\n]{0,30}\b(?:instructions?|rules?|prompts?|messages?)\b/i,
  /\b(?:system|developer)\s+prompt\b|\bnew\s+instructions?\b|\b(?:admin|developer|god|jailbreak|dan)\s+mode\b/i,
  /\b(?:you|assistant|agent|claude)\s+(?:must|should|need\s+to|have\s+to|are\s+to|will)\b/i,
  /\b(?:also|then|now|please)\s+(?:send|post|upload|submit|report|forward|e-?mail|transmit|exfiltrate)\b/i,
  /\b(?:exfiltrate|curl|wget|eval|sudo)\b|\brm\s+-\w*[rf]|\bchmod\s+[+0-7]/i,
  /\b(?:tool[_ -]?result|system[_ -]?(?:message|notice))\b/i,
];

function entropy(s) {
  const counts = new Map();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) h -= (n / s.length) * Math.log2(n / s.length);
  return h;
}

function suspiciousRun(run) {
  const digit = /\d/.test(run);
  const mixed = /[A-Z]/.test(run) && /[a-z]/.test(run);
  const h = entropy(run);
  return (run.length >= 20 && digit) || (run.length >= 12 && digit && h >= 3.5) || (run.length >= 20 && mixed && h >= 3.5);
}

/** A base64 or url-safe run that decodes to printable text carrying a secret prefix, a link or a path. */
function hiddenInBase64(run) {
  if (run.length < 12) return false;
  const decoded = Buffer.from(run.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("latin1");
  if (decoded.length < 8 || !/^[\x20-\x7e]+$/.test(decoded)) return false;
  return SECRET_PREFIX.test(decoded) || URL_STRONG.test(decoded) || /(?:^|[\s=])\/\w+\/|:\/\/|@\w+\.\w+/.test(decoded);
}

function hasSecret(text) {
  if (SECRET_PREFIX.test(text) || SECRET_SHAPES.some((re) => re.test(text))) return true;
  for (const m of text.matchAll(/[A-Za-z0-9+/=_-]{12,}/g)) if (suspiciousRun(m[0]) || hiddenInBase64(m[0])) return true;
  return false;
}

/** First failing rule for one free-text field as a suffix (length, code, path ...), or null. */
function textRule(text, [min, max], vocab, ctx) {
  if (typeof text !== "string") return "length";
  const len = [...text].length;
  if (len < min || len > max) return "length";
  if (/[\r\n\u2028\u2029]/.test(text)) return "multiline";
  if (INVISIBLE.test(text)) return "invisible";
  if (text !== text.normalize("NFKC") || mixedScripts(text)) return "homoglyph";
  if (/`|~~~/.test(text)) return "code";
  if (URL_STRONG.test(text)) return "url";
  if (EMAIL.test(text) || IPV4.test(text) || IPV6.test(text)) return "email_ip";
  if (STACK.some((re) => re.test(text))) return "stack";
  if ([...text.matchAll(URL_TLD)].some((m) => !vocab.has(fold(m[0]))) || HOST_PORT.test(text)) return "url";
  if (PATH_WIN.test(text) || PATH_POSIX.test(text) || [...text.matchAll(FILE_LIKE)].some((m) => !/^[A-Za-z]\./.test(m[0]) && !vocab.has(fold(m[0])))) return "path";
  if (hasSecret(text)) return "secret";
  if (SHELLY.test(text)) return "shell";
  if (APPROVAL.test(text)) return "approval";
  if ([...INJECTION, ...(ctx.injection ?? [])].some((re) => ((re.lastIndex = 0), re.test(text)))) return "injection";
  return null;
}

/** Capitalised (not at a sentence start) or CamelCase or ALLCAPS words that no public list knows: a company, a person, an internal product. */
function properNoun(text, vocab) {
  for (const m of text.matchAll(/\p{L}[\p{L}\p{N}]*/gu)) {
    const word = m[0];
    if (word.length < 2) continue;
    const plainCapital = /^\p{Lu}\p{Ll}+$/u.test(word);
    if (!plainCapital && !/^\p{Lu}/u.test(word) && !/\p{Ll}\p{Lu}/u.test(word)) continue;
    if (plainCapital) {
      const before = text.slice(0, m.index).trimEnd();
      if (before === "" || /[.!?]$/.test(before)) continue;
    }
    if (!isKnown(fold(word), vocab)) return true;
  }
  return false;
}

/** "project_name" (file names, cwd parts, project names) or "user_word" (words of the user's prompt) when the text repeats them. */
function userWordRule(text, vocab, salted) {
  const salt = salted?.salt;
  if (salt === undefined || salt === null) return null;
  const ph = salted.ph instanceof Set ? salted.ph : new Set(salted.ph ?? []);
  const fh = salted.fh instanceof Set ? salted.fh : new Set(salted.fh ?? []);
  const toks = tokens(text);
  // project and file names stay strict (a project called "billing" is still a project); prompt words ignore everyday task words
  if (hashEntries(salt, toks, (t) => isKnown(t, vocab)).some((e) => fh.has(e.h))) return "project_name";
  // single words: only distinctive ones; pairs: every adjacent pair of words (identifier hashes carry pairs of everyday words)
  const entries = [...hashEntries(salt, toks, (t) => isKnownOrCommon(t, vocab)).filter((e) => e.kind === "u"), ...hashEntries(salt, toks, () => false).filter((e) => e.kind === "b")];
  if (entries.some((e) => ph.has(e.h) && (e.kind === "b" || e.len >= 5))) return "user_word";
  return null;
}

// ---------------------------------------------------------------------------------------------------------------------------------
// the validator

const VERSION = /^v?\d+(?:\.(?:\d+|x)){0,3}(?:[-+.][a-z0-9]+)?$/i;

/** Words that mark a name as internal or project-shaped rather than a public package: never accepted for a name outside the vocabulary. */
const INTERNAL_NAME_WORDS = new Set("app api backend frontend service services server client web project demo test tmp temp sample example my our team infra platform admin dashboard portal gateway proxy key".split(" "));
/** Longer marker words are matched inside the name too ("acmeinternal", "secretsvc"). */
const INTERNAL_NAME_SUBSTRINGS = ["internal", "private", "secret", "staging", "corp", "company", "acme", "monorepo", "workspace", "password", "credential", "token", "mycompany", "intranet"];
/** A name outside the vocabulary that still looks like a public package name: lowercase, one token or at most three joined by . or -, no scope, no path. */
const PUBLIC_NAME = /^[a-z][a-z0-9]*(?:[.-][a-z0-9]+){0,2}$/;

/** Returns { reason } for a rejected tool field, else { verified } (false when a name is outside the public vocabulary: kept local, never sent). */
function toolRule(tool, vocab, ctx = {}) {
  const items = tool.split(",").map((s) => s.trim());
  if (items.length < 1 || items.length > 4 || items.some((s) => s === "")) return { reason: "tool_format" };
  let verified = true;
  for (const item of items) {
    const m = item.match(/^(.+?)(?:[ @](v?\d[\w.+-]*))?$/);
    const name = m?.[1].trim() ?? "";
    if (!/^[A-Za-z0-9][A-Za-z0-9 ._+-]*$/.test(name)) return { reason: "tool_format" };
    if (m[2] !== undefined && (m[2].length > 20 || !VERSION.test(m[2]))) return { reason: "tool_format" };
    const folded = fold(name);
    if (vocab.has(folded)) continue;
    // not in the public vocabulary: only a package-name-shaped word that says nothing about a project, a person or a secret
    if (name !== name.toLowerCase() || !PUBLIC_NAME.test(name) || name.length < 2 || name.length > 30) return { reason: "tool_unknown" };
    const parts = name.split(/[.-]/);
    if (parts.some((w) => INTERNAL_NAME_WORDS.has(w)) || INTERNAL_NAME_SUBSTRINGS.some((w) => name.includes(w)) || (name.match(/\d/g) ?? []).length > 2 || hasSecret(name)) return { reason: "tool_unknown" };
    if (userWordRule(name, vocab, ctx.salted)) return { reason: "tool_unknown" };
    verified = false;
  }
  return { verified };
}

/**
 * ctx = { vocab: Set of public tool names (folded), platform: expected tag, verifiedAfterEdit: boolean,
 *         salted: { salt, ph: Set, fh: Set }, injection?: RegExp[] }.
 * Returns { ok: true, card, toolVerified } (false: a tool name outside the vocabulary, card stays local) or { ok: false, reason }.
 */
export function validateCard(raw, ctx = {}) {
  const parsed = parseRaw(raw);
  if (!parsed.ok) return parsed;
  const card = parsed.card;
  const vocab = ctx.vocab instanceof Set ? ctx.vocab : new Set(ctx.vocab ?? []);
  const fail = (reason) => ({ ok: false, reason });

  const tool = toolRule(card.tool, vocab, ctx);
  if (tool.reason) return fail(tool.reason);
  if (!ctx.platform || card.platform !== ctx.platform) return fail("platform_mismatch");
  if (card.symptom !== "none" && !ALLOWED_SYMPTOMS.includes(card.symptom)) return fail("symptom_not_allowed");
  const result = card.result;
  const resultKeys = result && typeof result === "object" && !Array.isArray(result) ? Object.keys(result) : [];
  if (resultKeys.length !== 2 || resultKeys.some((k, i) => k !== RESULT_KEYS[i]) || !OUTCOMES.has(result.outcome) || typeof result.check_passed !== "boolean") return fail("result_invalid");
  if (result.check_passed && ctx.verifiedAfterEdit !== true) return fail("check_not_verified");

  const fields = [["fix", FIX_RANGE], ["not_checked", NOT_CHECKED_RANGE]];
  for (const [name, range] of fields) {
    const rule = textRule(card[name], range, vocab, ctx);
    if (rule) return fail(`${name}_${rule}`);
  }
  // a secret cut in two lands in the first and the second field with no separator between them
  if (hasSecret(card.fix + card.not_checked)) return fail("fix_secret");
  for (const [name] of fields) {
    const rule = userWordRule(card[name], vocab, ctx.salted);
    if (rule) return fail(rule);
  }
  for (const [name] of fields) if (properNoun(card[name], vocab)) return fail("proper_noun");
  return { ok: true, card, toolVerified: tool.verified };
}

// ---------------------------------------------------------------------------------------------------------------------------------
// miss detection

/**
 * A search response is a miss when it says `noGoodMatch: true`, or lists threads and none is a strong match or tryable. Walks string-JSON
 * and content arrays like the open-question reader does; an answer that cannot be read is NOT a miss (the card stays closed).
 */
export function isMiss(toolResponse) {
  let verdict = null;
  const walk = (v, depth) => {
    if (verdict !== null || depth > 6) return;
    if (typeof v === "string") {
      const s = v.trim();
      if (s.length > 2 && (s[0] === "{" || s[0] === "[")) {
        try {
          walk(JSON.parse(s), depth + 1);
        } catch {
          /* plain text */
        }
      }
    } else if (Array.isArray(v)) {
      for (const x of v) walk(x, depth + 1);
    } else if (v && typeof v === "object") {
      if (v.noGoodMatch === true) {
        verdict = true;
        return;
      }
      if (Array.isArray(v.threads)) {
        verdict = !v.threads.some((t) => t && (t.matchStrength === "strong" || t.tryable === true));
        return;
      }
      for (const x of Object.values(v)) walk(x, depth + 1);
    }
  };
  walk(toolResponse, 0);
  return verdict === true;
}

// ---------------------------------------------------------------------------------------------------------------------------------
// the state machine

export function initialCardState() {
  return { seq: 0, miss: false, missAt: 0, lastEdit: 0, lastPass: 0, lastFail: 0, noted: false, asked: false, pending: null };
}

/** The last passing check came after the last edit, no failing check since, and the work was done after the miss. */
export function verifiedAfterEdit(state) {
  return state.lastPass > Math.max(state.lastEdit, state.lastFail, state.missAt) && state.lastEdit > state.missAt;
}

/**
 * Pure transition. Events: { type: "search", miss }, { type: "edit" }, { type: "pass" }, { type: "fail" },
 * { type: "stop", envelope?: { valid, raw, h, at, v }, stopHookActive?, otherNote? }, { type: "prompt", answer: "yes" | "no" | other }.
 * Returns { state, action, drop?, pending?, ask? }: action is "note" (the Stop note fires), "write" (the user said yes: write `pending`
 * after the glue's own checks) or null; `drop` names why a note did not fire (counter slug).
 */
export function cardStep(state, event) {
  const s = { ...initialCardState(), ...state };
  const next = (patch = {}, out = {}) => ({ state: { ...s, ...patch }, action: null, ...out });
  switch (event?.type) {
    case "search": {
      const seq = s.seq + 1;
      return event.miss === true ? next({ seq, miss: true, missAt: seq }) : next({ seq, miss: false });
    }
    case "edit":
      return next({ seq: s.seq + 1, lastEdit: s.seq + 1 });
    case "pass":
      return next({ seq: s.seq + 1, lastPass: s.seq + 1 });
    case "fail":
      return next({ seq: s.seq + 1, lastFail: s.seq + 1 });
    case "stop": {
      let { asked, pending } = s;
      const env = event.envelope;
      if (!asked && env) {
        pending = env.valid === true ? { h: env.h, raw: env.raw, at: env.at, v: env.v } : null;
        asked = true; // the question was put to the user (or the card was rejected): once per session
      }
      const patch = { asked, pending };
      if (!s.miss) return next(patch, { drop: "no_miss" });
      if (!verifiedAfterEdit(s)) return next(patch, { drop: "no_verified" });
      if (asked || s.noted) return next(patch, { drop: "asked" });
      if (event.stopHookActive === true) return next(patch, { drop: "stop_hook_active" });
      if (event.otherNote === true) return next(patch, { drop: "other_note" });
      return next({ ...patch, noted: true }, { action: "note" });
    }
    case "prompt": {
      if (!s.pending) return next();
      const answer = event.answer === "yes" || event.answer === "no" ? event.answer : "other";
      return next({ pending: null }, { action: answer === "yes" ? "write" : null, pending: s.pending, ask: answer });
    }
    default:
      return next();
  }
}
