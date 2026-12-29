import { existsSync, lstatSync, readlinkSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import ignore from "ignore";

export function decideWritePolicy(
  path: string,
  allowWrite: string[],
  denyWrite: string[],
  baseCwd: string = process.cwd(),
) {
  if (matchesPattern(path, denyWrite, baseCwd)) return "deny";
  if (allowWrite.length === 0 || !matchesPattern(path, allowWrite, baseCwd)) return "prompt";
  return "allow";
}

/**
 * Paths declared in `credentials.files`. The read/write/edit tools run in
 * pi's own process, outside the OS sandbox, so they would see a masked file's
 * real contents: they block every declared path. Bash runs inside the sandbox,
 * where mask mode substitutes the contents, so its pre-check only needs the
 * `deny` entries (`denyOnly`).
 */
export function credentialFilePaths(
  credentials: { files?: { path: string; mode: string }[] } | undefined,
  denyOnly = false,
): string[] {
  return (credentials?.files ?? [])
    .filter((file) => !denyOnly || file.mode === "deny")
    .map((file) => file.path);
}

/**
 * Expand `$VAR` and `${VAR}` in a path token extracted from a bash command.
 * Returns null when a referenced variable is unset — the token's real target
 * is unknowable pre-execution, so the caller should skip it and rely on the
 * OS sandbox as the backstop rather than prompt for a garbled path.
 */
export function expandCommandToken(token: string): string | null {
  let unresolved = false;
  const expanded = token.replace(/\$(?:\{(\w+)\}|(\w+))/g, (_, braced, bare) => {
    const value = process.env[braced ?? bare];
    if (value === undefined) {
      unresolved = true;
      return "";
    }
    return value;
  });
  return unresolved ? null : expanded;
}

/**
 * Read access follows the same precedence as the OS sandbox: the most specific
 * matching rule wins, and allowRead wins a tie. A denyRead entry inside an
 * allowed area (`.env` under `.`) is a hard deny; a broad one (`/Users`) only
 * means "not allowed", so paths outside every allow list are still prompted.
 */
export function decideReadPolicy(
  path: string,
  allowRead: string[],
  denyRead: string[],
  baseCwd: string = process.cwd(),
): "allow" | "deny" | "prompt" {
  const canonical = canonicalizePath(path, baseCwd);
  const specificity = (patterns: string[], kind: "allow" | "deny") => {
    // Match the whole list first, so gitignore negations (`!keep.pem`) apply.
    if (!matchesPattern(canonical, patterns, baseCwd)) return -1;
    return Math.max(
      ...patterns
        .filter((pattern) => matchesPattern(canonical, [pattern], baseCwd))
        .map((pattern) => patternSpecificity(canonical, pattern, kind, baseCwd)),
    );
  };
  const allow = specificity(allowRead, "allow");
  if (allow < 0) return "prompt";
  // A pattern in both lists is a tie, which allowRead wins.
  const denies = denyRead.filter((pattern) => !allowRead.includes(pattern));
  return specificity(denies, "deny") > allow ? "deny" : "allow";
}

const pathDepth = (path: string) => path.split("/").filter(Boolean).length;

/**
 * How deep a matching pattern reaches into the tree. A path pattern ranks by
 * its own depth. Globs and bare names (`*.pem`, `.env`) can match at many
 * depths, so they rank by side:
 *
 * - A deny ranks as deep as the entry it matched. Allowing `src` does not lift
 *   a ban on `*.pem` below it; only allowing that entry, or something inside
 *   it, does.
 * - An allow ranks just above the pattern's fixed base directory. Allowing
 *   `Library` does not re-open `vendor/Library` when `vendor` is denied.
 */
function patternSpecificity(
  path: string,
  pattern: string,
  kind: "allow" | "deny",
  baseCwd: string,
): number {
  const isGlob = pattern.includes("*");
  if (!isGlob) {
    const anchored = canonicalizePath(pattern, baseCwd);
    if (isWithin(path, anchored)) return 2 * pathDepth(anchored);
  }
  if (kind === "deny") return 2 * matchedDepth(path, pattern, baseCwd);
  if (!isGlob) return 2 * pathDepth(canonicalizePath(baseCwd)) + 1;
  const segments = resolveGlobPattern(pattern, baseCwd).at(-1)!.split("/");
  const base = segments.slice(
    0,
    segments.findIndex((segment) => segment.includes("*")),
  );
  return 2 * pathDepth(base.join("/")) + 1;
}

/** Depth of the shallowest ancestor of `path` (or `path` itself) that `pattern` matches. */
function matchedDepth(path: string, pattern: string, baseCwd: string): number {
  const segments = path.split("/").filter(Boolean);
  let matches: (ancestor: string) => boolean;
  if (isAnchoredPattern(pattern)) {
    const globs = resolveGlobPattern(pattern, baseCwd).map(globToRegExp);
    matches = (ancestor) => globs.some((glob) => glob.test(ancestor));
  } else {
    const cwd = canonicalizePath(baseCwd);
    const matcher = ignore().add(pattern);
    // The trailing slash marks a directory, for patterns such as `build/`.
    matches = (ancestor) =>
      ancestor !== cwd &&
      isWithin(ancestor, cwd) &&
      matcher.ignores(relative(cwd, ancestor) + (ancestor === path ? "" : "/"));
  }
  for (let depth = 1; depth < segments.length; depth++) {
    if (matches(`/${segments.slice(0, depth).join("/")}`)) return depth;
  }
  return segments.length;
}

export async function resolveWritePermission({
  path,
  allowWrite,
  denyWrite,
  baseCwd,
  prompt,
}: {
  path: string;
  allowWrite: string[];
  denyWrite: string[];
  baseCwd?: string;
  /** Shows the prompt and saves any grant; "allowed" means an earlier grant covers the path. */
  prompt: (path: string) => Promise<{
    action: "abort" | "allowed" | "session" | "project" | "global";
    value: string;
  }>;
}) {
  const policy = decideWritePolicy(path, allowWrite, denyWrite, baseCwd);
  if (policy !== "prompt") return { action: policy };

  const choice = await prompt(path);
  if (choice.action === "abort") return { action: "abort", value: choice.value };
  if (choice.action === "allowed") return { action: "allow" };
  return { action: "granted", value: choice.value };
}

/**
 * Extract hosts from literal http(s) URLs in a command, skipping userinfo
 * (`user:pass@`) and lowercasing. Hosts built from shell expansions
 * (`https://$HOST/`), single-label names (`localhost`) and IPv6 literals are
 * skipped; the OS sandbox proxy still enforces whatever is connected to.
 */
export function extractDomainsFromCommand(command: string): string[] {
  // The host is the leading run of hostname characters, so trailing shell
  // punctuation (`,` `;` `&&` `)`) ends it. A host that runs into `$`, `{`, `%`
  // or `_` is being built by an expansion and its real value is unknown.
  const urlRegex = /https?:\/\/(?:[^\s/?#@]*@)?([a-z0-9.-]+)(?![\w$%{.-])/gi;
  const domains = new Set<string>();
  let match: RegExpExecArray | null;
  while ((match = urlRegex.exec(command)) !== null) {
    const host = match[1]!.toLowerCase().replace(/\.+$/, "");
    if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host)) domains.add(host);
  }
  return [...domains];
}

export function domainMatchesPattern(domain: string, pattern: string): boolean {
  if (pattern === "*") return true;
  const host = domain.toLowerCase();
  const rule = pattern.toLowerCase();
  if (rule.startsWith("*.")) {
    const base = rule.slice(2);
    return host === base || host.endsWith("." + base);
  }
  return host === rule;
}

export function allowsAllDomains(allowedDomains: string[] | undefined): boolean {
  return allowedDomains?.includes("*") ?? false;
}

export function domainIsAllowed(domain: string, allowedDomains: string[]): boolean {
  return allowedDomains.some((pattern) => domainMatchesPattern(domain, pattern));
}

function expandPath(filePath: string, baseCwd: string = process.cwd()): string {
  // Relative entries resolve against the session cwd (baseCwd), not the pi
  // process cwd — these can differ when pi is embedded in a host process
  // (e.g. the pi-web UI) whose cwd is not the project directory.
  return resolve(baseCwd, filePath.replace(/^~(?=$|\/)/, homedir()));
}

/** Expand `${VAR}` references and a leading `~` in a config pattern string. */
export function expandEnvVars(pattern: string): string {
  return pattern
    .replace(/\$\{([^}]+)\}/g, (_, name) => process.env[name] ?? `\${${name}}`)
    .replace(/^~(?=$|\/)/, homedir());
}

export function expandPatternList(patterns: string[]): string[] {
  return patterns.map(expandEnvVars);
}

export function canonicalizePath(filePath: string, baseCwd: string = process.cwd()): string {
  return canonicalizeAbsolute(expandPath(filePath, baseCwd));
}

function lexists(path: string): boolean {
  try {
    lstatSync(path);
    return true;
  } catch {
    return false;
  }
}

// Above the macOS (32) and Linux (40) symlink limits, so a real chain resolves
// fully; anything longer fails with ELOOP when opened anyway.
const MAX_SYMLINK_HOPS = 64;

/**
 * Resolve symlinks in an absolute path, including links whose target does not
 * exist yet (writing through one creates the target, wherever it is) and
 * missing trailing components below the deepest existing ancestor.
 */
function canonicalizeAbsolute(absolutePath: string, hops = 0): string {
  try {
    return realpathSync.native(absolutePath);
  } catch {
    // Fall through: some component is missing or is a dangling/looping link.
  }
  const tail: string[] = [];
  let probe = absolutePath;
  while (!lexists(probe)) {
    const parent = dirname(probe);
    if (parent === probe) return absolutePath;
    tail.unshift(basename(probe));
    probe = parent;
  }
  try {
    return resolve(realpathSync.native(probe), ...tail);
  } catch {
    // probe exists but cannot be resolved: a dangling symlink (or a loop).
  }
  try {
    if (hops < MAX_SYMLINK_HOPS && lstatSync(probe).isSymbolicLink()) {
      const target = resolve(dirname(probe), readlinkSync(probe));
      return canonicalizeAbsolute(resolve(target, ...tail), hops + 1);
    }
  } catch {
    // Fall back to the unresolved path below.
  }
  return absolutePath;
}

const UNICODE_SPACES = /[  -   　]/g;
const NARROW_NO_BREAK_SPACE = " ";

/**
 * Mirror of pi's `resolveToCwd` (path-utils): the path a built-in file tool
 * will actually open for a given `path` argument. Must stay in sync with pi,
 * which also strips a leading `@`, normalizes Unicode spaces, expands `~`, and
 * accepts `file://` URLs.
 */
function piResolveToCwd(filePath: string, baseCwd: string): string {
  let normalized = filePath.replace(UNICODE_SPACES, " ");
  if (normalized.startsWith("@")) normalized = normalized.slice(1);
  if (normalized === "~") normalized = homedir();
  else if (normalized.startsWith("~/")) normalized = resolve(homedir(), normalized.slice(2));
  else if (normalized.startsWith("file://")) normalized = fileURLToPath(normalized);
  return resolve(baseCwd, normalized);
}

/** Mirror of pi's `resolveReadPath`: falls back to alternate spellings. */
function piResolveReadPath(filePath: string, baseCwd: string): string {
  const resolved = piResolveToCwd(filePath, baseCwd);
  if (existsSync(resolved)) return resolved;
  const nfd = resolved.normalize("NFD");
  const variants = [
    resolved.replace(/ (AM|PM)\./gi, `${NARROW_NO_BREAK_SPACE}$1.`),
    nfd,
    resolved.replace(/'/g, "’"),
    nfd.replace(/'/g, "’"),
  ];
  return variants.find((variant) => variant !== resolved && existsSync(variant)) ?? resolved;
}

/**
 * Canonical path for a built-in file tool's `path` argument, resolved the same
 * way pi resolves it. The tool_call hook checks this path and then passes it
 * back to the tool, so the file that is opened is the file that was checked.
 */
export function resolveToolPath(
  filePath: string,
  baseCwd: string,
  options: { readVariants?: boolean } = {},
): string {
  const resolved = options.readVariants
    ? piResolveReadPath(filePath, baseCwd)
    : piResolveToCwd(filePath, baseCwd);
  return canonicalizeAbsolute(resolved);
}

// Resolve a glob pattern to absolute form without expanding it.
//
// A glob without a "/" matches at any depth below baseCwd, like .gitignore
// (`*.pem` becomes `<cwd>/**/*.pem`); other globs are anchored at baseCwd. The
// static prefix before the first glob segment is returned both as written and
// with symlinks resolved, since paths are compared in canonical form and
// `/tmp` and `/var` are symlinks into `/private` on macOS.
export function resolveGlobPattern(pattern: string, baseCwd: string = process.cwd()): string[] {
  const absolute = expandPath(pattern.includes("/") ? pattern : `**/${pattern}`, baseCwd);
  const segments = absolute.split("/");
  const firstGlob = segments.findIndex((segment) => segment.includes("*"));
  const prefix = segments.slice(0, firstGlob).join("/") || "/";
  const canonicalPrefix = canonicalizePath(prefix, baseCwd);
  const canonical = [canonicalPrefix.replace(/\/$/, ""), ...segments.slice(firstGlob)].join("/");
  return canonical === absolute ? [absolute] : [absolute, canonical];
}

const GLOB_REGEX: Record<string, string> = {
  "**/": "(.*/)?",
  "**": ".*",
  "*": "[^/]*",
  "?": "[^/]",
};

/** Mirrors the sandbox runtime's globToRegex: `*` stays within a segment, `**` crosses them. */
function globToRegExp(glob: string): RegExp {
  const source = glob
    .replace(/[.^$+{}()|\\]/g, "\\$&")
    .replace(/\[([^\]]*?)$/g, "\\[$1")
    .replace(/\*\*\/|\*\*|\*|\?/g, (token) => GLOB_REGEX[token]!);
  return new RegExp(`^${source}$`);
}

/** True when `path` is `directory` or inside it. Both must be canonical. */
function isWithin(path: string, directory: string): boolean {
  return (
    path === directory || path.startsWith(directory.endsWith("/") ? directory : `${directory}/`)
  );
}

/**
 * True for patterns that name one place: absolute, `~`, or containing a `.` or
 * `..` segment (`./*.pem`, `../shared/*`), which gitignore syntax can't express.
 */
function isAnchoredPattern(pattern: string): boolean {
  return /^(?:\/|~(?=$|\/))/.test(pattern) || /(?:^|\/)\.\.?(?:\/|$)/.test(pattern);
}

/**
 * Matches a file path against a list of patterns. Anchored patterns are matched
 * against the canonical path, as directory prefixes or globs. Other relative
 * patterns are matched against the path relative to `baseCwd` using gitignore
 * semantics (via the `ignore` package), so entries like `.env` or `*.pem`
 * behave the way they would in a `.gitignore` file. Relative patterns without
 * a glob also match as path prefixes under `baseCwd`.
 */
export function matchesPattern(
  filePath: string,
  patterns: string[],
  baseCwd: string = process.cwd(),
): boolean {
  const absolutePath = canonicalizePath(filePath, baseCwd);
  const gitignorePatterns: string[] = [];
  for (const pattern of patterns) {
    const anchored = isAnchoredPattern(pattern);
    if (!anchored) gitignorePatterns.push(pattern);
    if (!pattern.includes("*")) {
      if (isWithin(absolutePath, canonicalizePath(pattern, baseCwd))) return true;
    } else if (
      anchored &&
      resolveGlobPattern(pattern, baseCwd).some((glob) => globToRegExp(glob).test(absolutePath))
    ) {
      return true;
    }
  }
  if (gitignorePatterns.length === 0) return false;

  const cwd = canonicalizePath(baseCwd);
  // ignore() throws on an empty path, which is the cwd itself.
  if (absolutePath === cwd || !isWithin(absolutePath, cwd)) return false;
  return ignore().add(gitignorePatterns).ignores(relative(cwd, absolutePath));
}

// ---------------------------------------------------------------------------
// Filesystem root guard

export const ROOT_RULE_MESSAGE =
  "Access to the filesystem root (/) cannot be granted while the sandbox is enabled. " +
  "If you really need it, add it to the sandbox config file manually.";

/** True when `path` is the filesystem root. */
export function isRootPath(path: string, baseCwd: string = process.cwd()): boolean {
  return canonicalizePath(path, baseCwd) === "/";
}

/**
 * True when an allow rule would cover the whole filesystem: `/`, or `/`
 * followed only by globs (`/*`, `/**`). Rules for the home directory are
 * ordinary rules and may be granted.
 */
export function isRootRule(rule: string, baseCwd: string = process.cwd()): boolean {
  const expanded = expandCommandToken(expandEnvVars(rule.trim())) ?? rule.trim();
  const absolute = expanded.startsWith("/");
  let base = expanded.replace(/(?:\/*\*+)+\/*$/, "").replace(/\/+$/, "");
  if (base === "") base = absolute ? "/" : ".";
  return isRootPath(base, baseCwd);
}

// ---------------------------------------------------------------------------
// Bash pre-check decisions

/**
 * How strictly bash commands are checked before they run:
 * - `strict`: every candidate path outside the read allow-list prompts.
 * - `tools` (default): paths in known file positions prompt; other path-shaped
 *   words prompt only when they exist on disk.
 * - `off`: no pre-check; the OS sandbox alone enforces policy.
 */
export type BashPathCheck = "strict" | "tools" | "off";
export const BASH_PATH_CHECK_LEVELS: readonly BashPathCheck[] = ["strict", "tools", "off"];

export type BashCandidateDecision =
  | "allow"
  | "prompt"
  | "deny-read"
  | "deny-write"
  | "credential"
  | "root";

/** Device files that are always safe to reference (`2>/dev/null`). */
const SAFE_DEVICE = /^\/dev\/(?:null|zero|random|urandom|full|stdin|stdout|stderr|tty|fd\/\d+)$/;

/**
 * Decide how one path referenced by a bash command is handled before it runs.
 *
 * Credential files, `denyWrite` matches, and reads that `denyRead` carves out
 * of an allowed area hard-block at every confidence.
 * Writes are otherwise left to the OS sandbox, whose `allowWrite` is already an
 * allow-list. Reads outside the read allow-list prompt, except that `/` is
 * never grantable (blocked when certain, ignored when the word was only
 * path-shaped) and, in `tools` mode, low-confidence words only prompt when
 * they name something that exists.
 */
export function decideBashCandidate(
  candidate: { path: string; access: "read" | "write"; confidence: "high" | "low" },
  options: {
    mode: BashPathCheck;
    readPaths: string[];
    denyRead?: string[];
    denyWrite: string[];
    credentialDeny: string[];
    cwd: string;
    exists?: (path: string) => boolean;
  },
): BashCandidateDecision {
  const { mode, readPaths, denyRead = [], denyWrite, credentialDeny, cwd } = options;
  const exists = options.exists ?? existsSync;
  if (mode === "off") return "allow";
  const canonical = canonicalizePath(candidate.path, cwd);
  // Also test the path as written: /dev/stdout and /dev/fd/N are symlinks to
  // whatever this process has open.
  if ([expandPath(candidate.path, cwd), canonical].some((path) => SAFE_DEVICE.test(path))) {
    return "allow";
  }
  if (credentialDeny.length > 0 && matchesPattern(canonical, credentialDeny, cwd)) {
    return "credential";
  }
  if (denyWrite.length > 0 && matchesPattern(canonical, denyWrite, cwd)) return "deny-write";
  if (candidate.access === "write") return "allow";
  const readPolicy = decideReadPolicy(canonical, readPaths, denyRead, cwd);
  if (readPolicy !== "prompt") return readPolicy === "deny" ? "deny-read" : "allow";
  const certain = mode === "strict" || candidate.confidence === "high";
  if (isRootPath(canonical, cwd)) return certain ? "root" : "allow";
  if (certain) return "prompt";
  return exists(canonical) ? "prompt" : "allow";
}
