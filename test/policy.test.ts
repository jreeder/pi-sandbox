import { mkdtempSync, mkdirSync, symlinkSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import assert from "node:assert/strict";

import {
  allowsAllDomains,
  canonicalizePath,
  credentialFilePaths,
  decideBashCandidate,
  decideReadPolicy,
  decideWritePolicy,
  domainIsAllowed,
  expandCommandToken,
  expandEnvVars,
  extractDomainsFromCommand,
  isRootPath,
  isRootRule,
  matchesPattern,
  resolveWritePermission,
} from "../src/policy.ts";

test("extracts and deduplicates literal HTTP domains", () => {
  assert.deepEqual(
    extractDomainsFromCommand("curl https://api.example.com/a http://api.example.com/b"),
    ["api.example.com"],
  );
});

test("extracts short, IP, userinfo and mixed-case hosts; skips expansions and single labels", () => {
  assert.deepEqual(
    extractDomainsFromCommand(
      'curl https://x.com/a "https://1.2.3.4:8080/b" https://user:pw@Git.Example.ORG/c HTTPS://y.io.',
    ),
    ["x.com", "1.2.3.4", "git.example.org", "y.io"],
  );
  assert.deepEqual(
    extractDomainsFromCommand(
      "curl https://$HOST/a https://${HOST}/b https://a$B.com http://localhost:3000 http://[::1]/c",
    ),
    [],
  );
  assert.deepEqual(
    extractDomainsFromCommand(
      "curl https://a.com, https://b.com; (curl https://c.com)&& curl https://d.com|x",
    ),
    ["a.com", "b.com", "c.com", "d.com"],
  );
});

test("credentialFilePaths lists declared files, optionally only deny-mode ones", () => {
  const credentials = {
    files: [
      { path: "/a", mode: "deny" },
      { path: "/b", mode: "mask" },
    ],
  };
  assert.deepEqual(credentialFilePaths(credentials), ["/a", "/b"]);
  assert.deepEqual(credentialFilePaths(credentials, true), ["/a"]);
  assert.deepEqual(credentialFilePaths(undefined), []);
});

test("matches exact, wildcard, and all-domain policies", () => {
  assert.equal(domainIsAllowed("github.com", ["github.com"]), true);
  assert.equal(domainIsAllowed("api.github.com", ["*.github.com"]), true);
  assert.equal(domainIsAllowed("notgithub.com", ["*.github.com"]), false);
  assert.equal(domainIsAllowed("somea.example.org", ["someA.example.org"]), true);
  assert.equal(domainIsAllowed("API.GitHub.com", ["*.github.com"]), true);
  assert.equal(domainIsAllowed("github.com", ["*.GitHub.com"]), true);
  assert.equal(allowsAllDomains(["*"]), true);
});

test("decides write policy from deny and allow lists", () => {
  assert.equal(decideWritePolicy("/tmp/file", ["/tmp"], ["/tmp/file"], "/tmp"), "deny");
  assert.equal(decideWritePolicy("/tmp/file", ["/tmp"], [], "/tmp"), "allow");
  assert.equal(decideWritePolicy("/tmp/file", ["/var"], [], "/tmp"), "prompt");
  assert.equal(decideWritePolicy("/tmp/file", [], [], "/tmp"), "prompt");
});

test("resolves write permission without prompting for denied or allowed paths", async () => {
  let prompts = 0;
  const prompt = async () => {
    prompts++;
    return { action: "session" as const, value: "/tmp" };
  };

  assert.deepEqual(
    await resolveWritePermission({
      path: "/tmp/file",
      allowWrite: ["/tmp"],
      denyWrite: ["/tmp/file"],
      baseCwd: "/tmp",
      prompt,
    }),
    { action: "deny" },
  );
  assert.deepEqual(
    await resolveWritePermission({
      path: "/tmp/file",
      allowWrite: ["/tmp"],
      denyWrite: [],
      baseCwd: "/tmp",
      prompt,
    }),
    { action: "allow" },
  );
  assert.equal(prompts, 0);
});

test("resolves write permission prompt choices", async () => {
  const resolve = (action: "abort" | "allowed" | "session") =>
    resolveWritePermission({
      path: "/tmp/file",
      allowWrite: [],
      denyWrite: [],
      prompt: async () => ({ action, value: "/tmp" }),
    });
  assert.deepEqual(await resolve("abort"), { action: "abort", value: "/tmp" });
  assert.deepEqual(await resolve("allowed"), { action: "allow" });
  assert.deepEqual(await resolve("session"), { action: "granted", value: "/tmp" });
});

test("path patterns support directory prefixes and globs", () => {
  const root = canonicalizePath(mkdtempSync(join(tmpdir(), "pi-sandbox-policy-")));
  assert.equal(matchesPattern(join(root, "nested", "file.txt"), [root], root), true);
  assert.equal(matchesPattern(join(root, "file.pem"), [join(root, "*.pem")], root), true);
  assert.equal(matchesPattern(join(root, "file.txt"), [join(root, "*.pem")], root), false);
});

test("absolute globs: * stays within a segment, ** crosses segments", () => {
  const root = canonicalizePath(mkdtempSync(join(tmpdir(), "pi-sandbox-policy-")));
  assert.equal(matchesPattern(join(root, "a"), [join(root, "*")], root), true);
  assert.equal(matchesPattern(join(root, "a", "b"), [join(root, "*")], root), false);
  assert.equal(matchesPattern(join(root, "a"), [join(root, "**")], root), true);
  assert.equal(matchesPattern(join(root, "a", "b", "c"), [join(root, "**")], root), true);
  assert.equal(
    matchesPattern(join(root, "a", "b", "c.pem"), [join(root, "**", "*.pem")], root),
    true,
  );
  assert.equal(matchesPattern(join(root, "c.pem"), [join(root, "**", "*.pem")], root), true);
  assert.equal(
    matchesPattern(join(root, "a", "b", "c.txt"), [join(root, "**", "*.pem")], root),
    false,
  );
});

test("blanket '.' and bare relative directory patterns anchor to cwd", () => {
  const root = canonicalizePath(mkdtempSync(join(tmpdir(), "pi-sandbox-cwd-")));
  // "." must cover the entire working directory (default allowRead/allowWrite).
  assert.equal(matchesPattern(join(root, "src", "policy.ts"), ["."], root), true);
  assert.equal(matchesPattern(root, ["."], root), true);
  assert.equal(matchesPattern("/etc/passwd", ["."], root), false);
  // A bare directory name anchors to cwd like the pre-refactor prefix matching.
  assert.equal(matchesPattern(join(root, "Library", "x"), ["Library"], root), true);
  // A path equal to cwd must not throw when only glob relative patterns exist.
  assert.equal(matchesPattern(root, ["*.pem"], root), false);
});

test("relative patterns are matched with gitignore semantics under cwd", () => {
  const root = canonicalizePath(mkdtempSync(join(tmpdir(), "pi-sandbox-gitignore-")));
  assert.equal(matchesPattern(join(root, ".env"), [".env"], root), true);
  assert.equal(matchesPattern(join(root, ".env.local"), [".env.*"], root), true);
  assert.equal(matchesPattern(join(root, "keep.txt"), [".env"], root), false);
  assert.equal(matchesPattern(join(root, "nested", "secret.pem"), ["*.pem"], root), true);
  // Outside cwd, relative patterns never match.
  assert.equal(matchesPattern("/etc/.env", [".env"], root), false);
});

test("expandEnvVars expands ${VAR} references and a leading ~", () => {
  const original = process.env.PI_SANDBOX_TEST_VAR;
  process.env.PI_SANDBOX_TEST_VAR = "/custom/path";
  try {
    assert.equal(expandEnvVars("${PI_SANDBOX_TEST_VAR}/file"), "/custom/path/file");
    assert.equal(expandEnvVars("${PI_SANDBOX_UNSET_VAR}/file"), "${PI_SANDBOX_UNSET_VAR}/file");
    assert.equal(expandEnvVars("~"), homedir());
    assert.equal(expandEnvVars("~/foo"), join(homedir(), "foo"));
  } finally {
    if (original === undefined) delete process.env.PI_SANDBOX_TEST_VAR;
    else process.env.PI_SANDBOX_TEST_VAR = original;
  }
});

test("glob patterns match like the sandbox runtime", () => {
  const root = canonicalizePath(mkdtempSync(join(tmpdir(), "pi-sandbox-glob-")));
  const matches = (path: string, pattern: string) =>
    matchesPattern(join(root, path), [pattern], root);

  // No "/": any depth below the cwd.
  assert.equal(matches("top.pem", "*.pem"), true);
  assert.equal(matches("deep/nested/prod.pem", "*.pem"), true);
  assert.equal(matches(".env.local", ".env.*"), true);
  assert.equal(matches("config/.env.production", ".env.*"), true);
  assert.equal(matches("top.pem.txt", "*.pem"), false);

  // With "/": anchored at the cwd, and `*` does not cross directories.
  assert.equal(matches("secrets/a.json", "secrets/*.json"), true);
  assert.equal(matches("secrets/nested/a.json", "secrets/*.json"), false);
  assert.equal(matches("other/secrets/a.json", "secrets/*.json"), false);
  assert.equal(matches("secrets/nested/a.json", "secrets/**/*.json"), true);
  assert.equal(matches("secrets/nested/a.json", "secrets/**"), true);
});

test("glob patterns match when the cwd is reached through a symlink", () => {
  const real = canonicalizePath(mkdtempSync(join(tmpdir(), "pi-sandbox-glob-real-")));
  const link = join(canonicalizePath(mkdtempSync(join(tmpdir(), "pi-sandbox-glob-link-"))), "p");
  symlinkSync(real, link);
  mkdirSync(join(real, "deep"));

  for (const path of [join(link, "top.pem"), join(link, "deep", "prod.pem")]) {
    assert.equal(matchesPattern(path, ["*.pem"], link), true, path);
    assert.equal(matchesPattern(path, [join(link, "**/*.pem")], link), true, path);
  }
});

test("relative paths resolve against baseCwd, not process.cwd()", () => {
  const root = mkdtempSync(join(tmpdir(), "pi-sandbox-basecwd-"));
  const project = canonicalizePath(root);

  // "." and relative entries resolve against the passed baseCwd.
  assert.equal(canonicalizePath(".", project), project);
  assert.equal(canonicalizePath("sub/file", project), join(project, "sub", "file"));

  // matchesPattern honors baseCwd for both the path and the pattern.
  assert.equal(matchesPattern(join(project, "f.txt"), ["."], project), true);
  assert.equal(matchesPattern("f.txt", ["."], project), true);
  assert.equal(matchesPattern("f.txt", ["other"], project), false);

  // decideWritePolicy threads baseCwd through to the pattern match.
  assert.equal(decideWritePolicy("f.txt", ["."], [], project), "allow");
  assert.equal(decideWritePolicy("f.txt", [], [], project), "prompt");
});

test("canonicalizes symlinks and nonexistent descendants", () => {
  const root = mkdtempSync(join(tmpdir(), "pi-sandbox-canonical-"));
  const real = join(root, "real");
  const link = join(root, "link");
  mkdirSync(real);
  symlinkSync(real, link);
  assert.equal(
    canonicalizePath(join(link, "new", "file")),
    join(canonicalizePath(real), "new", "file"),
  );
});

test("decideBashCandidate hard-blocks deny rules and prompts for reads outside the allow-list", () => {
  const cwd = canonicalizePath(mkdtempSync(join(tmpdir(), "pi-sandbox-bashpolicy-")));
  const base = {
    mode: "tools" as const,
    readPaths: [cwd, "/tmp"],
    denyWrite: ["*.pem", join(homedir(), ".ssh")],
    credentialDeny: [join(cwd, "auth.json")],
    cwd,
    exists: () => true,
  };
  const read = (path: string, confidence: "high" | "low" = "high") =>
    decideBashCandidate({ path, access: "read", confidence }, base);

  assert.equal(read(join(cwd, "src/main.ts")), "allow");
  assert.equal(read("/tmp/scratch.txt"), "allow");
  assert.equal(read(join(homedir(), ".orbstack/config")), "prompt");
  assert.equal(read("/etc/passwd"), "prompt");
  // denyWrite and credentials win over everything, at any confidence.
  assert.equal(read(join(cwd, "cert.pem"), "low"), "deny-write");
  assert.equal(read(join(homedir(), ".ssh/id_rsa")), "deny-write");
  assert.equal(read(join(cwd, "auth.json"), "low"), "credential");
  // Device files are always fine.
  assert.equal(read("/dev/null"), "allow");
  // Writes are left to the OS sandbox's allowWrite unless denied.
  assert.equal(
    decideBashCandidate({ path: "/opt/out", access: "write", confidence: "high" }, base),
    "allow",
  );
  assert.equal(
    decideBashCandidate({ path: join(cwd, "k.pem"), access: "write", confidence: "high" }, base),
    "deny-write",
  );
});

test("decideBashCandidate gates low-confidence words on existence and never grants /", () => {
  const cwd = canonicalizePath(mkdtempSync(join(tmpdir(), "pi-sandbox-bashpolicy-")));
  const options = (mode: "strict" | "tools" | "off", exists: boolean) => ({
    mode,
    readPaths: [cwd],
    denyWrite: [],
    credentialDeny: [],
    cwd,
    exists: () => exists,
  });
  const decide = (
    path: string,
    confidence: "high" | "low",
    mode: "strict" | "tools" | "off",
    exists = true,
  ) => decideBashCandidate({ path, access: "read", confidence }, options(mode, exists));

  assert.equal(decide("/opt/conf", "low", "tools", true), "prompt");
  assert.equal(decide("/opt/conf", "low", "tools", false), "allow");
  assert.equal(decide("/opt/conf", "low", "strict", false), "prompt");
  assert.equal(decide("/opt/conf", "high", "tools", false), "prompt");
  assert.equal(decide("/opt/conf", "high", "off"), "allow");
  // Root: blocked when certain, ignored when merely path-shaped.
  assert.equal(decide("/", "high", "tools"), "root");
  assert.equal(decide("//", "high", "tools"), "root");
  assert.equal(decide("/", "low", "tools"), "allow");
  assert.equal(decide("/", "low", "strict"), "root");
  // Home is an ordinary path: it prompts like any other.
  assert.equal(decide(homedir(), "high", "tools"), "prompt");
  assert.equal(decide("~", "low", "tools"), "prompt");
  // A manually configured root rule is honoured.
  assert.equal(
    decideBashCandidate(
      { path: "/", access: "read", confidence: "high" },
      { ...options("tools", true), readPaths: ["/"] },
    ),
    "allow",
  );
});

test("isRootRule rejects root rules in any spelling and allows home", () => {
  const cwd = canonicalizePath(mkdtempSync(join(tmpdir(), "pi-sandbox-broad-")));
  for (const rule of ["/", "//", "/*", "/**", "/**/"]) {
    assert.equal(isRootRule(rule, cwd), true, rule);
  }
  for (const rule of [
    "/etc",
    "/etc/**",
    "~/.config",
    "~/src/**",
    ".",
    "*.pem",
    "**/*.py",
    "/home",
    "~",
    "~/",
    "~/**",
    "${HOME}",
    "$HOME/*",
    homedir(),
  ]) {
    assert.equal(isRootRule(rule, cwd), false, rule);
  }
  // "." when the working directory is home is just the working directory.
  assert.equal(isRootRule(".", homedir()), false);
  assert.equal(isRootRule(".", "/"), true);
  assert.equal(isRootPath("/", cwd), true);
  assert.equal(isRootPath(homedir(), cwd), false);
});

test("expandCommandToken expands $VAR and ${VAR}, returning null for unset variables", () => {
  const original = process.env.PI_SANDBOX_TEST_VAR;
  process.env.PI_SANDBOX_TEST_VAR = "/custom/path";
  delete process.env.PI_SANDBOX_UNSET_VAR;
  try {
    assert.equal(expandCommandToken("${PI_SANDBOX_TEST_VAR}/file"), "/custom/path/file");
    assert.equal(expandCommandToken("$PI_SANDBOX_TEST_VAR/file"), "/custom/path/file");
    assert.equal(expandCommandToken("~/plain/token"), "~/plain/token");
    assert.equal(expandCommandToken("${PI_SANDBOX_UNSET_VAR}/file"), null);
    assert.equal(expandCommandToken("$PI_SANDBOX_UNSET_VAR/file"), null);
  } finally {
    if (original === undefined) delete process.env.PI_SANDBOX_TEST_VAR;
    else process.env.PI_SANDBOX_TEST_VAR = original;
  }
});

test("read policy: the most specific matching rule wins, allowRead wins a tie", () => {
  const root = canonicalizePath(mkdtempSync(join(tmpdir(), "pi-sandbox-read-policy-")));
  const project = join(root, "project");
  mkdirSync(project);
  const decide = (path: string, allowRead: string[], denyRead: string[]) =>
    decideReadPolicy(join(project, path), allowRead, denyRead, project);

  // Denies carved out of an allowed area are hard denies.
  assert.equal(decide(".env", ["."], [".env"]), "deny");
  assert.equal(decide("secret-dir/x.txt", ["."], ["secret-dir"]), "deny");
  assert.equal(decide("nested/a.pem", ["."], ["*.pem"]), "deny");
  assert.equal(decide(".env.local", ["."], [".env.*"]), "deny");
  assert.equal(decide("normal.txt", ["."], [".env", "*.pem", "secret-dir"]), "allow");

  // A broad deny is re-opened by a narrower allow.
  assert.equal(decide("src/a.ts", ["."], [root]), "allow");
  // A narrower allow inside a deny re-opens it again.
  assert.equal(
    decide("secret-dir/public/a.txt", [".", "secret-dir/public"], ["secret-dir"]),
    "allow",
  );
  assert.equal(decide("secret-dir/x.txt", [".", "secret-dir/public"], ["secret-dir"]), "deny");
  // An allow equal to the deny wins the tie (explicit grants still work).
  assert.equal(decide(".env", [".", ".env"], [".env"]), "allow");
  assert.equal(decide("a.pem", [".", "*.pem"], ["*.pem"]), "allow");

  // Outside every allow list: prompted, whether or not a broad deny matches.
  assert.equal(decideReadPolicy(join(root, "other.txt"), [project], [root], project), "prompt");
  assert.equal(decideReadPolicy(join(root, "other.txt"), [project], [], project), "prompt");
});

test("canonicalizePath follows dangling symlinks and survives loops", () => {
  const root = canonicalizePath(mkdtempSync(join(tmpdir(), "pi-sandbox-dangling-")));
  const outside = canonicalizePath(mkdtempSync(join(tmpdir(), "pi-sandbox-dangling-out-")));
  symlinkSync(join(outside, "a"), join(root, "one"));
  symlinkSync(join(root, "two"), join(outside, "a")); // one -> a -> two (missing)
  assert.equal(canonicalizePath("one", root), join(root, "two"));
  assert.equal(canonicalizePath("one/x/y", root), join(root, "two", "x", "y"));
  symlinkSync(join(root, "loop-b"), join(root, "loop-a"));
  symlinkSync(join(root, "loop-a"), join(root, "loop-b"));
  assert.ok(canonicalizePath("loop-a", root).startsWith(root));
});

test("read policy: a bare name is denied at any depth unless that path is allowed", () => {
  const cwd = canonicalizePath(mkdtempSync(join(tmpdir(), "pi-sandbox-read-nested-")));
  const decide = (path: string, allowRead: string[], denyRead: string[]) =>
    decideReadPolicy(join(cwd, path), allowRead, denyRead, cwd);
  assert.equal(decide("src/.env", ["."], [".env"]), "deny");
  assert.equal(decide("src/.env", [".", "src"], [".env"]), "deny");
  assert.equal(decide("a/secrets/x.txt", [".", "a"], ["secrets"]), "deny");
  assert.equal(decide("src/.env", [".", join(cwd, "src", ".env")], [".env"]), "allow");
  assert.equal(decide("src/.env", [".", ".env"], [".env"]), "allow");
  // An allowed bare name does not re-open a denied directory.
  assert.equal(decide("vendor/Library/x", [".", "Library"], ["vendor"]), "deny");
  // gitignore negations apply across the list.
  assert.equal(decide("a.pem", ["."], ["*.pem", "!public.pem"]), "deny");
  assert.equal(decide("public.pem", ["."], ["*.pem", "!public.pem"]), "allow");
  assert.equal(decide("secret.txt", ["*.txt", "!secret.txt"], []), "prompt");
});

test("relative globs with a . or .. segment resolve against the cwd", () => {
  const root = canonicalizePath(mkdtempSync(join(tmpdir(), "pi-sandbox-dotglob-")));
  const cwd = join(root, "project");
  mkdirSync(cwd);
  assert.equal(matchesPattern(join(cwd, "a.pem"), ["./*.pem"], cwd), true);
  assert.equal(matchesPattern(join(cwd, "sub", "a.pem"), ["./*.pem"], cwd), false);
  assert.equal(matchesPattern(join(root, "shared", "a"), ["../shared/*"], cwd), true);
  assert.equal(matchesPattern(join(cwd, "..secret.pem"), ["*.pem"], cwd), true);
});

test("decideBashCandidate enforces denyRead carve-outs and allows standard streams", () => {
  const cwd = canonicalizePath(mkdtempSync(join(tmpdir(), "pi-sandbox-bashdeny-")));
  const decide = (path: string, access: "read" | "write" = "read") =>
    decideBashCandidate(
      { path, access, confidence: "high" },
      {
        mode: "tools",
        readPaths: [cwd],
        denyRead: [".env", "/etc"],
        denyWrite: [],
        credentialDeny: [],
        cwd,
      },
    );
  assert.equal(decide("sub/.env"), "deny-read");
  assert.equal(decide("sub/.env", "write"), "allow");
  assert.equal(decide("main.ts"), "allow");
  assert.equal(decide("/etc/passwd"), "prompt");
  for (const device of ["/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/fd/1"]) {
    assert.equal(decide(device), "allow", device);
  }
});

test("read policy: a denied glob holds under an allowed parent", () => {
  const cwd = canonicalizePath(mkdtempSync(join(tmpdir(), "pi-sandbox-read-globs-")));
  const decide = (path: string, allowRead: string[], denyRead: string[]) =>
    decideReadPolicy(join(cwd, path), allowRead, denyRead, cwd);
  for (const pattern of ["*.pem", "**/*.pem", "./**/*.pem", join(cwd, "**", "*.pem")]) {
    assert.equal(decide("src/deep/a.pem", [".", "src"], [pattern]), "deny", pattern);
    assert.equal(decide("src/deep/a.pem", ["src/deep"], [pattern]), "deny", pattern);
    assert.equal(decide("src/deep/a.pem", ["src/**"], [pattern]), "deny", pattern);
    assert.equal(decide("src/deep/a.pem", ["src/deep/a.pem"], [pattern]), "allow", pattern);
    assert.equal(decide("src/deep/a.ts", ["src"], [pattern]), "allow", pattern);
  }
  // A denied tree can still be re-opened from a directory inside it.
  for (const pattern of ["private/**", join(cwd, "private", "**")]) {
    assert.equal(decide("private/x", ["."], [pattern]), "deny", pattern);
    assert.equal(decide("private/pub/x/y", [".", "private/pub"], [pattern]), "allow", pattern);
  }
});
