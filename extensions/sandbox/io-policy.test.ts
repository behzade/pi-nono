import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, symlinkSync, unlinkSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { DEFAULT_CONFIG } from "./sandbox-config.ts";
import {
	isBaseReadAllowed,
	isBaseWriteAllowed,
	isDeniedByConfig,
	matchesPathRule,
} from "./io-policy.ts";
import { canonicalize } from "./io-permissions.ts";

test("base rights allow broad reads and workspace or temp writes", () => {
	const root = mkdtempSync(join(tmpdir(), "pi-policy-"));
	const workspace = join(root, "workspace");
	mkdirSync(workspace);
	const outside = canonicalize("/home/sandbox-user/pi-policy-outside/file.txt");

	assert.equal(isBaseReadAllowed(join(workspace, "input.txt"), DEFAULT_CONFIG, workspace), true);
	assert.equal(isBaseReadAllowed(outside, DEFAULT_CONFIG, workspace), true);
	assert.equal(isBaseWriteAllowed(join(workspace, "out.txt"), DEFAULT_CONFIG, workspace), true);
	assert.equal(isBaseWriteAllowed(join(tmpdir(), "out.txt"), DEFAULT_CONFIG, workspace), true);
	assert.equal(isBaseWriteAllowed(outside, DEFAULT_CONFIG, workspace), false);
	assert.equal(isBaseWriteAllowed(join(workspace, ".git", "index"), DEFAULT_CONFIG, workspace), false);
	assert.equal(
		isBaseWriteAllowed(join(workspace, ".pi", "extensions", "unsafe.ts"), DEFAULT_CONFIG, workspace),
		false,
	);
});

test("existing host development caches are readable and writable by default", () => {
	const workspace = "/work";
	mkdirSync(join(homedir(), ".cargo", "registry"), { recursive: true });
	mkdirSync(join(homedir(), ".npm"), { recursive: true });
	mkdirSync(join(homedir(), ".cache", "zig"), { recursive: true });
	for (const path of [
		join(homedir(), ".cargo", "registry", "cache", "package.crate"),
		join(homedir(), ".npm", "_cacache", "entry"),
		join(homedir(), ".cache", "zig", "o", "artifact"),
	]) {
		assert.equal(isBaseReadAllowed(path, DEFAULT_CONFIG, workspace), true, path);
		assert.equal(isBaseWriteAllowed(path, DEFAULT_CONFIG, workspace), true, path);
	}
	assert.equal(
		isBaseWriteAllowed(join(homedir(), ".cache", "unknown-tool", "entry"), DEFAULT_CONFIG, workspace),
		true,
	);
	const linkedTarget = "/etc";
	mkdirSync(join(homedir(), ".cache"), { recursive: true });
	symlinkSync(linkedTarget, join(homedir(), ".cache", "pip"));
	assert.equal(isBaseWriteAllowed(join(homedir(), ".cache", "pip", "entry"), DEFAULT_CONFIG, workspace), false);
});

test("git metadata in a configured cache stays writable", () => {
	assert.equal(
		isBaseWriteAllowed(
			"/cache/cargo/git/checkouts/package/.git/config",
			{ filesystem: { allowWrite: ["/cache"] } },
			"/work",
		),
		true,
	);
});

test("a symlinked workspace git folder stays read-only", () => {
	const root = mkdtempSync(join(tmpdir(), "pi-policy-git-link-"));
	const workspace = join(root, "workspace");
	const target = join(workspace, "git-control");
	mkdirSync(target, { recursive: true });
	symlinkSync(target, join(workspace, ".git"));

	assert.equal(
		isBaseWriteAllowed(join(workspace, ".git", "hooks", "pre-commit"), DEFAULT_CONFIG, workspace),
		false,
	);
	assert.equal(
		isBaseWriteAllowed(join(target, "hooks", "pre-commit"), DEFAULT_CONFIG, workspace),
		false,
	);
});

test("missing protected files follow their shared parent after a link changes", () => {
	const cwd = mkdtempSync(join(tmpdir(), "pi-policy-"));
	const alias = join(cwd, "settings");
	for (const name of ["one", "two"]) mkdirSync(join(cwd, name));
	const config = { filesystem: { denyWrite: ["settings/a", "settings/b"] } };
	const denied = (dir: string) => isDeniedByConfig(join(cwd, dir, "b"), "write", config, cwd);
	symlinkSync("one", alias);
	assert(denied("one"));
	unlinkSync(alias);
	symlinkSync("two", alias);
	assert(!denied("one"));
	assert(denied("two"));
});

test("configured secret file rules cover top-level and nested paths", () => {
	const root = mkdtempSync(join(tmpdir(), "pi-policy-"));
	const workspace = join(root, "workspace");
	mkdirSync(workspace);
	const config = {
		...DEFAULT_CONFIG,
		filesystem: {
			...DEFAULT_CONFIG.filesystem,
			denyRead: ["**/.env", "**/.env.*", "**/*.key"],
			denyWrite: ["**/.env", "**/.env.*", "**/*.pem", "**/*.key"],
		},
	};

	for (const path of [
		join(workspace, ".env"),
		join(workspace, "app", ".env.local"),
		join(workspace, "keys", "deploy.key"),
	]) {
		assert.equal(isDeniedByConfig(canonicalize(path), "read", config, workspace), true);
		assert.equal(isDeniedByConfig(canonicalize(path), "write", config, workspace), true);
	}
});

test("relative secret globs do not hide public keys outside the workspace", () => {
	const workspace = canonicalize("/tmp/project");
	const publicRootKey = canonicalize("/nix/store/nixpkgs-source/root.key");
	const config = { filesystem: { denyRead: ["**/*.key"] } };

	assert.equal(isDeniedByConfig(publicRootKey, "read", config, workspace), false);
	assert.equal(
		isDeniedByConfig(join(workspace, "root.key"), "read", config, workspace),
		true,
	);
});

test("relative PEM rules stay scoped to the workspace", () => {
	const workspace = canonicalize("/tmp/project");
	const systemBundle = canonicalize("/etc/ssl/cert.pem");
	const config = { filesystem: { denyWrite: ["**/*.pem"] } };

	assert.equal(isDeniedByConfig(systemBundle, "read", config, workspace), false);
	assert.equal(isDeniedByConfig(systemBundle, "write", config, workspace), false);
	assert.equal(
		isDeniedByConfig(join(workspace, "cert.pem"), "write", config, workspace),
		true,
	);
});

test("path globs match names without widening sibling prefixes", () => {
	const cwd = canonicalize("/tmp/project");
	assert.equal(matchesPathRule("*.key", canonicalize("/tmp/project/a.key"), cwd), true);
	assert.equal(matchesPathRule("**/.env.*", canonicalize("/tmp/project/app/.env.test"), cwd), true);
	assert.equal(matchesPathRule("/tmp/data", canonicalize("/tmp/database/file"), cwd), false);
});

test("file tools honor glob denies on parent folders and linked paths", () => {
	const cwd = mkdtempSync(join(tmpdir(), "pi-glob-"));
	mkdirSync(join(cwd, "docs"));
	mkdirSync(join(cwd, "public"));
	symlinkSync("../public", join(cwd, "docs/private2.txt"));
	symlinkSync("docs", join(cwd, "alias"));
	const config = { filesystem: {
		denyRead: ["docs/private?.txt"],
		denyWrite: ["*.locked"],
	} };
	for (const name of ["docs/private1.txt/child", "docs/private2.txt/child", "alias/private1.txt/child"]) {
		assert.equal(isDeniedByConfig(join(cwd, name), "read", config, cwd), true, name);
	}
	assert.equal(isDeniedByConfig(join(cwd, "docs/private12.txt/child"), "read", config, cwd), false);
	const locked = join(cwd, "docs/important.locked/child");
	assert.equal(isDeniedByConfig(locked, "read", config, cwd), false);
	assert.equal(isDeniedByConfig(locked, "write", config, cwd), true);
	assert.equal(isDeniedByConfig(join(cwd, "docs/important.locked-ok/child"), "write", config, cwd), false);
});
