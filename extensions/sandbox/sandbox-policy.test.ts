import assert from "node:assert/strict";
import fs, { chmodSync, mkdirSync, mkdtempSync, symlinkSync, unlinkSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { setTimeout } from "node:timers/promises";
import { buildSandboxExecRequest, isLinkedDenyTarget } from "./sandbox-policy.ts";
import { DEFAULT_CONFIG } from "./sandbox-config.ts";
import { canonicalize } from "./io-permissions.ts";

const sourceEnvironment = Object.freeze({ ...process.env });

test("repeat file checks list only changed directories and recheck link targets", async (t) => {
	const cwd = mkdtempSync(join(tmpdir(), "pi-links-"));
	const external = mkdtempSync(join(tmpdir(), "pi-link-target-"));
	for (const name of ["one", "two", "one/child"]) mkdirSync(join(cwd, name));
	const link = join(cwd, "one/child/.env");
	const alias = join(external, "alias");
	const target = join(external, "first");
	const optional = join(external, "optional");
	const config = { filesystem: { denyRead: ["**/.env", join(optional, "**/private")] } };
	mkdirSync(target);
	mkdirSync(optional);
	// Let the directories age past the same-tick guard before measuring reuse.
	if (fs.statSync(optional, { bigint: true }).ctimeNs % 1_000_000n === 0n) await setTimeout(2_050);
	else if (process.platform === "linux") await setTimeout(60);
	const denied = () => isLinkedDenyTarget(target, "read", config, cwd);
	const mock = t.mock.method(fs, "readdirSync");
	syncBuiltinESMExports();
	try {
		assert.equal(denied(), false);
		const cold = mock.mock.callCount();
		assert(cold >= 4);
		assert.equal(denied(), false);
		assert.equal(mock.mock.callCount(), cold);
		symlinkSync(target, alias);
		symlinkSync(alias, link);
		assert.equal(denied(), true);
		assert.equal(mock.mock.callCount(), cold + 1);
		fs.rmdirSync(optional);
		unlinkSync(alias);
		symlinkSync(cwd, alias);
		assert.equal(denied(), false);
		unlinkSync(link);
		symlinkSync(target, join(cwd, "two/.git"));
		assert.equal(isLinkedDenyTarget(target, "write", config, cwd), true);
		assert.equal(denied(), false);
		fs.renameSync(join(cwd, "two"), join(external, "old"));
		symlinkSync(external, join(cwd, "two"));
		symlinkSync(target, join(external, ".env"));
		assert.equal(denied(), false);
	} finally {
		mock.mock.restore();
		syncBuiltinESMExports();
	}
});

test("a missing target directory or inaccessible subtree does not block unrelated reads", () => {
	const cwd = mkdtempSync(join(tmpdir(), "pi-links-"));
	const locked = join(cwd, "locked");
	mkdirSync(locked);
	symlinkSync("absent/local/.env-data", join(cwd, ".env"));
	chmodSync(locked, 0);
	try {
		const denied = (name: string) => isLinkedDenyTarget(join(cwd, name), "read", DEFAULT_CONFIG, cwd);
		assert.equal(denied("README"), false);
		assert.equal(denied("absent/local/.env-data"), true);
		if (process.getuid?.() !== 0) assert.equal(denied("locked/child"), true);
	} finally {
		chmodSync(locked, 0o700);
	}
});

test("direct file tools respect a linked Git directory and machine-denied link targets", () => {
	const cwd = mkdtempSync(join(tmpdir(), "pi-deny-link-"));
	for (const name of ["sub", "metadata", "private"]) mkdirSync(join(cwd, name));
	symlinkSync("../metadata", join(cwd, "sub/.git"));
	symlinkSync("../private", join(cwd, "sub/private1.txt"));
	symlinkSync("pending", join(cwd, ".env"));
	const config = { filesystem: { denyRead: ["sub/private?.txt", "**/.env"] } };
	const denied = (name: string, access: "read" | "write") =>
		isLinkedDenyTarget(join(cwd, name), access, config, cwd);
	assert.equal(denied("metadata/HEAD", "read"), false);
	assert.equal(denied("metadata/HEAD", "write"), true);
	assert.equal(denied("private/child", "read"), true);
	assert.equal(denied("private/child", "write"), true);
	assert.equal(denied("private-sibling", "write"), false);
	assert.equal(denied("pending", "write"), true);
});

test("maps current base rights and command-local folder grants", () => {
	const cwd = mkdtempSync(join(tmpdir(), "pi-sandbox-policy-"));
	const canonicalCwd = canonicalize(cwd);
	const state = join(homedir(), ".local", "share", `issues-fixture-${process.pid}`);
	mkdirSync(state, { recursive: true });
	const request = buildSandboxExecRequest(
		"one",
		"issues search view=issue number=79",
		cwd,
		30,
		DEFAULT_CONFIG,
		[{ kind: "write", path: state, directory: true }],
		[],
		[],
		sourceEnvironment,
	);
	assert.match(request.command.program, /\/bash$/);
	assert.deepEqual(request.command.args, ["-c", "issues search view=issue number=79"]);
	assert.equal(request.interactive, false);
	assert.equal(request.timeout_ms, 30_000);
	assert.ok(
		request.policy.base_rights.some(
			(right) => right.access === "read" && right.path === "/" && right.scope === "tree",
		),
	);
	assert.ok(
		request.policy.base_rights.some(
			(right) =>
				right.access === "write" &&
				right.path === canonicalize(cwd) &&
				right.scope === "tree",
		),
	);
	assert.deepEqual(request.policy.grants, [
		{
			access: "write",
			path: state,
			scope: "tree",
			missing_path: "reject",
		},
	]);
	assert.ok(
		request.policy.denies.some(
			(rule) =>
				rule.access === "read_write" && rule.pattern === `${canonicalCwd}/**/*.key`,
		),
	);
	assert.ok(
		request.policy.denies.some(
			(rule) =>
				rule.access === "read_write" &&
				rule.pattern === `${canonicalCwd}/**/.env` &&
				rule.scope === "glob",
		),
	);
	assert.equal(
		request.policy.denies.some(
			(rule) => rule.pattern === join(cwd, ".env") && rule.scope !== "glob",
		),
		false,
	);
});

test("base rights cover existing development caches without creating missing roots", () => {
	const cwd = mkdtempSync(join(tmpdir(), "pi-sandbox-policy-cache-"));
	const userCache = join(homedir(), ".cache");
	const missingCache = join(userCache, "uv");
	mkdirSync(userCache, { recursive: true });
	const request = buildSandboxExecRequest(
		"cache-rights",
		"true",
		cwd,
		undefined,
		DEFAULT_CONFIG,
		[],
		[],
		[],
		sourceEnvironment,
	);
	assert(request.policy.base_rights.some((right) =>
		right.access === "write" && right.path === userCache && right.scope === "tree"));
	assert.equal(request.policy.base_rights.some((right) => right.path === missingCache), false);
});

test("file and network modes shape immutable command policy", () => {
	const cwd = mkdtempSync(join(tmpdir(), "pi-sandbox-modes-"));
	const readOnly = buildSandboxExecRequest(
		"read-only",
		"true",
		cwd,
		undefined,
		{
			...DEFAULT_CONFIG,
			filesystem: { ...DEFAULT_CONFIG.filesystem, mode: "read-only" },
		},
		[{ kind: "write", path: cwd, directory: true }],
		[],
		[],
		sourceEnvironment,
	);
	assert.equal(readOnly.policy.filesystem_mode, "read-only");
	assert.equal(readOnly.policy.base_rights.some((right) => right.access === "write"), false);
	assert.equal(readOnly.policy.grants.some((right) => right.access === "write"), false);

	const full = buildSandboxExecRequest(
		"full",
		"true",
		cwd,
		undefined,
		{
			...DEFAULT_CONFIG,
			filesystem: { ...DEFAULT_CONFIG.filesystem, mode: "full" },
			network: { ...DEFAULT_CONFIG.network, mode: "full" },
		},
		[],
		[],
		[],
		sourceEnvironment,
	);
	assert.equal(full.policy.filesystem_mode, "full");
	assert(full.policy.base_rights.some(
		(right) => right.access === "write" && right.path === "/" && right.scope === "tree"));
	assert.deepEqual(full.policy.denies, []);
	assert.deepEqual(full.policy.network, { mode: "full" });
});

test("prefix grants keep configured denies without synthesizing unusable external globs", () => {
	const cwd = canonicalize(mkdtempSync(join(tmpdir(), "pi-sandbox-prefix-cwd-")));
	const external = canonicalize(mkdtempSync(join(tmpdir(), "pi-sandbox-prefix-external-")));
	const request = buildSandboxExecRequest(
		"prefix",
		"true",
		cwd,
		undefined,
		DEFAULT_CONFIG,
		[{ kind: "write", path: external, directory: true }],
		[],
		[],
		sourceEnvironment,
	);
	assert(request.policy.grants.some(
		(right) => right.access === "write" && right.path === external && right.scope === "tree"));
	assert.equal(request.policy.denies.some(
		(deny) => deny.scope === "glob" && deny.pattern.startsWith(`${external}/`)), false);
	assert(request.policy.denies.some(
		(deny) => deny.scope === "glob" && deny.pattern === `${cwd}/**/.env`));
});

test("missing configured read roots are omitted instead of becoming create rights", () => {
	const cwd = mkdtempSync(join(tmpdir(), "pi-sandbox-policy-"));
	const missing = join(cwd, "not-created");
	const request = buildSandboxExecRequest(
		"one",
		"true",
		cwd,
		undefined,
		{
			...DEFAULT_CONFIG,
			filesystem: {
				...DEFAULT_CONFIG.filesystem,
				allowRead: [...(DEFAULT_CONFIG.filesystem?.allowRead ?? []), missing],
			},
		},
		[],
		[],
		[],
		sourceEnvironment,
	);
	assert.equal(request.policy.base_rights.some((right) => right.path === missing), false);
});

test("native deny globs reject dot segments before reaching Rust", () => {
	const cwd = mkdtempSync(join(tmpdir(), "pi-sandbox-policy-"));
	for (const denyWrite of ["dir/../*.secret", "./*.secret", "/tmp/../*.secret"]) {
		assert.throws(
			() =>
				buildSandboxExecRequest(
					"one",
					"true",
					cwd,
					undefined,
					{
						...DEFAULT_CONFIG,
						filesystem: { ...DEFAULT_CONFIG.filesystem, denyWrite: [denyWrite] },
					},
					[],
					[],
					[],
					sourceEnvironment,
				),
			/cannot contain \. or \.\./,
		);
	}
});

test("a wildcard in the workspace name cannot redirect a deny scan to its parent", () => {
	const cwd = mkdtempSync(join(tmpdir(), "pi-?-"));
	assert.throws(() => isLinkedDenyTarget(join(cwd, "input"), "read", DEFAULT_CONFIG, cwd), /glob/);
	assert.throws(() =>
		buildSandboxExecRequest("check", "true", cwd, 5, DEFAULT_CONFIG, [], [], [], sourceEnvironment), /glob/);
});

test("nono policy maps approved hosts and exact loopback ports", () => {
	const cwd = mkdtempSync(join(tmpdir(), "pi-sandbox-policy-"));
	const proxied = buildSandboxExecRequest(
		"one",
		"true",
		cwd,
		undefined,
		DEFAULT_CONFIG,
		[],
		["example.com"],
		[],
		sourceEnvironment,
	);
	assert.deepEqual(proxied.policy.network, {
		mode: "proxy",
		allowed_hosts: ["example.com"],
		local_ports: [],
	});
	const local = buildSandboxExecRequest(
		"local",
		"true",
		cwd,
		undefined,
		DEFAULT_CONFIG,
		[],
		[],
		[43127],
		sourceEnvironment,
	);
	assert.deepEqual(local.policy.network, { mode: "loopback", ports: [43127] });
	const localAndProxy = buildSandboxExecRequest(
		"local-and-proxy",
		"true",
		cwd,
		undefined,
		DEFAULT_CONFIG,
		[],
		["example.com"],
		[43127],
		sourceEnvironment,
	);
	assert.deepEqual(localAndProxy.policy.network, {
		mode: "proxy",
		allowed_hosts: ["example.com"],
		local_ports: [43127],
	});
	assert.throws(
		() => buildSandboxExecRequest(
			"invalid", "true", cwd, undefined, DEFAULT_CONFIG, [], [], [0], sourceEnvironment,
		),
		/ports must be integers from 1 to 65535/,
	);
	const request = buildSandboxExecRequest(
		"one",
		"true",
		cwd,
		undefined,
		{
			...DEFAULT_CONFIG,
			network: { ...DEFAULT_CONFIG.network, allowUnixSockets: ["/tmp/service.sock"] },
		},
		[],
		[],
		[],
		sourceEnvironment,
	);
	assert.deepEqual(request.policy.network, { mode: "blocked" });
	assert.deepEqual(request.policy.unix_socket_roots, [canonicalize("/tmp/service.sock")]);
});

test("nono policy rejects broad and relative Unix socket access", () => {
	const cwd = mkdtempSync(join(tmpdir(), "pi-sandbox-policy-"));
	assert.throws(
		() =>
			buildSandboxExecRequest(
				"one",
				"true",
				cwd,
				undefined,
				{
					...DEFAULT_CONFIG,
					network: { ...DEFAULT_CONFIG.network, allowAllUnixSockets: true },
				},
				[],
				[],
				[],
				sourceEnvironment,
			),
		/does not support allowing all Unix sockets/,
	);
	assert.throws(
		() =>
			buildSandboxExecRequest(
				"one",
				"true",
				cwd,
				undefined,
				{
					...DEFAULT_CONFIG,
					network: { ...DEFAULT_CONFIG.network, allowUnixSockets: ["service.sock"] },
				},
				[],
				[],
				[],
				sourceEnvironment,
			),
		/must be absolute/,
	);
});
