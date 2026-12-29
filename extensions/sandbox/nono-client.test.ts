import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs, { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type { SandboxExecRequest } from "./sandbox-protocol.ts";
import { DEFAULT_CONFIG } from "./sandbox-config.ts";
import {
	buildNonoProfile,
	NonoClient,
	prepareLinuxNonoLaunch,
	sandboxCommandStdio,
} from "./nono-client.ts";
import { LINUX_NONO_HOME } from "./linux-deny-layer.ts";
import { buildSandboxExecRequest } from "./sandbox-policy.ts";
import { formatDenialSummary, readProxyDenials } from "./denial-summary.ts";
import { MAX_GLOB_MATCHES } from "./deny-scan.ts";

function request(network: SandboxExecRequest["policy"]["network"]): SandboxExecRequest {
	return {
		type: "exec",
		id: "test",
		command: { program: "/bin/sh", args: ["-c", "true"] },
		cwd: "/work",
		env: { PATH: "/bin", HOME: "/home/test" },
		timeout_ms: null,
		policy: {
			filesystem_mode: "sandboxed",
			base_rights: [
				{ access: "read", path: "/work", scope: "tree", missing_path: "reject" },
				{ access: "write", path: "/work", scope: "tree", missing_path: "reject" },
			],
			grants: [
				{ access: "read", path: "/outside/input.txt", scope: "file", missing_path: "reject" },
			],
			denies: [],
			network,
			unix_socket_roots: [],
			output_limit_bytes: 1024,
		},
	};
}

test("one-shot commands close stdin; interactive jobs keep a writable pipe", () => {
	assert.deepEqual(sandboxCommandStdio(false), ["ignore", "pipe", "pipe"]);
	assert.deepEqual(sandboxCommandStdio(true), ["pipe", "pipe", "pipe"]);
});

test("profile maps exact filesystem scopes and blocks network by default", () => {
	const profile = buildNonoProfile(request({ mode: "blocked" }), "linux");
	assert.deepEqual(profile.filesystem.allow, ["/work"]);
	assert.deepEqual(profile.filesystem.read, existsSync("/nix/store") ? ["/nix/store", "/work"] : ["/work"]);
	const devices = ["/dev/null", "/dev/random", "/dev/urandom", "/dev/zero"].filter(existsSync).sort();
	assert.deepEqual(profile.filesystem.allow_file, devices);
	assert.deepEqual(profile.filesystem.read_file, [...devices, "/outside/input.txt"].sort());
	assert.deepEqual(profile.network, { block: true, allow_domain: [] });
	assert.deepEqual(profile.security, {
		signal_mode: "isolated", capability_elevation: false, session_socket_auth: true,
	});
});

test("macOS grants Zig the exact machine trust-store file", () => {
	const trustStore = "/Library/Keychains/System.keychain";
	const darwin = buildNonoProfile(request({ mode: "blocked" }), "darwin");
	const linux = buildNonoProfile(request({ mode: "blocked" }), "linux");

	assert(darwin.filesystem.read_file.includes(trustStore));
	assert(darwin.filesystem.bypass_protection.includes(trustStore));
	assert.equal(linux.filesystem.read_file.includes(trustStore), false);
	assert.equal(linux.filesystem.bypass_protection.includes(trustStore), false);
	assert.equal(darwin.filesystem.read_file.includes("/Library/Keychains"), false);
	const denied = request({ mode: "blocked" });
	denied.policy.denies = [{ scope: "tree", access: "read", pattern: "/Library/Keychains" }];
	const files = buildNonoProfile(denied, "darwin").filesystem;
	assert(!files.read_file.includes(trustStore));
	assert(!files.bypass_protection.includes(trustStore));
	const broad = request({ mode: "blocked" });
	broad.policy.grants.push({ access: "write", path: "/Library", scope: "tree", missing_path: "reject" });
	const broadFiles = buildNonoProfile(broad, "darwin").filesystem;
	assert(!broadFiles.bypass_protection.includes(trustStore));
});

test("root access avoids Nono state on Linux and uses native protection on macOS", () => {
	const value = request({ mode: "full" });
	value.policy.filesystem_mode = "full";
	value.policy.base_rights = [
		{ access: "read", path: "/", scope: "tree", missing_path: "reject" },
		{ access: "write", path: "/", scope: "tree", missing_path: "reject" },
	];
	const linux = buildNonoProfile(value, "linux");
	const darwin = buildNonoProfile(value, "darwin");

	assert.equal(linux.filesystem.allow.includes("/"), false);
	assert(linux.filesystem.allow.includes("/tmp"));
	assert.equal(linux.filesystem.allow.includes("/dev"), false);
	assert.deepEqual(linux.filesystem.bypass_protection, []);
	assert.equal(linux.allow_parent_of_protected, undefined);
	assert(!darwin.filesystem.allow.includes("/"));
	assert(darwin.filesystem.allow.includes("/tmp"));
	assert(!darwin.filesystem.bypass_protection.includes("/"));
	assert(darwin.filesystem.bypass_protection.includes("/tmp"));
	assert.equal(darwin.allow_parent_of_protected, true);
	assert.equal(linux.network.block, false);
	assert.deepEqual(linux.network.allow_domain, []);
});

test("Linux Nono launch restores HOME only inside the sandboxed command", () => {
	const launch = prepareLinuxNonoLaunch(
		{ program: "/bin/sh", args: ["-c", 'printf "%s|%s" "$HOME" "${PI_NONO_CHILD_HOME-unset}"'] },
		{ PATH: "/bin", HOME: "/home/test" },
	);
	assert.equal(launch.environment.HOME, LINUX_NONO_HOME);
	assert.equal(launch.environment.PI_NONO_CHILD_HOME, "/home/test");
	const result = spawnSync(launch.command.program, launch.command.args, {
		env: launch.environment,
		encoding: "utf8",
	});
	assert.equal(result.status, 0, result.stderr);
	assert.equal(result.stdout, "/home/test|unset");
});

test("Linux isolates the network unless the command needs direct ports or full access", () => {
	const sockets = { af_unix_mediation: "pathname" };
	const isolated = { ...sockets, isolate: { network: true } };
	const hosts = ["example.org", "192.0.2.1", "::1"];
	const ports = [3000, 43127];
	const profile = (network: SandboxExecRequest["policy"]["network"]) => buildNonoProfile(request(network), "linux");
	assert.deepEqual(profile({ mode: "blocked" }).linux, isolated);
	assert.deepEqual(profile({ mode: "proxy", allowed_hosts: hosts, local_ports: [] }).linux, isolated);
	assert.equal(profile({ mode: "full" }).linux, undefined);

	const proxy = profile({ mode: "proxy", allowed_hosts: hosts, local_ports: ports });
	assert.deepEqual(proxy.linux, sockets);
	assert.deepEqual(proxy.network, {
		block: false, allow_domain: ["example.org", "192.0.2.1", "[::1]"], open_port: ports,
	});
	const loopback = request({ mode: "loopback", ports });
	for (const platform of ["linux", "darwin"] as const) {
		const { linux, network } = buildNonoProfile(loopback, platform);
		assert.deepEqual(linux, platform === "linux" ? sockets : undefined);
		assert.deepEqual(network, { block: true, allow_domain: [], open_port: ports });
	}
});

test("macOS broad grants preserve protected descendants and quote write-only denies", () => {
	const value = request({ mode: "blocked" });
	value.policy.base_rights[0].path = "/";
	const pattern = '/work/quoted "folder"/.pi';
	value.policy.denies = [
		{ access: "read_write", scope: "glob", pattern: "/work/**/.env" },
		{ access: "write", scope: "tree", pattern },
	];
	const profile = buildNonoProfile(value, "darwin");
	assert.deepEqual(buildNonoProfile(value, "linux").filesystem.deny, []);
	const files = profile.filesystem;
	assert.deepEqual(files.bypass_protection, ["/Library/Keychains/System.keychain"]);
	assert.deepEqual(files.deny, ["/work/**/.env"]);
	assert.deepEqual(profile.unsafe_macos_seatbelt_rules, [
		`(deny file-write* (subpath ${JSON.stringify(pattern)}))`,
	]);
	value.policy.denies[1].pattern = "/work/unsafe\nname";
	assert.throws(() => buildNonoProfile(value, "darwin"), /Invalid nono path/);
	value.policy.denies = [];
	value.policy.base_rights[1].path = "/work/*";
	assert.throws(() => buildNonoProfile(value, "darwin"), /glob/);
	value.policy.base_rights[1].path = "/work/$HOME";
	assert.throws(() => buildNonoProfile(value, "darwin"), /variable/);
});

test("macOS counts exact matches against the glob limit", (t) => {
	const root = mkdtempSync(join(tmpdir(), "pi-glob-limit-"));
	const value = request({ mode: "blocked" });
	const profile = (name: string) => {
		value.policy.denies = [{ scope: "glob", access: "read", pattern: join(root, name) }];
		return buildNonoProfile(value, "darwin");
	};
	const entries = Array.from({ length: MAX_GLOB_MATCHES + 1 }, (_, index) => ({
		name: "source" + String(index).padStart(4, "0") + ".js",
		isDirectory: () => false, isSymbolicLink: () => false,
	}));
	const mock = t.mock.method(fs, "readdirSync", () => entries);
	syncBuiltinESMExports();
	try {
		assert.doesNotThrow(() => profile("??.js"));
		assert.throws(() => profile("source????.js"), /Too many matches/);
	} finally {
		mock.mock.restore();
		syncBuiltinESMExports();
	}
});

test("proxy hints keep at most three exact blocked hosts and ignore other errors", () => {
	const root = mkdtempSync(join(tmpdir(), "pi-proxy-hints-"));
	const log = join(root, "proxy.log");
	const line = (host: string, category = "host_denied") =>
		`2026-12-29T08:24:38Z  INFO proxy request denied mode=connect host=${host} port=443 decision=deny reason=redacted denial_category=${category}\n`;
	writeFileSync(log, [
		line("stale.invalid"), "x".repeat(65_536), "\n",
		line("network.invalid", "upstream_connect_failed"), line("github"),
		line("blocked.invalid/private"), line("user:secret@blocked.invalid"),
		line("BLOCKED.INVALID"), line("blocked.invalid"), line("[::1]"), line("two.invalid"), line("too-many.invalid"),
	].join(""));
	const denials = readProxyDenials(log);
	assert.deepEqual(denials.map((denial) => denial.path), ["blocked.invalid", "::1", "two.invalid"]);
	assert.match(formatDenialSummary(denials, false) ?? "", /blocked\.invalid, ::1, two\.invalid/);
	symlinkSync(log, join(root, "alias"));
	assert.deepEqual(readProxyDenials(join(root, "alias")), []);
	assert.deepEqual(readProxyDenials(join(root, "missing")), []);
});

const zigHttpsHost = "deps.files.ghostty.org";
const zigHttpsUrl = `https://${zigHttpsHost}/uucode-2826a37a4562284fdacd8fa029d49509cc9bffcd.tar.gz`;
const zigHttpsNono = process.env.PI_NONO_ZIG_HTTPS_TEST_NONO;
const zigHttpsZig = process.env.PI_NONO_ZIG_HTTPS_TEST_ZIG;
const runZigHttpsRegression = process.platform === "darwin" &&
	zigHttpsNono !== undefined && zigHttpsZig !== undefined;

test("macOS Zig HTTPS works from a fresh cache only for the permitted host", {
	skip: runZigHttpsRegression
		? false
		: "set PI_NONO_ZIG_HTTPS_TEST_NONO and PI_NONO_ZIG_HTTPS_TEST_ZIG on macOS",
}, async () => {
	assert(zigHttpsNono);
	assert(zigHttpsZig);
	const cwd = mkdtempSync(join(tmpdir(), "pi-zig-https-"));
	writeFileSync(join(cwd, "build.zig"),
		'const std = @import("std");\npub fn build(b: *std.Build) void { _ = b; }\n');
	writeFileSync(join(cwd, "build.zig.zon"), [
		".{",
		"    .name = .pi_nono_https_test,",
		'    .version = "0.0.0",',
		"    .fingerprint = 0x79f557e732bd0123,",
		'    .minimum_zig_version = "0.16.0",',
		"    .dependencies = .{},",
		'    .paths = .{""},',
		"}",
		"",
	].join("\n"));
	const client = await NonoClient.start(zigHttpsNono, "");
	try {
		const fetch = async (id: string, allowedHosts: string[]) => {
			const cache = join(cwd, id);
			mkdirSync(cache);
			const command = `${shellArg(zigHttpsZig)} fetch --global-cache-dir ${shellArg(cache)} ${shellArg(zigHttpsUrl)}`;
			const request = buildSandboxExecRequest(
				id,
				command,
				cwd,
				60,
				DEFAULT_CONFIG,
				[],
				allowedHosts,
				[],
				process.env,
			);
			const output: Buffer[] = [];
			const result = await client.exec(request, (chunk) => output.push(chunk));
			return { result, output: Buffer.concat(output).toString("utf8") };
		};

		const permitted = await fetch("permitted-cache", [zigHttpsHost]);
		assert.equal(permitted.result.exitCode, 0, permitted.output);
		assert.match(permitted.output, /^uucode-0\.2\.0-/m);

		const blocked = await fetch("blocked-cache", ["example.com"]);
		assert.notEqual(blocked.result.exitCode, 0, blocked.output);
	} finally {
		await client.shutdown();
		rmSync(cwd, { recursive: true, force: true });
	}
});

function shellArg(value: string): string {
	return `'${value.replaceAll("'", `'"'"'`)}'`;
}
