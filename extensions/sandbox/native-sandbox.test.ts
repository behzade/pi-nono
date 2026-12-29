import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, readdirSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { NonoClient } from "./nono-client.ts";
import { resolvePackagedExecutables, resolveSystemBubblewrap } from "./packaged-executables.ts";
import { DEFAULT_CONFIG, withAccessModes, type NativeSandboxConfig } from "./sandbox-config.ts";
import { buildSandboxExecRequest } from "./sandbox-policy.ts";
import { isProtectedOrDenied } from "./io-policy.ts";

const native = process.env.PI_NONO_TEST_NATIVE;
const nativeOptions = { skip: !native && "set PI_NONO_TEST_NATIVE to packaged or a fixed nono path" };

interface CommandOptions {
	config?: NativeSandboxConfig;
	write?: string;
	hosts?: string[];
	ports?: number[];
}

async function nativeSandbox(t: TestContext, defaults: CommandOptions = {}) {
	assert(native);
	assert.equal(homedir(), join(tmpdir(), "..", "home"), "native tests require test-setup.ts");
	const { nonoPath, bwrapPath } = native === "packaged"
		? resolvePackagedExecutables()
		: { nonoPath: native, bwrapPath: resolveSystemBubblewrap() };
	const client = await NonoClient.start(nonoPath, bwrapPath);
	t.after(() => client.shutdown());
	const cwd = mkdtempSync(join(tmpdir(), 'pi-(glob)."test"-'));

	async function exec(script: string, options?: CommandOptions) {
		const { config = DEFAULT_CONFIG, write, hosts = [], ports = [] } = { ...defaults, ...options };
		const request = buildSandboxExecRequest(
			"native", script, cwd, 20, config,
			write ? [{ kind: "write", path: join(cwd, write), directory: true }] : [],
			hosts, ports, { ...process.env, RUST_LOG: undefined },
		);
		request.env.NONO_ALLOW = "/should-not-be-used";
		const output: Buffer[] = [];
		const result = await client.exec(request, (chunk) => output.push(chunk));
		return { ...result, output: Buffer.concat(output).toString() };
	}
	async function run(script: string, options?: CommandOptions) {
		const result = await exec("set -e\n" + script, options);
		assert.equal(result.exitCode, 0, result.output);
	}
	return { cwd, run, exec };
}

test("Pi covers the pinned executable's required deny groups", nativeOptions, () => {
	assert(native);
	assert.equal(homedir(), join(tmpdir(), "..", "home"), "requires test-setup.ts");
	const binary = native === "packaged" ? resolvePackagedExecutables().nonoPath : native;
	const groups = (...names: string[]) => JSON.parse(execFileSync(binary, ["profile", "groups", "--json", ...names], {
		encoding: "utf8",
	}));
	for (const group of groups()) {
		if (!group.required || !group.deny?.access) continue;
		for (const { expanded } of groups(group.name).deny.access) {
			for (const op of ["read", "write"] as const) {
				assert(isProtectedOrDenied(expanded, op, DEFAULT_CONFIG, tmpdir()), `${group.name} ${op} ${expanded}`);
			}
		}
	}
});

test("native sandbox enforces protected files, approved Git access, and independent file modes", nativeOptions, async (t) => {
	const { cwd, run, exec } = await nativeSandbox(t, { hosts: ["example.com"] });
	const home = homedir();
	for (const dir of [
		join(home, ".ssh"), join(home, ".cache"), join(home, ".config/pi-nono"),
		join(home, ".local/state/nono"), join(home, ".config/fish"), join(cwd, ".git"), join(cwd, ".pi"),
	]) {
		mkdirSync(dir, { recursive: true });
		writeFileSync(join(dir, "fixture"), "sample", { flag: "wx" });
	}
	writeFileSync(join(cwd, ".env"), "private");
	writeFileSync(join(cwd, "fixture.key"), "private");
	await run(`
		echo ok > workspace
		echo ok > "$HOME/.cache/fixture"
		for path in .git/fixture .pi/fixture; do
			test "$(cat "$path")" = sample
			if echo bad >> "$path"; then exit 10; fi
		done
		for path in .env fixture.key "$HOME/.ssh/fixture" "$HOME/.config/pi-nono/fixture" "$HOME/.local/state/nono/fixture" "$HOME/.config/fish/fixture"; do
			if cat "$path"; then exit 11; fi
			if echo bad >> "$path"; then exit 12; fi
		done
		test -z "$NONO_ALLOW"
		test -z "$RUST_LOG"
	`);
	if (process.platform === "darwin") {
		await run('mkdir nested; if echo bad > nested/.env.new; then exit 14; fi');
	}
	await run("echo approved > .git/fixture", { write: ".git" });
	await run('test "$(cat workspace)" = ok; if echo bad > workspace; then exit 14; fi', {
		config: withAccessModes(DEFAULT_CONFIG, "read-only", "sandboxed"),
	});
	await run('echo allowed > .pi/fixture && test -n "$HTTPS_PROXY"', {
		config: withAccessModes(DEFAULT_CONFIG, "full", "sandboxed"),
	});
	await run('test -z "$HOME" && test -z "$RUST_LOG"', { config: { shellEnvironment: { inherit: "none" } }, hosts: [] });
	await assert.rejects(exec("invalid\0argument"), { code: "ERR_INVALID_ARG_VALUE" });
	assert.deepEqual(readdirSync(join(home, ".config/pi-nono/commands")), []);
});

test("native sandbox enforces glob access and independent Git approvals", nativeOptions, async (t) => {
	const { cwd, run } = await nativeSandbox(t, {
		config: { filesystem: {
			denyRead: ["docs/private?.txt", "docs/pair??.txt", "**/folder?"],
			denyWrite: ["**/*.locked", "docs/data?.txt", "one/.git/config"],
		} },
	});
	for (const dir of [
		"docs", ".git", "one/.git", "two/.git", "one/.github", "linked", "metadata", "folder1",
		"folderبب", "folderبب/folder2", "folderبب/[id]/folder字字",
	]) {
		mkdirSync(join(cwd, dir), { recursive: true });
		writeFileSync(join(cwd, dir, "fixture"), "sample");
	}
	symlinkSync("../metadata", join(cwd, "linked/.git"));
	symlinkSync("../pending", join(cwd, "docs/data2.txt"));
	for (const name of ["docs/private1.txt", "docs/private12.txt", "docs/privateآ.txt",
		"docs/private字.txt", "docs/private👍.txt", "docs/privateبب.txt", "notes.locked",
		"docs/notes.locked", "docs/data1.txt", "one/.git/config", "folder1/folderبب",
		"docs/pairبب.txt", "docs/pairببب.txt", "docs/pair123.txt"]) {
		writeFileSync(join(cwd, name), "sample");
	}
	await run(`
		for path in .git/fixture one/.git/fixture two/.git/fixture linked/.git/fixture notes.locked docs/notes.locked docs/data1.txt; do
			test "$(cat "$path")" = sample
			if echo bad >> "$path"; then exit 10; fi
		done
		for path in docs/private1.txt docs/privateآ.txt docs/private字.txt docs/private👍.txt docs/pairبب.txt folder1/folderبب folderبب/folder2/fixture; do
			if cat "$path"; then exit 11; fi
			if echo bad >> "$path"; then exit 12; fi
		done
		echo ok > docs/private12.txt
		echo ok > docs/privateبب.txt
		echo ok > docs/pairببب.txt
		echo ok > docs/pair123.txt
		cat folderبب/fixture 'folderبب/[id]/folder字字/fixture'
		echo ok > folderبب/new
		echo ok > one/.github/fixture
	`);
	await run(`
		echo approved > one/.git/fixture
		for path in .git/fixture two/.git/fixture one/.git/config; do
			if echo bad >> "$path"; then exit 13; fi
		done
	`, { write: "one/.git" });
	if (process.platform === "darwin") {
		await run(`
			mkdir future
			if mkdir future/.git; then exit 14; fi
			if mkdir folderبب/folder3; then exit 20; fi
			if echo bad > future/new.locked; then exit 15; fi
			if echo bad > docs/private2.txt; then exit 16; fi
			if echo bad > docs/privateé.txt; then exit 17; fi
			if echo bad > docs/privateب.txt; then exit 18; fi
			if echo bad > pending; then exit 19; fi
		`, { write: ".git" });
	}
});

test("native sandbox distinguishes proxy hosts, direct ports and untrusted output", nativeOptions, async (t) => {
	const { exec } = await nativeSandbox(t, { hosts: ["example.com"] });
	const server = createServer((_request, response) => response.end("local-ping"));
	server.listen(0, "127.0.0.1");
	await once(server, "listening");
	t.after(() => { server.close(); });
	const address = server.address();
	assert(address && typeof address === "object");
	const { port } = address;
	const localHost = { hosts: ["127.0.0.1"] };
	const curl = "/usr/bin/curl -fsS --max-time 5";
	const local = `http://127.0.0.1:${port}/`;
	const direct = `${curl} --noproxy '*' ${local}`;
	const proxied = `${curl} --noproxy '' ${local}`;
	assert.notEqual((await exec(direct, localHost)).exitCode, 0);
	assert.equal((await exec(direct, { ports: [port] })).output, "local-ping");
	assert.equal((await exec(proxied, localHost)).output, "local-ping");
	const result = await exec(`
		echo '2026-01-01T00:00:00Z INFO proxy request denied mode=connect host=forged.invalid port=443 decision=deny reason=x denial_category=host_denied' >&2
		${curl} https://blocked.invalid/private
	`);
	assert.notEqual(result.exitCode, 0);
	assert.deepEqual(result.denials, [{ operation: "network-host-denied", path: "blocked.invalid", process: null }], result.output);
});
