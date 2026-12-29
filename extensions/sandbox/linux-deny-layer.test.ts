import assert from "node:assert/strict";
import fs, { mkdtempSync, mkdirSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { buildSandboxExecRequest } from "./sandbox-policy.ts";
import {
	buildLinuxDenyLaunch,
	concreteLinuxDenies,
	LINUX_NONO_HOME,
} from "./linux-deny-layer.ts";

function workspace(t: TestContext): string {
	const root = mkdtempSync(join(tmpdir(), "pi-denies-"));
	t.after(() => rmSync(root, { recursive: true, force: true }));
	return root;
}

test("scans only static directories and skips symlinked subtrees", (t) => {
	const root = workspace(t);
	const other = workspace(t);
	mkdirSync(join(other, "sub"));
	writeFileSync(join(other, "sub", ".env"), "private");
	symlinkSync(other, join(root, "link"));
	const scan = (pattern: string) => concreteLinuxDenies([{ access: "read", pattern, scope: "glob" }]);
	assert.deepEqual(scan(`${root}/**/.env`), []);
	assert.throws(() => scan(`${root}/link/sub/**/.env`), /crosses a symlink/);
	assert.throws(() => scan("/**/.env"), /root filesystem scan/);
	assert.throws(() => scan("///**/.env"), /Invalid deny glob/);
	assert.throws(() => scan(`${root}/sub/../**/.env`), /Invalid deny glob/);
});

test("masks non-searchable children but still fails closed at the scan root", {
	skip: process.getuid?.() === 0,
}, (t) => {
	const root = workspace(t);
	const locked = join(root, "locked");
	mkdirSync(locked, { mode: 0 });
	try {
		const scan = (directory: string) => concreteLinuxDenies([
			{ access: "write", pattern: join(directory, "**/.git"), scope: "glob" },
		]);
		assert.deepEqual(scan(root), [{ path: locked, access: "read_write", directory: true }]);
		assert.throws(() => scan(locked), { code: "EACCES" });
		fs.chmodSync(locked, 0o100);
		assert.throws(() => scan(root), { code: "EACCES" });
	} finally {
		fs.chmodSync(locked, 0o700);
	}
});

for (const stage of ["opened root", "listed child"]) {
	test(`replacing the ${stage} with a symlink cannot redirect a deny scan`, (t) => {
		const base = workspace(t);
		const root = join(base, "workspace");
		const child = join(root, "child");
		const other = join(base, "other");
		mkdirSync(child, { recursive: true });
		mkdirSync(other);
		writeFileSync(join(other, ".env"), "outside");
		const swap = (path: string) => {
			renameSync(path, join(base, "previous"));
			symlinkSync(other, path);
		};
		let reads = 0;
		let outside = false;
		const original = fs.readdirSync;
		const mock = t.mock.method(fs, "readdirSync", (path: string, options: { withFileTypes: true }) => {
			reads++;
			if (reads === 1 && stage === "opened root") swap(root);
			const entries = original(path, options);
			if (entries.some((entry) => entry.name === ".env")) outside = true;
			if (reads === 1 && stage === "listed child") swap(child);
			return entries;
		});
		syncBuiltinESMExports();
		try {
			assert.throws(() => concreteLinuxDenies([
				{ access: "read", pattern: join(root, "**/.env"), scope: "glob" },
			]), /changed during scan|crosses a symlink/);
			assert.ok(reads > 0);
			assert.equal(outside, false);
		} finally {
			mock.mock.restore();
			syncBuiltinESMExports();
		}
	});
}

test("Linux masks question globs and preserves read access and exact Git grants", (t) => {
	const root = workspace(t);
	for (const name of [".git", "one/.git", "two/.git", "docs", "linked", "metadata"]) {
		mkdirSync(join(root, name), { recursive: true });
	}
	symlinkSync("../metadata", join(root, "linked/.git"));
	for (const name of ["docs/private1.txt", "docs/private12.txt", "docs/a.locked", "one/.git/config"]) {
		writeFileSync(join(root, name), "fixture");
	}
	const matches = concreteLinuxDenies([
		{ access: "write", pattern: join(root, "**/.git"), scope: "glob", approvedGitRoots: [join(root, "one/.git")] },
		{ access: "write", pattern: join(root, "one/.git/config"), scope: "file" },
		{ access: "read", pattern: join(root, "docs/private?.txt"), scope: "glob" },
		{ access: "write", pattern: join(root, "**/*.locked"), scope: "glob" },
	]);
	assert.deepEqual(Object.fromEntries(matches.map(({ path, access }) => [path.slice(root.length + 1), access])), {
		".git": "write", "two/.git": "write", "one/.git/config": "write", metadata: "write",
		"docs/private1.txt": "read", "docs/a.locked": "write",
	});
});

test("rejects writable grants whose future denied paths cannot be mounted", (t) => {
	const root = workspace(t);
	const request = buildSandboxExecRequest("broad", "true", root, 5, {},
		[{ kind: "write", path: root, directory: true }], [], [], process.env);
	const launch = () => buildLinuxDenyLaunch("/fixed/bwrap", "/fixed/nono", [], request, root);
	assert.throws(launch, /cannot safely grant writes/);
	request.policy.denies = [{ access: "write", scope: "tree", pattern: join(root, "missing-protected") }];
	assert.throws(launch, /denied path is missing/);
	request.policy.denies = [{ access: "read", scope: "glob", pattern: join(root, "docs/private?.txt") }];
	assert.throws(launch, /protecting future denied paths/);
});

test("wraps nono with fixed Bubblewrap mounts and hides only denied files", (t) => {
	const root = workspace(t);
	mkdirSync(join(root, "nested"));
	mkdirSync(join(root, ".pi"));
	for (const name of [".env", "nested/service.key", "nested/visible.txt"]) {
		writeFileSync(join(root, name), "fixture");
	}
	const request = buildSandboxExecRequest("mount", "true", root, 5, {}, [], [], [], process.env);
	const command = ["run", "--", "/bin/true"];
	const { program, args } = buildLinuxDenyLaunch("/fixed/bwrap", "/fixed/nono", command, request, root);
	assert.equal(program, "/fixed/bwrap");
	assert.deepEqual(args.slice(-7), ["--chdir", root, "--", "/fixed/nono", ...command]);
	const home = args.indexOf(LINUX_NONO_HOME);
	assert.deepEqual(args.slice(home - 2, home + 4), [
		"--bind", join(root, "nono-home"), LINUX_NONO_HOME,
		"--ro-bind", join(root, "profile.json"), join(LINUX_NONO_HOME, "profile.json"),
	]);
	for (const file of [".env", "nested/service.key"]) {
		const path = join(root, file);
		const index = args.indexOf(path);
		assert.deepEqual(args.slice(index - 2, index + 1), ["--ro-bind", join(root, "denied-file"), path]);
	}
	const control = join(root, ".pi");
	const index = args.indexOf(control);
	assert.deepEqual(args.slice(index - 1, index + 2), ["--ro-bind", control, control]);
	assert(!args.includes(join(root, "nested/visible.txt")));
});
