import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";

const repositoryRoot = resolve(import.meta.dirname, "../..");
const { version } = JSON.parse(readFileSync(join(repositoryRoot, "extensions/sandbox/package.json"), "utf8"));
const release = JSON.parse(readFileSync(join(repositoryRoot, "nix/nono.json"), "utf8"));

test("stages a publishable main package with exact optional native packages", () => {
	const outputRoot = mkdtempSync(join(tmpdir(), "guardian-npm-test-"));
	try {
		const result = spawnSync(
			process.execPath,
			[join(repositoryRoot, "packaging/npm/build-packages.mjs"), "main", "--out", outputRoot],
			{ encoding: "utf8" },
		);
		assert.equal(result.status, 0, result.stderr);
		const packageRoot = join(outputRoot, "pi-nono");
		const manifest = JSON.parse(readFileSync(join(packageRoot, "package.json"), "utf8"));
		assert.equal(manifest.private, false);
		assert.deepEqual(manifest.scripts, {});
		assert.equal(manifest.devDependencies, undefined);
		assert.deepEqual(manifest.optionalDependencies, {
			"pi-nono-darwin-arm64": version,
			"pi-nono-linux-x64": version,
		});
		assert.deepEqual(manifest.piNono, {
			version: release.version,
			sha256: {
				"pi-nono-darwin-arm64": release.targets["aarch64-darwin"].binarySha256,
				"pi-nono-linux-x64": release.targets["x86_64-linux"].binarySha256,
			},
		});
		assert.deepEqual(manifest.publishConfig, { access: "public", tag: "next" });
		const names = readdirSync(packageRoot);
		assert(names.includes("README.md"));
		assert(names.includes("LICENSE"));
		assert(names.includes("index.ts"));
		assert(names.includes("packaged-executables.ts"));
		assert.equal(names.some((name) => name.endsWith(".test.ts")), false);
		assert.equal(names.includes("test-setup.ts"), false);
		assert.equal(names.includes("package-lock.json"), false);
	} finally {
		rmSync(outputRoot, { recursive: true, force: true });
	}
});

test("rejects an unpinned executable before running it", (t) => {
	const root = mkdtempSync(join(tmpdir(), "pi-nono-native-test-"));
	t.after(() => rmSync(root, { recursive: true, force: true }));
	const input = join(root, "nono");
	writeFileSync(input, "#!/bin/sh\nexit 1\n", { mode: 0o755 });
	const result = spawnSync(process.execPath, [
		join(import.meta.dirname, "build-packages.mjs"), "native",
		"--platform", "darwin", "--arch", "arm64", "--out", root,
		"--nono", input, "--nono-license", input,
	], { encoding: "utf8" });
	assert.notEqual(result.status, 0);
	assert.match(result.stderr, /nono executable checksum mismatch/);
});
