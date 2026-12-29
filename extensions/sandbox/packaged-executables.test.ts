import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { resolvePackagedExecutables } from "./packaged-executables.ts";

const roots: string[] = [];
const version = "3.0.0";
const nonoVersion = "1.2.3";

function manifests(root: string) {
	return (name: string) => join(root, name === "./package.json" ? "main.json" : "package.json");
}

test.afterEach(() => {
	for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

test("resolves fixed nono and OS-provided Bubblewrap", () => {
	const root = nativePackage("pi-nono-linux-x64");
	const result = resolvePackagedExecutables("linux", "x64", manifests(root), [join(root, "bin", "bwrap")]);
	assert.deepEqual(result, {
		nonoPath: join(root, "bin", "nono"),
		bwrapPath: join(root, "bin", "bwrap"),
		packageName: "pi-nono-linux-x64",
	});
});

test("macOS packages never supply Bubblewrap", () => {
	const root = nativePackage("pi-nono-darwin-arm64");
	const result = resolvePackagedExecutables("darwin", "arm64", manifests(root));
	assert.equal(result.bwrapPath, "");
	assert.equal(result.nonoPath, join(root, "bin", "nono"));
});

test("rejects a native executable changed after packaging", () => {
	const root = nativePackage("pi-nono-linux-x64");
	writeFileSync(join(root, "bin", "nono"), "tampered", { mode: 0o755 });
	assert.throws(
		() => resolvePackagedExecutables("linux", "x64", manifests(root)),
		/checksum mismatch/,
	);
});

test("fails closed when only the project PATH has Bubblewrap", () => {
	const root = nativePackage("pi-nono-linux-x64");
	const originalPath = process.env.PATH;
	try {
		process.env.PATH = join(root, "bin");
		assert.throws(
			() => resolvePackagedExecutables("linux", "x64", manifests(root), [join(root, "missing")]),
			/Bubblewrap is required on Linux/,
		);
	} finally {
		if (originalPath === undefined) delete process.env.PATH;
		else process.env.PATH = originalPath;
	}
});

test("fails closed for missing, mismatched, or unsupported native packages", () => {
	assert.throws(
		() => resolvePackagedExecutables("linux", "arm64"),
		/do not support linux\/arm64/,
	);
	const root = nativePackage("pi-nono-linux-x64", "2.0.0");
	assert.throws(
		() => resolvePackagedExecutables("linux", "x64", (name) =>
			name === "./package.json" ? join(root, "main.json") : "/missing/package.json"),
		/native package .* is missing/,
	);
	assert.throws(
		() => resolvePackagedExecutables("linux", "x64", manifests(root)),
		/must be .*@3\.0\.0/,
	);
	const stale = nativePackage("pi-nono-darwin-arm64", version, "1.2.2");
	assert.throws(
		() => resolvePackagedExecutables("darwin", "arm64", manifests(stale)),
		/invalid platform or executable metadata/,
	);
});

function nativePackage(name: string, nativeVersion = version, upstream = nonoVersion): string {
	const root = mkdtempSync(join(tmpdir(), "guardian-native-test-"));
	roots.push(root);
	mkdirSync(join(root, "bin"));
	const darwin = name.endsWith("darwin-arm64");
	const nono = "fixed nono";
	const sha256 = createHash("sha256").update(nono).digest("hex");
	writeFileSync(join(root, "bin", "nono"), nono, { mode: 0o755 });
	if (!darwin) writeFileSync(join(root, "bin", "bwrap"), "fixed bwrap", { mode: 0o755 });
	writeFileSync(join(root, "main.json"), JSON.stringify({
		name: "pi-nono",
		version,
		piNono: { version: nonoVersion, sha256: { [name]: sha256 } },
	}));
	writeFileSync(join(root, "package.json"), `${JSON.stringify({
		name,
		version: nativeVersion,
		os: [darwin ? "darwin" : "linux"],
		cpu: [darwin ? "arm64" : "x64"],
		piNono: { nono: { version: upstream, path: "bin/nono", sha256 } },
	})}\n`);
	return realpathSync(root);
}
