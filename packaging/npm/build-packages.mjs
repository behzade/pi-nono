#!/usr/bin/env node

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
	chmodSync,
	copyFileSync,
	lstatSync,
	mkdirSync,
	readdirSync,
	readFileSync,
	realpathSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const sourceRoot = join(repositoryRoot, "extensions", "sandbox");
const sourceManifest = JSON.parse(readFileSync(join(sourceRoot, "package.json"), "utf8"));
const release = JSON.parse(readFileSync(join(repositoryRoot, "nix/nono.json"), "utf8"));
const nativePackages = Object.values(release.targets).map((target) => ({
	...target,
	name: `${sourceManifest.name}-${target.os}-${target.cpu}`,
}));

const [action, ...argv] = process.argv.slice(2);
const options = parseOptions(argv);
if (action === "main") buildMain(requiredAbsolute(options, "out"));
else if (action === "native") buildNative(options);
else fail("usage: build-packages.mjs main --out PATH | native --platform PLATFORM --arch ARCH --out PATH --nono PATH --nono-license PATH");

function buildMain(outputRoot) {
	const output = resetPackageDirectory(outputRoot, sourceManifest.name);
	for (const name of readdirSync(sourceRoot)) {
		if (name.endsWith(".ts") && !name.endsWith(".test.ts") && name !== "test-setup.ts") {
			copyFileSync(join(sourceRoot, name), join(output, name));
		}
	}
	copyFileSync(join(sourceRoot, "README.md"), join(output, "README.md"));
	copyFileSync(join(sourceRoot, "LICENSE"), join(output, "LICENSE"));
	const manifest = {
		...sourceManifest,
		private: false,
		piNono: {
			version: release.version,
			sha256: Object.fromEntries(nativePackages.map(({ name, binarySha256 }) => [name, binarySha256])),
		},
		scripts: {},
		files: ["*.ts", "README.md", "LICENSE"],
		optionalDependencies: Object.fromEntries(
			nativePackages.map(({ name }) => [name, sourceManifest.version]),
		),
	};
	delete manifest.devDependencies;
	writeJson(join(output, "package.json"), manifest);
	process.stdout.write(`${output}\n`);
}

function buildNative(options) {
	const platform = required(options, "platform");
	const arch = required(options, "arch");
	const selected = nativePackages.find(({ os, cpu }) => os === platform && cpu === arch);
	if (!selected) fail(`unsupported native package target: ${platform}/${arch}`);
	const outputRoot = requiredAbsolute(options, "out");
	const nono = verifiedBinary(requiredAbsolute(options, "nono"), selected);
	const license = verifiedFile(requiredAbsolute(options, "nono-license"), release.licenseSha256, "nono license");
	verifyPortableLinkage(nono.path, platform);

	const output = resetPackageDirectory(outputRoot, selected.name);
	mkdirSync(join(output, "bin"));
	mkdirSync(join(output, "LICENSES"));
	writeFileSync(join(output, "bin", "nono"), nono.bytes);
	chmodSync(join(output, "bin", "nono"), 0o755);
	writeFileSync(join(output, "LICENSES", "NONO-APACHE-2.0.txt"), license.bytes);
	writeFileSync(join(output, "README.md"), nativeReadme(selected));
	writeJson(join(output, "package.json"), {
		name: selected.name,
		version: sourceManifest.version,
		description: `Fixed nono executable for ${sourceManifest.name} on ${platform}/${arch}`,
		license: "Apache-2.0",
		repository: sourceManifest.repository,
		os: [selected.os],
		cpu: [selected.cpu],
		...(selected.os === "linux" ? { libc: ["glibc"] } : {}),
		files: ["bin", "LICENSES", "README.md"],
		publishConfig: { access: "public", tag: "next" },
		scripts: {},
		piNono: {
			nono: { version: release.version, sha256: selected.binarySha256, path: "bin/nono" },
		},
	});
	process.stdout.write(`${output}\n`);
}

function verifiedFile(path, expected, label) {
	const metadata = lstatSync(path);
	if (!metadata.isFile() || !metadata.size) fail(`${label} must be a non-empty regular file: ${path}`);
	const realPath = realpathSync(path);
	const bytes = readFileSync(realPath);
	if (createHash("sha256").update(bytes).digest("hex") !== expected) fail(`${label} checksum mismatch`);
	return { path: realPath, bytes, mode: metadata.mode };
}

function verifiedBinary(path, { os, binarySha256 }) {
	const binary = verifiedFile(path, binarySha256, "nono executable");
	if ((binary.mode & 0o111) === 0) fail(`nono must be executable: ${path}`);
	assertBinaryFormat(binary.bytes, os);
	let output;
	try {
		output = execFileSync(binary.path, ["--version"], { encoding: "utf8", timeout: 10_000 }).trim();
	} catch (error) {
		fail(`nono --version failed: ${error instanceof Error ? error.message : error}`);
	}
	if (output !== `nono ${release.version}`) {
		fail(`nono must report version ${release.version}; got ${JSON.stringify(output)}`);
	}
	return binary;
}

function verifyPortableLinkage(path, platform) {
	const tool = platform === "darwin" ? "/usr/bin/otool" : "/usr/bin/ldd";
	let output;
	try {
		output = execFileSync(tool, platform === "darwin" ? ["-L", path] : [path], {
			encoding: "utf8",
			timeout: 10_000,
		});
	} catch (error) {
		fail(`cannot inspect nono runtime linkage with ${tool}: ${error instanceof Error ? error.message : error}`);
	}
	if (/\/nix\/store|not found/i.test(output)) fail(`nono has non-portable runtime linkage:\n${output}`);
	const dependencyPaths = output.match(/\/(?:System|usr|lib|opt|nix)[^\s(]*/g) ?? [];
	const allowed = platform === "darwin" ? /^(?:\/usr\/lib|\/System\/Library)\// : /^(?:\/lib|\/usr\/lib)/;
	const unsupported = dependencyPaths.filter((dependency) => !allowed.test(dependency));
	if (unsupported.length > 0) fail(`nono has unsupported runtime dependencies: ${unsupported.join(", ")}`);
}

function assertBinaryFormat(bytes, platform) {
	if (platform === "darwin") {
		if (bytes.length < 8 || bytes.readUInt32LE(0) !== 0xfeedfacf || bytes.readUInt32LE(4) !== 0x0100000c) {
			fail("nono must be a 64-bit ARM Mach-O executable");
		}
		return;
	}
	if (
		bytes.length < 20 ||
		bytes[0] !== 0x7f || bytes[1] !== 0x45 || bytes[2] !== 0x4c || bytes[3] !== 0x46 ||
		bytes[4] !== 2 || bytes[5] !== 1 || bytes.readUInt16LE(18) !== 62
	) {
		fail("nono must be a 64-bit x86 ELF executable");
	}
}

function resetPackageDirectory(outputRoot, packageName) {
	if (resolve(outputRoot) === repositoryRoot) fail("output root cannot be the repository root");
	mkdirSync(outputRoot, { recursive: true });
	const output = join(outputRoot, packageName);
	rmSync(output, { recursive: true, force: true });
	mkdirSync(output);
	return output;
}

function nativeReadme(selected) {
	return `# ${selected.name}\n\nFixed native executable package for \`${sourceManifest.name}@${sourceManifest.version}\`.\nIt is installed automatically as an optional dependency and has no lifecycle scripts.\n`;
}

function parseOptions(values) {
	const result = {};
	for (let index = 0; index < values.length; index += 2) {
		const key = values[index];
		const value = values[index + 1];
		if (!key?.startsWith("--") || value === undefined) fail(`invalid option near ${key ?? "end of arguments"}`);
		result[key.slice(2)] = value;
	}
	return result;
}

function required(options, name) {
	const value = options[name];
	if (!value) fail(`--${name} is required`);
	return value;
}

function requiredAbsolute(options, name) {
	const value = required(options, name);
	if (!isAbsolute(value)) fail(`--${name} must be absolute`);
	return resolve(value);
}

function writeJson(path, value) {
	writeFileSync(path, `${JSON.stringify(value, null, "\t")}\n`);
}

function fail(message) {
	throw new Error(message);
}
