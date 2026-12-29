import { createHash } from "node:crypto";
import { accessSync, constants, lstatSync, readFileSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, isAbsolute, join, relative, sep } from "node:path";

const require = createRequire(import.meta.url);
const SYSTEM_BUBBLEWRAP = ["/usr/bin/bwrap", "/bin/bwrap", "/run/current-system/sw/bin/bwrap"];

const NONO_BIN = "bin/nono";
const NATIVE_PACKAGES: Record<string, string> = {
	"darwin:arm64": "pi-nono-darwin-arm64",
	"linux:x64": "pi-nono-linux-x64",
};

type ResolveManifest = (specifier: string) => string;

export interface PackagedExecutables {
	nonoPath: string;
	bwrapPath: string;
	packageName: string;
}

/** Resolve the pinned npm binary and the system's Linux Bubblewrap. */
export function resolvePackagedExecutables(
	platform = process.platform,
	arch = process.arch,
	resolveManifest: ResolveManifest = (specifier) => require.resolve(specifier),
	bubblewrapPaths: readonly string[] = SYSTEM_BUBBLEWRAP,
): PackagedExecutables {
	const packageName = NATIVE_PACKAGES[`${platform}:${arch}`];
	if (!packageName) {
		throw new Error(`pi-nono npm packages do not support ${platform}/${arch}`);
	}

	const main = parseManifest(resolveManifest("./package.json"));
	const version = main.version;
	const expected = main.piNono;
	if (main.name !== "pi-nono" || typeof version !== "string" || typeof expected?.version !== "string") {
		throw new Error("pi-nono main package is missing its native release pin");
	}
	const checksum = expected.sha256?.[packageName];
	let manifestPath: string;
	try {
		manifestPath = realpathSync(resolveManifest(`${packageName}/package.json`));
	} catch (error) {
		throw new Error(
			`pi-nono native package ${packageName}@${version} is missing`,
			{ cause: error },
		);
	}
	const manifest = parseManifest(manifestPath);
	if (manifest.name !== packageName || manifest.version !== version) {
		throw new Error(
			`pi-nono native package must be ${packageName}@${version}; found ${stringField(manifest.name)}@${stringField(manifest.version)}`,
		);
	}
	const nono = manifest.piNono?.nono;
	if (
		!arrayField(manifest.os).includes(platform) ||
		!arrayField(manifest.cpu).includes(arch) ||
		nono?.path !== NONO_BIN ||
		nono.version !== expected.version ||
		nono.sha256 !== checksum
	) {
		throw new Error(`pi-nono native package ${packageName} has invalid platform or executable metadata`);
	}
	return {
		nonoPath: verifiedExecutable(dirname(manifestPath), checksum),
		bwrapPath: resolveSystemBubblewrap(platform, bubblewrapPaths),
		packageName,
	};
}

interface NativeManifest extends Record<string, unknown> {
	name?: unknown;
	version?: unknown;
	os?: unknown;
	cpu?: unknown;
	piNono?: {
		version?: unknown;
		sha256?: Record<string, unknown>;
		nono?: { path?: unknown; sha256?: unknown; version?: unknown };
	};
}

function parseManifest(path: string): NativeManifest {
	try {
		const value: unknown = JSON.parse(readFileSync(path, "utf8"));
		if (!value || typeof value !== "object" || Array.isArray(value)) {
			throw new Error("manifest is not an object");
		}
		return value as NativeManifest;
	} catch (error) {
		throw new Error(`pi-nono native package manifest is invalid: ${path}`, { cause: error });
	}
}

function verifiedExecutable(root: string, expectedSha256: unknown): string {
	if (typeof expectedSha256 !== "string" || !/^[a-f0-9]{64}$/.test(expectedSha256)) {
		throw new Error(`pi-nono native executable ${NONO_BIN} has invalid checksum metadata`);
	}
	const lexicalPath = join(root, NONO_BIN);
	const metadata = lstatSync(lexicalPath);
	if (!metadata.isFile() || (metadata.mode & 0o111) === 0) {
		throw new Error(`pi-nono native executable must be a regular executable file: ${lexicalPath}`);
	}
	const path = realpathSync(lexicalPath);
	const fromRoot = relative(root, path);
	if (fromRoot === ".." || fromRoot.startsWith(`..${sep}`) || isAbsolute(fromRoot)) {
		throw new Error(`pi-nono native executable escapes its package: ${lexicalPath}`);
	}
	const actualSha256 = createHash("sha256").update(readFileSync(path)).digest("hex");
	if (actualSha256 !== expectedSha256) {
		throw new Error(`pi-nono native executable checksum mismatch: ${lexicalPath}`);
	}
	return path;
}

export function resolveSystemBubblewrap(
	platform = process.platform,
	candidates: readonly string[] = SYSTEM_BUBBLEWRAP,
): string {
	if (platform !== "linux") return "";
	// This program runs before the sandbox. Never search the project's PATH.
	for (const candidate of candidates) {
		if (!isAbsolute(candidate)) continue;
		try {
			accessSync(candidate, constants.X_OK);
			const path = realpathSync(candidate);
			if (lstatSync(path).isFile()) return path;
		} catch {
			// Try the next system location.
		}
	}
	throw new Error(`Bubblewrap is required on Linux. Install bwrap at one of ${candidates.join(", ")}`);
}

function arrayField(value: unknown): string[] {
	return Array.isArray(value) && value.every((entry) => typeof entry === "string") ? value : [];
}

function stringField(value: unknown): string {
	return typeof value === "string" ? value : "unknown";
}
