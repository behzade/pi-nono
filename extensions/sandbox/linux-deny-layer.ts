import {
	chmodSync,
	existsSync,
	lstatSync,
	mkdirSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { MAX_GLOB_MATCHES, mergeDenyAccess, resolveDenyLink, scanDenyGlobs } from "./deny-scan.ts";
import { assertNonoPath, globRoot } from "./filesystem-pattern.ts";
import { isInside, isMissingPath } from "./io-permissions.ts";
import type {
	SandboxExecRequest,
	SandboxFilesystemDeny,
} from "./sandbox-protocol.ts";

/** Private supervisor state mounted beneath Bubblewrap's synthetic /dev. */
export const LINUX_NONO_HOME = "/dev/.pi-nono-state";

interface ConcreteDeny {
	access: SandboxFilesystemDeny["access"];
	path: string;
	directory: boolean;
}

export interface LinuxDenyLaunch {
	program: string;
	args: string[];
}

/**
 * Adds only the deny-over-allow behavior Landlock cannot represent. Nono still
 * owns filesystem grants and network policy inside this mount namespace.
 */
export function buildLinuxDenyLaunch(
	bwrapPath: string,
	nonoPath: string,
	nonoArgs: readonly string[],
	request: SandboxExecRequest,
	privateDirectory: string,
): LinuxDenyLaunch {
	assertRepresentableGrantDenies(request);
	const denies = concreteLinuxDenies(request.policy.denies);
	const nonoHome = join(privateDirectory, "nono-home");
	mkdirSync(join(nonoHome, ".nono", "sessions"), { recursive: true, mode: 0o700 });
	const args = [
		"--new-session",
		"--die-with-parent",
		"--unshare-user",
		"--unshare-pid",
		"--unshare-ipc",
		"--unshare-uts",
		"--cap-drop",
		"ALL",
		"--bind",
		"/",
		"/",
		"--dev",
		"/dev",
		"--bind",
		nonoHome,
		LINUX_NONO_HOME,
		// The host policy root is masked below. Expose only this profile to nono.
		"--ro-bind",
		join(privateDirectory, "profile.json"),
		join(LINUX_NONO_HOME, "profile.json"),
		"--proc",
		"/proc",
	];
	let hiddenFile: string | undefined;
	for (const deny of denies) {
		if (deny.access === "write") {
			args.push("--ro-bind", deny.path, deny.path);
			continue;
		}
		if (deny.directory) {
			args.push(
				"--perms",
				"000",
				"--tmpfs",
				deny.path,
				"--remount-ro",
				deny.path,
			);
			continue;
		}
		if (!hiddenFile) {
			hiddenFile = join(privateDirectory, "denied-file");
			writeFileSync(hiddenFile, "", { mode: 0o000, flag: "wx" });
			chmodSync(hiddenFile, 0o000);
		}
		args.push("--ro-bind", hiddenFile, deny.path);
	}
	args.push("--chdir", request.cwd, "--", nonoPath, ...nonoArgs);
	return { program: bwrapPath, args };
}

export function concreteLinuxDenies(denies: readonly SandboxFilesystemDeny[]): ConcreteDeny[] {
	const merged = new Map<string, ConcreteDeny>();
	function add(access: ConcreteDeny["access"], lexical: string, source = lexical) {
		let path = resolve(lexical);
		let directory: boolean;
		try {
			const metadata = lstatSync(source);
			// Mask the target of an existing matching link without descending into it.
			if (metadata.isSymbolicLink()) {
				path = resolveDenyLink(path, source);
				directory = statSync(path).isDirectory();
			} else {
				directory = metadata.isDirectory();
			}
		} catch (error) {
			if (isMissingPath(error)) return;
			throw error;
		}
		merged.set(path, { path, directory, access: mergeDenyAccess(merged.get(path)?.access, access) });
		if (merged.size > MAX_GLOB_MATCHES) {
			throw new Error("Linux deny policy matched more than " + MAX_GLOB_MATCHES + " paths");
		}
	}
	for (const deny of denies) {
		if (deny.scope !== "glob") add(deny.access, deny.pattern);
	}
	scanDenyGlobs(denies, (deny, path, source) => add(deny.access, path, source), {
		onInaccessible: (path, source) => add("read_write", path, source),
	});
	return removeRedundantDenies([...merged.values()]);
}

function assertRepresentableGrantDenies(request: SandboxExecRequest): void {
	for (const right of [...request.policy.base_rights, ...request.policy.grants]) {
		assertNonoPath(right.path, right.scope);
	}
	for (const right of request.policy.grants) {
		if (right.access === "write" && right.scope === "tree") {
			assertLinuxWritableTree(right.path, request.policy.denies);
		}
	}
}

/** Validate each optional grant before approval and recheck at launch. */
export function assertLinuxWritableTree(path: string, denies: readonly SandboxFilesystemDeny[]): void {
	for (const deny of denies) {
		// Read denies also mask writes. A glob rooted inside a new write grant
		// could match files which do not yet exist at mount time.
		if (deny.scope === "glob" && isInside(path, globRoot(deny.pattern))) {
			throw new Error(`Linux cannot safely grant writes to ${path} while protecting future denied paths`);
		}
		if (deny.scope !== "glob" && isInside(path, deny.pattern) && !existsSync(deny.pattern)) {
			throw new Error(`Linux cannot safely grant writes to ${path} because denied path is missing: ${deny.pattern}`);
		}
	}
}

function removeRedundantDenies(denies: ConcreteDeny[]): ConcreteDeny[] {
	const directories = new Map(denies.filter((deny) => deny.directory).map((deny) => [deny.path, deny.access]));
	return denies.filter(({ path, access }) => {
		for (let parent = dirname(path); parent !== "/"; parent = dirname(parent)) {
			const mask = directories.get(parent);
			if (mask && (mask !== "write" || access === "write")) return false;
		}
		return true;
	}).sort((left, right) =>
		left.path.split("/").length - right.path.split("/").length || left.path.localeCompare(right.path));
}
