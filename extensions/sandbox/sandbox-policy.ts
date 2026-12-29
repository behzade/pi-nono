import { accessSync, constants, existsSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, delimiter, isAbsolute, join } from "node:path";
import { type LinkScanCache, mergeDenyAccess, resolveDenyLink, scanDenyGlobs } from "./deny-scan.ts";
import { assertNonoPath, containsGlob, expandDenyGlob } from "./filesystem-pattern.ts";
import type {
	SandboxExecRequest,
	SandboxFilesystemDeny,
	SandboxFilesystemRight,
} from "./sandbox-protocol.ts";
import { hostDevelopmentPaths } from "./host-development-paths.ts";
import {
	DEFAULT_CONFIG,
	buildShellEnvironment,
	filesystemAccessMode,
	mergeGlobalConfig,
	networkAccessMode,
	type NativeSandboxConfig,
} from "./sandbox-config.ts";
import {
	canonicalize,
	type IoPermission,
	isControlRootSymlink,
	isInside,
	resolveLexicalPermissionPath,
	resolvePermissionPath,
} from "./io-permissions.ts";

const OUTPUT_LIMIT_BYTES = 10 * 1024 * 1024;

export type NativeFilePermission = IoPermission;
export type SandboxSourceEnvironment = Readonly<NodeJS.ProcessEnv>;

export function buildSandboxExecRequest(
	id: string,
	command: string,
	cwd: string,
	timeoutSeconds: number | undefined,
	config: NativeSandboxConfig,
	permissions: readonly NativeFilePermission[],
	networkHosts: readonly string[],
	localPorts: readonly number[],
	sourceEnvironment: SandboxSourceEnvironment,
): SandboxExecRequest {
	const effective = mergeGlobalConfig(DEFAULT_CONFIG, config);
	if (localPorts.some((port) => !Number.isInteger(port) || port < 1 || port > 65_535)) {
		throw new Error("Local network ports must be integers from 1 to 65535");
	}
	const ports = [...new Set(localPorts)].sort((left, right) => left - right);
	if (effective.network?.allowAllUnixSockets) {
		throw new Error("The native sandbox does not support allowing all Unix sockets");
	}
	if (
		timeoutSeconds !== undefined &&
		(!Number.isFinite(timeoutSeconds) || timeoutSeconds > 86_400)
	) {
		throw new Error("Native sandbox timeout must be finite and no more than 24 hours");
	}
	const actualCwd = canonicalize(cwd);
	const fileMode = filesystemAccessMode(effective);
	const networkMode = networkAccessMode(effective);
	const base = fileMode === "full"
		? [rootRight("read"), rootRight("write")]
		: baseRights(effective, actualCwd);
	const effectivePermissions = fileMode === "read-only"
		? permissions.filter((permission) => permission.kind === "read")
		: permissions;
	const grants = fileMode === "full" ? [] : effectivePermissions.map(permissionRight);
	return {
		type: "exec",
		id,
		command: { program: hostBash(sourceEnvironment), args: ["-c", command] },
		cwd: actualCwd,
		env: {
			...buildShellEnvironment(effective, sourceEnvironment),
			IN_SANDBOX: "1",
			PI_SANDBOX: "nono",
		},
		timeout_ms:
			timeoutSeconds === undefined || timeoutSeconds <= 0
				? null
				: Math.max(1, Math.round(timeoutSeconds * 1000)),
		interactive: false,
		policy: {
			filesystem_mode: fileMode,
			base_rights: base,
			grants,
			denies: fileMode === "full" ? [] : denyRules(effective, actualCwd, effectivePermissions),
			network: networkMode === "full"
				? { mode: "full" }
				: networkHosts.length > 0
				? {
						mode: "proxy",
						allowed_hosts: [...networkHosts],
						local_ports: ports,
					}
				: ports.length > 0
					? { mode: "loopback", ports }
					: { mode: "blocked" },
			unix_socket_roots: unixSocketRoots(effective),
			output_limit_bytes: OUTPUT_LIMIT_BYTES,
		},
	};
}

function rootRight(access: "read" | "write"): SandboxFilesystemRight {
	return { access, path: "/", scope: "tree", missing_path: "reject" };
}

export function hostBash(sourceEnvironment: SandboxSourceEnvironment): string {
	for (const directory of (sourceEnvironment.PATH ?? "").split(delimiter)) {
		if (!directory) continue;
		const candidate = join(directory, "bash");
		try {
			accessSync(candidate, constants.X_OK);
			return canonicalize(candidate);
		} catch {
			// Continue to the fixed fallback.
		}
	}
	return canonicalize("/bin/bash");
}

function unixSocketRoots(config: NativeSandboxConfig): string[] {
	const roots = new Set<string>();
	for (const socket of config.network?.allowUnixSockets ?? []) {
		if (!isAbsolute(socket)) {
			throw new Error(`Native sandbox Unix socket paths must be absolute: ${socket}`);
		}
		const path = canonicalize(socket);
		roots.add(path);
	}
	return [...roots].sort();
}

function baseRights(
	config: NativeSandboxConfig,
	cwd: string,
): SandboxFilesystemRight[] {
	const rights = new Map<string, SandboxFilesystemRight>();
	for (const [access, entries] of [
		["read" as const, config.filesystem?.allowRead ?? []],
		["write" as const, filesystemAccessMode(config) === "read-only" ? [] : config.filesystem?.allowWrite ?? []],
	] as const) {
		for (const entry of entries) {
			for (const right of configRights(access, entry, cwd)) {
				rights.set(`${access}:${right.path}:${right.scope}`, right);
			}
		}
	}
	return [...rights.values()];
}

function configRights(
	access: "read" | "write",
	entry: string,
	cwd: string,
): SandboxFilesystemRight[] {
	if (entry === ":development_storage") {
		return hostDevelopmentPaths()
			.map(({ path, directory }): SandboxFilesystemRight => ({
				access,
				path,
				scope: directory ? "tree" : "file",
				missing_path: "reject",
			}));
	}
	let path: string;
	if (entry === ":root") {
		if (access === "write") return [];
		path = "/";
	} else if (entry === "." || entry === ":workspace_roots") path = cwd;
	else if (entry === ":tmpdir") path = canonicalize(tmpdir());
	else if (entry === ":slash_tmp") path = canonicalize("/tmp");
	else if (entry.startsWith(":")) return [];
	else if (containsGlob(entry)) {
		throw new Error(`Native sandbox read/write roots cannot contain globs: ${entry}`);
	} else path = resolvePermissionPath(entry, cwd);

	const exists = existsSync(path);
	if (access === "read" && !exists) return [];
	const directory = path === "/" || !exists || statSync(path).isDirectory();
	return [{
		access,
		path,
		scope: directory ? "tree" : "file",
		missing_path: exists ? "reject" : "create_tree",
	}];
}

function permissionRight(permission: NativeFilePermission): SandboxFilesystemRight {
	return {
		access: permission.kind,
		path: permission.path,
		scope: permission.directory ? "tree" : "file",
		missing_path: "reject",
	};
}

const linkCaches = new WeakMap<NativeSandboxConfig, LinkScanCache>();

function linkedTargets(config: NativeSandboxConfig, cwd: string, access: "read" | "write") {
	const targets = new Map<string, SandboxFilesystemDeny["access"]>();
	const cache = linkCaches.get(config) ?? {};
	linkCaches.set(config, cache);
	// Literal paths and their targets were already checked by the file policy.
	const { denyRead, denyWrite } = config.filesystem ?? {};
	const rules = denyRules({ filesystem: {
		denyRead: denyRead?.filter(containsGlob),
		denyWrite: denyWrite?.filter(containsGlob),
	} }, canonicalize(cwd)).filter((rule) =>
		access === "write" || rule.access !== "write");
	scanDenyGlobs(rules, (rule, path, source) => {
		const target = resolveDenyLink(path, source);
		targets.set(target, mergeDenyAccess(targets.get(target), rule.access));
	}, {
		linksOnly: true, cache,
		onInaccessible: (path) => targets.set(path, "read_write"),
	});
	return targets;
}

export type LinkedDenyCheck = (actual: string, access: "read" | "write") => boolean;

/** Share one lazy snapshot within a single synchronous policy decision.
 * A read alone does not need to resolve write-only denies. */
export function linkedDenyCheck(config: NativeSandboxConfig, cwd: string): LinkedDenyCheck {
	let targets: ReturnType<typeof linkedTargets> | undefined;
	let includesWrites = false;
	return (actual, access) => {
		if (!targets || (access === "write" && !includesWrites)) {
			targets = linkedTargets(config, cwd, access);
			includesWrites = access === "write";
		}
		for (const [root, denied] of targets) {
			if ((access === "write" || denied !== "write") && isInside(root, actual)) return true;
		}
		return false;
	};
}

export function isLinkedDenyTarget(
	actual: string,
	access: "read" | "write",
	config: NativeSandboxConfig,
	cwd: string,
): boolean {
	return linkedDenyCheck(config, cwd)(actual, access);
}

export function denyRules(
	config: NativeSandboxConfig,
	cwd: string,
	permissions: readonly NativeFilePermission[] = [],
): SandboxFilesystemDeny[] {
	// A metacharacter in the workspace prefix must never widen a scan.
	assertNonoPath(cwd, "tree");
	const rules = new Map<string, SandboxFilesystemDeny>();
	for (const [access, entries] of [
		["read" as const, config.filesystem?.denyRead ?? []],
		["write" as const, config.filesystem?.denyWrite ?? []],
	] as const) {
		for (const entry of entries) {
			const normalized = normalizeDeny(entry, cwd);
			const key = `${normalized.pattern}:${normalized.scope}`;
			rules.set(key, { ...normalized, access: mergeDenyAccess(rules.get(key)?.access, access) });
		}
	}
	// Keep the default Git guard separate. An exact approval can never remove
	// a machine deny, even one that explicitly names the same .git directory.
	const approvedGitRoots = permissions
		.filter(({ kind, directory, path }) => kind === "write" && directory &&
			basename(path) === ".git" && isInside(cwd, path) && !isControlRootSymlink(path))
		.map(({ path }) => path);
	const denies = [...rules.values()];
	denies.push({ access: "write", scope: "glob", pattern: join(cwd, "**/.git"), approvedGitRoots });
	return denies;
}

function normalizeDeny(
	entry: string,
	cwd: string,
): Omit<SandboxFilesystemDeny, "access"> {
	if (containsGlob(entry)) {
		assertGlobHasNoDotSegments(entry);
		const glob = expandDenyGlob(entry);
		const pattern = isAbsolute(glob) ? glob : `${cwd}/${glob}`;
		return { pattern, scope: "glob" };
	}
	const pattern = resolveLexicalPermissionPath(entry, cwd);
	let scope: "file" | "tree" = "tree";
	try {
		if (existsSync(pattern) && !statSync(pattern).isDirectory()) scope = "file";
	} catch {
		// An unreadable deny root stays a tree deny without probing it further.
	}
	return { pattern, scope };
}

function assertGlobHasNoDotSegments(value: string): void {
	if (value.split("/").some((part) => part === "." || part === "..")) {
		throw new Error(`Native sandbox deny globs cannot contain . or .. segments: ${value}`);
	}
}
