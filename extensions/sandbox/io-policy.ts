import { isAbsolute, relative } from "node:path";
import { containsGlob, expandDenyGlob, globRegex } from "./filesystem-pattern.ts";
import { hostDevelopmentPaths } from "./host-development-paths.ts";
import type { NativeSandboxConfig } from "./sandbox-config.ts";
import {
	canonicalize,
	gitControlRoot,
	isDefaultWritePath,
	isInside,
	isProtectedPath,
	isProtectedWritePath,
	permissionCoversPath,
	type IoPermission,
	projectControlRoot,
	resolveLexicalPermissionPath,
	resolvePermissionPath,
} from "./io-permissions.ts";

export function isProtectedOrDenied(
	path: string,
	access: "read" | "write",
	config: NativeSandboxConfig,
	cwd: string,
): boolean {
	const protectedPath = access === "write" ? isProtectedWritePath(path) : isProtectedPath(path);
	return protectedPath || isDeniedByConfig(path, access, config, cwd);
}

/** Call after checking protected paths and the exact Git control root. */
export function hasFileAccess(
	path: string,
	access: "read" | "write",
	permissions: readonly IoPermission[],
	config: NativeSandboxConfig,
	cwd: string,
): boolean {
	return permissions.some((permission) =>
		(permission.kind === access || permission.kind === "write") && permissionCoversPath(permission, path)) ||
		(access === "read" ? isBaseReadAllowed(path, config, cwd) : isBaseWriteAllowed(path, config, cwd));
}

function matchesBaseRoot(root: string, actual: string, cwd: string): boolean {
	if (root === ":development_storage") {
		return hostDevelopmentPaths().some((entry) => isInside(entry.path, actual));
	}
	if (root === "." || root === ":workspace_roots") return isInside(canonicalize(cwd), actual);
	return !root.startsWith(":") && isInside(resolvePermissionPath(root, cwd), actual);
}

export function isBaseReadAllowed(path: string, config: NativeSandboxConfig, cwd: string): boolean {
	const actual = canonicalize(path);
	return (config.filesystem?.allowRead ?? []).some((root) =>
		root === ":root" || matchesBaseRoot(root, actual, cwd));
}

export function isBaseWriteAllowed(path: string, config: NativeSandboxConfig, cwd: string): boolean {
	if (gitControlRoot(path, cwd) || projectControlRoot(path, cwd)) return false;
	const actual = canonicalize(path);
	// The default write paths already include :tmpdir and :slash_tmp.
	return isDefaultWritePath(actual, cwd) ||
		(config.filesystem?.allowWrite ?? []).some((root) => matchesBaseRoot(root, actual, cwd));
}

export function isDeniedByConfig(
	path: string,
	access: "read" | "write",
	config: NativeSandboxConfig,
	cwd: string,
): boolean {
	const rules = [
		...(config.filesystem?.denyRead ?? []),
		...(access === "write" ? (config.filesystem?.denyWrite ?? []) : []),
	];
	const actual = canonicalize(path);
	// Most protected home files do not exist. Resolve their shared parents
	// once per decision so later calls still see moved or retargeted paths.
	const parents = new Map<string, string>();
	return rules.some((rule) => matchesRule(rule, path, actual, cwd, parents));
}

export function matchesPathRule(rule: string, path: string, cwd: string): boolean {
	return matchesRule(rule, path, canonicalize(path), cwd);
}

function matchesRule(rule: string, path: string, actual: string, cwd: string, parents?: Map<string, string>): boolean {
	if (rule.startsWith(":")) return false;
	if (!containsGlob(rule)) {
		const root = resolveLexicalPermissionPath(rule, cwd);
		return isInside(root, path) || isInside(resolveRulePath(root, parents), actual);
	}
	const glob = expandDenyGlob(rule);
	// A matched folder covers its children on both native backends.
	const pattern = globRegex(glob, { descendants: true });
	if (isAbsolute(glob)) return pattern.test(path) || pattern.test(actual);
	const matches = (base: string, name: string) =>
		isInside(base, name) && pattern.test(relative(base, name));
	return matches(cwd, path) || matches(canonicalize(cwd), actual);
}

function resolveRulePath(root: string, parents?: Map<string, string>): string {
	try {
		return canonicalize(root, parents);
	} catch (error) {
		if (
			error &&
			typeof error === "object" &&
			"code" in error &&
			(error.code === "EACCES" || error.code === "EPERM")
		) {
			return root;
		}
		throw error;
	}
}
