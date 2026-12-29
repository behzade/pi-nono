import {
	closeSync, constants, fstatSync, lstatSync, openSync,
	readdirSync, readlinkSync, realpathSync, statSync,
} from "node:fs";
import { basename, dirname, isAbsolute, join, relative } from "node:path";
import { globRegex, globRoot } from "./filesystem-pattern.ts";
import type { SandboxFilesystemDeny } from "./sandbox-protocol.ts";

export const MAX_GLOB_MATCHES = 8_192;

type Access = SandboxFilesystemDeny["access"];

export function mergeDenyAccess(current: Access | undefined, access: Access): Access {
	return current && current !== access ? "read_write" : access;
}

/** Resolve a matching link for the deny rule without walking its target. */
export function resolveDenyLink(path: string, source: string): string {
	const alias = readlinkSync(source);
	const target = isAbsolute(alias) ? alias : dirname(path) + "/" + alias;
	try {
		// realpath cannot resolve a link relative to /.vol's file-ID path.
		return realpathSync.native(process.platform === "darwin" ? target : source);
	} catch (error) {
		// A missing leaf can still be protected at its verified parent. Fail
		// closed on broken link chains and parents we cannot resolve.
		if (!hasCode(error, "ENOENT") || lstatSync(target, { throwIfNoEntry: false })) throw error;
		return join(realpathSync.native(dirname(target)), basename(target));
	}
}

/** Group patterns with the same static prefix so each tree is walked once. */
export function scanDenyGlobs<T extends SandboxFilesystemDeny>(
	denies: readonly T[],
	visit: (deny: T, path: string, source: string, link: boolean) => void,
	options: { matcher?: (deny: T) => Pick<RegExp, "test">; linksOnly?: boolean } = {},
): void {
	type Rule = { deny: T; matcher: Pick<RegExp, "test">; count: number };
	const scans = new Map<string, { rules: Rule[]; levels: number }>();
	for (const deny of denies) {
		if (deny.scope !== "glob") continue;
		const root = globRoot(deny.pattern);
		if (root === "/") throw new Error("Deny glob cannot require a root filesystem scan: " + deny.pattern);
		const scan = scans.get(root) ?? { rules: [], levels: 0 };
		scan.rules.push({ deny, matcher: options.matcher?.(deny) ?? globRegex(deny.pattern), count: 0 });
		// A single-segment glob never needs to open the directories it matches.
		const suffix = relative(root, deny.pattern);
		scan.levels = suffix.includes("**") ? Infinity : Math.max(scan.levels, suffix.split("/").length);
		scans.set(root, scan);
	}
	for (const [root, { levels, rules }] of scans) {
		walkDenyRoot(root, levels, options.linksOnly === true, (path, source, link) => {
			for (const rule of rules) {
				if (!rule.matcher.test(path) || (!link && rule.deny.approvedGitRoots?.includes(path))) continue;
				if (++rule.count > MAX_GLOB_MATCHES) {
					throw new Error("Too many matches for deny glob: " + rule.deny.pattern);
				}
				visit(rule.deny, path, source, link);
			}
		});
	}
}

function hasCode(error: unknown, code: string): boolean {
	return Boolean(error && typeof error === "object" && "code" in error && error.code === code);
}

/** Open each component relative to its still-open parent. Node's readdirSync
 * takes a pathname, so enumerate through the descriptor, never the checked name. */
function walkDenyRoot(
	root: string,
	levels: number,
	linksOnly: boolean,
	visit: (path: string, source: string, link: boolean) => void,
): void {
	const parts = root.split("/").filter(Boolean);
	const flags = constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
	function walk(source: string, path: string, depth: number) {
		let fd: number;
		try {
			fd = openSync(source, flags);
		} catch (error) {
			if (depth <= parts.length && hasCode(error, "ENOENT")) return;
			if (hasCode(error, "ELOOP") || hasCode(error, "ENOTDIR")) {
				throw new Error("Deny glob crosses a symlink or non-directory: " + path);
			}
			throw error;
		}
		try {
			const opened = fstatSync(fd, { bigint: true });
			// Keep the open directory stable even if another job renames it.
			const anchor = process.platform === "darwin"
				? "/.vol/" + opened.dev + "/" + opened.ino
				: "/proc/self/fd/" + fd;
			if (depth < parts.length) {
				// A missing /proc or file-ID lookup must not look like a missing
				// optional prefix and silently skip all denies under it.
				const parent = statSync(anchor, { bigint: true });
				if (parent.dev !== opened.dev || parent.ino !== opened.ino) {
					throw new Error("Cannot verify deny scan directory: " + path);
				}
				const name = parts[depth];
				walk(join(anchor, name), join(path, name), depth + 1);
			} else {
				for (const entry of readdirSync(anchor, { withFileTypes: true })) {
					const descend = entry.isDirectory() && depth + 1 < parts.length + levels;
					const link = entry.isSymbolicLink();
					if (linksOnly && !link && !descend) continue;
					const child = join(path, entry.name);
					const childSource = join(anchor, entry.name);
					if (!linksOnly || link) visit(child, childSource, link);
					if (descend) walk(childSource, child, depth + 1);
				}
			}
			// Do not use stale paths after a rename.
			const current = lstatSync(source, { bigint: true });
			if (current.dev !== opened.dev || current.ino !== opened.ino) {
				throw new Error("Deny directory changed during scan: " + path);
			}
		} finally {
			closeSync(fd);
		}
	}
	walk("/", "/", 0);
}
