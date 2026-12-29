import {
	type BigIntStats, type Dirent,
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
		// A new target can have several missing components. Anchor them at
		// the nearest existing parent, never past a broken link or a "..".
		if (!hasCode(error, "ENOENT")) throw error;
		const missing: string[] = [];
		let parent = target;
		while (!lstatSync(parent, { throwIfNoEntry: false })) {
			const name = basename(parent);
			if (!name || name === "." || name === "..") throw error;
			missing.push(name);
			parent = dirname(parent);
		}
		if (!missing.length) throw error;
		return join(realpathSync.native(parent), ...missing.reverse());
	}
}

interface Listing {
	stat: BigIntStats;
	entries: Dirent[];
}
type Listings = Map<string, Listing>;

/** Reuse only directory and link names. Always resolve targets and evaluate
 * the current policy again, including links pointing outside the scan. */
export interface LinkScanCache {
	listings?: Listings;
}

interface ScanOptions {
	linksOnly?: boolean;
	cache?: LinkScanCache;
	onInaccessible?: (path: string, source: string) => void;
}

function unchanged(a: BigIntStats, b: BigIntStats): boolean {
	return a.dev === b.dev && a.ino === b.ino && a.ctimeNs === b.ctimeNs &&
		a.mtimeNs === b.mtimeNs && a.size === b.size && a.mode === b.mode && a.nlink === b.nlink;
}

function cacheable(stat: BigIntStats): boolean {
	// Linux can stamp multiple mutations in the same clock tick. Coarse
	// timestamps on other volumes can also hide a recent replacement.
	const age = Date.now() - Number(stat.ctimeMs);
	if (stat.ctimeNs % 1_000_000n === 0n) return age > 2_000;
	return process.platform === "darwin" || age > 50;
}

/** Group patterns with the same static prefix so each tree is walked once. */
export function scanDenyGlobs<T extends SandboxFilesystemDeny>(
	denies: readonly T[],
	visit: (deny: T, path: string, source: string, link: boolean) => void,
	options: ScanOptions & { matcher?: (deny: T) => Pick<RegExp, "test"> } = {},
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
	const next: Listings | undefined = options.linksOnly && options.cache ? new Map() : undefined;
	for (const [root, { levels, rules }] of scans) {
		walkDenyRoot(root, levels, options, next, (path, source, link) => {
			for (const rule of rules) {
				if (!rule.matcher.test(path) || (!link && rule.deny.approvedGitRoots?.includes(path))) continue;
				if (++rule.count > MAX_GLOB_MATCHES) {
					throw new Error("Too many matches for deny glob: " + rule.deny.pattern);
				}
				visit(rule.deny, path, source, link);
			}
		});
	}
	if (next && options.cache) options.cache.listings = next;
}

function hasCode(error: unknown, code: string): boolean {
	return Boolean(error && typeof error === "object" && "code" in error && error.code === code);
}

/** Open each component relative to its still-open parent. Node's readdirSync
 * takes a pathname, so enumerate through the descriptor, never the checked name. */
function walkDenyRoot(
	root: string,
	levels: number,
	options: ScanOptions,
	next: Listings | undefined,
	visit: (path: string, source: string, link: boolean) => void,
): void {
	const parts = root.split("/").filter(Boolean);
	const flags = constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
	function walk(source: string, path: string, depth: number) {
		const cached = next && depth >= parts.length ? options.cache?.listings?.get(path) : undefined;
		// Always open the static root so that a removed optional root still
		// goes through the missing-prefix check below.
		if (depth > parts.length && next && cached && !cached.entries.length &&
			unchanged(cached.stat, lstatSync(source, { bigint: true }))) {
			next.set(path, cached);
			return;
		}
		let fd: number;
		try {
			fd = openSync(source, flags);
		} catch (error) {
			if (depth <= parts.length && hasCode(error, "ENOENT")) return;
			// A non-searchable descendant cannot expose links to this user.
			// Protect the entire subtree. Never skip an unverified scan root.
			if (depth > parts.length && options.onInaccessible && hasCode(error, "EACCES")) {
				const info = lstatSync(source);
				if (info.isDirectory() && !(info.mode & 0o111)) return options.onInaccessible(path, source);
			}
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
				let entries: Dirent[];
				if (next && cached && unchanged(cached.stat, opened)) {
					entries = cached.entries;
					next.set(path, cached);
				} else {
					entries = readdirSync(anchor, { withFileTypes: true });
					if (next && cacheable(opened)) {
						entries = entries.filter((entry) => entry.isDirectory() || entry.isSymbolicLink());
						next.set(path, { stat: opened, entries });
					}
				}
				for (const entry of entries) {
					const descend = entry.isDirectory() && depth + 1 < parts.length + levels;
					const link = entry.isSymbolicLink();
					if (options.linksOnly && !link && !descend) continue;
					const child = path + "/" + entry.name;
					const childSource = anchor + "/" + entry.name;
					if (!options.linksOnly || link) visit(child, childSource, link);
					if (descend) walk(childSource, child, depth + 1);
				}
			}
			// Do not use stale paths after a rename.
			const current = lstatSync(source, { bigint: true });
			if (current.dev !== opened.dev || current.ino !== opened.ino ||
				(next && depth >= parts.length && !unchanged(current, opened))) {
				throw new Error("Deny directory changed during scan: " + path);
			}
		} finally {
			closeSync(fd);
		}
	}
	walk("/", "/", 0);
}
