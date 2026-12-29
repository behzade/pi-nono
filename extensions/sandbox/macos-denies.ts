import { isAbsolute, join } from "node:path";
import { type LinkScanCache, MAX_GLOB_MATCHES, resolveDenyLink, scanDenyGlobs } from "./deny-scan.ts";
import { assertNonoPath, globRegex, globRoot, globSource, regexLiteral } from "./filesystem-pattern.ts";
import { canonicalize } from "./io-permissions.ts";
import type { SandboxFilesystemDeny } from "./sandbox-protocol.ts";

// Seatbelt matches the bytes of a decomposed filename. A single character
// can occupy several bytes, including combining marks after an ASCII letter.
const SEATBELT_CHARACTER = "[^/][^ -~]*";

interface MacGlob extends SandboxFilesystemDeny {
	roots: Set<string>;
	suffix: string;
	exceptions: string[];
}

function scanMatcher(glob: MacGlob) {
	const { pattern, exceptions } = glob;
	const exact = globRegex(pattern);
	if (!glob.suffix.includes("?")) return exact;
	const covered = globRegex(pattern, { descendants: true });
	// Each extra ? can consume at most one more printable ASCII byte.
	// Avoid repeating adjacent unbounded byte matchers in JavaScript.
	const source = pattern.split(/(\?+)/).map((part) => {
		if (!part.startsWith("?")) return globSource(part);
		return SEATBELT_CHARACTER + (part.length === 1 ? "" : `(?:[ -.0-~][^ -~]*){0,${part.length - 1}}`);
	}).join("");
	const possible = new RegExp("^" + source + "$", "su");
	return {
		test(path: string) {
			if (exact.test(path)) return true;
			if (!/[^ -~]/u.test(path)) return false;
			const normalized = path.normalize("NFC");
			if (exact.test(normalized)) return true;
			if (possible.test(path) && !covered.test(path) && !covered.test(normalized)) {
				if (exceptions.length >= MAX_GLOB_MATCHES) throw new Error("Too many Seatbelt exceptions for " + pattern);
				exceptions.push(exceptSubtree(pattern, path));
			}
			return false;
		},
	};
}

/**
 * nono's filesystem.deny blocks both operations and only understands * and **.
 * Use deny-only Seatbelt rules for write restrictions and single-character globs.
 */
export function macosDenies(denies: readonly SandboxFilesystemDeny[], cache?: LinkScanCache) {
	const deny = new Set<string>();
	const rules = new Set<string>();
	const globs: MacGlob[] = [];
	for (const { pattern, scope, access, approvedGitRoots } of denies) {
		if (access !== "write" && (scope !== "glob" || !/[?"]/.test(pattern))) {
			deny.add(pattern);
			continue;
		}
		if (scope !== "glob") {
			for (const path of [pattern, canonicalize(pattern)]) {
				denyAccess(rules, access, subpath(path));
			}
			continue;
		}

		const root = globRoot(pattern);
		assertNonoPath(root, "tree");
		const suffix = pattern.slice(root.length).replace(/^\//, "");
		const resolved = canonicalize(root);
		assertNonoPath(resolved, "tree");
		const canonical = join(resolved, suffix);
		globs.push({
			pattern: canonical, scope, access, approvedGitRoots,
			roots: new Set([root, resolved]), suffix, exceptions: [],
		});
	}

	scanDenyGlobs(globs, (glob, path, source, link) => {
		if (!link) return;
		denyAccess(rules, glob.access, subpath(resolveDenyLink(path, source)));
	}, {
		matcher: scanMatcher, linksOnly: !globs.some((glob) => glob.suffix.includes("?")), cache,
		onInaccessible: (path) => denyAccess(rules, "read_write", subpath(path)),
	});

	for (const { access, roots, suffix, pattern, exceptions, approvedGitRoots } of globs) {
		for (const git of approvedGitRoots ?? []) {
			exceptions.push(exceptSubtree(pattern, git));
		}
		for (const prefix of roots) {
			let filter = globFilter(prefix, suffix);
			if (exceptions.length) {
				filter = "(require-all " + filter + " " + exceptions.join(" ") + ")";
			}
			denyAccess(rules, access, filter);
		}
	}
	return { deny: [...deny].sort(), rules: [...rules].sort() };
}

/** Exempt the directory and its contents, but keep matches further down.
 * A recursive glob can cross the directory boundary at ** or at a slash.
 * Keep these tests in the same rule so nested exceptions compose. */
function exceptSubtree(pattern: string, path: string): string {
	const outside = "(require-not " + subpath(path) + ")";
	if (!pattern.includes("**")) return outside;
	const below = new Set<string>();
	const directory = path + "/";
	for (const match of pattern.matchAll(/\*\*\/?|\//g)) {
		const end = match.index + match[0].length;
		const prefix = globRegex(pattern.slice(0, end));
		if (prefix.test(directory) || prefix.test(directory.normalize("NFC"))) {
			below.add(globFilter(path, pattern.slice(match[0] === "/" ? end : match.index)));
		}
	}
	return below.size ? "(require-any " + outside + " " + [...below].join(" ") + ")" : outside;
}

function denyAccess(rules: Set<string>, access: SandboxFilesystemDeny["access"], filter: string): void {
	rules.add("(deny file-write* " + filter + ")");
	if (access !== "write") {
		for (const operation of ["file-read-data", "process-exec*", "file-map-executable", "network-outbound"]) {
			rules.add("(deny " + operation + " " + filter + ")");
		}
	}
}

function subpath(path: string): string {
	if (!isAbsolute(path) || /\p{Cc}/u.test(path)) throw new Error("Invalid Seatbelt deny path");
	return "(subpath " + JSON.stringify(path) + ")";
}

function globFilter(root: string, suffix: string): string {
	// A matched directory is a literal regex prefix, even if it contains
	// brackets. Use a normal string so a quote cannot end a raw #"..." regex.
	const source = regexLiteral(join(root, "/")) + globSource(suffix, SEATBELT_CHARACTER);
	return "(regex " + JSON.stringify("^" + source + "(/.*)?$") + ")";
}
