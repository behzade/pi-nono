import { isAbsolute, join } from "node:path";
import { resolveDenyLink, scanDenyGlobs } from "./deny-scan.ts";
import { assertNonoPath, globRegex, globRoot, globSource, regexLiteral } from "./filesystem-pattern.ts";
import { canonicalize } from "./io-permissions.ts";
import type { SandboxFilesystemDeny } from "./sandbox-protocol.ts";

// Seatbelt matches the bytes of a decomposed filename. A single character
// can occupy several bytes, including combining marks after an ASCII letter.
const SEATBELT_CHARACTER = "[^/][^ -~]*";

interface MacGlob extends SandboxFilesystemDeny {
	roots: Set<string>;
	suffix: string;
	exact?: RegExp;
	exceptions: string[];
}

function scanMatcher(pattern: string): RegExp {
	// Repeating the byte matcher can cause exponential backtracking in JS.
	// Collect possible matches in one pass and check the exact name below.
	if (pattern.includes("??")) return globRegex(pattern.replace(/\?+/g, "?"), { single: "[^/]+" });
	return globRegex(pattern, { single: SEATBELT_CHARACTER });
}

/**
 * nono's filesystem.deny blocks both operations and only understands * and **.
 * Use deny-only Seatbelt rules for write restrictions and single-character globs.
 */
export function macosDenies(denies: readonly SandboxFilesystemDeny[]) {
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
				rules.add("(deny file-write* " + pathFilter("subpath", path) + ")");
			}
			continue;
		}

		const root = globRoot(pattern);
		const suffix = pattern.slice(root.length).replace(/^\//, "");
		const resolved = canonicalize(root);
		assertNonoPath(resolved, "tree");
		const canonical = join(resolved, suffix);
		globs.push({
			pattern: canonical, scope, access, approvedGitRoots,
			roots: new Set([root, resolved]), suffix, exceptions: [],
			exact: suffix.includes("?") ? globRegex(canonical, { descendants: true }) : undefined,
		});
	}

	scanDenyGlobs(globs, (glob, path, source, link) => {
		// The byte matcher can also match several adjacent non-ASCII characters.
		// Keep existing near misses accessible without weakening other denies.
		if (glob.exact && !glob.exact.test(path) && !glob.exact.test(path.normalize("NFC"))) {
			if (/[^ -~]/u.test(path)) glob.exceptions.push("(require-not " + pathFilter("literal", path) + ")");
			return;
		}
		if (!link) return;
		denyAccess(rules, glob.access, pathFilter("subpath", resolveDenyLink(path, source)));
	}, { matcher: scanMatcher, linksOnly: !globs.some((glob) => glob.exact) });

	for (const { access, roots, suffix, exceptions, approvedGitRoots } of globs) {
		for (const git of approvedGitRoots ?? []) {
			exceptions.push("(require-not " + pathFilter("subpath", git) + ")");
			// A grant never includes another repository nested inside this one.
			denyAccess(rules, "write", globFilter(git, "**/.git"));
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

function denyAccess(rules: Set<string>, access: SandboxFilesystemDeny["access"], filter: string): void {
	rules.add("(deny file-write* " + filter + ")");
	if (access !== "write") {
		for (const operation of ["file-read-data", "process-exec*", "file-map-executable", "network-outbound"]) {
			rules.add("(deny " + operation + " " + filter + ")");
		}
	}
}

function pathFilter(kind: "literal" | "subpath", path: string): string {
	if (!isAbsolute(path) || /\p{Cc}/u.test(path)) throw new Error("Invalid Seatbelt deny path");
	return "(" + kind + " " + JSON.stringify(path) + ")";
}

function globFilter(root: string, suffix: string): string {
	assertNonoPath(root, "tree");
	// Use a normal string. A quote in a filename terminates a raw #"..." regex.
	const source = regexLiteral(join(root, "/")) + globSource(suffix, SEATBELT_CHARACTER);
	return "(regex " + JSON.stringify("^" + source + "(/.*)?$") + ")";
}
