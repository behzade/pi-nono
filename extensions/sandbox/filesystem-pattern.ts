import { homedir } from "node:os";
import { dirname, isAbsolute } from "node:path";

const GLOB = /[*?\[]/;

/** nono interprets these in profile paths. Check optional grants at activation
 * as well as the final command profile so one bad grant cannot block a session. */
export function assertNonoPath(path: string, scope: "tree" | "file" | "glob" | "socket"): void {
	if (!isAbsolute(path) || /\p{Cc}/u.test(path)) throw new Error("Invalid nono path");
	if (scope === "tree" && containsGlob(path)) {
		throw new Error("nono directory grants cannot contain glob characters: " + path);
	}
	if (/\$[A-Za-z_]/.test(path)) throw new Error("nono paths cannot contain variable references: " + path);
}

export function containsGlob(path: string): boolean {
	return GLOB.test(path);
}

export function expandDenyGlob(rule: string): string {
	if (rule.startsWith("~/")) return homedir() + "/" + rule.slice(2);
	return rule.includes("/") ? rule : "**/" + rule;
}

export function globRoot(pattern: string): string {
	const first = pattern.search(GLOB);
	if (!isAbsolute(pattern) || first < 0 || pattern.includes("//") ||
		pattern.split("/").some((part) => part === "." || part === "..")) {
		throw new Error("Invalid deny glob: " + pattern);
	}
	if (pattern.includes("[")) throw new Error("Deny glob character classes are unsupported");
	const prefix = pattern.slice(0, first);
	return prefix.endsWith("/") ? prefix.slice(0, -1) || "/" : dirname(prefix);
}

export function regexLiteral(value: string): string {
	return value.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&");
}

/** Shared by Pi, Linux and Seatbelt. Seatbelt requires capturing groups. */
export function globSource(glob: string, single = "[^/]"): string {
	return glob.split(/(\*\*\/?|\*|\?)/).map((token) => {
		switch (token) {
			case "**/": return "(.*/)?";
			case "**": return ".*";
			case "*": return "[^/]*";
			case "?": return single;
			default: return regexLiteral(token);
		}
	}).join("");
}

export function globRegex(glob: string, options: { single?: string; descendants?: boolean } = {}): RegExp {
	const suffix = options.descendants ? "(/.*)?$" : "$";
	return new RegExp("^" + globSource(glob, options.single) + suffix, "su");
}
