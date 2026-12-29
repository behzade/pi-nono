import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import { dirname, resolve, sep } from "node:path";
import { isInside, normalizeAllowedHost } from "./io-permissions.ts";
import type { SandboxDenial } from "./sandbox-protocol.ts";

const MAX_EXAMPLES = 3;
const MAX_AUDIT_BYTES = 64 * 1024;
const PROXY_DENIAL = /^\d{4}-\S+ +INFO proxy request denied mode=(?:connect|reverse) host=([a-zA-Z0-9.:[\]-]{1,255}) port=\d+ decision=deny .* denial_category=host_denied$/;

/** Best-effort hints from the pinned proxy's audit target. Never return URLs,
 * log lines, credentials, or upstream connection failures as access requests. */
export function readProxyDenials(path: string): SandboxDenial[] {
	const hosts = new Set<string>();
	let fd: number | undefined;
	try {
		fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
		const stat = fstatSync(fd);
		if (!stat.isFile()) return [];
		const bytes = Buffer.alloc(Math.min(stat.size, MAX_AUDIT_BYTES));
		const count = readSync(fd, bytes, 0, bytes.length, stat.size - bytes.length);
		for (const line of bytes.toString("utf8", 0, count).split("\n")) {
			const match = PROXY_DENIAL.exec(line);
			if (!match) continue;
			try {
				hosts.add(normalizeAllowedHost(match[1]));
			} catch {
				continue;
			}
			if (hosts.size === MAX_EXAMPLES) break;
		}
	} catch {
		// Missing or changed diagnostics must not hide the command result.
		return [];
	} finally {
		if (fd !== undefined) closeSync(fd);
	}
	return [...hosts].map((host) => ({ operation: "network-host-denied", path: host, process: null }));
}

export function formatDenialSummary(
	denials: readonly SandboxDenial[],
	complete: boolean,
): string | undefined {
	if (denials.length && denials.every((entry) => entry.operation === "network-host-denied" && entry.path)) {
		const hosts = denials.slice(0, MAX_EXAMPLES).map((entry) => entry.path);
		return `\nnono blocked access to ${hosts.join(", ")}. If needed, use request_access for the exact host and rerun after approval. No command was retried.\n`;
	}
	const groups = new Map<string, { count: number; examples: Set<string> }>();
	let retained = 0;
	for (const { operation, path, process } of denials) {
		const access = operation.startsWith("file-write") ? "write"
			: operation.startsWith("file-read") ? "read"
			: operation.startsWith("network") ? "network"
			: undefined;
		if (!access || (access !== "network" && (!path || isInside("/dev", resolve(path))))) continue;

		const group = groups.get(access) ?? { count: 0, examples: new Set<string>() };
		group.count++;
		if (path && !group.examples.has(path)) group.examples.add(path);
		else if (access === "network" && process) group.examples.add(`process ${process}`);
		groups.set(access, group);
		retained++;
	}
	if (retained === 0) return undefined;

	let remainingExamples = MAX_EXAMPLES;
	const lines = [
		`Sandbox reported ${retained} denial hint${retained === 1 ? "" : "s"}${complete ? "" : " (best-effort diagnostics)"}.`,
	];
	for (const [access, group] of groups) {
		const examples = [...group.examples];
		const location = access === "network" ? "" : ` under ${commonCategoryRoot(examples)}`;
		lines.push(`- ${access} access: ${group.count}${location}`);
		for (const example of examples.slice(0, remainingExamples)) {
			lines.push(`  example: ${example}`);
			remainingExamples--;
		}
	}
	lines.push(
		"Use request_access for the smallest portable file/tree, exact network host, or exact loopback endpoint right, then explicitly rerun the command.",
	);
	lines.push("No command was retried.");
	return `\n${lines.join("\n")}\n`;
}

function commonCategoryRoot(paths: readonly string[]): string {
	if (paths.length === 0) return "/";
	let parts = dirname(paths[0] ?? "/").split(sep);
	for (const path of paths.slice(1)) {
		const candidate = dirname(path).split(sep);
		let index = 0;
		while (index < parts.length && parts[index] === candidate[index]) index += 1;
		parts = parts.slice(0, index);
	}
	const joined = parts.join(sep);
	return joined || sep;
}
