import { spawn, type ChildProcess, type StdioOptions } from "node:child_process";
import {
	accessSync,
	closeSync,
	constants,
	existsSync,
	mkdirSync,
	mkdtempSync,
	openSync,
	readdirSync,
	rmSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { isIPv6 } from "node:net";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { readProxyDenials } from "./denial-summary.ts";
import type { LinkScanCache } from "./deny-scan.ts";
import { assertNonoPath } from "./filesystem-pattern.ts";
import { isInside, isMissingPath, normalizeAllowedHost, SYSTEM_KEYCHAIN } from "./io-permissions.ts";
import { matchesPathRule } from "./io-policy.ts";
import { macosDenies } from "./macos-denies.ts";
import { assertSafePolicyStorage, piNonoConfigRoot } from "./policy-storage.ts";
import { Effect, Schema } from "effect";
import type {
	SandboxExecRequest,
	SandboxExecResult,
	SandboxFilesystemRight,
} from "./sandbox-protocol.ts";
import {
	buildLinuxDenyLaunch,
	LINUX_NONO_HOME,
} from "./linux-deny-layer.ts";

const READY_TIMEOUT_MS = 10_000;
const SHUTDOWN_GRACE_MS = 500;
const CHILD_HOME_HANDOFF = "PI_NONO_CHILD_HOME";

export class NonoClientError extends Schema.TaggedError<NonoClientError>()(
	"NonoClientError",
	{ message: Schema.String, cause: Schema.optional(Schema.Defect()) },
) {}

const nonoError = (cause: unknown) => new NonoClientError({
	message: cause instanceof Error ? cause.message : String(cause),
	cause,
});

interface PendingProcess {
	child: ChildProcess;
	profileDirectory: string;
}

/** One-shot bash is not a TTY. Keep stdin open only when a job will write to it. */
export function sandboxCommandStdio(interactive: boolean): StdioOptions {
	return [interactive ? "pipe" : "ignore", "pipe", "pipe"];
}

export class NonoClient {
	readonly #path: string;
	readonly #bwrapPath: string;
	readonly #pending = new Map<string, PendingProcess>();
	readonly #linkCache: LinkScanCache = {};
	#closed = false;

	private constructor(path: string, bwrapPath: string) {
		this.#path = path;
		this.#bwrapPath = bwrapPath;
	}

	static async start(path: string, bwrapPath: string): Promise<NonoClient> {
		accessSync(path, constants.X_OK);
		if (process.platform === "linux") accessSync(bwrapPath, constants.X_OK);
		await checkNono(path);
		return new NonoClient(path, bwrapPath);
	}

	readonly execEffect = (
		request: SandboxExecRequest,
		onData: (data: Buffer) => void,
		onStarted?: (pid: number) => void,
	): Effect.Effect<SandboxExecResult, NonoClientError> =>
		Effect.tryPromise({
			try: (signal) => this.exec(request, onData, signal, onStarted),
			catch: nonoError,
		});

	exec(
		request: SandboxExecRequest,
		onData: (data: Buffer) => void,
		signal?: AbortSignal,
		onStarted?: (pid: number) => void,
	): Promise<SandboxExecResult> {
		if (this.#closed) return Promise.reject(new Error("nono sandbox client is closed"));
		if (this.#pending.has(request.id)) return Promise.reject(new Error(`Duplicate command ID: ${request.id}`));
		// Other commands can write to the system temp directory. Keep command
		// profiles under the same protected root as the session grants.
		const root = piNonoConfigRoot();
		assertSafePolicyStorage(root, "commands", "command profiles", true);
		const profileDirectory = mkdtempSync(join(root, "commands", "run-"));
		let child: ChildProcess;
		let proxyLog: string | undefined;
		try {
			const launch = prepareNonoLaunch(request, profileDirectory, this.#linkCache);
			proxyLog = launch.proxyLog;
			prepareMissingRights([...request.policy.base_rights, ...request.policy.grants]);
			const { program, args } = process.platform === "linux"
				? buildLinuxDenyLaunch(this.#bwrapPath, this.#path, launch.args, request, profileDirectory)
				: { program: this.#path, args: launch.args };
			writeFileSync(join(profileDirectory, "profile.json"), `${JSON.stringify(launch.profile, null, 2)}\n`, {
				mode: 0o600,
				flag: "wx",
			});
			child = spawn(program, args, {
				cwd: request.cwd,
				env: launch.environment,
				stdio: sandboxCommandStdio(request.interactive === true),
				detached: true,
			});
		} catch (error) {
			rmSync(profileDirectory, { recursive: true, force: true });
			return Promise.reject(error);
		}

		return new Promise((resolve, reject) => {
			this.#pending.set(request.id, { child, profileDirectory });
			let remaining = Math.max(0, request.policy.output_limit_bytes);
			let truncated = false;
			child.stdin?.on("error", () => { /* Process closed stdin between interaction and write. */ });
			let timedOut = false;
			let cancelled = false;
			let failed = false;
			const timeout = request.timeout_ms === null
				? undefined
				: setTimeout(() => {
					timedOut = true;
					terminateGroup(child);
				}, request.timeout_ms);
			const abort = () => {
				cancelled = true;
				terminateGroup(child);
			};
			signal?.addEventListener("abort", abort, { once: true });
			const emit = (chunk: Buffer) => {
				const visible = chunk.subarray(0, remaining);
				remaining -= visible.length;
				if (visible.length > 0) onData(visible);
				if (visible.length < chunk.length) truncated = true;
			};
			child.stdout?.on("data", emit);
			child.stderr?.on("data", emit);
			child.once("spawn", () => onStarted?.(child.pid ?? 0));
			child.once("error", (error) => {
				failed = true;
				cleanup();
				reject(error);
			});
			child.once("close", (code) => {
				if (failed) return; // Node emits close after a spawn error.
				const denials = code && proxyLog ? readProxyDenials(proxyLog) : [];
				cleanup();
				if (truncated) onData(Buffer.from("\n[Sandbox output truncated at the configured limit]\n"));
				if (cancelled || signal?.aborted) reject(new Error("aborted"));
				else if (timedOut) reject(new Error(`timeout:${request.timeout_ms === null ? "nono" : request.timeout_ms / 1000}`));
				else resolve({ exitCode: code ?? 1, denials, denialsComplete: false });
			});

			const cleanup = () => {
				if (timeout) clearTimeout(timeout);
				signal?.removeEventListener("abort", abort);
				this.#pending.delete(request.id);
				rmSync(profileDirectory, { recursive: true, force: true });
			};
		});
	}

	writeStdin(id: string, data: Buffer): void {
		const pending = this.#pending.get(id);
		if (!pending?.child.stdin?.writable) throw new Error(`Command stdin is not writable: ${id}`);
		pending.child.stdin.write(data);
	}

	closeStdin(id: string): void {
		const pending = this.#pending.get(id);
		if (!pending?.child.stdin?.writable) throw new Error(`Command stdin is not writable: ${id}`);
		pending.child.stdin.end();
	}

	signal(id: string, signal: "SIGINT" | "SIGTERM" | "SIGKILL"): void {
		const pending = this.#pending.get(id);
		if (!pending) throw new Error(`Command is not running: ${id}`);
		killGroup(pending.child, signal);
	}

	cancel(id: string): void {
		const pending = this.#pending.get(id);
		if (pending) terminateGroup(pending.child);
	}

	async shutdown(): Promise<void> {
		if (this.#closed) return;
		this.#closed = true;
		for (const pending of this.#pending.values()) terminateGroup(pending.child);
		await new Promise((resolve) => setTimeout(resolve, SHUTDOWN_GRACE_MS));
		for (const pending of this.#pending.values()) {
			killGroup(pending.child, "SIGKILL");
			rmSync(pending.profileDirectory, { recursive: true, force: true });
		}
		this.#pending.clear();
	}
}

function prepareNonoLaunch(request: SandboxExecRequest, directory: string, linkCache: LinkScanCache) {
	const linux = process.platform === "linux";
	const { command, environment: source } = linux
		? prepareLinuxNonoLaunch(request.command, request.env)
		: { command: request.command, environment: request.env };
	const environment = nonoEnvironment(source);
	const supervisorOnly: string[] = [];
	// nono needs an absolute HOME even when the shell inherits nothing.
	if (environment.HOME === undefined) {
		environment.HOME = homedir();
		supervisorOnly.push("HOME");
	}
	// Only the protected supervisor log can supply hints. The child controls
	// stdout and stderr, and full file access also gives it access to the log.
	const audit = request.policy.network.mode === "proxy" &&
		request.policy.filesystem_mode !== "full" && environment.RUST_LOG === undefined;
	// --silent sets RUST_LOG=off even when we did not request a log.
	if (environment.RUST_LOG === undefined) supervisorOnly.push("RUST_LOG");
	if (audit) environment.RUST_LOG = "nono_proxy::audit=info";

	const root = linux ? LINUX_NONO_HOME : directory;
	return {
		environment,
		profile: {
			...buildNonoProfile(request, process.platform, linkCache),
			...(supervisorOnly.length ? { environment: { deny_vars: supervisorOnly } } : {}),
		},
		proxyLog: audit ? join(directory, linux ? "nono-home" : "", "proxy.log") : undefined,
		args: [
			"--silent",
			...(audit ? ["--log-file", join(root, "proxy.log")] : []),
			"run", "--profile", join(root, "profile.json"), "--", command.program, ...command.args,
		],
	};
}

/** Keep Nono state outside broad grants, then restore the application's HOME inside Bash. */
export function prepareLinuxNonoLaunch(
	command: SandboxExecRequest["command"],
	environment: Readonly<NodeJS.ProcessEnv>,
): { command: SandboxExecRequest["command"]; environment: NodeJS.ProcessEnv } {
	if (command.args.length !== 2 || command.args[0] !== "-c") {
		throw new Error("Linux Nono commands must use a shell with exactly one -c script");
	}
	const originalHome = environment.HOME;
	const launchEnvironment: NodeJS.ProcessEnv = { ...environment, HOME: LINUX_NONO_HOME };
	const restoreHome = originalHome === undefined
		? `unset HOME ${CHILD_HOME_HANDOFF}`
		: `export HOME="$${CHILD_HOME_HANDOFF}"\nunset ${CHILD_HOME_HANDOFF}`;
	if (originalHome === undefined) delete launchEnvironment[CHILD_HOME_HANDOFF];
	else launchEnvironment[CHILD_HOME_HANDOFF] = originalHome;
	return {
		command: {
			program: command.program,
			args: ["-c", `${restoreHome}\n${command.args[1]}`],
		},
		environment: launchEnvironment,
	};
}

// nono accepts grants, credentials and approval settings from NONO_* variables.
function nonoEnvironment(environment: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
	return Object.fromEntries(Object.entries(environment).filter(([name]) => !name.startsWith("NONO_")));
}

export function buildNonoProfile(
	request: SandboxExecRequest,
	platform: NodeJS.Platform = process.platform,
	linkCache?: LinkScanCache,
) {
	const rights = expandRootRights([...request.policy.base_rights, ...request.policy.grants], platform);
	for (const { path, scope } of rights) assertNonoPath(path, scope);
	for (const { pattern, scope } of request.policy.denies) assertNonoPath(pattern, scope);
	for (const path of request.policy.unix_socket_roots) assertNonoPath(path, "socket");
	const devices = ["/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"].filter(existsSync);
	const readDirs = ["/nix/store", join(homedir(), ".config", "git")].filter(existsSync);
	const readFiles = [join(homedir(), ".gitconfig")].filter(existsSync);
	// nono combines all covering grants when it lifts a deny. Keep the system
	// trust file read-only, even if a parent has a write grant.
	const trustFiles = platform === "darwin" &&
		!rights.some(({ path, access }) => access === "write" && isInside(path, SYSTEM_KEYCHAIN)) &&
		!request.policy.denies.some(({ pattern }) => matchesPathRule(pattern, SYSTEM_KEYCHAIN, request.cwd))
		? [SYSTEM_KEYCHAIN]
		: [];
	// A directory bypass lifts *every* nested deny, including our own.
	// Only full file mode intentionally overrides nono's built-in protections.
	const bypass = platform === "darwin" && request.policy.filesystem_mode === "full"
		? rights.filter((right) => right.access === "write").map((right) => right.path)
		: trustFiles;
	const { deny, rules } = platform === "darwin"
		? macosDenies(request.policy.denies, linkCache)
		: { deny: [], rules: [] };
	const filesystem = {
		allow: rightPaths(rights, "write", "tree"),
		read: rightPaths(rights, "read", "tree", readDirs),
		allow_file: rightPaths(rights, "write", "file", devices),
		read_file: rightPaths(rights, "read", "file", [...devices, ...readFiles, ...trustFiles]),
		bypass_protection: [...new Set(bypass)].sort(),
		unix_socket: [...request.policy.unix_socket_roots].sort(),
		deny,
	};
	const network = request.policy.network;
	const unrestrictedNetwork = network.mode === "full";
	const allowedHosts = network.mode === "proxy" ? network.allowed_hosts.map((input) => {
		const host = normalizeAllowedHost(input);
		return isIPv6(host) ? `[${host}]` : host;
	}) : [];
	const localPorts = network.mode === "loopback"
		? network.ports
		: network.mode === "proxy"
			? network.local_ports
			: [];
	return {
		$schema: "https://nono.sh/schemas/nono-profile.schema.json",
		// nono includes default groups implicitly. Extending the named profile
		// would also inherit its Linux socket grants and any user overrides.
		groups: { exclude: ["system_write_macos", "system_write_linux"] },
		workdir: { access: "none" },
		security: { signal_mode: "isolated", capability_elevation: false, session_socket_auth: true },
		...(platform === "linux" && !unrestrictedNetwork ? {
			linux: {
				af_unix_mediation: "pathname",
				// Host loopback ports cannot be reached from a private network namespace.
				...(localPorts.length === 0 ? { isolate: { network: true } } : {}),
			},
		} : {}),
		...(rules.length ? { unsafe_macos_seatbelt_rules: rules } : {}),
		...(platform === "darwin" && rights.some((right) => right.path === "/")
			? { allow_parent_of_protected: true }
			: {}),
		meta: {
			name: "pi-nono-command",
			version: "1",
			description: "Ephemeral profile generated from a validated pi-nono policy snapshot",
		},
		filesystem,
		network: {
			block: !unrestrictedNetwork && allowedHosts.length === 0,
			allow_domain: allowedHosts,
			...(localPorts.length > 0 ? { open_port: localPorts } : {}),
		},
	};
}

/** Landlock must exclude the supervisor's /dev. Seatbelt rejects root writes. */
function expandRootRights(
	rights: SandboxFilesystemRight[],
	platform: NodeJS.Platform,
): SandboxFilesystemRight[] {
	const expand = (right: SandboxFilesystemRight) =>
		right.path === "/" && right.scope === "tree" && (platform === "linux" || right.access === "write");
	const rootAccess = rights.filter(expand).map((right) => right.access);
	if (rootAccess.length === 0) return rights;

	const expanded = rights.filter((right) => !expand(right));
	const protectedParent = dirname(LINUX_NONO_HOME);
	for (const name of readdirSync("/")) {
		const path = join("/", name);
		if (path === protectedParent) continue;
		let directory: boolean;
		try {
			directory = statSync(path).isDirectory();
		} catch (error) {
			if (isMissingPath(error)) continue;
			throw error;
		}
		for (const access of rootAccess) {
			expanded.push({
				access,
				path,
				scope: directory ? "tree" : "file",
				missing_path: "reject",
			});
		}
	}
	return expanded;
}

function rightPaths(
	rights: readonly SandboxFilesystemRight[],
	access: "read" | "write",
	scope: "file" | "tree",
	extra: readonly string[] = [],
): string[] {
	const paths = new Set(extra);
	for (const right of rights) {
		if (right.access === access && right.scope === scope) paths.add(right.path);
	}
	return [...paths].sort();
}

function prepareMissingRights(rights: readonly SandboxFilesystemRight[]): void {
	for (const right of rights) {
		if (existsSync(right.path) || right.missing_path === "reject") continue;
		if (right.missing_path === "create_tree") mkdirSync(right.path, { recursive: true, mode: 0o700 });
		else {
			mkdirSync(dirname(right.path), { recursive: true, mode: 0o700 });
			closeSync(openSync(right.path, "wx", 0o600));
		}
	}
}

async function checkNono(path: string): Promise<void> {
	await new Promise<void>((resolve, reject) => {
		const child = spawn(path, ["--silent", "setup", "--check-only"], {
			stdio: ["ignore", "ignore", "pipe"],
			env: nonoEnvironment(process.env),
		});
		let error = "";
		child.stderr.on("data", (chunk) => { if (error.length < 8_192) error += chunk.toString("utf8"); });
		const timeout = setTimeout(() => {
			child.kill("SIGKILL");
			reject(new Error("nono readiness check timed out"));
		}, READY_TIMEOUT_MS);
		child.once("error", (cause) => {
			clearTimeout(timeout);
			reject(cause);
		});
		child.once("close", (code) => {
			clearTimeout(timeout);
			if (code === 0) resolve();
			else reject(new Error(`nono readiness check failed (${code ?? "signal"}): ${error.trim()}`));
		});
	});
}

function terminateGroup(child: ChildProcess): void {
	killGroup(child, "SIGTERM");
	setTimeout(() => killGroup(child, "SIGKILL"), SHUTDOWN_GRACE_MS).unref();
}

function killGroup(child: ChildProcess, signal: NodeJS.Signals): void {
	if (!child.pid) return;
	try {
		process.kill(-child.pid, signal);
	} catch {
		try { child.kill(signal); } catch { /* Process already exited. */ }
	}
}
