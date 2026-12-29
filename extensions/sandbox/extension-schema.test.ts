import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";
import test, { type TestContext } from "node:test";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import registerSandbox from "./index.ts";
import { SANDBOX_MODE_STATUS_KEY } from "./sandbox-mode.ts";
import { hostBash } from "./sandbox-policy.ts";

interface RegisteredTool {
	name: string;
	execute(id: string, params: unknown, signal: undefined, update: undefined, ctx: unknown): Promise<{
		content: Array<{ text?: string }>;
		details?: { granted?: boolean; commandRetried?: boolean; scope?: string };
	}>;
}

async function startSandbox(t: TestContext, mode: "disabled" | "full" | "sandboxed") {
	const tools = new Map<string, RegisteredTool>();
	const handlers = new Map<string, (event: unknown, ctx: unknown) => Promise<{ block?: boolean } | undefined>>();
	const commands = new Map<string, { handler(args: string, ctx: unknown): Promise<void> }>();
	const statuses = new Map<string, string | undefined>();
	registerSandbox({
		registerFlag() {},
		getFlag(name: string) { return name === "no-sandbox" ? mode === "disabled" : mode; },
		registerTool(tool: RegisteredTool) { tools.set(tool.name, tool); },
		registerCommand: commands.set.bind(commands),
		on: handlers.set.bind(handlers),
		events: { emit() {} },
	} as unknown as ExtensionAPI);

	const ctx = {
		cwd: process.cwd(),
		mode: mode === "sandboxed" ? "interactive" : "rpc",
		hasUI: mode === "sandboxed",
		isIdle: () => true,
		isProjectTrusted: () => mode === "sandboxed",
		sessionManager: { getSessionFile: () => undefined, getSessionId: () => "current-session" },
		ui: {
			notify(message: string, level: string) { if (level === "error") assert.fail(message); },
			setStatus: statuses.set.bind(statuses),
			theme: { fg: (_color: string, text: string) => text },
			select: t.mock.fn(async (_title: string, labels: string[]) => labels[0]),
		},
	};
	t.after(async () => { await handlers.get("session_shutdown")!({}, ctx); });
	await handlers.get("session_start")!({ reason: "startup" }, ctx);
	return {
		toolCall: (toolName: string, path: string) => handlers.get("tool_call")!({ toolName, input: { path } }, ctx),
		execute: (name: string, params: unknown, id = name) =>
			tools.get(name)!.execute(id, params, undefined, undefined, ctx),
		prompts: () => ctx.ui.select.mock.callCount(),
		onNextPrompt(scope: "session" | "project", action: () => void) {
			ctx.ui.select.mock.mockImplementationOnce(async (_title, labels) => {
				action();
				return labels[scope === "session" ? 0 : 1];
			});
		},
		async changeMode(request: object, idle: boolean) {
			await commands.get("sandbox-mode")!.handler(JSON.stringify(request), { ...ctx, isIdle: () => idle });
			return JSON.parse(statuses.get(SANDBOX_MODE_STATUS_KEY) ?? "null");
		},
	};
}

test("PI_NONO_DISABLED skips all extension setup", () => {
	const original = process.env.PI_NONO_DISABLED;
	try {
		process.env.PI_NONO_DISABLED = "1";
		const pi = new Proxy({}, {
			get() { throw new Error("disabled extension accessed Pi"); },
		}) as ExtensionAPI;
		registerSandbox(pi);
	} finally {
		if (original === undefined) delete process.env.PI_NONO_DISABLED;
		else process.env.PI_NONO_DISABLED = original;
	}
});

test("disabled sandbox does not intercept built-in file tools", async (t) => {
	const { toolCall } = await startSandbox(t, "disabled");
	assert.equal(await toolCall("write", "/outside/file"), undefined);
});

test("full mode preserves captured PATH and acknowledges live mode requests", async (t) => {
	const originalPath = process.env.PATH;
	const originalHandoff = process.env.PI_GUI_CAPTURED_PROJECT_PATH;
	const capturedPath = `${dirname(hostBash({ PATH: originalPath }))}${delimiter}/captured/project`;
	try {
		process.env.PATH = capturedPath;
		process.env.PI_GUI_CAPTURED_PROJECT_PATH = capturedPath;
		const { execute, changeMode } = await startSandbox(t, "full");
		const result = await execute("bash", {
			command: 'printf "%s|%s|%s" "$PATH" "${PI_GUI_CAPTURED_PROJECT_PATH-unset}" "$PI_SESSION_ID"',
		});
		assert.equal(result.content[0]?.text, `${capturedPath}|unset|current-session`);

		const full = { requestId: "gpui-permission-1", files: "full", network: "full" };
		assert.deepEqual(await changeMode(full, true), { version: 1, ...full, success: true });
		const sandboxed = { requestId: "gpui-permission-2", files: "sandboxed", network: "sandboxed" };
		assert.deepEqual(await changeMode(sandboxed, false), {
			version: 1, ...sandboxed, success: false,
			error: "Wait for Pi to become idle before changing sandbox access",
		});
	} finally {
		if (originalPath === undefined) delete process.env.PATH;
		else process.env.PATH = originalPath;
		if (originalHandoff === undefined) delete process.env.PI_GUI_CAPTURED_PROJECT_PATH;
		else process.env.PI_GUI_CAPTURED_PROJECT_PATH = originalHandoff;
	}
});

test("packaged Pi tools share Git approvals and never retry a denied command", {
	skip: process.env.PI_NONO_TEST_NATIVE !== "packaged" && "requires the staged npm packages",
}, async (t) => {
	assert.equal(homedir(), join(tmpdir(), "..", "home"), "requires test-setup.ts");
	const previous = process.cwd();
	const cwd = mkdtempSync(join(tmpdir(), "pi-approval-"));
	process.chdir(cwd);
	t.after(() => process.chdir(previous));
	for (const dir of ["one/.git/child/.git/other/.git", "two/.git", "app/[id]/.git", "linked", "metadata"]) {
		mkdirSync(dir, { recursive: true });
	}
	symlinkSync("../metadata", "linked/.git");
	writeFileSync("one/.git/config", "protected");
	writeFileSync("one/.git/HEAD", "original");
	mkdirSync(join(homedir(), ".config/pi-nono"), { recursive: true });
	writeFileSync(join(homedir(), ".config/pi-nono/sandbox.json"), JSON.stringify({
		filesystem: { denyWrite: ["one/.git/config", "**/*.locked"], denyRead: ["private?.txt"] },
	}));

	const { execute, toolCall, prompts, onNextPrompt } = await startSandbox(t, "sandboxed");
	const blocked = async (path: string, tool = "write") => Boolean((await toolCall(tool, path))?.block);
	const request = (...paths: string[]) => execute("request_access", {
		reason: "test", rights: paths.map((path) => ({ kind: "filesystem", path, scope: "tree", access: "write" })),
	});
	const run = (id: string, command: string) => execute("bash", { command }, id);
	assert(await blocked("one/.git/HEAD"));
	assert(await blocked("metadata/HEAD"));
	assert.equal((await request("metadata")).details?.granted, false);
	assert(await blocked("private1.txt", "read"));
	assert.equal(await blocked("item.locked", "read"), false);
	assert(await blocked("item.locked"));
	assert.equal((await request("app/[id]/.git")).details?.granted, false);
	assert.equal(prompts(), 0);
	await run("before", "echo once >> attempts; if echo bad > one/.git/HEAD; then exit 10; fi");
	const approval = await request("one/.git");
	assert.equal(prompts(), 1);
	assert.equal(approval.details?.granted, true);
	assert.equal(approval.details?.scope, "session");
	assert.equal(approval.details?.commandRetried, false);
	assert.equal(readFileSync("attempts", "utf8"), "once\n");
	assert.equal(readFileSync("one/.git/HEAD", "utf8"), "original");
	assert.equal(await blocked("one/.git/HEAD"), false);
	assert(await blocked("two/.git/HEAD"));
	assert(await blocked("one/.git/config"));
	await run("after", "echo approved > one/.git/HEAD && ! (echo bad > one/.git/config)");
	assert.equal(readFileSync("one/.git/HEAD", "utf8"), "approved\n");
	assert.equal(readFileSync("one/.git/config", "utf8"), "protected");
	const nested = "one/.git/child/.git";
	assert(await blocked(nested + "/HEAD"));
	assert.equal((await request(nested)).details?.granted, true);
	assert.equal(await blocked(nested + "/HEAD"), false);
	assert(await blocked(nested + "/other/.git/HEAD"));
	await run("nested", `echo approved > ${nested}/HEAD && ! (echo bad > ${nested}/other/.git/HEAD)`);
	assert.equal(readFileSync(nested + "/HEAD", "utf8"), "approved\n");
	mkdirSync("ordinary");
	for (const [scope, target] of [["session", "two/.git"], ["project", "ordinary"]] as const) {
		onNextPrompt(scope, () => symlinkSync(target, ".env"));
		assert.equal((await request("two/.git", "ordinary")).details?.granted, false);
		unlinkSync(".env");
		assert(await blocked("two/.git/HEAD"));
	}
});
