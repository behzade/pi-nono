import { Effect } from "effect";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { ActiveAccessPolicy } from "./active-access-policy.ts";
import { requestUserApproval } from "./approval-transport.ts";
import {
	accessPolicyAdditions,
	activateSessionPolicy,
	addProjectAccess,
	addSessionAccess,
	mergeAccessPolicies,
	projectPolicyPath,
	requestsRequireSessionScope,
	sameProjectPolicy,
	sandboxPolicySummary,
	saveProjectPolicy,
	type ProjectAccessRequest,
} from "./project-policy.ts";
import { linkedDenyCheck, type LinkedDenyCheck } from "./sandbox-policy.ts";
import {
	saveSessionPolicy,
	sessionPolicyPath,
} from "./session-policy-store.ts";
import { RequestAccessParams } from "./tool-schemas.ts";

function proposedAccess(access: ActiveAccessPolicy, requests: readonly ProjectAccessRequest[], linked: LinkedDenyCheck) {
	const { cwd, machineConfig, effective } = access;
	const combined = addSessionAccess(effective.policy, requests, cwd, machineConfig, linked);
	const additions = accessPolicyAdditions(effective.policy, combined.policy);
	const session = activateSessionPolicy(
		mergeAccessPolicies(access.session.policy, additions),
		cwd, machineConfig, access.session.sourceText, linked,
	);
	const project = requestsRequireSessionScope(requests, cwd)
		? undefined
		: addProjectAccess(access.project.policy, requests, cwd, machineConfig, linked);
	return {
		session, project,
		sessionChanged: additions.rights.length > 0,
		displayed: project ? accessPolicyAdditions(access.project.policy, project.policy) : additions,
	};
}

export function registerAccessRequest(
	pi: ExtensionAPI,
	getAccess: () => ActiveAccessPolicy,
): void {
	pi.registerTool({
		name: "request_access",
		label: "Request sandbox access",
		description:
			"Ask the user to grant filesystem, exact network host, and/or loopback endpoint rights. Host-specific absolute paths can be approved only for this Pi session. This host tool updates policy only; it never runs or retries a command.",
		promptSnippet:
			"After a sandbox denial, request the smallest useful right. The user chooses session or project scope. If approved, explicitly rerun later.",
		parameters: RequestAccessParams,
		executionMode: "sequential",
		async execute(toolCallId, params, signal, _onUpdate, ctx) {
			let access: ActiveAccessPolicy;
			try {
				access = getAccess();
			} catch {
				return accessError("The sandbox is not ready, so access policy was not changed.", "sandbox-not-ready");
			}
			if (!ctx.isProjectTrusted()) {
				return accessError("Sandbox access can be changed only for a trusted project.", "project-untrusted");
			}
			const linked = linkedDenyCheck(access.machineConfig, access.cwd);
			try {
				access.synchronize(linked);
			} catch (error) {
				return accessError(errorMessage(error), "invalid-policy");
			}

			const requests = structuredClone(params.rights) as ProjectAccessRequest[];
			let proposed: ReturnType<typeof proposedAccess>;
			try {
				proposed = proposedAccess(access, requests, linked);
			} catch (error) {
				return accessError(errorMessage(error), "invalid-request");
			}
			if (!proposed.sessionChanged && !proposed.displayed.rights.length) {
				return {
					content: [{ type: "text", text: "All requested rights are already active. No command was retried." }],
					details: { granted: true, existing: true, commandRetried: false },
				};
			}

			const sessionTarget = access.sessionIdentity
				? sessionPolicyPath(access.sessionIdentity)
				: "the current ephemeral Pi session";
			const diff = sandboxPolicySummary(proposed.displayed);
			const projectSourceSnapshot = access.project.sourceText;
			const sessionSourceSnapshot = access.session.sourceText;
			pi.events.emit("approval:requested", {
				kind: "io-permission",
				title: "Grant sandbox rights",
				summary: diff,
				toolName: "request_access",
				toolCallId,
				sessionId: ctx.sessionManager.getSessionId(),
				cwd: ctx.cwd,
			});
			let approvalDecision: "allowed" | "denied" = "denied";
			const result = await Effect.runPromise(requestUserApproval(ctx, {
				requestId: toolCallId,
				title: "Grant sandbox rights",
				message: `${diff}\n\nReason: ${params.reason}`,
				source: "tool_call",
				surface: "project_policy",
				value: proposed.project
					? access.sessionIdentity
						? `${sessionTarget} or ${projectPolicyPath(ctx.cwd)}`
						: projectPolicyPath(ctx.cwd)
					: sessionTarget,
				choices: [
					...(proposed.sessionChanged ? [{ id: "session", label: access.sessionIdentity ? "Allow for this Pi session" : "Allow until this ephemeral session exits" }] : []),
					...(proposed.project ? [{ id: "project", label: "Add to project policy" }] : []),
					{ id: "deny", label: "Deny" },
				],
				signal,
			}).pipe(
				Effect.tap((value) => Effect.sync(() => {
					approvalDecision = value.choiceId === "session" || value.choiceId === "project" ? "allowed" : "denied";
				})),
				Effect.ensuring(Effect.sync(() => pi.events.emit("approval:resolved", {
					kind: "io-permission",
					toolName: "request_access",
					toolCallId,
					decision: approvalDecision,
				}))),
			), { signal });
			if (result.choiceId !== "session" && result.choiceId !== "project") {
				return accessError(result.unavailableReason ?? "Sandbox access denied.", "denied");
			}

			const scope = result.choiceId;
			try {
				if (getAccess() !== access || !ctx.isProjectTrusted() || ctx.cwd !== access.cwd) {
					throw new Error("Sandbox session changed while request_access was awaiting approval");
				}
				const fresh = linkedDenyCheck(access.machineConfig, access.cwd);
				access.synchronize(fresh);
				if (access.project.sourceText !== projectSourceSnapshot || access.session.sourceText !== sessionSourceSnapshot) {
					throw new Error("Sandbox access policy changed while request_access was awaiting approval");
				}
				// A link can change while the prompt is open, even for a request
				// already covered by the base policy. Recheck the whole request.
				const approved = proposed[scope];
				const candidate = proposedAccess(access, requests, fresh)[scope];
				if (!approved || !candidate || !sameProjectPolicy(approved.policy, candidate.policy)) {
					throw new Error("Requested sandbox rights changed while awaiting approval");
				}
				if (scope === "project") {
					candidate.sourceText = saveProjectPolicy(ctx.cwd, candidate.policy, projectSourceSnapshot);
					access.replace(candidate, access.session, fresh);
				} else {
					if (access.sessionIdentity) {
						candidate.sourceText = saveSessionPolicy(
							access.sessionIdentity,
							candidate.policy,
							sessionSourceSnapshot,
						);
					}
					access.replace(access.project, candidate, fresh);
				}
			} catch (error) {
				return accessError(`Sandbox access was not activated: ${errorMessage(error)}`, "save-failed");
			}
			const policyPath = scope === "project" ? projectPolicyPath(ctx.cwd) : sessionTarget;
			return {
				content: [{
					type: "text",
					text: `Updated and activated ${scope} sandbox rights in ${policyPath}. No command was retried; explicitly rerun it in a later tool call.`,
				}],
				details: { granted: true, scope, policyPath, requests, commandRetried: false },
			};
		},
	});
}

function accessError(message: string, reason: string) {
	return {
		content: [{ type: "text" as const, text: `${message} No command was retried.` }],
		details: { granted: false, reason, commandRetried: false },
		isError: true,
	};
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}
