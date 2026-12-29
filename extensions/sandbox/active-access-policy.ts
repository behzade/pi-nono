import {
	activateProjectPolicy,
	activateSessionPolicy,
	activateStoredSessionPolicy,
	EMPTY_PROJECT_POLICY,
	loadProjectPolicy,
	mergeAccessPolicies,
	type ActiveProjectPolicy,
} from "./project-policy.ts";
import type { NativeSandboxConfig } from "./sandbox-config.ts";
import { linkedDenyCheck, type LinkedDenyCheck } from "./sandbox-policy.ts";
import {
	loadSessionPolicy,
	type SessionPolicyIdentity,
} from "./session-policy-store.ts";

export type AccessPolicyInput = Pick<ActiveAccessPolicy, "cwd" | "machineConfig" | "trusted" | "sessionIdentity">;

/** Active project, Pi-session, and combined policy state for one workspace. */
export class ActiveAccessPolicy {
	readonly cwd: string;
	readonly machineConfig: NativeSandboxConfig;
	readonly trusted: boolean;
	readonly sessionIdentity?: SessionPolicyIdentity;
	project: ActiveProjectPolicy;
	session: ActiveProjectPolicy;
	effective: ActiveProjectPolicy;

	constructor({ cwd, machineConfig, trusted, sessionIdentity }: AccessPolicyInput) {
		this.cwd = cwd;
		this.machineConfig = machineConfig;
		this.trusted = trusted;
		this.sessionIdentity = sessionIdentity;

		const empty = () => activateProjectPolicy(EMPTY_PROJECT_POLICY, cwd, machineConfig);
		const linked = linkedDenyCheck(machineConfig, cwd);
		this.project = trusted ? loadProjectPolicy(cwd, machineConfig, linked) : empty();
		this.session = trusted && sessionIdentity
			? loadSessionPolicy(sessionIdentity, machineConfig, undefined, linked)
			: empty();
		this.effective = this.#combinedPolicy(this.project, this.session, linked);
	}

	synchronize(linked = linkedDenyCheck(this.machineConfig, this.cwd)): ActiveProjectPolicy {
		if (!this.trusted) return this.revalidate(this.effective, linked);
		const project = loadProjectPolicy(this.cwd, this.machineConfig, linked);
		const session = this.sessionIdentity
			? loadSessionPolicy(this.sessionIdentity, this.machineConfig, undefined, linked)
			: this.revalidate(this.session, linked);
		return this.replace(project, session, linked);
	}

	replace(project: ActiveProjectPolicy, session: ActiveProjectPolicy, linked?: LinkedDenyCheck): ActiveProjectPolicy {
		const effective = this.#combinedPolicy(project, session, linked);
		this.project = project;
		this.session = session;
		this.effective = effective;
		return effective;
	}

	#combinedPolicy(project: ActiveProjectPolicy, session: ActiveProjectPolicy, linked?: LinkedDenyCheck): ActiveProjectPolicy {
		const effective = activateSessionPolicy(
			mergeAccessPolicies(project.policy, session.policy),
			this.cwd,
			this.machineConfig,
			null,
			linked,
		);
		effective.inactive.push(...project.inactive, ...session.inactive);
		return effective;
	}

	revalidate(policy: ActiveProjectPolicy = this.effective, linked?: LinkedDenyCheck): ActiveProjectPolicy {
		return activateStoredSessionPolicy(
			policy.policy,
			this.cwd,
			this.machineConfig,
			policy.sourceText,
			linked,
		);
	}
}
