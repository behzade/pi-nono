import {
	activateProjectPolicy,
	activateSessionPolicy,
	activateStoredSessionPolicy,
	EMPTY_PROJECT_POLICY,
	loadProjectPolicy,
	loadProjectPolicyForUpdate,
	mergeAccessPolicies,
	type ActiveProjectPolicy,
} from "./project-policy.ts";
import type { NativeSandboxConfig } from "./sandbox-config.ts";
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
		this.project = trusted ? loadProjectPolicy(cwd, machineConfig) : empty();
		this.session = trusted && sessionIdentity
			? loadSessionPolicy(sessionIdentity, machineConfig)
			: empty();
		this.effective = this.#combinedPolicy();
	}

	synchronize(): ActiveProjectPolicy {
		if (!this.trusted) return this.revalidate();
		const project = loadProjectPolicyForUpdate(this.cwd, this.machineConfig);
		const session = this.sessionIdentity
			? loadSessionPolicy(this.sessionIdentity, this.machineConfig)
			: this.revalidate(this.session);
		return this.replace(project, session);
	}

	replace(project: ActiveProjectPolicy, session: ActiveProjectPolicy): ActiveProjectPolicy {
		this.project = project;
		this.session = session;
		this.effective = this.#combinedPolicy();
		return this.effective;
	}

	#combinedPolicy(): ActiveProjectPolicy {
		const effective = activateSessionPolicy(
			mergeAccessPolicies(this.project.policy, this.session.policy),
			this.cwd,
			this.machineConfig,
		);
		effective.inactive.push(...this.project.inactive, ...this.session.inactive);
		return effective;
	}

	revalidate(policy: ActiveProjectPolicy = this.effective): ActiveProjectPolicy {
		return activateStoredSessionPolicy(
			policy.policy,
			this.cwd,
			this.machineConfig,
			policy.sourceText,
		);
	}
}
