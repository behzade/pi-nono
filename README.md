# pi-nono

OS sandboxing and explicit permissions for the [Pi coding agent](https://pi.dev),
powered by [nono](https://github.com/nolabs-ai/nono). Permissions apply to files,
network hosts, and ports—not shell command strings.

> **Alpha:** nono is still alpha upstream.

## Install

```sh
pi install npm:pi-nono@next
```

Supports macOS Apple Silicon and Linux x86-64 (glibc 2.34+). Linux needs
kernel 6.5+ with Landlock, nested unprivileged user namespaces, and system
Bubblewrap (`/usr/bin/bwrap`, `/bin/bwrap`, or `/run/current-system/sw/bin/bwrap`).
Use Linux 6.7+ for port grants. Nix users can use the repository flake.

## Permissions

| Resource | Default access |
| --- | --- |
| Computer files | Read, except protected credentials, shell configs and history, browser data, and other private files |
| Workspace and system temporary directories | Read and write |
| Workspace `.env`, `.env.*`, `*.pem`, and `*.key` files | Denied |
| Existing user caches, logs, state, and Jujutsu configuration | Read and write |
| Workspace Git metadata | Read; writes require explicit `.git` approval |
| Workspace `.pi` control files | Read-only |
| GitHub and common package repositories | Allowed |
| Other remote hosts | Explicit host approval |
| Loopback HTTP through nono's proxy | Allowed |
| Direct loopback connections, including clients that honor `NO_PROXY` | Explicit port approval |

Pi checks file tools and shell commands against the same policy. Extra access
needs session or project approval. Each repository needs its own `.git` write
grant, even if you approved a parent folder. Machine rules still apply.

Pi never retries a command after approval. If a command fails, Pi can show
up to three hosts that nono's proxy blocked. Pi uses existing caches in place.

Machine deny patterns support `*`, `**`, and `?`. A `denyWrite` rule alone
leaves files readable. On macOS, Pi checks existing names at launch. In new
names, `?` can also match several adjacent non-ASCII characters.

On Linux, Bubblewrap can mask only files that exist at launch. Pi rejects
folder write grants that cover a missing protected path or the directory
where a deny pattern starts. With restricted networking, nono checks Unix
socket paths and uses a private network namespace unless you approve a
loopback port. The proxy and port rules still apply in the host namespace.

Use `/sandbox` to inspect active and inactive grants. Pi keeps machine rules
in `~/.config/pi-nono/sandbox.json` and grants in the adjacent `projects/` and
`sessions/` directories. Pi rejects paths that nono would expand as variables
or directory patterns before asking for approval. Invalid stored grants stay
inactive. Malformed machine configuration blocks commands.

## Access modes

- `--sandbox-files`: `read-only`, `sandboxed` (default), or `full`.
- `--sandbox-network`: `sandboxed` (default) or `full`.

Full access removes restrictions for that axis. Full access on both axes
bypasses nono and disables new async process handles. Existing processes keep
the policy captured at launch. Grants remain stored when modes change.

Hosts providing their own sandbox can set `PI_NONO_DISABLED=1` to disable the
extension entirely.

## Async commands

`bash` is synchronous by default. Use `execution: "async"` with a short `label`
for independent work. Up to three processes can run concurrently; duplicate
active commands are rejected.

Use `process` to inspect output, write/close stdin, or send a signal. Stdio is
piped, not a terminal. Completions are batched automatically without waiting
for other running jobs; reading a finished process suppresses its pending
notification. No polling or mandatory completion reply is needed.

## Development

```sh
npm run check --prefix extensions/sandbox
git diff --check
```

For version bumps, tagging, and npm publishing, see [Releases](packaging/npm/README.md).
