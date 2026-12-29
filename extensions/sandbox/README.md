# pi-nono

nono sandboxing and explicit permissions for the Pi coding agent.

> **Alpha:** pi-nono uses nono, which is still alpha upstream.

## Install

```sh
pi install npm:pi-nono@next
```

Supported npm targets:

- macOS on Apple Silicon
- Linux x86-64 with glibc 2.34+, kernel 6.5+ (6.7+ for port grants), Landlock,
  nested unprivileged user namespaces, and system Bubblewrap in `/usr/bin`,
  `/bin`, or `/run/current-system/sw/bin`

The main package checks the platform package version and the nono binary's
SHA-256 before use. Nix users can use the repository flake.

See the [repository README](https://github.com/behzade/pi-nono#readme) for
default permissions, policy scopes, and development instructions.
