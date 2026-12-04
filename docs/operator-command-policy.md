# Operator-owned Bash command exceptions

Local-mode Crush accepts a startup-only flag:

```sh
/usr/bin/crush --command-policy /etc/crush/operator-command-policy.json run '...'
```

The strict JSON file contains only exact names from Crush's existing blocked
command list:

```json
{"allowed_commands":["curl"]}
```

For ordinary agents supply `{"allowed_commands":[]}`. Omitting the flag retains
the default-empty exceptions. Unknown names/fields, duplicate names/fields,
paths, wildcards, null arrays, trailing data, files over 64 KiB, invalid ownership
or missing files fail startup. An explicitly empty flag also fails. Exceptions
remove only the named command restriction: all argument blockers and ordinary
permission checks/denials remain. There is no allow-all mode. This is not a
workspace `permissions.allowed_commands` setting and there is no environment
variable selector.

The file and its resolved directory chain must be root-owned and not writable
by group/others. Symlinks are resolved once before checking/opening the resolved
path, supporting Kubernetes projected ConfigMap volumes. Operators must mount the
entire volume **read-only**, outside workspace/home and other agent-writable
locations; root ownership/mode checks alone do not establish immutability,
especially when the agent and supervisor share UID 0. Concurrent operator
replacement during startup is outside these checks; finish mounting before
starting Crush. The parsed value, not a path or mutable slice, is carried into
application initialization, coordinator reconstruction, and parent/subagent tool
construction. Reloaded workspace config, hooks, permission approval and child
shell environment cannot change that snapshot. Changes to the mounted file take
effect only on a fresh operator startup.

Foreground, auto-background and explicit background use the same blocker set.
In-process shell source and substitutions inherit it. Descriptions use the same
effective denylist. Denial checks normalize executable basenames and inspect
resolved symlink targets, so paths or symlink aliases do not silently bypass a
remaining named restriction. This is exact-name matching, not wildcard matching
or binary-content attestation. The root plugin API and model configuration are
unchanged.

The flag is deliberately rejected with `CRUSH_CLIENT_SERVER=1` or the internal
`server` command: shared/detached servers cannot establish this local startup
snapshot without a separate authenticated policy protocol. It is not silently
forwarded, reloaded or dropped on detached-server re-exec.

## Integration requirements and limitations

- Supply the flag and read-only mount for **every** supervised pod/restart;
  restrictive default profiles get an empty array, the scheduler-attested
  security-testing profile may explicitly get `curl` only.
- Before launch, require the exact reviewed binary/image and verify that
  `crush --help` advertises `--command-policy`; unknown flags must fail startup.
  A help check detects old binaries, not a malicious binary. Pin the reviewed
  fork commit in the image build, rebuild and publish deliberately. Do not enable
  the security flow solely because these unit tests pass.
- Reject reserved supervisor/Crush environment collisions in credential injection.
  In particular child-controlled client/server selection must not change launch
  semantics. No model/child env may choose the operator policy.
- Retain per-run destination/port firewall enforcement and pod restrictions.
  Command policy is **not an OS sandbox**. Native binaries, arbitrary language
  interpreters, external shell/shebang scripts, copied/renamed executables and
  other tools can run arbitrary code outside this interpreter's denylist.
  Existing hooks and shell-config evaluation are trusted arbitrary-code surfaces;
  they cannot mutate this in-process snapshot, but are not themselves confined
  by Bash-tool blockers. Do not treat hook blocking as network isolation.
- Same-UID/root code with writable binary/image/supervisor paths may replace or
  re-execute Crush with a different startup flag, or run another process entirely.
  The frozen snapshot does not propagate as an OS-wide policy to arbitrary
  re-exec. A projected read-only file prevents in-place edits, not new processes
  choosing another file. Address credential/pod-creation authority independently;
  security-testing pods should not receive service-account tokens.

## Validation

`go test ./internal/agent/tools -run TestCommandPolicyExecution` runs real curl
against an isolated loopback HTTP server and verifies request counts, denials,
nested source/substitution, aliases by symlink, absolute paths, explicit and
auto-background parity, remaining argument rules and permission denial. No public
HTTP endpoint is needed. `go test ./internal/commandpolicy ./internal/cmd` covers
strict parsing, default snapshots, unsafe paths and startup rejection. For a
Linux container with a fresh root-owned `/policy-tests` directory, set
`CRUSH_POLICY_TEST_OPERATOR_DIR=/policy-tests` to exercise successful startup,
projected symlinks, malformed files and frozen snapshots after file replacement.

## Synced v0.105 integration

This stacked integration preserves normal upstream configuration/mode behavior
when no operator flag is present. An explicitly loaded file, including an empty
array, activates the startup cap. Its remaining command and argument blockers
are appended after ordinary prompt waivers and sysadmin handling; workspace
`allowed_commands`, hook approvals and session modes cannot remove them.
Operator exceptions remove built-in defaults only; project-added restrictions
remain. The snapshot forces local execution if mutable experimental config asks
for client/server; explicit host/daemon/environment selection is rejected.

Merge order is core sync #13, compatible modules #48, then reviewed adaptation
of this stacked policy; do not deploy original #11 and sync independently as if
they proved combined semantics. Require combined startup-cap tests and the
read-only launcher mount/image attestation before enabling the security flow.
