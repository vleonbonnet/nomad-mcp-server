# Adun

This fork adds what Adun, Val's personal agent, needs from a Nomad MCP server:

1. A `POST /permission` check that answers Adun's permission protocol from the cluster's state.
2. Rule 2 for the `agent` namespace, enforced by the tools themselves.
3. Two Nomad tokens: one that reads everything, and one that writes only in `agent`.
4. MCP over streamable HTTP with protocol `2026-07-28`, so that OpenCode can pool one connection, and over stdio.

Adun's protocol is in `doc/protocol.org` of [vleonbonnet/adun](https://github.com/vleonbonnet/adun). Rule 2 is in Val's design notes: Adun may change its own Nomad namespace without asking, and that namespace allows only the Docker driver, with no privileged mode, host volumes or host network.

## The permission check

Adun's warden calls `POST /permission` before each tool call. The check says what the call does. The warden combines that answer with Val's policy, and asks Val when the policy says so.

### Answers

| Call | Decision | Tier | Effects |
|------|----------|------|---------|
| A read | `allow` | | `access: read` |
| A write in `agent` whose job respects rule 2 | `allow` | | `access: write`, `workspace: true` |
| A write in `agent` whose job breaks rule 2 | `deny` | | `access: write`, `workspace: false` |
| A write in `agent` whose job reaches Vault, Consul's key-value store or a host device | `ask` | `ordinary` | `access: write`, `workspace: false` |
| A write in any other namespace | `ask` | `high` | `access: write`, risk `infrastructure` |
| A write to the cluster itself: nodes, namespaces, node pools, Raft, Autopilot, scheduler, quotas, Sentinel, recommendations | `ask` | `high` | `access: write`, risk `infrastructure` |
| `collect_hcdiag`, which writes a bundle on the server's host | `ask` | `ordinary` | `access: write`, `workspace: false` |
| A read of variable values, a file in a task's `secrets/` or `private/` directory, or any ACL tool | `deny` | | |

A purge, a variable deletion, and the deletion of a namespace, node pool, quota, Sentinel policy, Raft peer or node also carry the risk `delete`. The warden's `allowDeletes` setting decides whether a deletion in `agent` still needs approval.

The check never answers `none` and never holds a `pending` approval. A grant request gets 409.

### How the check learns the target

The check resolves each argument as the tool would, then reads the cluster with the read token:

- `run_job` parses the specification: JSON locally, HCL through Nomad's parse endpoint.
- `edit_job`, `scale_task_group`, `dispatch_parameterized_job` and `force_periodic_job` read the current job.
- `revert_job_version` reads the version it would restore.
- The allocation tools read the allocation, and judge it by the namespace it is really in.
- The deployment tools read the deployment. `promote_deployment`, `unblock_deployment` and `set_deployment_alloc_health` also read the job version that the deployment rolls out.

When a lookup fails, the check does not guess. An unknown namespace makes the call high tier. A job it cannot read in `agent` makes an ordinary ask, and the tool checks the job again before it runs.

The check spends at most 3.5 seconds on Nomad, because the warden gives up after 5 seconds.

### Transport

The check follows the transport rules of Adun's protocol:

1. It listens on its own port, on a loopback IP address only. The server refuses `localhost` and every other name.
2. It refuses a request that carries an `Origin` header, with 403, before any other check.
3. It requires `Authorization: Bearer <token>`, and answers 401 otherwise. It compares the token in constant time.
4. It refuses a body over 1 MiB with 413.
5. It validates each request against Adun's JSON Schemas, and each answer before it sends it. The schemas are copies in `pkg/permission/schema/`.

The check runs beside either MCP transport. It never logs a call's input, because a variable write carries secret values.

### Settings that the check refuses

With the check on, the server does not start if `NOMAD_MCP_ALLOW_VARIABLE_READS`, `NOMAD_MCP_ALLOW_TOKEN_SECRETS` or `NOMAD_MCP_ENABLE_ACL` is on. Adun must never read secrets or change access control through this server. The HTTP transport also refuses the `X-Nomad-Namespace` and `X-Nomad-Region` headers, because the check cannot see them.

## Rule 2

A job in the `agent` namespace must respect these rules. The tools refuse a job that breaks one, and the check denies it.

1. Every task uses the `docker` driver. A Connect sidecar task with no driver counts as Docker, as Nomad runs it.
2. Each group network uses the mode `bridge` or `none`. A network block with no mode is host mode.
3. Each group volume is a CSI volume. A host volume is refused.
4. Each Docker option is on an allowlist taken from the Docker driver's task configuration in Nomad 2.1.1. An unknown option is refused.
5. These Docker options are refused: `privileged`, `cap_add`, `devices`, a `network_mode` other than `bridge`, `none` or `default`, a host `pid_mode`, `ipc_mode`, `uts_mode`, `userns_mode` or `cgroupns`, a `runtime` other than `runc` or `runsc`, and a `volume_driver` other than `local`.
6. A Docker volume or bind mount must stay in the task directory: a relative path without `..`. A mount may not propagate to the host, and a volume mount may not carry a driver configuration.
7. These are refused too: a CSI plugin task, a task network block, an artifact from a host file, a multiregion job, and the template functions `plugin` and `writeToFile`.

These parts of a job are allowed, but they reach beyond the namespace. A job with one of them needs Val's approval: a `vault` block, a `secret` block, a template that calls a Vault or Consul key-value function, a template read from a file, and a device request.

A key written in another case, such as `Privileged`, counts as the same option. A value counts as true unless it is false, zero, empty, `no` or `off`.

### Where rule 2 is enforced

| Control | Enforced by | Verified |
|---------|-------------|----------|
| Docker driver only | The namespace's `enabled_task_drivers`, and this server | Ran: `e2e/adun_test.go` on Nomad 2.1.1 |
| Bridge or no network | The namespace's `enabled_network_modes`, and this server | Ran: same test |
| No host volumes | The write policy's `host_volume "*"` deny, and this server | Ran: same test |
| No write outside `agent` | The write policy, which grants nothing elsewhere | Ran: same test |
| No privileged mode, host network or bind mount through Docker's options | This server only | Ran: Nomad 2.1.1 accepts such a job in `agent` with the write token |

Nomad has no namespace setting for Docker's options. So the last row depends on this server, unless the Docker plugin on the clients that run `agent` jobs also refuses them. Each tool checks the job it is about to submit, so a check and a call cannot disagree. This matters because an HCL2 function such as `timestamp()` can make two parses of one specification differ.

Each job tool resolves the namespace once. A specification that names another namespace than the call is refused, because Nomad registers a job in the namespace of the request, not the one in its body (verified on Nomad 2.1.1).

## The two tokens

The server reads with `NOMAD_TOKEN` and writes with `NOMAD_MCP_WRITE_TOKEN`. The read-only gate gives every mutating tool the write token. When `NOMAD_MCP_WRITE_TOKEN` is unset, writes use `NOMAD_TOKEN`, as before this fork.

| Token | Policy file | Can | Cannot |
|-------|-------------|-----|--------|
| Read-all | `deploy/adun/adun-read.policy.hcl` | Read jobs, logs and allocation files, parse and plan jobs in every namespace. Read nodes, node pools, the agent, the operator API, quotas and plugins. List variables. | Read a variable's value. Change anything. |
| Write, scoped | `deploy/adun/adun-write.policy.hcl` | Submit, dispatch, scale and stop jobs, restart allocations, and write or delete variables, in `agent` only. Mount CSI volumes there. | Read a variable's value. Mount a host volume. Run a shell in a container. Write in any other namespace. |

Both tokens are refused variable values (verified on Nomad 2.1.1 by `e2e/adun_test.go`). The server process therefore never holds Adun's secrets. As a result, `read_variable` with `keys_only=true` fails with 403, and `write_variable` cannot list the keys it replaced.

A write outside `agent` is high tier in the check. The scoped write token still makes Nomad refuse it. To allow approved writes in another namespace, add that namespace to the write policy. A `host_volume` rule is not tied to a namespace, so the host volume deny then also covers the other namespace.

## The agent namespace

`deploy/adun/agent-namespace.hcl`:

```hcl
name        = "agent"
description = "Adun's workspace: Docker tasks only, on a bridge network or none."

capabilities {
  enabled_task_drivers  = ["docker"]
  enabled_network_modes = ["bridge", "none"]
}
```

Nomad refuses a job in `agent` that uses another driver, a host network, or a network block without a mode (verified on Nomad 2.1.1). A group with no network block passes, and Docker then uses its default bridge.

## MCP transports

`nomad-mcp-server streamable-http` serves MCP on `/mcp`, with `mark3labs/mcp-go` 1.6.0. It negotiates `2026-07-28` with a client that asks for it, and the initialize handshake of `2025-11-25` and earlier with older clients. The tests in `cmd/nomad-mcp-server/main_test.go` run both. Revision `2026-07-28` has no protocol sessions. OpenCode shares one connection between its sessions only when a server negotiates that revision (read in OpenCode's `packages/core/src/mcp/pool.ts`), so this is what lets OpenCode pool the connection.

`nomad-mcp-server stdio` serves the same tools over stdin and stdout. The permission check then runs on its own port beside it.

With `NOMAD_MCP_HTTP_TOKEN_FILE` set, the MCP endpoint requires `Authorization: Bearer <token>`. Set it on any host where another process could reach the port, because the server holds both Nomad tokens.

## Settings

| Variable | Flag | Default | Meaning |
|----------|------|---------|---------|
| `NOMAD_TOKEN` | none | | The read-all token. |
| `NOMAD_MCP_WRITE_TOKEN` | none | | The scoped write token. |
| `NOMAD_MCP_WORKSPACE_NAMESPACE` | `--workspace-namespace` | `agent` | Adun's namespace. An empty value turns rule 2 off. |
| `NOMAD_MCP_PERMISSION_ADDR` | `--permission-addr` | off | Loopback `host:port` for the check, such as `127.0.0.1:8090`. |
| `NOMAD_MCP_PERMISSION_TOKEN_FILE` | `--permission-token-file` | | File with the check's bearer token, at least 32 characters. |
| `NOMAD_MCP_HTTP_TOKEN_FILE` | `--http-token-file` | | File with the MCP endpoint's bearer token, at least 32 characters. |
| `NOMAD_MCP_READ_ONLY` | `--read-only` | `true` | Set `false` for Adun, so that writes reach the check and the tools. |
| `MCP_RATE_LIMIT_SESSION` | `--mcp-rate-limit-session` | `5:10` | Requests per second and burst for one MCP session. Revision `2026-07-28` has no sessions, so all its requests share this one limit. Raise it if Adun's Code Mode programs hit it. |

The server reads token files once, at start. Restart it after a token changes, for example with `change_mode = "restart"` on the Nomad template that renders the file.

## Set up a cluster

Run these with a management token. They create the namespace, the two policies and the two tokens.

```shell
nomad namespace apply deploy/adun/agent-namespace.hcl
nomad acl policy apply -description "Adun read-all" adun-read deploy/adun/adun-read.policy.hcl
nomad acl policy apply -description "Adun write, agent only" adun-write deploy/adun/adun-write.policy.hcl
nomad acl token create -name adun-read -policy adun-read
nomad acl token create -name adun-write -policy adun-write
```

WARNING: each `token create` prints a secret ID. Store each one in pass at once, and do not paste it into a chat or a log.

## Limits

1. Privileged mode, the host network and bind mounts through Docker's options depend on this server alone. Set `allow_privileged = false` and `volumes { enabled = false }` in the Docker plugin of the clients that run `agent` jobs, if those clients can do without them.
2. A job in `agent` can read every secret that its workload identity can read, then print it to its log, which Adun reads. Keep no secret in `agent` that Adun must not see, and give the namespace's Vault role nothing secret.
3. The server does not control where a container connects. A job in `agent` reaches every host its network reaches, outside Adun's domain allowlist.
4. The template check matches function names. A template variable named `$key` makes a false concern, which asks Val instead of denying.

## Tests

```shell
go test ./...
make test-e2e
```

`go test ./pkg/workspace/` covers the rule 2 inspection. `go test ./pkg/permission/` covers the classification of every write tool, the transport rules and the schemas. Set `ADUN_PROTOCOL_SCHEMA_DIR` to an Adun checkout's `packages/protocol/schema` to also compare the schema copies. `make test-e2e` needs a `nomad` binary. It starts a throwaway `nomad agent -dev` with ACLs on loopback, applies `deploy/adun`, and runs the server against it. After the schemas change in Adun, run `scripts/sync-adun-schemas.sh`.
