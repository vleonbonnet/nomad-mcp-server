# Adun

This fork adds what Adun, Val's personal agent, needs from a Nomad MCP server:

1. A `POST /permission` check that answers Adun's permission protocol from the cluster's state.
2. Rule 11's tiers: Adun's changes to Val's jobs ask at the ordinary tier, and a job image from an unknown repository or a change to Adun's own controls asks at the high tier.
3. Two Nomad tokens: one that reads everything, and one that writes only in `default`.
4. MCP over streamable HTTP with protocol `2026-07-28`, so that OpenCode can pool one connection, and over stdio.

Adun's protocol is in `doc/protocol.org` of [vleonbonnet/adun](https://github.com/vleonbonnet/adun). Rule 11 is in Val's design notes, decided on 2026-11-20 and changed on 2026-11-29. Adun controls Val's jobs in namespace `default` as Val does, and every change asks Val first. Adun's own jobs run in `default` too; there is no separate namespace. Two kinds of change need his fingerprint: a job image from a repository that none of his jobs uses yet and that is not on his registry `docker-registry.aiur.leon.click`, and any write to a job that holds Adun's own controls, named in `NOMAD_MCP_PROTECTED_JOBS`. No Nomad write is ever exempt from a prompt.

## The permission check

Adun's warden calls `POST /permission` before each tool call. The check says what the call does. The warden combines that answer with Val's policy, and asks Val.

### Answers

| Call | Decision | Tier | Effects |
|------|----------|------|---------|
| A read | `allow` | | `access: read` |
| A write in an ordinary namespace (`default`) | `ask` | `ordinary` | `access: write` |
| A job submission, edit, revert or dispatch in an ordinary namespace whose job has an image from an unknown repository | `ask` | `high` | `access: write`, risk `infrastructure` |
| The same, when the check cannot learn the image's repository: an image set from a variable, an image Docker loads from a file, an invalid reference, a job the check cannot read, or HCL that calls `timestamp()`, `uuidv4()` or `bcrypt()` | `ask` | `high` | `access: write`, risk `infrastructure` |
| Any write to a protected job (`adun-host`, `litellm`, `litellm-budget-test` by default), in any namespace. See "Protected jobs". | `ask` | `high` | `access: write`, risk `infrastructure` |
| A write to the variable `nomad/jobs`, which every job in its namespace reads | `ask` | `high` | `access: write`, risk `infrastructure` |
| A write in any other namespace, or in a namespace the check cannot learn | `ask` | `high` | `access: write`, risk `infrastructure` |
| A write to the cluster itself: nodes, namespaces, node pools, Raft, Autopilot, scheduler, quotas, Sentinel, recommendations | `ask` | `high` | `access: write`, risk `infrastructure` |
| `collect_hcdiag`, which writes a bundle on the server's host | `ask` | `ordinary` | `access: write` |
| A read of variable values, a file in a task's `secrets/` or `private/` directory, or any ACL tool | `deny` | | |

A purge, a variable deletion, and the deletion of a namespace, node pool, quota, Sentinel policy, Raft peer or node also carry the risk `delete`. Each risk makes the warden's prompt high tier, so the check answers `high` for them too, also in `default`.

Every write reports `workspace: false`. The check never answers `allow` for a write, never answers `none`, and never holds a `pending` approval. A grant request gets 409.

The risk `infrastructure` covers both kinds of high-tier write. The protocol has no risk name for Adun's own controls. The reason names which kind it is, for example `Stop job "litellm" in namespace "default". Job "litellm" holds Adun's own controls, so a change to it needs your fingerprint.`

### Protected jobs

`NOMAD_MCP_PROTECTED_JOBS` names the jobs that hold Adun's own controls, by exact job ID. The default is `adun-host,litellm,litellm-budget-test`:

- `adun-host` runs OpenCode, the warden, its policy and OpenCode permissions, the kill switch, and the permission servers that run as its tasks.
- `litellm` and `litellm-budget-test` hold LiteLLM's keys and budgets.

Adun's other jobs, such as the connectors, voice and the sandbox, are not protected. They ask like Val's jobs.

A write is to a protected job when the job it changes has a protected ID, or is a child of one. Nomad names a dispatched or periodic child `<parent>/dispatch-...` or `<parent>/periodic-...`. The check learns the job this way:

| Tool | Job |
|------|-----|
| `run_job` | The ID in the parsed specification, so a new job with a protected name is protected too. |
| `edit_job`, `revert_job_version`, `stop_job`, `scale_task_group`, `dispatch_parameterized_job`, `force_periodic_job` | The `job_id` argument. |
| `restart_allocation`, `stop_allocation`, `signal_allocation` | The job of the allocation, read from Nomad. |
| `promote_deployment`, `fail_deployment`, `pause_deployment`, `unblock_deployment`, `set_deployment_alloc_health` | The job of the deployment, read from Nomad. |
| `write_variable`, `delete_variable` | The job whose variables the path holds: `nomad/jobs/<job>` and every path below it. The kill switch of `adun-host` is such a variable. |

The comparison is exact and case sensitive, as Nomad's job IDs are. `litellm-ui` and `Adun-Host` are not protected. A protected name is protected in every namespace. A dry run of `edit_job` stays a read.

Every task in a namespace reads the variable `nomad/jobs` itself, so a write to it asks at the high tier too.

### Which calls check images

Rule 11 sets the tier of a job by the repositories of its images. The check reads the images of the job that the call would submit or let choose an image:

| Tool | Job checked |
|------|-------------|
| `run_job` | The parsed specification: JSON locally, HCL through Nomad's parse endpoint. |
| `edit_job` | The current job with the call's edits applied, as the tool applies them. |
| `revert_job_version` | The version it would restore. |
| `dispatch_parameterized_job` | The current job, because a dispatch's metadata can fill in an image set from `${NOMAD_META_...}`. |

The other job tools change how much of a job runs, not what it runs. A stop, a scale, a forced periodic run, an allocation restart, stop or signal, a deployment change and a variable write ask at the ordinary tier in `default`, whatever the job's images, unless the job is protected.

The check reads every task's `image`, in any driver, and each Connect sidecar task's. A key spelled in another case, such as `Image`, counts too. A task with no image, such as a `raw_exec` task, has nothing to check.

### What a prompt shows

Val approves an ordinary prompt from its reason alone, so the reason of each job submission says what the call does to the job. The check asks Nomad for a plan with a diff, with the read token, in the call's namespace, and summarises Nomad's own diff:

| Tool | What the plan compares | Action in the reason |
|------|------------------------|----------------------|
| `run_job` | The parsed specification against the job Nomad holds | `Create job "x"`, `Replace job "x"`, or `Resubmit job "x" with no change` |
| `edit_job` | The current job with the call's edits applied | `Replace job "x"` |
| `revert_job_version` | The version it would restore against the current job | `Replace job "x" with its version N` |

The summary follows the action, at both tiers. For a new job it says what the job runs, after `It runs:`. For a replaced job it lists only what changes, after `Changes:`, group by group and task by task:

- the count, the network mode and the volumes of each group;
- the driver, the image, the command, the entrypoint, the arguments, `privileged`, `cap_add`, Docker's `network_mode` and Docker's bind `volumes` of each task, with their old and new values;
- the templates added, removed or changed, by destination;
- the volume mounts added, removed or changed;
- the names of the environment variables added, removed, or whose value changes.

Every other setting that changes is named after `Other changed settings:`, without its value. A prompt never shows an environment value, a template's content, a metadata value or a payload, because they can hold secrets. Each value is cut at 120 characters, and the whole summary at 1,200, which ends with "(and more)" when it is cut.

A dispatch creates a child job and replaces nothing, so it has no diff. Its reason says `Dispatch a new instance of job "x", which creates a child job and replaces nothing`, then what the child runs, the names of the metadata keys the call sets, and the size of its payload.

When Nomad cannot plan the job, the reason keeps the tool's own wording, such as `Submit job "x"`, and says that the check cannot show what changes, with Nomad's error. The tier does not depend on the plan.

### Known image repositories

`NOMAD_MCP_KNOWN_IMAGES_FILE` names the list of known repositories. The check reads it once, at start, and refuses to start without it. Each line is one of these:

- A repository, such as `docker.io/library/mongo`. Every tag and digest of it is known.
- A whole registry, written `host/*`, such as `docker-registry.aiur.leon.click/*`. The host must match exactly, port included.

Blank lines and lines that start with `#` are ignored. Docker Hub cannot be a whole registry.

Before the check compares an image, it reduces the reference to its repository, as Docker resolves it:

1. It removes the digest and the tag. `busybox:1.36@sha256:...` becomes `busybox`.
2. A name without a registry host is on Docker Hub. `prom/prometheus` becomes `docker.io/prom/prometheus`.
3. A Docker Hub name without a slash is an official image. `mongo` becomes `docker.io/library/mongo`.
4. `index.docker.io` and `registry-1.docker.io` become `docker.io`.

A new tag of a known repository stays ordinary. A repository with a similar name, such as `docker.io/evil/mongo` or `docker-registry.aiur.leon.click.evil.com/x`, is unknown.

`scripts/known-images.sh` writes the file from Val's literate Nomad configuration:

```shell
scripts/known-images.sh -r docker-registry.aiur.leon.click ~/Interceptor/Tech/devops/nomad/nomad.org > known-images.txt
```

The script reads every line of the form `image = "..."`, applies the same reduction, adds each `-r` registry, and sorts the result. It skips, with a warning on stderr, an image set from a variable and a reference Docker would refuse. `go test ./pkg/images/` runs the script and checks that its output matches the server's reduction. Run the script again after `nomad.org` changes, then restart the server.

### How the check learns the target

The check resolves each argument as the tool would, then reads the cluster with the read token:

- The allocation tools read the allocation, and judge it by the namespace it is really in and by its job. The tool acts on that same allocation, whatever namespace the call names.
- The deployment tools read the deployment, and judge it by its namespace and its job.
- The job tools in the table above read the job.

When a lookup fails, the check does not guess. An allocation or a deployment it cannot read, and a job whose images it cannot read, make the call high tier.

The check spends at most 3.5 seconds on Nomad, because the warden gives up after 5 seconds.

### Why the tools enforce no rule of their own

The tools submit what Val approved. A tool cannot know whether Val approved a call at the high tier, so it cannot refuse a high-tier job on its own. The check therefore asks at the high tier whenever the job it read might differ from the job the tool submits: when the HCL calls a function whose result changes between two parses. Val's approval comes between the check and the call, so `timestamp()` alone could switch an image after he approved.

Each job tool resolves the namespace once. A specification that names another namespace than the call is refused, because Nomad registers a job in the namespace of the request, not the one in its body (verified on Nomad 2.1.1).

### Transport

The check follows the transport rules of Adun's protocol:

1. It listens on its own port, on a loopback IP address only. The server refuses `localhost` and every other name.
2. It refuses a request that carries an `Origin` header, with 403, before any other check.
3. It requires `Authorization: Bearer <token>`, and answers 401 otherwise. It compares the token in constant time.
4. It refuses a body over 1 MiB with 413.
5. It validates each request against Adun's JSON Schemas, and each answer before it sends it. The schemas are copies in `pkg/permission/schema/`.

The check runs beside either MCP transport. It never logs a call's input, because a variable write carries secret values.

### Settings that the check refuses

With the check on, the server does not start if `NOMAD_MCP_ALLOW_VARIABLE_READS`, `NOMAD_MCP_ALLOW_TOKEN_SECRETS` or `NOMAD_MCP_ENABLE_ACL` is on. Adun must never read secrets or change access control through this server. The server also does not start without `NOMAD_MCP_KNOWN_IMAGES_FILE`, with `*` among the ordinary namespaces, with no protected job, or with a protected job ID that holds `*`, `/` or a space. The HTTP transport refuses the `X-Nomad-Namespace` and `X-Nomad-Region` headers, because the check cannot see them.

The server never starts while `NOMAD_MCP_CONTROL_NAMESPACE` is set, with the check on or off. That setting named the `adun` namespace until 2026-11-29. It no longer protects anything, so the server refuses it rather than let a stale deployment look protected.

## The two tokens

The server reads with `NOMAD_TOKEN` and writes with `NOMAD_MCP_WRITE_TOKEN`. The read-only gate gives every mutating tool the write token. When `NOMAD_MCP_WRITE_TOKEN` is unset, writes use `NOMAD_TOKEN`, as before this fork.

| Token | Policy file | Can | Cannot |
|-------|-------------|-----|--------|
| Read-all | `deploy/adun/adun-read.policy.hcl` | Read jobs, logs and allocation files, parse and plan jobs in every namespace. Read nodes, node pools, the agent, the operator API, quotas and plugins. List variables. | Read a variable's value. Change anything. |
| Write | `deploy/adun/adun-write.policy.hcl` | In `default`: parse, plan, submit, dispatch, scale and stop jobs, restart allocations, mount CSI volumes, and write or delete variables. Mount host volumes, since Val's jobs use them. | Read a variable's value. Run a shell in a container. Write in any other namespace. Change ACL policies, tokens, nodes, namespaces or the scheduler. |

Both tokens are refused variable values (verified on Nomad 2.1.1 by `e2e/adun_test.go`). The server process therefore never holds Val's secrets. As a result, `read_variable` with `keys_only=true` fails with 403, and `write_variable` cannot list the keys it replaced.

The write token can change Adun's own controls in `default`: the protected jobs, and the kill switch in the variable `nomad/jobs/adun-host`. Nomad ACLs cannot tell one job from another in a namespace, so the token alone does not protect them. The check asks Val's fingerprint for each of these writes. The warden refuses every write while the kill switch is on, so Adun cannot lower the kill switch through Nomad.

## MCP transports

`nomad-mcp-server streamable-http` serves MCP on `/mcp`, with `mark3labs/mcp-go` 1.6.0. It negotiates `2026-07-28` with a client that asks for it, and the initialize handshake of `2025-11-25` and earlier with older clients. The tests in `cmd/nomad-mcp-server/main_test.go` run both. Revision `2026-07-28` has no protocol sessions. OpenCode shares one connection between its sessions only when a server negotiates that revision (read in OpenCode's `packages/core/src/mcp/pool.ts`), so this is what lets OpenCode pool the connection.

`nomad-mcp-server stdio` serves the same tools over stdin and stdout. The permission check then runs on its own port beside it.

With `NOMAD_MCP_HTTP_TOKEN_FILE` set, the MCP endpoint requires `Authorization: Bearer <token>`. Set it on any host where another process could reach the port, because the server holds both Nomad tokens.

## Settings

| Variable | Flag | Default | Meaning |
|----------|------|---------|---------|
| `NOMAD_TOKEN` | none | | The read-all token. |
| `NOMAD_MCP_WRITE_TOKEN` | none | | The write token. |
| `NOMAD_MCP_ORDINARY_NAMESPACES` | `--ordinary-namespaces` | `default` | Comma-separated namespaces where writes ask at the ordinary tier. Writes in every other namespace ask at the high tier. |
| `NOMAD_MCP_PROTECTED_JOBS` | `--protected-jobs` | `adun-host,litellm,litellm-budget-test` | Comma-separated job IDs that hold Adun's own controls. Every write to them asks at the high tier. See "Protected jobs". |
| `NOMAD_MCP_KNOWN_IMAGES_FILE` | `--known-images-file` | | The known image repositories, from `scripts/known-images.sh`. Required with the check. |
| `NOMAD_MCP_PERMISSION_ADDR` | `--permission-addr` | off | Loopback `host:port` for the check, such as `127.0.0.1:8090`. |
| `NOMAD_MCP_PERMISSION_TOKEN_FILE` | `--permission-token-file` | | File with the check's bearer token, at least 32 characters. |
| `NOMAD_MCP_HTTP_TOKEN_FILE` | `--http-token-file` | | File with the MCP endpoint's bearer token, at least 32 characters. |
| `NOMAD_MCP_READ_ONLY` | `--read-only` | `true` | Set `false` for Adun, so that writes reach the check and the tools. |
| `MCP_RATE_LIMIT_SESSION` | `--mcp-rate-limit-session` | `5:10` | Requests per second and burst for one MCP session. Revision `2026-07-28` has no sessions, so all its requests share this one limit. Raise it if Adun's Code Mode programs hit it. |

The server reads token files and the known image repositories once, at start. Restart it after one of them changes, for example with `change_mode = "restart"` on the Nomad template that renders the file.

## Set up a cluster

Run these with a management token. The commands create the two policies and the two tokens. If an earlier setup created namespace `adun`, move its jobs to `default` and delete it.

```shell
nomad acl policy apply -description "Adun read-all" adun-read deploy/adun/adun-read.policy.hcl
nomad acl policy apply -description "Adun write, default only" adun-write deploy/adun/adun-write.policy.hcl
nomad acl token create -name adun-read -policy adun-read
nomad acl token create -name adun-write -policy adun-write
```

WARNING: each `token create` prints a secret ID. Store each one in pass at once, and do not paste it into a chat or a log.

## Limits

1. The check reads images only. A job in `default` runs with all that Val's jobs can use: `raw_exec`, privileged Docker, host volumes and the host network. An approved job can read what its node holds, the files of a protected job's allocation on that node included, and its traffic does not pass Adun's domain allowlist. Rule 11 accepts this: host access stays ordinary.
2. A task without an image can still download code with an `artifact` block. The check does not judge artifacts.
3. A job can read every secret that its workload identity can read, then print it to its log, which Adun reads. The Vault roles of Adun's own jobs must bind their exact job IDs, and those IDs must be in `NOMAD_MCP_PROTECTED_JOBS`. Then only a high-tier change can make a job that gets those secrets. A role bound to a namespace or a job ID pattern would give its secrets to any job Adun submits there.
4. The unstable function check matches names in the HCL text. A name inside a string or a comment makes a false match, which asks at the high tier instead of the ordinary tier.
5. Protection follows job IDs. A secret or a setting that a protected job reads from elsewhere, such as a variable a workload-associated ACL policy lets it read outside `nomad/jobs/<job>`, a CSI volume or a Consul key, is not protected by this check.

## Tests

```shell
go test ./...
make test-e2e
```

`go test ./pkg/images/` covers the reduction of image references, the list format and the generator script. `go test ./pkg/permission/` covers the classification of every write tool, the transport rules, the schemas, and the summaries of Nomad 2.1.1's plan diffs saved in `pkg/permission/testdata/`. `e2e/adun_diff_test.go` checks the reasons of job submissions, edits, reverts and dispatches against the dev agent's own plans. Set `ADUN_PROTOCOL_SCHEMA_DIR` to an Adun checkout's `packages/protocol/schema` to also compare the schema copies. `make test-e2e` needs a `nomad` binary. It starts a throwaway `nomad agent -dev` with ACLs on loopback, creates a namespace `other` that the write token must not reach, applies the policies in `deploy/adun`, and runs the server against it. It also runs `raw_exec` jobs under protected names and checks the answers for their allocations, deployment and periodic child. Unset `NOMAD_ADDR` and `NOMAD_TOKEN` first; the tests also remove every `NOMAD_` variable from the processes they start. After the schemas change in Adun, run `scripts/sync-adun-schemas.sh`.
