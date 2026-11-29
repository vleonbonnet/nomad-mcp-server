// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

package permission

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/hashicorp/nomad/api"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/suyash1603/nomad-mcp-server/pkg/tools/allocs"
	"github.com/suyash1603/nomad-mcp-server/pkg/tools/jobs"
)

// assessment is what the check learned about one call, before it becomes an
// answer. The fields that matter depend on access.
type assessment struct {
	access string

	// deny ends the check: the server would refuse the call anyway, or the
	// call would read secrets or reach access control.
	deny string

	// action names the change for Val, such as "Stop job web".
	action string
	// resource is what an "always" approval saves.
	resource string

	// namespace is the target of a namespaced write. known is false when the
	// check could not learn it, and why says why.
	namespace string
	known     bool
	why       string

	// jobID is the job the write changes, when it changes one: the job
	// itself, the job of an allocation or a deployment, or the job whose
	// variables a path under nomad/jobs/ holds. The check compares it with the
	// protected jobs.
	jobID string
	// everyJob marks a write to the variable nomad/jobs, which every job in
	// the namespace reads, protected jobs included.
	everyJob bool

	// cluster marks a write to the cluster itself: nodes, servers, namespaces,
	// node pools, quotas and policies.
	cluster bool
	// host marks a write to the server's own host, which is neither a
	// namespace nor the cluster.
	host bool

	deletes bool
	revokes bool

	// inspect asks for the images of job to be checked (rule 11). jobErr
	// says why the job could not be read, when it could not. unstable names
	// the HCL functions that make two parses of one specification differ.
	inspect  bool
	job      *api.Job
	jobErr   error
	unstable string

	// changes summarises what the call changes in the job, from Nomad's plan
	// diff, for the prompt. It never holds a secret value.
	changes string
}

// The actions of the calls that submit a job, by what Nomad's plan says.
const (
	actionCreate    = "Create job %q"
	actionReplace   = "Replace job %q"
	actionUnchanged = "Resubmit job %q with no change"
)

// assessor reads one tool's input and the cluster's state.
type assessor func(ctx context.Context, c *Checker, in input) assessment

// assessors holds every tool that needs more than the default for its
// annotation. A mutating tool missing from this table is denied, so a write
// tool added upstream cannot pass the check before it is classified here. A
// read-only tool missing from it is a plain read.
var assessors = map[string]assessor{
	// Reads that disclose secrets or reach access control.
	"read_variable": func(_ context.Context, c *Checker, in input) assessment {
		if in.req.GetBool("keys_only", false) {
			return assessment{access: accessRead}
		}
		return assessment{access: accessRead, deny: "Reading Nomad Variable values is off on this " +
			"server, because they hold secrets. Call read_variable with keys_only=true to see the keys."}
	},
	"read_allocation_file": func(_ context.Context, c *Checker, in input) assessment {
		if allocs.SecretPath(in.req.GetString("path", "")) {
			return assessment{access: accessRead, deny: "That path is inside a task's secrets or " +
				"private directory, which holds credentials. Reading it is off on this server."}
		}
		return assessment{access: accessRead}
	},
	"list_acl_policies": aclTool(false, false),
	"read_acl_policy":   aclTool(false, false),
	"list_acl_tokens":   aclTool(false, false),
	"read_acl_token":    aclTool(false, false),
	"list_acl_roles":    aclTool(false, false),
	"read_acl_role":     aclTool(false, false),
	"write_acl_policy":  aclTool(true, true),
	"create_acl_token":  aclTool(true, false),
	"update_acl_token":  aclTool(true, true),
	"create_acl_role":   aclTool(true, false),
	"update_acl_role":   aclTool(true, true),

	// collect_hcdiag is annotated read-only, because it changes nothing in
	// the cluster. It runs a binary and writes a bundle on this server's host,
	// which is a write of another kind.
	"collect_hcdiag": func(_ context.Context, c *Checker, _ input) assessment {
		if !c.p.Config().EnableHCDiag {
			return assessment{access: accessWrite, host: true,
				deny: "collect_hcdiag is off on this server."}
		}
		return assessment{access: accessWrite, host: true, action: "Run hcdiag and write a support " +
			"bundle on the Nomad MCP server's host", resource: "nomad:host/hcdiag"}
	},

	// edit_job with dry_run plans the change and submits nothing. Otherwise
	// the check applies the edits to the current job, as the tool does, and
	// judges the job that would be submitted.
	"edit_job": func(ctx context.Context, c *Checker, in input) assessment {
		if in.req.GetBool("dry_run", false) {
			return assessment{access: accessRead}
		}
		a := c.storedJob(ctx, in, "Change job %q", nil)
		if a.deny != "" || a.jobErr != nil || !a.known {
			return a
		}
		changes, msg := jobs.ApplyEdits(a.job, in.req)
		switch {
		case msg != "":
			a.deny = "The tool would refuse this call: " + msg
		case len(changes) == 0:
			a.deny = "The tool would refuse this call: it changes nothing in the job."
		default:
			// The tool's own list of edits stays the action if Nomad cannot plan.
			a.action = fmt.Sprintf("Change job %q (%s)", in.req.GetString("job_id", ""), strings.Join(changes, "; "))
			c.describePlan(ctx, &a, in, a.job, actionCreate, actionReplace, actionUnchanged)
		}
		return a
	},

	"run_job": func(ctx context.Context, c *Checker, in input) assessment {
		a := c.namespaced(in, "Submit a job", "")
		if a.deny != "" {
			return a
		}
		spec := in.req.GetString("jobspec", "")
		if strings.TrimSpace(spec) == "" {
			a.deny = "The 'jobspec' argument is required."
			return a
		}
		a.inspect = true
		a.unstable = unstableFunctions(spec)
		job, err := c.parse(ctx, spec, a.namespace)
		var mismatch *jobs.ErrNamespaceMismatch
		switch {
		case errors.As(err, &mismatch):
			a.deny = "The tool would refuse this call: " + mismatch.Error() + "."
			return a
		case err != nil:
			a.jobErr = err
			return a
		}
		a.job = job
		id := deref(job.ID)
		a.jobID = id
		a.action = fmt.Sprintf("Submit job %q", id)
		a.resource = resource(a.namespace, "job", id)
		c.describePlan(ctx, &a, in, job, actionCreate, actionReplace, actionUnchanged)
		return a
	},
	"stop_job": func(_ context.Context, c *Checker, in input) assessment {
		a := c.namespacedJob(in, "Stop job %q")
		if a.deny == "" && in.req.GetBool("purge", false) {
			a.deletes = true
			a.action = fmt.Sprintf("Stop job %q and purge its history", in.req.GetString("job_id", ""))
		}
		return a
	},
	"scale_task_group": func(_ context.Context, c *Checker, in input) assessment {
		action := fmt.Sprintf("Scale group %q of job %%q to %d", in.req.GetString("task_group", ""),
			in.req.GetInt("count", -1))
		return c.namespacedJob(in, action)
	},
	"revert_job_version": func(ctx context.Context, c *Checker, in input) assessment {
		v := in.req.GetInt("version", -1)
		if v < 0 {
			a := c.namespaced(in, "Revert job %q", "job")
			a.deny = "The 'version' argument is required."
			return a
		}
		version := uint64(v)
		a := c.storedJob(ctx, in, fmt.Sprintf("Revert job %%q to version %d", v), &version)
		if a.deny == "" && a.jobErr == nil {
			// Nomad plans the old version against the job it would replace.
			c.describePlan(ctx, &a, in, a.job,
				fmt.Sprintf("Create job %%q again from its version %d", v),
				fmt.Sprintf("Replace job %%q with its version %d", v),
				fmt.Sprintf("Resubmit job %%q as its version %d with no change", v))
		}
		return a
	},
	// A dispatch's metadata can fill in an image set from a variable, so the
	// job's images are checked. A dispatch creates a child job and replaces
	// nothing, so the prompt says what the child runs instead of a diff.
	"dispatch_parameterized_job": func(ctx context.Context, c *Checker, in input) assessment {
		a := c.storedJob(ctx, in, "Dispatch an instance of job %q", nil)
		if a.deny == "" && a.jobErr == nil {
			a.action = fmt.Sprintf("Dispatch a new instance of job %q, which creates a child job and replaces nothing",
				in.req.GetString("job_id", ""))
			a.changes = describeDispatch(a.job, dispatchMetaKeys(in), len(in.req.GetString("payload", "")))
		}
		return a
	},
	"force_periodic_job": func(_ context.Context, c *Checker, in input) assessment {
		return c.namespacedJob(in, "Run periodic job %q now")
	},

	"restart_allocation": allocWrite("Restart allocation %q"),
	"stop_allocation":    allocWrite("Stop allocation %q"),
	"signal_allocation": func(ctx context.Context, c *Checker, in input) assessment {
		return allocWrite(fmt.Sprintf("Send signal %q to allocation %%q", in.req.GetString("signal", "")))(ctx, c, in)
	},

	"promote_deployment":          deploymentWrite("Promote deployment %q"),
	"fail_deployment":             deploymentWrite("Fail deployment %q"),
	"pause_deployment":            deploymentWrite("Pause or resume deployment %q"),
	"unblock_deployment":          deploymentWrite("Unblock deployment %q"),
	"set_deployment_alloc_health": deploymentWrite("Set allocation health in deployment %q"),

	"write_variable": func(_ context.Context, c *Checker, in input) assessment {
		a := c.namespaced(in, "Write variable %q", "variable")
		a.action = fmt.Sprintf("Write variable %q", in.req.GetString("path", ""))
		a.resource = resource(a.namespace, "variable", in.req.GetString("path", ""))
		a.jobID, a.everyJob = variableJob(in.req.GetString("path", ""))
		return a
	},
	"delete_variable": func(_ context.Context, c *Checker, in input) assessment {
		a := c.namespaced(in, "Delete variable %q", "variable")
		a.action = fmt.Sprintf("Delete variable %q", in.req.GetString("path", ""))
		a.resource = resource(a.namespace, "variable", in.req.GetString("path", ""))
		a.jobID, a.everyJob = variableJob(in.req.GetString("path", ""))
		a.deletes = true
		return a
	},

	// Writes to the cluster itself.
	"drain_node":               clusterWrite("Drain node %q", "node", "node_id", false),
	"set_node_eligibility":     clusterWrite("Change the scheduling eligibility of node %q", "node", "node_id", false),
	"restart_node_allocations": clusterWrite("Restart the allocations of every namespace on node %q", "node", "node_id", false),
	"force_evaluate_node":      clusterWrite("Force an evaluation of node %q", "node", "node_id", false),
	"set_node_meta":            clusterWrite("Change the metadata of node %q", "node", "node_id", false),
	"purge_node":               clusterWrite("Purge node %q from the cluster", "node", "node_id", true),
	"create_namespace":         clusterWrite("Create or update namespace %q", "namespace", "name", false),
	"delete_namespace":         clusterWrite("Delete namespace %q", "namespace", "name", true),
	"create_node_pool":         clusterWrite("Create or update node pool %q", "node-pool", "name", false),
	"delete_node_pool":         clusterWrite("Delete node pool %q", "node-pool", "name", true),
	"set_scheduler_config":     clusterWrite("Change the scheduler configuration", "scheduler", "", false),
	"set_autopilot_config":     clusterWrite("Change the Autopilot configuration", "autopilot", "", false),
	"remove_raft_peer":         clusterWrite("Remove server %q from the Raft cluster", "raft-peer", "peer_id", true),
	"transfer_leadership":      clusterWrite("Transfer Raft leadership to server %q", "raft-peer", "peer_id", false),
	"create_quota":             clusterWrite("Create or update quota %q", "quota", "name", false),
	"delete_quota":             clusterWrite("Delete quota %q", "quota", "name", true),
	"write_sentinel_policy":    clusterWrite("Write Sentinel policy %q", "sentinel-policy", "name", false),
	"delete_sentinel_policy":   clusterWrite("Delete Sentinel policy %q", "sentinel-policy", "name", true),
	"apply_recommendations":    clusterWrite("Apply resource recommendations to jobs", "recommendations", "", false),
	"dismiss_recommendations":  clusterWrite("Dismiss resource recommendations", "recommendations", "", false),
}

// input is a tool call's arguments in the form the tool handlers read them, so
// that the check resolves every argument exactly as the tool will.
type input struct {
	tool string
	req  mcp.CallToolRequest
}

func newInput(tool string, args map[string]any) input {
	var req mcp.CallToolRequest
	req.Params.Name = tool
	req.Params.Arguments = args
	return input{tool: tool, req: req}
}

// namespaced starts the assessment of a write whose target namespace is the
// call's namespace argument. The permission check refuses the per-request
// namespace header, so the argument and the server's default are all there is.
func (c *Checker) namespaced(in input, action, kind string) assessment {
	ns, err := c.p.ResolveNamespace(context.Background(), in.req.GetString("namespace", ""))
	if err != nil {
		return assessment{access: accessWrite, deny: "The tool would refuse this call: " + err.Error() + "."}
	}
	a := assessment{access: accessWrite, namespace: ns, known: true}
	if kind != "" {
		id := in.req.GetString(idArg(kind), "")
		a.action = fmt.Sprintf(action, id)
		a.resource = resource(ns, kind, id)
	} else {
		a.action = action
	}
	return a
}

// namespacedJob starts the assessment of a write to a job by its ID.
func (c *Checker) namespacedJob(in input, action string) assessment {
	a := c.namespaced(in, action, "job")
	if a.deny == "" && in.req.GetString("job_id", "") == "" {
		a.deny = "The 'job_id' argument is required."
	}
	a.jobID = in.req.GetString("job_id", "")
	return a
}

// storedJob assesses a write that submits a job Nomad already holds, or lets
// it choose its image: an edit, a revert or a dispatch. The job, or the version
// named, is read so that its images can be checked.
func (c *Checker) storedJob(ctx context.Context, in input, action string, version *uint64) assessment {
	a := c.namespacedJob(in, action)
	if a.deny != "" {
		return a
	}
	id := in.req.GetString("job_id", "")
	a.inspect = true
	q := c.query(ctx, a.namespace, in)
	if version != nil {
		a.job, a.jobErr = jobVersion(c.nomad, id, *version, q)
	} else {
		a.job, a.jobErr = currentJob(c.nomad, id, q)
	}
	return a
}

// variableJob returns the job whose workload identity reads the variable at
// path, or "" for a path outside nomad/jobs/. Nomad gives each task its job's
// variables at nomad/jobs/<job>, and its group's and task's below that, so the
// first segment after the prefix names the job. The kill switch of adun-host
// is such a variable. every is true for nomad/jobs itself, which every task in
// the namespace reads.
func variableJob(path string) (job string, every bool) {
	path = strings.Trim(path, "/")
	if path == "nomad/jobs" {
		return "", true
	}
	rest, ok := strings.CutPrefix(path, "nomad/jobs/")
	if !ok {
		return "", false
	}
	job, _, _ = strings.Cut(rest, "/")
	return job, false
}

// dispatchMetaKeys names the metadata keys a dispatch sets, as the tool reads
// them: string values only.
func dispatchMetaKeys(in input) []string {
	raw, _ := in.req.GetArguments()["meta"].(map[string]any)
	var keys []string
	for k, v := range raw {
		if _, ok := v.(string); ok {
			keys = append(keys, k)
		}
	}
	return keys
}

// HCL2 functions whose result changes from one call to the next. The check and
// the tool parse a specification separately, and Val's approval comes between
// the two, so such a function can give the tool another image than the one
// the check saw.
var unstableCall = regexp.MustCompile(`\b(timestamp|uuidv4|bcrypt)\s*\(`)

// unstableFunctions names the unstable functions an HCL specification calls,
// or returns "" for none. A JSON specification is parsed locally, the same way
// each time.
func unstableFunctions(spec string) string {
	if strings.HasPrefix(strings.TrimSpace(spec), "{") {
		return ""
	}
	seen := map[string]bool{}
	var names []string
	for _, m := range unstableCall.FindAllStringSubmatch(spec, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			names = append(names, m[1]+"()")
		}
	}
	return strings.Join(names, " and ")
}

func allocWrite(action string) assessor {
	return func(ctx context.Context, c *Checker, in input) assessment {
		a := c.namespaced(in, action, "alloc")
		if a.deny != "" {
			return a
		}
		id := in.req.GetString("alloc_id", "")
		alloc, _, err := c.nomad.Allocations().Info(id, c.query(ctx, a.namespace, in))
		if err != nil || alloc == nil {
			a.known = false
			a.why = "the allocation could not be read to learn its namespace"
			return a
		}
		// The tool acts on this allocation whatever namespace the call names,
		// so its own namespace decides the tier.
		a.namespace = alloc.Namespace
		a.jobID = alloc.JobID
		a.action = fmt.Sprintf(action, id) + fmt.Sprintf(" of job %q", alloc.JobID)
		a.resource = resource(alloc.Namespace, "alloc", id)
		return a
	}
}

func deploymentWrite(action string) assessor {
	return func(ctx context.Context, c *Checker, in input) assessment {
		a := c.namespaced(in, action, "deployment")
		if a.deny != "" {
			return a
		}
		id := in.req.GetString("deployment_id", "")
		q := c.query(ctx, a.namespace, in)
		d, _, err := c.nomad.Deployments().Info(id, q)
		if err != nil || d == nil {
			a.known = false
			a.why = "the deployment could not be read to learn its namespace"
			return a
		}
		a.namespace = d.Namespace
		a.jobID = d.JobID
		a.action = fmt.Sprintf(action, id) + fmt.Sprintf(" of job %q", d.JobID)
		a.resource = resource(d.Namespace, "deployment", id)
		return a
	}
}

func clusterWrite(action, kind, arg string, deletes bool) assessor {
	return func(_ context.Context, _ *Checker, in input) assessment {
		a := assessment{access: accessWrite, cluster: true, deletes: deletes,
			action: action, resource: "nomad:cluster/" + kind}
		if arg != "" {
			name := in.req.GetString(arg, "")
			a.action = fmt.Sprintf(action, name)
			a.resource += "/" + name
		}
		return a
	}
}

func aclTool(write, revokes bool) assessor {
	return func(_ context.Context, _ *Checker, _ input) assessment {
		a := assessment{access: accessRead, deny: "The ACL tools are off on this server: Adun " +
			"must not read tokens or change who may use the cluster."}
		if write {
			a.access = accessWrite
			a.cluster = true
			a.revokes = revokes
		}
		return a
	}
}

// query builds the read options for one lookup, bounded by the check's budget.
func (c *Checker) query(ctx context.Context, namespace string, in input) *api.QueryOptions {
	q := &api.QueryOptions{
		Namespace: namespace,
		Region:    c.p.ResolveRegion(context.Background(), in.req.GetString("region", "")),
	}
	return q.WithContext(ctx)
}

// parse turns a specification into the job the tool would submit. HCL goes to
// Nomad's parse endpoint with the read token, bounded by the check's budget.
func (c *Checker) parse(ctx context.Context, spec, namespace string) (*api.Job, error) {
	return jobs.ParseJobSpec(ctx, c.nomad, spec, namespace)
}

func idArg(kind string) string {
	switch kind {
	case "job":
		return "job_id"
	case "alloc":
		return "alloc_id"
	case "deployment":
		return "deployment_id"
	case "variable":
		return "path"
	}
	return kind
}

func resource(namespace, kind, id string) string {
	return "nomad:" + namespace + "/" + kind + "/" + id
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
