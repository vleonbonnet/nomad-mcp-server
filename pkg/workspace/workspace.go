// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

// Package workspace decides whether a job may run in Adun's own namespace.
//
// Adun's rule 2 lets it change its Nomad namespace, "agent" by default, without
// asking first. That namespace allows only the Docker driver, with no privileged
// mode, no host volumes and no host network. Nomad enforces part of this with
// namespace capabilities and ACLs: the task driver, the group network mode and
// host volumes. It has no namespace setting for Docker's own options, so a task
// in the namespace could still ask for privileged mode, the host's network or a
// bind mount of a host path. This package inspects the job itself.
//
// Inspect returns two kinds of finding. A violation breaks rule 2: the server
// refuses the job and the permission check denies it. A concern is allowed but
// reaches beyond the namespace, for example to Vault secrets, so it needs Val's
// approval: the permission check asks instead of exempting the call.
//
// Docker options are checked against an allowlist taken from the Docker driver's
// task configuration in Nomad 2.1.1. An option that is not on the list is a
// violation, so a new driver option cannot widen the namespace unnoticed.
package workspace

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/hashicorp/nomad/api"
)

// DefaultNamespace is the namespace Adun owns unless configured otherwise.
const DefaultNamespace = "agent"

// Finding is one problem found in a job.
type Finding struct {
	// Where names the part of the job, such as `group "web" task "app" config.privileged`.
	Where string `json:"where"`
	// Problem says what is wrong, in one sentence.
	Problem string `json:"problem"`
}

func (f Finding) String() string { return f.Where + ": " + f.Problem }

// Report is the result of inspecting one job.
type Report struct {
	Violations []Finding `json:"violations,omitempty"`
	Concerns   []Finding `json:"concerns,omitempty"`
}

// OK reports whether the job respects rule 2 and needs no approval.
func (r Report) OK() bool { return len(r.Violations) == 0 && len(r.Concerns) == 0 }

// Allowed reports whether the job may run in the namespace at all.
func (r Report) Allowed() bool { return len(r.Violations) == 0 }

// Summary joins the findings of one kind into a short text for a message.
func Summary(findings []Finding) string {
	parts := make([]string, 0, len(findings))
	for _, f := range findings {
		parts = append(parts, f.String())
	}
	return strings.Join(parts, "; ")
}

// RefusalMessage is the tool error for a job that breaks rule 2.
func RefusalMessage(namespace string, r Report) string {
	return fmt.Sprintf(
		"Refused: namespace %q is Adun's workspace, which allows only Docker tasks with no "+
			"privileged mode, no host volumes and no host network. This job breaks that rule: %s.\n\n"+
			"Change the job so it fits the rule, or run it in another namespace, which needs Val's approval.",
		namespace, Summary(r.Violations))
}

// Inspect checks a job against rule 2.
//
// The job is the one that will be submitted: parsed from the specification, or
// read back from Nomad. A nil job is a violation, since nothing can be checked.
func Inspect(job *api.Job) Report {
	var r Report
	if job == nil {
		r.violation("job", "the job specification is empty")
		return r
	}

	if job.IsMultiregion() {
		r.violation("multiregion", "a multiregion job deploys to other regions")
	}

	for i, tg := range job.TaskGroups {
		if tg == nil {
			continue
		}
		r.inspectGroup(groupLabel(tg, i), tg)
	}
	sortFindings(r.Violations)
	sortFindings(r.Concerns)
	return r
}

func (r *Report) inspectGroup(where string, tg *api.TaskGroup) {
	for i, n := range tg.Networks {
		r.inspectGroupNetwork(fmt.Sprintf("%s network[%d]", where, i), n)
	}

	names := make([]string, 0, len(tg.Volumes))
	for name := range tg.Volumes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		v := tg.Volumes[name]
		if v == nil {
			continue
		}
		at := fmt.Sprintf("%s volume %q", where, name)
		switch strings.ToLower(v.Type) {
		case "csi":
		case "host":
			r.violation(at, "a host volume mounts a directory of the host")
		default:
			r.violation(at, fmt.Sprintf("volume type %q is not allowed; only csi volumes are", v.Type))
		}
	}

	for i, s := range tg.Services {
		if s == nil || s.Connect == nil || s.Connect.SidecarTask == nil {
			continue
		}
		st := s.Connect.SidecarTask
		at := fmt.Sprintf("%s service[%d] connect.sidecar_task", where, i)
		// Nomad runs a sidecar task with Docker when it names no driver.
		driver := st.Driver
		if driver == "" {
			driver = "docker"
		}
		r.inspectDriver(at, driver, st.Config)
		r.inspectResources(at, st.Resources)
	}

	for i, t := range tg.Tasks {
		if t == nil {
			continue
		}
		r.inspectTask(fmt.Sprintf("%s task %q", where, taskName(t, i)), t)
	}
}

// inspectGroupNetwork applies the network rule. Nomad gives a network block with
// no mode the host mode, and the namespace capability refuses it as host mode,
// so an empty mode is a violation too. Verified on Nomad 2.1.1.
func (r *Report) inspectGroupNetwork(at string, n *api.NetworkResource) {
	if n == nil {
		return
	}
	switch mode := strings.ToLower(n.Mode); mode {
	case "bridge", "none":
	case "", "host":
		r.violation(at, `the group network uses the host mode; set mode = "bridge" or "none"`)
	default:
		r.violation(at, fmt.Sprintf("network mode %q is not allowed; use bridge or none", n.Mode))
	}
}

func (r *Report) inspectTask(at string, t *api.Task) {
	r.inspectDriver(at, t.Driver, t.Config)
	r.inspectResources(at, t.Resources)

	if t.CSIPluginConfig != nil {
		r.violation(at+" csi_plugin", "a CSI plugin task needs privileged access to the host")
	}
	if t.Vault != nil {
		r.concern(at+" vault", "the task reads secrets from Vault")
	}
	if len(t.Secrets) > 0 {
		r.concern(at+" secret", "the task reads secrets from a secrets provider")
	}

	for i, a := range t.Artifacts {
		if a == nil || a.GetterSource == nil {
			continue
		}
		if hostSource(*a.GetterSource) {
			r.violation(fmt.Sprintf("%s artifact[%d]", at, i), "the artifact reads a file of the host")
		}
	}

	for i, tmpl := range t.Templates {
		if tmpl == nil {
			continue
		}
		r.inspectTemplate(fmt.Sprintf("%s template[%d]", at, i), tmpl)
	}
}

func (r *Report) inspectResources(at string, res *api.Resources) {
	if res == nil {
		return
	}
	if len(res.Networks) > 0 {
		r.violation(at+" resources.network", "a task network block is not allowed; use a group network with the bridge mode")
	}
	if len(res.Devices) > 0 {
		r.concern(at+" resources.device", "the task asks for a device of the host")
	}
}

// Template functions that reach Vault or Consul's key-value store, and the two
// that touch the host directly. Nomad's client denies plugin and writeToFile by
// default, but that is a client setting this server cannot see.
var (
	templateSecretFuncs = regexp.MustCompile(`\b(secret|secrets|pkiCert|key|keyOrDefault|keyExists|ls|safeLs|tree|safeTree)\b`)
	templateHostFuncs   = regexp.MustCompile(`\b(plugin|writeToFile)\b`)
	templateAction      = regexp.MustCompile(`(?s)\{\{.*?\}\}`)
)

func (r *Report) inspectTemplate(at string, tmpl *api.Template) {
	data := ""
	if tmpl.EmbeddedTmpl != nil {
		data = *tmpl.EmbeddedTmpl
	}
	if data == "" && tmpl.SourcePath != nil && *tmpl.SourcePath != "" {
		r.concern(at, "the template comes from a file, so its functions cannot be checked")
		return
	}
	for _, action := range templateAction.FindAllString(data, -1) {
		if fn := templateHostFuncs.FindString(action); fn != "" {
			r.violation(at, fmt.Sprintf("the template function %q runs on the host", fn))
			continue
		}
		if fn := templateSecretFuncs.FindString(action); fn != "" {
			r.concern(at, fmt.Sprintf("the template function %q reads Vault or Consul", fn))
		}
	}
}

// hostSource reports whether an artifact source reads the host's file system.
func hostSource(src string) bool {
	s := strings.ToLower(strings.TrimSpace(src))
	return strings.HasPrefix(s, "file:") || strings.Contains(s, "::file:") ||
		strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~") || strings.HasPrefix(s, "..")
}

func (r *Report) inspectDriver(at, driver string, config map[string]any) {
	if driver != "docker" {
		r.violation(at, fmt.Sprintf("driver %q is not allowed; only docker is", driver))
		// The options of another driver mean nothing to the Docker rules.
		return
	}
	r.inspectDocker(at+" config", normalize(config))
}

// dockerOptions maps each Docker task option to its check. A nil check means the
// option grants nothing beyond the container. The list is the Docker driver's
// task configuration in Nomad 2.1.1 (drivers/docker/config.go).
var dockerOptions = map[string]func(r *Report, at string, v any){
	"args": nil, "auth": nil, "auth_soft_fail": nil, "cap_drop": nil, "command": nil,
	"container_exists_attempts": nil, "cpu_cfs_period": nil, "cpu_hard_limit": nil,
	"cpuset_cpus": nil, "dns_options": nil, "dns_search_domains": nil, "dns_servers": nil,
	"entrypoint": nil, "extra_hosts": nil, "force_pull": nil, "group_add": nil,
	"healthchecks": nil, "hostname": nil, "image": nil, "image_pull_timeout": nil,
	"init": nil, "interactive": nil, "isolation": nil, "labels": nil, "load": nil,
	"logging": nil, "mac_address": nil, "memory_hard_limit": nil, "network_aliases": nil,
	"oom_score_adj": nil, "pids_limit": nil, "port_map": nil, "ports": nil,
	"readonly_rootfs": nil, "shm_size": nil, "storage_opt": nil, "sysctl": nil, "tty": nil,
	"ulimit": nil, "work_dir": nil,

	"privileged": func(r *Report, at string, v any) {
		if truthy(v) {
			r.violation(at, "privileged mode gives the container the host's devices and capabilities")
		}
	},
	"cap_add": func(r *Report, at string, v any) {
		if !empty(v) {
			r.violation(at, "added Linux capabilities are not allowed")
		}
	},
	"devices": func(r *Report, at string, v any) {
		if !empty(v) {
			r.violation(at, "host devices are not allowed")
		}
	},
	"security_opt": func(r *Report, at string, v any) {
		for _, opt := range strings1(v) {
			switch strings.ToLower(strings.TrimSpace(opt)) {
			case "no-new-privileges", "no-new-privileges:true", "no-new-privileges=true":
			default:
				r.violation(at, fmt.Sprintf("security option %q is not allowed", opt))
			}
		}
	},
	"network_mode": func(r *Report, at string, v any) {
		switch s := strings.ToLower(str(v)); s {
		case "", "bridge", "none", "default":
		case "host":
			r.violation(at, "the host network mode is not allowed")
		default:
			r.violation(at, fmt.Sprintf("network mode %q is not allowed", str(v)))
		}
	},
	"pid_mode":    onlyEmpty("sharing a process namespace is not allowed"),
	"uts_mode":    onlyEmpty("sharing the host name namespace is not allowed"),
	"userns_mode": onlyEmpty("changing the user namespace is not allowed"),
	"ipc_mode": func(r *Report, at string, v any) {
		switch strings.ToLower(str(v)) {
		case "", "none", "private", "shareable":
		default:
			r.violation(at, fmt.Sprintf("IPC mode %q is not allowed", str(v)))
		}
	},
	"cgroupns": func(r *Report, at string, v any) {
		switch strings.ToLower(str(v)) {
		case "", "private":
		default:
			r.violation(at, fmt.Sprintf("cgroup namespace %q is not allowed", str(v)))
		}
	},
	"runtime": func(r *Report, at string, v any) {
		switch strings.ToLower(str(v)) {
		case "", "runc", "runsc":
		default:
			r.violation(at, fmt.Sprintf("container runtime %q is not allowed", str(v)))
		}
	},
	"volume_driver": func(r *Report, at string, v any) {
		switch strings.ToLower(str(v)) {
		case "", "local":
		default:
			r.violation(at, fmt.Sprintf("volume driver %q is not allowed", str(v)))
		}
	},
	"volumes": func(r *Report, at string, v any) {
		for _, spec := range strings1(v) {
			if !insideTaskDir(volumeHost(spec)) {
				r.violation(at, fmt.Sprintf("volume %q binds a path of the host", spec))
			}
		}
	},
	"mount":  inspectMounts,
	"mounts": inspectMounts,
}

func (r *Report) inspectDocker(at string, config map[string]any) {
	keys := make([]string, 0, len(config))
	for k := range config {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, key := range keys {
		// The driver decodes its options by exact name, but a job's JSON can
		// carry other spellings. Every spelling is checked, so none slips past.
		name := strings.ToLower(key)
		check, known := dockerOptions[name]
		if !known {
			r.violation(at+"."+key, "this Docker option is not on the allowed list")
			continue
		}
		if check != nil {
			check(r, at+"."+key, config[key])
		}
	}
}

func inspectMounts(r *Report, at string, v any) {
	for i, m := range blocks(v) {
		where := fmt.Sprintf("%s[%d]", at, i)
		kind := strings.ToLower(str(lookup(m, "type")))
		switch kind {
		case "", "volume":
			if opts := lookup(m, "volume_options"); opts != nil {
				for _, o := range blocks(opts) {
					if !empty(lookup(o, "driver_config")) {
						r.violation(where, "a volume driver configuration can mount a path of the host")
					}
				}
			}
		case "tmpfs":
		case "bind":
			if !insideTaskDir(str(lookup(m, "source"))) {
				r.violation(where, "a bind mount of a host path is not allowed")
			}
			for _, o := range blocks(lookup(m, "bind_options")) {
				switch strings.ToLower(str(lookup(o, "propagation"))) {
				case "", "private", "rprivate":
				default:
					r.violation(where, "mount propagation to the host is not allowed")
				}
			}
		default:
			r.violation(where, fmt.Sprintf("mount type %q is not allowed", kind))
		}
	}
}

// volumeHost returns the host side of a Docker volume, "host:container[:mode]".
// A Windows path starts with a drive letter and a colon, which is not the
// separator.
func volumeHost(spec string) string {
	spec = strings.TrimSpace(spec)
	if len(spec) >= 3 && spec[1] == ':' && (spec[2] == '\\' || spec[2] == '/') {
		rest, _, _ := strings.Cut(spec[2:], ":")
		return spec[:2] + rest
	}
	host, _, _ := strings.Cut(spec, ":")
	return host
}

// insideTaskDir reports whether a host path given to Docker stays in the task's
// directory. Nomad resolves a relative path against the task directory, so a
// relative path without ".." is the task's own.
func insideTaskDir(p string) bool {
	p = strings.TrimSpace(p)
	if p == "" || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") || strings.HasPrefix(p, `\`) ||
		strings.Contains(p, "$") || (len(p) > 1 && p[1] == ':') {
		return false
	}
	clean := path.Clean(strings.ReplaceAll(p, `\`, "/"))
	return clean != ".." && !strings.HasPrefix(clean, "../")
}

func onlyEmpty(problem string) func(r *Report, at string, v any) {
	return func(r *Report, at string, v any) {
		if str(v) != "" {
			r.violation(at, problem)
		}
	}
}

// normalize turns a driver configuration into the shapes encoding/json
// produces, whatever built it: Nomad's parser, a JSON decoder or Go code.
func normalize(config map[string]any) map[string]any {
	if config == nil {
		return nil
	}
	b, err := json.Marshal(config)
	if err != nil {
		// A configuration that cannot be encoded cannot be submitted either.
		return map[string]any{"(unreadable)": true}
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return map[string]any{"(unreadable)": true}
	}
	return out
}

// truthy treats every value but an explicit false, zero or empty as true, so
// that a string or a number cannot stand in for a boolean unnoticed.
func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "", "false", "0", "no", "off":
			return false
		}
		return true
	}
	return !empty(v)
}

func empty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(x) == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	case bool:
		return !x
	}
	return false
}

func str(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(x)
	}
	return fmt.Sprint(v)
}

// strings1 reads a list of strings, or a single string, as Docker options allow.
func strings1(v any) []string {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		return []string{x}
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			out = append(out, str(e))
		}
		return out
	}
	return []string{str(v)}
}

// blocks reads an HCL block list: a list of objects, or one object.
func blocks(v any) []map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return []map[string]any{foldKeys(x)}
	case []any:
		out := make([]map[string]any, 0, len(x))
		for _, e := range x {
			if m, ok := e.(map[string]any); ok {
				out = append(out, foldKeys(m))
				continue
			}
			// Something that is not a block cannot be checked.
			out = append(out, map[string]any{"type": "(unreadable)"})
		}
		return out
	case nil:
		return nil
	}
	return []map[string]any{{"type": "(unreadable)"}}
}

// lookup reads a key of a nested block. The block's keys were folded to lower
// case by blocks, so one spelling is enough.
func lookup(m map[string]any, key string) any { return m[key] }

// foldKeys lower-cases the keys of a block. Two spellings of one key with
// different values could hide one value from the checks, so such a block is
// replaced by one that no check accepts.
func foldKeys(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		lk := strings.ToLower(k)
		if prev, dup := out[lk]; dup {
			a, _ := json.Marshal(prev)
			b, _ := json.Marshal(v)
			if string(a) != string(b) {
				return map[string]any{"type": "(conflicting spellings of " + lk + ")"}
			}
		}
		out[lk] = v
	}
	return out
}

func (r *Report) violation(where, problem string) {
	r.Violations = append(r.Violations, Finding{Where: where, Problem: problem})
}

func (r *Report) concern(where, problem string) {
	r.Concerns = append(r.Concerns, Finding{Where: where, Problem: problem})
}

func groupLabel(tg *api.TaskGroup, i int) string {
	if tg.Name != nil && *tg.Name != "" {
		return fmt.Sprintf("group %q", *tg.Name)
	}
	return fmt.Sprintf("group[%d]", i)
}

func taskName(t *api.Task, i int) string {
	if t.Name != "" {
		return t.Name
	}
	return fmt.Sprintf("[%d]", i)
}

func sortFindings(f []Finding) {
	sort.SliceStable(f, func(i, j int) bool { return f[i].Where < f[j].Where })
}
