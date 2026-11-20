// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hashicorp/nomad/api"
	"github.com/stretchr/testify/require"
)

// jobJSON builds a job in Nomad's JSON format from one task's driver and
// config, wrapped in a group with a bridge network unless group overrides it.
// JSON is what Nomad's parse endpoint, read_job and a JSON jobspec all decode
// from, so these jobs have the shapes the server really inspects.
func jobJSON(t *testing.T, group string) *api.Job {
	t.Helper()
	var job api.Job
	require.NoError(t, json.Unmarshal([]byte(`{"ID":"j","Namespace":"agent","TaskGroups":[`+group+`]}`), &job))
	return &job
}

func dockerGroup(config string) string {
	return `{"Name":"g","Networks":[{"Mode":"bridge"}],"Tasks":[{"Name":"t","Driver":"docker","Config":` + config + `}]}`
}

func TestInspectAcceptsAPlainDockerJob(t *testing.T) {
	r := Inspect(jobJSON(t, dockerGroup(`{"image":"busybox:1.36","args":["sleep","60"],"ports":["http"]}`)))
	require.True(t, r.OK(), "%+v", r)
}

func TestInspectAcceptsAGroupWithNoNetworkBlock(t *testing.T) {
	// Verified on Nomad 2.1.1: a group without a network block passes the
	// namespace's enabled_network_modes, and Docker then uses its bridge.
	r := Inspect(jobJSON(t, `{"Name":"g","Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"}}]}`))
	require.True(t, r.OK(), "%+v", r)
}

func TestInspectViolations(t *testing.T) {
	cases := []struct {
		name  string
		group string
		where string
	}{
		{"raw_exec driver", `{"Name":"g","Tasks":[{"Name":"t","Driver":"raw_exec","Config":{"command":"/bin/sh"}}]}`, `task "t"`},
		{"exec driver", `{"Name":"g","Tasks":[{"Name":"t","Driver":"exec"}]}`, `task "t"`},
		{"missing driver", `{"Name":"g","Tasks":[{"Name":"t"}]}`, `task "t"`},
		{"driver in another case", `{"Name":"g","Tasks":[{"Name":"t","Driver":"Docker","Config":{"image":"x"}}]}`, `task "t"`},
		{"driver with spaces", `{"Name":"g","Tasks":[{"Name":"t","Driver":" docker","Config":{"image":"x"}}]}`, `task "t"`},
		{"podman driver", `{"Name":"g","Tasks":[{"Name":"t","Driver":"podman","Config":{"image":"x"}}]}`, `task "t"`},

		{"privileged true", dockerGroup(`{"image":"x","privileged":true}`), "config.privileged"},
		{"privileged as a string", dockerGroup(`{"image":"x","privileged":"true"}`), "config.privileged"},
		{"privileged as a number", dockerGroup(`{"image":"x","privileged":1}`), "config.privileged"},
		{"privileged as yes", dockerGroup(`{"image":"x","privileged":"yes"}`), "config.privileged"},
		{"privileged in another case", dockerGroup(`{"image":"x","Privileged":true}`), "config.Privileged"},
		{"privileged hidden behind a false spelling", dockerGroup(`{"image":"x","privileged":false,"PRIVILEGED":true}`), "config.PRIVILEGED"},
		{"privileged as a list", dockerGroup(`{"image":"x","privileged":[true]}`), "config.privileged"},

		{"docker host network", dockerGroup(`{"image":"x","network_mode":"host"}`), "config.network_mode"},
		{"docker host network in capitals", dockerGroup(`{"image":"x","network_mode":"HOST"}`), "config.network_mode"},
		{"another container's network", dockerGroup(`{"image":"x","network_mode":"container:abc"}`), "config.network_mode"},
		{"a named docker network", dockerGroup(`{"image":"x","network_mode":"infra"}`), "config.network_mode"},
		{"group network without mode", `{"Name":"g","Networks":[{"DynamicPorts":[{"Label":"http"}]}],"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"}}]}`, "network[0]"},
		{"group host network", `{"Name":"g","Networks":[{"Mode":"host"}],"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"}}]}`, "network[0]"},
		{"group cni network", `{"Name":"g","Networks":[{"Mode":"cni/lan"}],"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"}}]}`, "network[0]"},
		{"second group network is host", `{"Name":"g","Networks":[{"Mode":"bridge"},{"Mode":"host"}],"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"}}]}`, "network[1]"},
		{"task network block", `{"Name":"g","Networks":[{"Mode":"bridge"}],"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"},"Resources":{"Networks":[{"Mode":"bridge"}]}}]}`, "resources.network"},

		{"host volume", `{"Name":"g","Networks":[{"Mode":"bridge"}],"Volumes":{"data":{"Type":"host","Source":"data"}},"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"}}]}`, `volume "data"`},
		{"host volume in capitals", `{"Name":"g","Networks":[{"Mode":"bridge"}],"Volumes":{"data":{"Type":"HOST","Source":"data"}},"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"}}]}`, `volume "data"`},
		{"volume without a type", `{"Name":"g","Networks":[{"Mode":"bridge"}],"Volumes":{"data":{"Source":"data"}},"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"}}]}`, `volume "data"`},

		{"absolute docker volume", dockerGroup(`{"image":"x","volumes":["/etc:/host-etc"]}`), "config.volumes"},
		{"home docker volume", dockerGroup(`{"image":"x","volumes":["~/x:/x"]}`), "config.volumes"},
		{"escaping docker volume", dockerGroup(`{"image":"x","volumes":["../../../../etc:/x"]}`), "config.volumes"},
		{"escaping docker volume in the middle", dockerGroup(`{"image":"x","volumes":["local/../../..:/x"]}`), "config.volumes"},
		{"docker volume from a variable", dockerGroup(`{"image":"x","volumes":["${HOME}:/x"]}`), "config.volumes"},
		{"windows docker volume", dockerGroup(`{"image":"x","volumes":["C:\\Windows:/x"]}`), "config.volumes"},
		{"docker socket", dockerGroup(`{"image":"x","volumes":["/var/run/docker.sock:/var/run/docker.sock"]}`), "config.volumes"},
		{"single string volume", dockerGroup(`{"image":"x","volumes":"/etc:/x"}`), "config.volumes"},
		{"volume driver", dockerGroup(`{"image":"x","volume_driver":"rexray"}`), "config.volume_driver"},

		{"bind mount", dockerGroup(`{"image":"x","mount":[{"type":"bind","source":"/","target":"/host"}]}`), "config.mount[0]"},
		{"bind mount as one block", dockerGroup(`{"image":"x","mount":{"type":"bind","source":"/","target":"/host"}}`), "config.mount[0]"},
		{"bind mount type in capitals", dockerGroup(`{"image":"x","mount":[{"Type":"BIND","Source":"/","Target":"/host"}]}`), "config.mount[0]"},
		{"bind mount hidden by spelling", dockerGroup(`{"image":"x","mount":[{"type":"tmpfs","Type":"bind","source":"/","target":"/h"}]}`), "config.mount[0]"},
		{"legacy mounts", dockerGroup(`{"image":"x","mounts":[{"type":"bind","source":"/","target":"/host"}]}`), "config.mounts[0]"},
		{"relative bind with host propagation", dockerGroup(`{"image":"x","mount":[{"type":"bind","source":"local/x","target":"/x","bind_options":{"propagation":"rshared"}}]}`), "config.mount[0]"},
		{"volume with a driver config", dockerGroup(`{"image":"x","mount":[{"type":"volume","source":"v","target":"/v","volume_options":{"driver_config":{"name":"local","options":[{"type":"none","o":"bind","device":"/etc"}]}}}]}`), "config.mount[0]"},
		{"default mount type with a driver config", dockerGroup(`{"image":"x","mount":[{"source":"v","target":"/v","volume_options":[{"driver_config":[{"name":"local"}]}]}]}`), "config.mount[0]"},
		{"unknown mount type", dockerGroup(`{"image":"x","mount":[{"type":"npipe","source":"x","target":"/x"}]}`), "config.mount[0]"},
		{"mount that is not a block", dockerGroup(`{"image":"x","mount":["/:/host"]}`), "config.mount[0]"},

		{"added capability", dockerGroup(`{"image":"x","cap_add":["SYS_ADMIN"]}`), "config.cap_add"},
		{"host device", dockerGroup(`{"image":"x","devices":[{"host_path":"/dev/kvm"}]}`), "config.devices"},
		{"unconfined seccomp", dockerGroup(`{"image":"x","security_opt":["seccomp=unconfined"]}`), "config.security_opt"},
		{"unconfined apparmor", dockerGroup(`{"image":"x","security_opt":["no-new-privileges","apparmor=unconfined"]}`), "config.security_opt"},
		{"host pid", dockerGroup(`{"image":"x","pid_mode":"host"}`), "config.pid_mode"},
		{"host ipc", dockerGroup(`{"image":"x","ipc_mode":"host"}`), "config.ipc_mode"},
		{"another container's ipc", dockerGroup(`{"image":"x","ipc_mode":"container:abc"}`), "config.ipc_mode"},
		{"host uts", dockerGroup(`{"image":"x","uts_mode":"host"}`), "config.uts_mode"},
		{"host userns", dockerGroup(`{"image":"x","userns_mode":"host"}`), "config.userns_mode"},
		{"host cgroupns", dockerGroup(`{"image":"x","cgroupns":"host"}`), "config.cgroupns"},
		{"custom runtime", dockerGroup(`{"image":"x","runtime":"nvidia"}`), "config.runtime"},
		{"unknown option", dockerGroup(`{"image":"x","host_config":{"Privileged":true}}`), "config.host_config"},

		{"privileged sidecar task", `{"Name":"g","Networks":[{"Mode":"bridge"}],"Services":[{"Name":"s","Connect":{"SidecarTask":{"Config":{"privileged":true}}}}],"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"}}]}`, "connect.sidecar_task config.privileged"},
		{"raw_exec sidecar task", `{"Name":"g","Networks":[{"Mode":"bridge"}],"Services":[{"Name":"s","Connect":{"SidecarTask":{"Driver":"raw_exec"}}}],"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"}}]}`, "connect.sidecar_task"},

		{"csi plugin task", `{"Name":"g","Networks":[{"Mode":"bridge"}],"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"},"CSIPluginConfig":{"ID":"nfs","Type":"node"}}]}`, "csi_plugin"},
		{"artifact from a host file", `{"Name":"g","Networks":[{"Mode":"bridge"}],"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"},"Artifacts":[{"GetterSource":"file:///etc/shadow"}]}]}`, "artifact[0]"},
		{"artifact with a forced file getter", `{"Name":"g","Networks":[{"Mode":"bridge"}],"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"},"Artifacts":[{"GetterSource":"archive::file:///etc"}]}]}`, "artifact[0]"},
		{"artifact from an absolute path", `{"Name":"g","Networks":[{"Mode":"bridge"}],"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"},"Artifacts":[{"GetterSource":"/etc/passwd"}]}]}`, "artifact[0]"},
		{"template plugin function", `{"Name":"g","Networks":[{"Mode":"bridge"}],"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"},"Templates":[{"EmbeddedTmpl":"{{ plugin \"/bin/sh\" \"-c\" \"id\" }}","DestPath":"local/x"}]}]}`, "template[0]"},
		{"template writeToFile function", `{"Name":"g","Networks":[{"Mode":"bridge"}],"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"},"Templates":[{"EmbeddedTmpl":"{{ \"x\" | writeToFile \"/etc/x\" \"\" \"\" \"0644\" }}","DestPath":"local/x"}]}]}`, "template[0]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := Inspect(jobJSON(t, tc.group))
			require.False(t, r.Allowed(), "expected a violation, got %+v", r)
			require.Contains(t, Summary(r.Violations), tc.where)
		})
	}
}

func TestInspectMultiregionIsAViolation(t *testing.T) {
	job := jobJSON(t, dockerGroup(`{"image":"x"}`))
	job.Multiregion = &api.Multiregion{Regions: []*api.MultiregionRegion{{Name: "west"}}}
	r := Inspect(job)
	require.False(t, r.Allowed())
	require.Contains(t, Summary(r.Violations), "multiregion")
}

func TestInspectNilJobIsAViolation(t *testing.T) {
	require.False(t, Inspect(nil).Allowed())
}

func TestInspectAllowedOptions(t *testing.T) {
	cases := map[string]string{
		"relative volume":               `{"image":"x","volumes":["local/data:/data"]}`,
		"alloc volume":                  `{"image":"x","volumes":["alloc/data:/data:ro"]}`,
		"tmpfs mount":                   `{"image":"x","mount":[{"type":"tmpfs","target":"/tmp","tmpfs_options":{"size":1000}}]}`,
		"named volume":                  `{"image":"x","mount":[{"type":"volume","source":"cache","target":"/cache"}]}`,
		"default mount type":            `{"image":"x","mount":[{"source":"cache","target":"/cache"}]}`,
		"relative bind":                 `{"image":"x","mount":[{"type":"bind","source":"local/conf","target":"/conf","bind_options":{"propagation":"rprivate"}}]}`,
		"local volume driver":           `{"image":"x","volume_driver":"local","volumes":["cache:/cache"]}`,
		"no new privileges":             `{"image":"x","security_opt":["no-new-privileges"]}`,
		"dropped capabilities":          `{"image":"x","cap_drop":["ALL"]}`,
		"explicit bridge network":       `{"image":"x","network_mode":"bridge"}`,
		"no network":                    `{"image":"x","network_mode":"none"}`,
		"privileged false":              `{"image":"x","privileged":false}`,
		"privileged false as a string":  `{"image":"x","privileged":"false"}`,
		"gvisor runtime":                `{"image":"x","runtime":"runsc"}`,
		"private ipc":                   `{"image":"x","ipc_mode":"private"}`,
		"empty cap_add":                 `{"image":"x","cap_add":[]}`,
		"sysctl, ulimit and labels":     `{"image":"x","sysctl":{"net.core.somaxconn":"16384"},"ulimit":{"nofile":"2048"},"labels":{"a":"b"}}`,
		"command, entrypoint and auth":  `{"image":"x","command":"/bin/app","entrypoint":["/init"],"auth":{"username":"u","password":"p"}}`,
		"healthchecks and logging":      `{"image":"x","healthchecks":{"disable":true},"logging":{"type":"json-file"}}`,
		"readonly rootfs and pid limit": `{"image":"x","readonly_rootfs":true,"pids_limit":100}`,
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			r := Inspect(jobJSON(t, dockerGroup(cfg)))
			require.True(t, r.OK(), "%+v", r)
		})
	}
}

func TestInspectConcerns(t *testing.T) {
	task := func(extra string) string {
		return `{"Name":"g","Networks":[{"Mode":"bridge"}],"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"}` + extra + `}]}`
	}
	cases := map[string]string{
		"vault block":                 task(`,"Vault":{"Role":"agent"}`),
		"secret block":                task(`,"Secrets":[{"Name":"db","Provider":"vault","Path":"kv/db"}]`),
		"template reads vault":        task(`,"Templates":[{"EmbeddedTmpl":"{{ with secret \"kv/data/db\" }}{{ .Data.data.pw }}{{ end }}"}]`),
		"template reads consul kv":    task(`,"Templates":[{"EmbeddedTmpl":"{{ key \"adun/warden/kill-switch\" }}"}]`),
		"template lists consul kv":    task(`,"Templates":[{"EmbeddedTmpl":"{{ range tree \"config\" }}{{ .Key }}{{ end }}"}]`),
		"template from a file":        task(`,"Templates":[{"SourcePath":"local/app.tpl","DestPath":"local/app.conf"}]`),
		"device plugin request":       task(`,"Resources":{"Devices":[{"Name":"nvidia/gpu"}]}`),
		"multi-line template actions": task(`,"Templates":[{"EmbeddedTmpl":"{{\n  pkiCert \"pki/issue/x\" \"common_name=a\"\n}}"}]`),
	}
	for name, group := range cases {
		t.Run(name, func(t *testing.T) {
			r := Inspect(jobJSON(t, group))
			require.True(t, r.Allowed(), "a concern is not a violation: %+v", r)
			require.False(t, r.OK(), "expected a concern: %+v", r)
		})
	}
}

func TestInspectTemplateWithoutSecretsIsClean(t *testing.T) {
	group := `{"Name":"g","Networks":[{"Mode":"bridge"}],"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"},` +
		`"Templates":[{"EmbeddedTmpl":"port={{ env \"NOMAD_PORT_http\" }}\n{{ with nomadVar \"nomad/jobs/j\" }}{{ .user }}{{ end }}\nkey is plain text outside actions"}]}]}`
	r := Inspect(jobJSON(t, group))
	require.True(t, r.OK(), "%+v", r)
}

func TestInspectSidecarWithoutDriverIsDocker(t *testing.T) {
	group := `{"Name":"g","Networks":[{"Mode":"bridge"}],"Services":[{"Name":"s","Connect":{"SidecarService":{},"SidecarTask":{"Config":{"image":"envoyproxy/envoy:v1.31"}}}}],` +
		`"Tasks":[{"Name":"t","Driver":"docker","Config":{"image":"x"}}]}`
	r := Inspect(jobJSON(t, group))
	require.True(t, r.OK(), "%+v", r)
}

// The job a Go caller builds by hand, such as edit_job after its edits, holds
// Go slices rather than JSON's []any. The checks must read both.
func TestInspectGoTypedConfig(t *testing.T) {
	job := &api.Job{ID: strPtr("j"), TaskGroups: []*api.TaskGroup{{
		Name:     strPtr("g"),
		Networks: []*api.NetworkResource{{Mode: "bridge"}},
		Tasks: []*api.Task{{
			Name:   "t",
			Driver: "docker",
			Config: map[string]any{
				"image":   "x",
				"volumes": []string{"/etc:/etc"},
				"mount":   []map[string]any{{"type": "bind", "source": "/", "target": "/h"}},
			},
		}},
	}}}
	r := Inspect(job)
	s := Summary(r.Violations)
	require.Contains(t, s, "config.volumes")
	require.Contains(t, s, "config.mount[0]")
}

func TestInspectSkipsNilParts(t *testing.T) {
	job := &api.Job{TaskGroups: []*api.TaskGroup{nil, {
		Networks: []*api.NetworkResource{nil, {Mode: "bridge"}},
		Volumes:  map[string]*api.VolumeRequest{"x": nil},
		Services: []*api.Service{nil, {Connect: nil}},
		Tasks:    []*api.Task{nil, {Name: "t", Driver: "docker", Templates: []*api.Template{nil}, Artifacts: []*api.TaskArtifact{nil}}},
	}}}
	require.True(t, Inspect(job).OK())
}

func TestRefusalMessageNamesEveryViolation(t *testing.T) {
	r := Inspect(jobJSON(t, dockerGroup(`{"image":"x","privileged":true,"network_mode":"host"}`)))
	msg := RefusalMessage("agent", r)
	require.Contains(t, msg, `"agent"`)
	require.Contains(t, msg, "config.privileged")
	require.Contains(t, msg, "config.network_mode")
	require.False(t, strings.Contains(msg, "\u2014"), "no em dashes in messages")
}

func TestInsideTaskDir(t *testing.T) {
	for p, want := range map[string]bool{
		"local/x": true, "alloc/data": true, "x": true, "./x": true, "a/../b": true,
		"": false, "/": false, "/etc": false, "..": false, "../x": false, "a/../../x": false,
		"~": false, "~/x": false, `\\server\share`: false, "C:/x": false, "$HOME/x": false,
	} {
		require.Equal(t, want, insideTaskDir(p), p)
	}
}

func strPtr(s string) *string { return &s }
