// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

package images

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hashicorp/nomad/api"
	"github.com/stretchr/testify/require"
)

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"mongo:7":                         "docker.io/library/mongo",
		"mongo":                           "docker.io/library/mongo",
		"library/mongo:7":                 "docker.io/library/mongo",
		"docker.io/mongo":                 "docker.io/library/mongo",
		"index.docker.io/library/mongo:7": "docker.io/library/mongo",
		"registry-1.docker.io/prom/prometheus:v2.55.1":    "docker.io/prom/prometheus",
		"prom/prometheus:v2.55.1":                         "docker.io/prom/prometheus",
		"registry:3.0.0":                                  "docker.io/library/registry",
		"ghcr.io/open-webui/open-webui:v0.8.12":           "ghcr.io/open-webui/open-webui",
		"GHCR.IO/open-webui/open-webui":                   "ghcr.io/open-webui/open-webui",
		"lscr.io/linuxserver/transmission:4.1.0-r0-ls331": "lscr.io/linuxserver/transmission",
		"docker-registry.aiur.leon.click/eero-dns:0.1.0":  "docker-registry.aiur.leon.click/eero-dns",
		"localhost:5000/x:tag":                            "localhost:5000/x",
		"localhost:5000/x":                                "localhost:5000/x",
		"localhost/x":                                     "localhost/x",
		"busybox@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef":      "docker.io/library/busybox",
		"busybox:1.36@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": "docker.io/library/busybox",
		" redis:7-alpine ":                 "docker.io/library/redis",
		"oliver006/redis_exporter:v1.62.0": "docker.io/oliver006/redis_exporter",
	}
	for in, want := range cases {
		got, err := Normalize(in)
		require.NoError(t, err, in)
		require.Equal(t, want, got, in)
	}
	for _, bad := range []string{"", "Mongo:7", "mongo:", "mongo:7@sha256:short", "ghcr.io/Org/app",
		"bad host!/x", "-x/y", "x//y", "mongo:<<<version()>>>", "a b"} {
		_, err := Normalize(bad)
		require.Error(t, err, bad)
	}
}

const sample = `# comment
docker-registry.aiur.leon.click/*

docker.io/library/mongo
prom/prometheus:v2.55.1
ghcr.io/open-webui/open-webui
`

func TestParseAndContains(t *testing.T) {
	k, err := Parse(strings.NewReader(sample))
	require.NoError(t, err)
	for _, repo := range []string{"docker.io/library/mongo", "docker.io/prom/prometheus", "ghcr.io/open-webui/open-webui",
		"docker-registry.aiur.leon.click/anything", "docker-registry.aiur.leon.click/adun/opencode"} {
		require.True(t, k.Contains(repo), repo)
	}
	for _, repo := range []string{"docker.io/library/mongodb", "docker.io/evil/mongo", "ghcr.io/open-webui/other",
		"docker-registry.aiur.leon.click.evil.com/x", "evil.com/docker-registry.aiur.leon.click/x",
		"docker-registry.aiur.leon.click:5000/x"} {
		require.False(t, k.Contains(repo), repo)
	}
	repos, regs := k.Size()
	require.Equal(t, 3, repos)
	require.Equal(t, 1, regs)

	var nilKnown *Known
	require.False(t, nilKnown.Contains("docker.io/library/mongo"))
}

func TestParseRefusesBadLines(t *testing.T) {
	for _, bad := range []string{"docker.io/*", "*", "ghcr.io/org/*", "mongo*", "Mongo", "nohost/*", "bad host/*"} {
		_, err := Parse(strings.NewReader(bad + "\n"))
		require.Error(t, err, bad)
	}
}

func TestLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "known")
	require.NoError(t, os.WriteFile(path, []byte(sample), 0o600))
	k, err := Load(path)
	require.NoError(t, err)
	require.True(t, k.Contains("docker.io/library/mongo"))

	_, err = Load(filepath.Join(t.TempDir(), "missing"))
	require.Error(t, err)
}

func job(tasks ...*api.Task) *api.Job {
	id := "web"
	return &api.Job{ID: &id, TaskGroups: []*api.TaskGroup{{Name: ptr("g"), Tasks: tasks}}}
}

func docker(name, image string, extra map[string]any) *api.Task {
	cfg := map[string]any{"image": image}
	for k, v := range extra {
		cfg[k] = v
	}
	return &api.Task{Name: name, Driver: "docker", Config: cfg}
}

func TestInspect(t *testing.T) {
	k, err := Parse(strings.NewReader(sample))
	require.NoError(t, err)

	require.True(t, Inspect(job(docker("t", "mongo:9.0.8", nil)), k).OK(), "a new tag of a known repository")
	require.True(t, Inspect(job(docker("t", "docker-registry.aiur.leon.click/adun/new:1", nil)), k).OK(), "Val's registry")
	require.True(t, Inspect(job(&api.Task{Name: "t", Driver: "raw_exec", Config: map[string]any{"command": "/bin/true"}}), k).OK(),
		"a task without an image has nothing to check")

	r := Inspect(job(docker("a", "mongo:7", nil), docker("b", "evil/mongo:7", nil)), k)
	require.Len(t, r.Unknown, 1)
	require.Equal(t, "docker.io/evil/mongo", r.Unknown[0].Repository)
	require.Contains(t, r.Summary(), `task "b"`)
	require.Contains(t, r.Summary(), "docker.io/evil/mongo")

	for name, task := range map[string]*api.Task{
		"meta":     docker("t", "${NOMAD_META_image}", nil),
		"escaped":  docker("t", "mongo:${meta.tag}", nil),
		"load":     docker("t", "mongo:7", map[string]any{"load": "mongo.tar"}),
		"Load":     docker("t", "mongo:7", map[string]any{"Load": "mongo.tar"}),
		"invalid":  docker("t", "Mongo:7", nil),
		"number":   {Name: "t", Driver: "docker", Config: map[string]any{"image": 7}},
		"spelling": {Name: "t", Driver: "docker", Config: map[string]any{"image": "mongo:7", "Image": "evil/x"}},
	} {
		r := Inspect(job(task), k)
		require.False(t, r.OK(), name)
	}

	sidecar := job(docker("t", "mongo:7", nil))
	sidecar.TaskGroups[0].Services = []*api.Service{{Connect: &api.ConsulConnect{SidecarTask: &api.SidecarTask{
		Config: map[string]any{"image": "evil/envoy:1"}}}}}
	r = Inspect(sidecar, k)
	require.Len(t, r.Unknown, 1)
	require.Contains(t, r.Unknown[0].Where, "connect.sidecar_task")

	require.False(t, Inspect(nil, k).OK())
	require.False(t, Inspect(job(docker("t", "mongo:7", nil)), nil).OK(), "with no list, nothing is known")
}

// The generator and Normalize must agree: every repository the script writes is
// already normalized, and the file it writes loads.
func TestGeneratorScript(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed")
	}
	dir := t.TempDir()
	org := filepath.Join(dir, "nomad.org")
	require.NoError(t, os.WriteFile(org, []byte(`* Jobs
#+begin_src hcl
      config {
        image = "mongo:7"
        image   = "prom/prometheus:v2.55.1"
          image      = "docker-registry.aiur.leon.click/alert-digest:<<<alert-digest-version()>>>"
        image = "ghcr.io/open-webui/open-webui:v0.8.12" # pinned
        image = "registry-1.docker.io/library/redis@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        image = "${var.image}"
        image = "Bad:1"
        image_pull_timeout = "15m"
      }
#+end_src
image=docker-registry.aiur.leon.click/not-hcl
`), 0o600))

	cmd := exec.Command("bash", filepath.Join("..", "..", "scripts", "known-images.sh"), "-r", "Docker-Registry.Aiur.Leon.Click", org)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	require.NoError(t, err, stderr.String())
	require.Contains(t, stderr.String(), "set from a variable: ${var.image}")
	require.Contains(t, stderr.String(), "not a valid image reference: Bad:1")

	var entries []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		entries = append(entries, line)
		if strings.HasSuffix(line, "/*") {
			continue
		}
		norm, err := Normalize(line)
		require.NoError(t, err, line)
		require.Equal(t, norm, line, "the script must write normalized repositories")
	}
	require.Equal(t, []string{
		"docker-registry.aiur.leon.click/*",
		"docker.io/library/mongo",
		"docker.io/library/redis",
		"docker.io/prom/prometheus",
		"ghcr.io/open-webui/open-webui",
	}, entries)

	k, err := Parse(strings.NewReader(string(out)))
	require.NoError(t, err)
	require.True(t, k.Contains("docker-registry.aiur.leon.click/alert-digest"))

	bad := exec.Command("bash", filepath.Join("..", "..", "scripts", "known-images.sh"), "-r", "docker.io", org)
	require.Error(t, bad.Run(), "all of Docker Hub must not become known")
	empty := filepath.Join(dir, "empty.org")
	require.NoError(t, os.WriteFile(empty, []byte("nothing\n"), 0o600))
	require.Error(t, exec.Command("bash", filepath.Join("..", "..", "scripts", "known-images.sh"), empty).Run())
}

func ptr[T any](v T) *T { return &v }
