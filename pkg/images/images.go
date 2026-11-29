// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

// Package images decides whether a job's container images come from
// repositories Val already uses.
//
// Rule 11 of Adun's design lets Adun change Val's Nomad jobs after an ordinary
// approval. A job whose image comes from a repository that none of Val's jobs
// uses yet, and that is not on Val's own registry, needs his fingerprint
// instead. A new tag of a known repository stays ordinary.
//
// The known repositories are a file, one entry per line, that
// scripts/known-images.sh generates from nomad.org. An entry is a repository
// such as docker.io/library/mongo, or a whole registry such as
// docker-registry.aiur.leon.click/*.
package images

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/hashicorp/nomad/api"
)

// Docker Hub's names. Docker treats each of them as docker.io.
var dockerHubHosts = map[string]bool{
	"docker.io":            true,
	"index.docker.io":      true,
	"registry-1.docker.io": true,
}

// The reference grammar of distribution/reference, which Docker uses: a
// registry host with an optional port, path components in lower case, a tag
// and a digest.
var (
	hostPattern      = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*(?::[0-9]+)?$`)
	componentPattern = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)
	tagPattern       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	digestPattern    = regexp.MustCompile(`^[a-z0-9]+(?:[.+_-][a-z0-9]+)*:[0-9a-fA-F]{32,}$`)
)

// Normalize turns an image reference into its repository: the registry host,
// then the path, with no tag or digest. "mongo:7" becomes
// "docker.io/library/mongo", and "ghcr.io/org/app@sha256:..." becomes
// "ghcr.io/org/app". A reference Docker would refuse is an error.
func Normalize(ref string) (string, error) {
	s := strings.TrimSpace(ref)
	if s == "" {
		return "", fmt.Errorf("the image is empty")
	}
	if name, digest, ok := strings.Cut(s, "@"); ok {
		if !digestPattern.MatchString(digest) {
			return "", fmt.Errorf("%q has an invalid digest", ref)
		}
		s = name
	}
	if i := strings.LastIndex(s, ":"); i > strings.LastIndex(s, "/") {
		if !tagPattern.MatchString(s[i+1:]) {
			return "", fmt.Errorf("%q has an invalid tag", ref)
		}
		s = s[:i]
	}

	host, path := "docker.io", s
	if first, rest, ok := strings.Cut(s, "/"); ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		host, path = strings.ToLower(first), rest
	}
	if dockerHubHosts[host] {
		host = "docker.io"
		if !strings.Contains(path, "/") {
			path = "library/" + path
		}
	}
	if !hostPattern.MatchString(host) {
		return "", fmt.Errorf("%q has an invalid registry host", ref)
	}
	for _, c := range strings.Split(path, "/") {
		if !componentPattern.MatchString(c) {
			return "", fmt.Errorf("%q is not a valid image name: Docker wants lower-case path components", ref)
		}
	}
	return host + "/" + path, nil
}

// Known is the set of repositories and registries Val's jobs already use.
type Known struct {
	repositories map[string]bool
	registries   map[string]bool
}

// Load reads a known-repository file.
func Load(path string) (*Known, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	k, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// Parse reads the known-repository format: one entry per line, either a
// repository or a registry host followed by "/*". Blank lines and lines that
// start with "#" are ignored. An entry with a tag or a short Docker Hub name is
// normalized, so "mongo:7" counts as docker.io/library/mongo.
func Parse(r io.Reader) (*Known, error) {
	k := &Known{repositories: map[string]bool{}, registries: map[string]bool{}}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if host, ok := strings.CutSuffix(line, "/*"); ok {
			host = strings.ToLower(host)
			if !hostPattern.MatchString(host) || (!strings.ContainsAny(host, ".:") && host != "localhost") {
				return nil, fmt.Errorf("line %d: %q is not a registry host", n, host)
			}
			if dockerHubHosts[host] {
				return nil, fmt.Errorf("line %d: all of Docker Hub cannot be known; list its repositories", n)
			}
			k.registries[host] = true
			continue
		}
		if strings.Contains(line, "*") {
			return nil, fmt.Errorf("line %d: %q: a wildcard may only stand for a whole registry, as in host/*", n, line)
		}
		repo, err := Normalize(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		k.repositories[repo] = true
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return k, nil
}

// Contains reports whether a normalized repository is known: listed itself,
// or hosted on a listed registry.
func (k *Known) Contains(repo string) bool {
	if k == nil {
		return false
	}
	if k.repositories[repo] {
		return true
	}
	host, _, _ := strings.Cut(repo, "/")
	return k.registries[host]
}

// Size is the number of entries, for the startup log.
func (k *Known) Size() (repositories, registries int) {
	if k == nil {
		return 0, 0
	}
	return len(k.repositories), len(k.registries)
}

// Finding is one image the check cannot accept at the ordinary tier.
type Finding struct {
	// Where names the task, such as `group "web" task "app"`.
	Where string
	// Image is the reference as the job gives it.
	Image string
	// Repository is the normalized repository, when the reference has one.
	Repository string
	// Problem says why, in one clause.
	Problem string
}

func (f Finding) String() string {
	if f.Image == "" {
		return f.Where + ": " + f.Problem
	}
	return fmt.Sprintf("%s: image %q %s", f.Where, f.Image, f.Problem)
}

// Report is the result of inspecting one job.
type Report struct {
	// Unknown lists images from repositories that are not known.
	Unknown []Finding
	// Unverifiable lists images whose repository cannot be learned from the
	// job: set at run time, loaded from a file, or not a valid reference.
	Unverifiable []Finding
}

// OK reports whether every image comes from a known repository.
func (r Report) OK() bool { return len(r.Unknown) == 0 && len(r.Unverifiable) == 0 }

// Summary joins every finding into one clause for a message.
func (r Report) Summary() string {
	parts := make([]string, 0, len(r.Unknown)+len(r.Unverifiable))
	for _, f := range r.Unknown {
		parts = append(parts, f.String())
	}
	for _, f := range r.Unverifiable {
		parts = append(parts, f.String())
	}
	return strings.Join(parts, "; ")
}

// Inspect checks every image of a job: each task's, and each Connect sidecar
// task's. The job is the one that will be submitted. A nil job is
// unverifiable.
func Inspect(job *api.Job, known *Known) Report {
	var r Report
	if job == nil {
		r.Unverifiable = append(r.Unverifiable, Finding{Where: "job", Problem: "the job is empty"})
		return r
	}
	for i, tg := range job.TaskGroups {
		if tg == nil {
			continue
		}
		group := fmt.Sprintf("group[%d]", i)
		if tg.Name != nil && *tg.Name != "" {
			group = fmt.Sprintf("group %q", *tg.Name)
		}
		for j, t := range tg.Tasks {
			if t == nil {
				continue
			}
			name := t.Name
			if name == "" {
				name = fmt.Sprintf("[%d]", j)
			}
			r.inspectConfig(fmt.Sprintf("%s task %q", group, name), t.Config, known)
		}
		for j, s := range tg.Services {
			if s == nil || s.Connect == nil || s.Connect.SidecarTask == nil {
				continue
			}
			r.inspectConfig(fmt.Sprintf("%s service[%d] connect.sidecar_task", group, j), s.Connect.SidecarTask.Config, known)
		}
	}
	sort.SliceStable(r.Unknown, func(a, b int) bool { return r.Unknown[a].Where < r.Unknown[b].Where })
	sort.SliceStable(r.Unverifiable, func(a, b int) bool { return r.Unverifiable[a].Where < r.Unverifiable[b].Where })
	return r
}

// inspectConfig checks one task configuration, whatever its driver: every
// driver that runs an image names it "image". A key spelled in another case
// is checked too, since a job's JSON can carry it.
func (r *Report) inspectConfig(where string, config map[string]any, known *Known) {
	keys := make([]string, 0, len(config))
	for k := range config {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		switch strings.ToLower(key) {
		case "image":
			r.inspectImage(where, config[key], known)
		case "load":
			// Docker loads the image from a tarball in the task directory, then
			// runs it under the name in "image", whatever that tarball holds.
			if v, ok := config[key].(string); !ok || strings.TrimSpace(v) != "" {
				r.Unverifiable = append(r.Unverifiable, Finding{Where: where + " config." + key,
					Problem: "the image is loaded from a file in the task directory, so its repository cannot be checked"})
			}
		}
	}
}

func (r *Report) inspectImage(where string, v any, known *Known) {
	ref, ok := v.(string)
	if !ok {
		r.Unverifiable = append(r.Unverifiable, Finding{Where: where,
			Problem: fmt.Sprintf("the image is a %T, not a string, so its repository cannot be checked", v)})
		return
	}
	if strings.Contains(ref, "${") {
		r.Unverifiable = append(r.Unverifiable, Finding{Where: where, Image: ref,
			Problem: "is set at run time from a variable, so its repository cannot be checked"})
		return
	}
	repo, err := Normalize(ref)
	if err != nil {
		r.Unverifiable = append(r.Unverifiable, Finding{Where: where, Image: ref,
			Problem: "is not a valid image reference: " + err.Error()})
		return
	}
	if !known.Contains(repo) {
		r.Unknown = append(r.Unknown, Finding{Where: where, Image: ref, Repository: repo,
			Problem: fmt.Sprintf("comes from %s, a repository that no known job uses", repo)})
	}
}
