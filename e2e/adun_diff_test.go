// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

//go:build e2e

package e2e

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"unicode/utf16"
)

// shownJob is a job whose prompt must show what a change does. Its environment
// and template hold values that no prompt may show.
func shownJob(name string, v2 bool) string {
	count, image, mode, secret, tmpl, extra := 1, "busybox:1.36", "bridge", "hunter2-old", "first {{ env \"NODE\" }}", ""
	if v2 {
		count, image, mode, secret, tmpl = 2, "busybox:1.37", "host", "hunter2-new", "second {{ env \"NODE\" }}"
		extra = `privileged = true
        cap_add    = ["NET_ADMIN"]`
	}
	env := fmt.Sprintf(`SECRET = %q`, secret)
	if v2 {
		env += "\n        ADDED  = \"hunter2-added\""
	}
	return fmt.Sprintf(`job %q {
  namespace = "default"
  group "g" {
    count = %d
    network {
      mode = %q
    }
    task "t" {
      driver = "docker"
      config {
        image   = %q
        command = "sleep"
        args    = ["3600"]
        %s
      }
      env {
        %s
      }
      template {
        data        = %q
        destination = "local/app.conf"
      }
    }
  }
}
`, name, count, mode, image, extra, env, tmpl)
}

// TestAdunPromptsShowTheChange checks, against a real Nomad, that the reason of
// each job submission says whether it creates or replaces the job and what it
// changes, from Nomad's own plan diff, and never shows a secret value.
func TestAdunPromptsShowTheChange(t *testing.T) {
	c := adunCluster(t)
	s := startAdunServer(t, c, "streamable-http")
	register := func(hcl string) {
		t.Helper()
		job := c.parse(t, hcl)
		if status, body := c.api(http.MethodPut, "/v1/jobs?namespace=default", c.mgmt, map[string]any{"Job": job}); status != http.StatusOK {
			t.Fatalf("registering: %d %s", status, body)
		}
	}
	reason := func(tool string, input map[string]any, tier string, want ...string) {
		t.Helper()
		out := s.mustCheck(t, tool, input)
		got, _ := out["reason"].(string)
		if out["decision"] != "ask" || out["tier"] != tier {
			t.Fatalf("%s: want an %s ask, got %v %v: %s", tool, tier, out["decision"], out["tier"], got)
		}
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Fatalf("%s: the reason lacks %q:\n%s", tool, w, got)
			}
		}
		for _, secret := range []string{"hunter2", "first {{", "second {{"} {
			if strings.Contains(got, secret) {
				t.Fatalf("%s: the reason shows a secret value %q:\n%s", tool, secret, got)
			}
		}
		if n := len(utf16.Encode([]rune(got))); n > 2000 {
			t.Fatalf("%s: the reason is %d characters long", tool, n)
		}
		t.Logf("%s: %s", tool, got)
	}

	register(shownJob("shown", false))

	reason("run_job", map[string]any{"jobspec": shownJob("shown-new", false)}, "ordinary",
		`Create job "shown-new" in namespace "default". It runs: group "g": count 1, network mode bridge; task "g.t": driver docker`,
		`image "busybox:1.36"`, `command "sleep"`, `args ["3600"]`, `env keys SECRET`, `template "local/app.conf"`)

	reason("run_job", map[string]any{"jobspec": shownJob("shown", false)}, "ordinary",
		`Resubmit job "shown" with no change in namespace "default". Nothing in the job changes.`)

	reason("run_job", map[string]any{"jobspec": shownJob("shown", true)}, "ordinary",
		`Replace job "shown" in namespace "default". Changes: group "g": count 1 → 2, network mode bridge → host; task "g.t": `,
		`image "busybox:1.36" → "busybox:1.37"`, `privileged unset → true`, `cap_add [] → ["NET_ADMIN"]`,
		`template "local/app.conf" changed`, `env keys added ADDED`, `env values changed for SECRET`)

	reason("edit_job", map[string]any{"job_id": "shown", "image": "busybox:1.37", "env": map[string]any{"SECRET": "hunter2-edit"}}, "ordinary",
		`Replace job "shown" in namespace "default". Changes: task "g.t": image "busybox:1.36" → "busybox:1.37", env values changed for SECRET`)

	reason("edit_job", map[string]any{"job_id": "shown", "image": "evil/miner:2"}, "high",
		`Replace job "shown" in namespace "default", with an image from a repository that no known job uses: `,
		`. Changes: task "g.t": image "busybox:1.36" → "evil/miner:2"`)

	// Version 1 replaces version 0, so a revert to version 0 undoes it.
	register(shownJob("shown", true))
	reason("revert_job_version", map[string]any{"job_id": "shown", "version": 0}, "ordinary",
		`Replace job "shown" with its version 0 in namespace "default". Changes: group "g": count 2 → 1, network mode host → bridge`,
		`image "busybox:1.37" → "busybox:1.36"`, `env keys removed ADDED`)

	register(`job "shown-batch" {
  namespace = "default"
  type      = "batch"
  parameterized {
    payload       = "optional"
    meta_optional = ["target"]
  }
  group "g" {
    task "t" {
      driver = "docker"
      config {
        image = "busybox:1.36"
        args  = ["echo", "$${NOMAD_META_target}"]
      }
      env {
        TOKEN = "hunter2-token"
      }
    }
  }
}
`)
	reason("dispatch_parameterized_job", map[string]any{"job_id": "shown-batch", "meta": map[string]any{"target": "hunter2-meta"}, "payload": "hunter2 payload"}, "ordinary",
		`Dispatch a new instance of job "shown-batch", which creates a child job and replaces nothing in namespace "default". `,
		`It runs: group "g": count 1; task "g.t": driver docker, image "busybox:1.36", args ["echo" "${NOMAD_META_target}"], env keys TOKEN.`,
		`The call sets the metadata keys target and a payload of 15 bytes.`)
}
