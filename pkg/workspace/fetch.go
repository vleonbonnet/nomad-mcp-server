// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

package workspace

import (
	"fmt"

	"github.com/hashicorp/nomad/api"
)

// CurrentJob reads a job as Nomad holds it now.
func CurrentJob(nomad *api.Client, id string, q *api.QueryOptions) (*api.Job, error) {
	job, _, err := nomad.Jobs().Info(id, q)
	if err != nil {
		return nil, err
	}
	if job == nil {
		return nil, fmt.Errorf("job %q was not found", id)
	}
	return job, nil
}

// JobVersion reads one stored version of a job, which is what a revert or a
// deployment promotion puts back into service.
func JobVersion(nomad *api.Client, id string, version uint64, q *api.QueryOptions) (*api.Job, error) {
	versions, _, _, err := nomad.Jobs().Versions(id, false, q)
	if err != nil {
		return nil, err
	}
	for _, v := range versions {
		if v != nil && v.Version != nil && *v.Version == version {
			return v, nil
		}
	}
	return nil, fmt.Errorf("job %q has no version %d", id, version)
}
