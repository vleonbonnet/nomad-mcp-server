namespace "agent" {
  capabilities = [
    "list-jobs", "parse-job", "read-job", "submit-job", "dispatch-job",
    "read-logs", "read-fs", "alloc-lifecycle",
    "scale-job", "read-job-scaling", "list-scaling-policies", "read-scaling-policy",
    "csi-list-volume", "csi-read-volume", "csi-mount-volume",
  ]

  variables {
    path "*" {
      capabilities = ["write", "list", "destroy"]
    }
  }
}

host_volume "*" {
  policy = "deny"
}
