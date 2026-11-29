# Adun's write token, held only by the Nomad MCP server. Rule 11: Adun changes
# the jobs in default, Val's and its own, after Val approves each change. The
# permission check asks at the high tier for the jobs that hold Adun's own
# controls. No variable values, no exec into an allocation, no ACL, no node or
# cluster writes, and no write in any other namespace.
namespace "default" {
  capabilities = [
    "list-jobs", "parse-job", "read-job", "plan-job", "submit-job", "dispatch-job",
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

# Val's jobs mount host volumes, so an edit of one must be able to submit it.
host_volume "*" {
  policy = "write"
}
