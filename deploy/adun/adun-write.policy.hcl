# Adun's write token, held only by the Nomad MCP server. Rule 11: Adun changes
# Val's jobs in default, and its own controls in adun, after Val approves each
# change. No variable values, no exec into an allocation, no ACL, no node or
# cluster writes.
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

namespace "adun" {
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
