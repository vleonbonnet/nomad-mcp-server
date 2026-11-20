namespace "*" {
  capabilities = [
    "list-jobs", "parse-job", "read-job", "plan-job", "read-logs", "read-fs",
    "csi-list-volume", "csi-read-volume",
    "list-scaling-policies", "read-scaling-policy", "read-job-scaling",
  ]

  variables {
    path "*" {
      capabilities = ["list"]
    }
  }
}

node      { policy = "read" }
agent     { policy = "read" }
operator  { policy = "read" }
quota     { policy = "read" }
plugin    { policy = "read" }

node_pool "*" {
  policy = "read"
}
