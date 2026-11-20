name        = "agent"
description = "Adun's workspace: Docker tasks only, on a bridge network or none."

capabilities {
  enabled_task_drivers  = ["docker"]
  enabled_network_modes = ["bridge", "none"]
}
