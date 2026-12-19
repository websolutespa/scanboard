# METADATA
# title: A Compose service shares a namespace with the host
# description: "With the host's network, PID, IPC, UTS or user namespace, the container sees and reaches what the host's processes do: their listening ports, the processes themselves, their shared memory."
# related_resources:
# - https://docs.docker.com/reference/compose-file/services/#network_mode
# - https://docs.docker.com/reference/compose-file/services/#pid
# custom:
#   id: SB-COMPOSE-0003
#   avd_id: SB-COMPOSE-0003
#   severity: HIGH
#   short_code: no-host-namespace
#   recommended_action: "Remove network_mode: host (publish the ports the service needs instead), and pid, ipc, uts or userns_mode: host."
#   input:
#     selector:
#     - type: yaml
#   schemas:
#   - input: schema["compose"]
package scanboard.compose.host_namespace

import data.lib.scanboard.compose
import rego.v1

settings := ["network_mode", "pid", "ipc", "uts", "userns_mode"]

deny contains res if {
	some [name, svc] in compose.services
	some key in settings
	lower(sprintf("%v", [svc[key]])) == "host"
	res := result.new(sprintf("service %q has %s: host", [name, key]), compose.cause(name, key))
}
