# METADATA
# title: A Compose service runs privileged
# description: "A privileged container has every Linux capability and the host's devices: a process that escapes it is root on the host."
# related_resources:
# - https://docs.docker.com/reference/compose-file/services/#privileged
# custom:
#   id: SB-COMPOSE-0001
#   avd_id: SB-COMPOSE-0001
#   severity: HIGH
#   short_code: no-privileged
#   recommended_action: "Remove privileged: true; add only the capabilities the service needs (cap_add) and the devices it uses (devices)."
#   input:
#     selector:
#     - type: yaml
#   schemas:
#   - input: schema["compose"]
package scanboard.compose.privileged

import data.lib.scanboard.compose
import rego.v1

deny contains res if {
	some [name, svc] in compose.services
	compose.truthy(svc.privileged)
	res := result.new(sprintf("service %q runs privileged", [name]), compose.cause(name, "privileged"))
}
