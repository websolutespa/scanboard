# METADATA
# title: A Compose service adds a dangerous Linux capability
# description: "ALL, SYS_ADMIN, SYS_MODULE, SYS_PTRACE, SYS_RAWIO, DAC_READ_SEARCH, NET_ADMIN, BPF and PERFMON each let a process reach the host's kernel, other processes or the host's files: close to running privileged."
# related_resources:
# - https://docs.docker.com/reference/compose-file/services/#cap_add
# - https://man7.org/linux/man-pages/man7/capabilities.7.html
# custom:
#   id: SB-COMPOSE-0005
#   avd_id: SB-COMPOSE-0005
#   severity: HIGH
#   short_code: no-dangerous-capability
#   recommended_action: "Remove the capability from cap_add; if the service needs a narrower one, add that instead, after cap_drop: [ALL]."
#   input:
#     selector:
#     - type: yaml
#   schemas:
#   - input: schema["compose"]
package scanboard.compose.dangerous_capability

import data.lib.scanboard.compose
import rego.v1

dangerous := {"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "DAC_READ_SEARCH", "NET_ADMIN", "BPF", "PERFMON"}

# "SYS_ADMIN", "CAP_SYS_ADMIN", "sys_admin" alike
name_of(cap) := trim_prefix(upper(sprintf("%v", [cap])), "CAP_")

deny contains res if {
	some [name, svc] in compose.services
	some cap in compose.list(svc, "cap_add")
	dangerous[name_of(cap)]
	res := result.new(sprintf("service %q adds %s", [name, name_of(cap)]), compose.cause_item(name, "cap_add", cap))
}
