# METADATA
# title: A Compose service lets its processes gain privileges
# description: "Without no-new-privileges, a setuid or setcap binary in the image can raise a process's privileges inside the container."
# related_resources:
# - https://docs.docker.com/reference/compose-file/services/#security_opt
# - https://docs.docker.com/reference/cli/docker/container/run/#security-opt
# custom:
#   id: SB-COMPOSE-0006
#   avd_id: SB-COMPOSE-0006
#   severity: LOW
#   short_code: use-no-new-privileges
#   recommended_action: "Add no-new-privileges:true to the service's security_opt."
#   input:
#     selector:
#     - type: yaml
#   schemas:
#   - input: schema["compose"]
package scanboard.compose.no_new_privileges

import data.lib.scanboard.compose
import rego.v1

# "no-new-privileges", "no-new-privileges:true", "no-new-privileges=true"
has_it(svc) if {
	some opt in compose.list(svc, "security_opt")
	regex.match(`^no-new-privileges([:=]true)?$`, lower(sprintf("%v", [opt])))
}

# privileged is its own finding (SB-COMPOSE-0001), and no-new-privileges doesn't hold there anyway
privileged(svc) if compose.truthy(svc.privileged)

deny contains res if {
	some [name, svc] in compose.services
	not has_it(svc)
	not privileged(svc)
	res := result.new(sprintf("service %q has no no-new-privileges", [name]), compose.cause(name, ""))
}
