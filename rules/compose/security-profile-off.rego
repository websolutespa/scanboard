# METADATA
# title: A Compose service turns off a security profile
# description: "seccomp or AppArmor unconfined, SELinux labelling disabled, or the kernel's system paths unmasked take away a layer that limits what a compromised process can do to the host."
# related_resources:
# - https://docs.docker.com/reference/compose-file/services/#security_opt
# - https://docs.docker.com/engine/security/seccomp/
# custom:
#   id: SB-COMPOSE-0004
#   avd_id: SB-COMPOSE-0004
#   severity: MEDIUM
#   short_code: no-unconfined-profile
#   recommended_action: "Remove the setting from security_opt; if the service needs a system call or a path the default profile blocks, give it a profile of its own that allows only that."
#   input:
#     selector:
#     - type: yaml
#   schemas:
#   - input: schema["compose"]
package scanboard.compose.security_profile_off

import data.lib.scanboard.compose
import rego.v1

# "seccomp:unconfined" and "seccomp=unconfined" alike
off(opt) if regex.match(`^(seccomp|apparmor|systempaths)[:=]unconfined$`, lower(opt))

off(opt) if regex.match(`^label[:=]disable$`, lower(opt))

deny contains res if {
	some [name, svc] in compose.services
	some opt in compose.list(svc, "security_opt")
	off(sprintf("%v", [opt]))
	res := result.new(sprintf("service %q has security_opt %s", [name, opt]), compose.cause_item(name, "security_opt", opt))
}
