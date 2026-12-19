# METADATA
# title: A Compose service mounts the container engine's socket
# description: "The Docker, Podman or containerd socket gives whoever holds it control of the engine: it can start a privileged container, which is root on the host."
# related_resources:
# - https://docs.docker.com/engine/security/#docker-daemon-attack-surface
# custom:
#   id: SB-COMPOSE-0002
#   avd_id: SB-COMPOSE-0002
#   severity: HIGH
#   short_code: no-engine-socket
#   recommended_action: "Remove the socket's volume; a service that must talk to the engine goes through a proxy that allows only the calls it makes (a socket proxy)."
#   input:
#     selector:
#     - type: yaml
#   schemas:
#   - input: schema["compose"]
package scanboard.compose.engine_socket

import data.lib.scanboard.compose
import rego.v1

# the short syntax, "SOURCE:TARGET[:MODE]"
source(v) := split(v, ":")[0] if is_string(v)

# the long syntax, {type: bind, source: …}
source(v) := v.source if is_object(v)

deny contains res if {
	some [name, svc] in compose.services
	some v in compose.list(svc, "volumes")
	regex.match(`(^|/)(docker|podman|containerd)\.sock$`, source(v))
	res := result.new(sprintf("service %q mounts %s", [name, source(v)]), compose.cause_item(name, "volumes", source(v)))
}
