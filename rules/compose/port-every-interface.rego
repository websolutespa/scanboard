# METADATA
# title: A Compose service publishes a port on every interface
# description: "A port published without an address (3000:3000) listens on every interface of the host, and Docker's own firewall rules let it through the host's: a development server, an admin page or a debugger is reachable from the whole network."
# related_resources:
# - https://docs.docker.com/reference/compose-file/services/#ports
# custom:
#   id: SB-COMPOSE-0009
#   avd_id: SB-COMPOSE-0009
#   severity: LOW
#   short_code: no-port-every-interface
#   recommended_action: "Publish it on the loopback only (127.0.0.1:3000:3000) when only this machine uses it; a port meant for the network, on the address it serves."
#   input:
#     selector:
#     - type: yaml
#   schemas:
#   - input: schema["compose"]
package scanboard.compose.port_every_interface

import data.lib.scanboard.compose
import rego.v1

# a database's port is SB-COMPOSE-0008's; HTTP and HTTPS are meant for the network
deny contains res if {
	some [name, item, target, published] in compose.open_ports
	not target in compose.data_ports
	not target in {"80", "443"}
	not published in {"80", "443"}
	res := result.new(sprintf("service %q publishes port %s on every interface", [name, item]), compose.cause_item(name, "ports", item))
}
