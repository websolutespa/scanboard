# METADATA
# title: A Compose service publishes a database's port on every interface
# description: "A port published without an address (5432:5432) listens on every interface of the host, and Docker's own firewall rules let it through the host's: the database, queue, cache or engine API is reachable from the whole network, often with the development password."
# related_resources:
# - https://docs.docker.com/reference/compose-file/services/#ports
# custom:
#   id: SB-COMPOSE-0008
#   avd_id: SB-COMPOSE-0008
#   severity: MEDIUM
#   short_code: no-data-port-every-interface
#   recommended_action: "Publish it on the loopback only (127.0.0.1:5432:5432), or not at all: the other services reach it by its name on the Compose network."
#   input:
#     selector:
#     - type: yaml
#   schemas:
#   - input: schema["compose"]
package scanboard.compose.data_port_every_interface

import data.lib.scanboard.compose
import rego.v1

deny contains res if {
	some [name, item, target, _] in compose.open_ports
	target in compose.data_ports
	res := result.new(sprintf("service %q publishes port %s on every interface", [name, item]), compose.cause_item(name, "ports", item))
}
