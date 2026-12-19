# Helpers for scanboard's Compose checks (no METADATA: a library, not a check).
package lib.scanboard.compose

import rego.v1

# Where a finding is: Compose gives Trivy no lines, so the resource is the setting's path (services.web.privileged),
# which scanboard turns into a line and keys the finding's ID on.
cause(service, key) := {"__defsec_metadata": {"resource": path(service, key)}}

# One item of a list setting: services.admin.security_opt[label:disable], so two items are two findings with IDs of
# their own, and the line is the item's.
cause_item(service, key, item) := {"__defsec_metadata": {"resource": sprintf("%s[%s]", [path(service, key), item])}}

path(service, "") := sprintf("services.%s", [service])

path(service, key) := sprintf("services.%s.%s", [service, key]) if key != ""

# The services, whatever the file's other keys; a service left empty (`web:`) is null and has no settings.
services contains [name, svc] if {
	some name, svc in input.services
	is_object(svc)
}

# A list setting (security_opt, cap_add, volumes), or nothing.
list(svc, key) := svc[key] if is_array(svc[key])

list(svc, key) := [] if not is_array(svc[key])

# Compose's booleans are booleans, or strings once interpolated.
truthy(v) if v == true

truthy(v) if lower(sprintf("%v", [v])) == "true"

# The ports a service publishes on every interface of the host: none named (8080:80, 80, {target: 80}) or 0.0.0.0 or
# ::. Each with its item as written (the long syntax: its target), the container's port and the host's (none: one the
# engine picks). ${…} counts as a value: "${BIND}:5432:5432" names an address, "${PORT}:5432" doesn't.
open_ports contains [name, item, target, published] if {
	some [name, svc] in services
	some p in list(svc, "ports")
	every_interface(p)
	item := port_item(p)
	target := port_target(p)
	published := port_published(p)
}

port_item(p) := sprintf("%v", [p.target]) if is_object(p)

port_item(p) := sprintf("%v", [p]) if not is_object(p)

# the short syntax without its protocol, ${…} as one word: [address, host port, container port], the last ones
# present; an IPv6 address is in brackets
port_parts(p) := split(regex.replace(regex.replace(split(sprintf("%v", [p]), "/")[0], `\$\{[^}]*\}`, "VAR"), `^\[[^\]]*\]`, "IPV6"), ":") if not is_object(p)

port_address(p) := p.host_ip if {
	is_object(p)
	p.host_ip != ""
}

port_address(p) := port_parts(p)[0] if {
	not is_object(p)
	count(port_parts(p)) == 3
	port_parts(p)[0] != "IPV6"
}

port_address(p) := regex.find_all_string_submatch_n(`^\[([^\]]*)\]`, sprintf("%v", [p]), 1)[0][1] if {
	not is_object(p)
	startswith(sprintf("%v", [p]), "[")
}

every_interface(p) if not port_address(p)

every_interface(p) if port_address(p) in {"0.0.0.0", "::"}

# a range (3000-3005): its first port
port_target(p) := split(sprintf("%v", [p.target]), "-")[0] if is_object(p)

port_target(p) := split(port_parts(p)[count(port_parts(p)) - 1], "-")[0] if not is_object(p)

port_published(p) := split(sprintf("%v", [p.published]), "-")[0] if {
	is_object(p)
	p.published
}

port_published(p) := "" if {
	is_object(p)
	not p.published
}

port_published(p) := split(port_parts(p)[count(port_parts(p)) - 2], "-")[0] if {
	not is_object(p)
	count(port_parts(p)) > 1
}

port_published(p) := "" if {
	not is_object(p)
	count(port_parts(p)) == 1
}

# what a database, a queue, a cache, a search engine or the container engine listens on: what nobody outside the host
# is meant to reach
data_ports := {
	"1433", "1521", "2181", "2375", "2376", "2379", "3306", "5432", "5672", "5984", "6379", "7474", "7687", "8086",
	"8123", "9042", "9092", "9200", "9300", "11211", "15672", "27017", "27018",
}
