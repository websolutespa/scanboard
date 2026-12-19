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
