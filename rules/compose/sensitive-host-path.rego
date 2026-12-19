# METADATA
# title: A Compose service mounts a sensitive host path
# description: "The host's root, /etc, /root, /proc, /sys, /boot, the engine's state or a home's keys (~/.ssh, ~/.aws, ~/.kube) give the container the host's secrets and settings to read, and to change unless read-only: written, they are root on the host."
# related_resources:
# - https://docs.docker.com/reference/compose-file/services/#volumes
# custom:
#   id: SB-COMPOSE-0007
#   avd_id: SB-COMPOSE-0007
#   severity: HIGH
#   short_code: no-sensitive-host-path
#   recommended_action: "Mount only the files the service needs, from a folder of the project or a named volume; what must come from the host, read-only (:ro) and as narrow as it can be."
#   input:
#     selector:
#     - type: yaml
#   schemas:
#   - input: schema["compose"]
package scanboard.compose.sensitive_host_path

import data.lib.scanboard.compose
import rego.v1

# the short syntax, "SOURCE:TARGET[:MODE]"
source(v) := split(v, ":")[0] if is_string(v)

# the long syntax, {type: bind, source: …}
source(v) := v.source if is_object(v)

mode(v) := " read-only" if read_only(v)

mode(v) := "" if not read_only(v)

read_only(v) if {
	is_string(v)
	parts := split(v, ":")
	count(parts) > 2
	"ro" in split(parts[count(parts) - 1], ",")
}

read_only(v) if {
	is_object(v)
	compose.truthy(v.read_only)
}

home := `(~|\$HOME|\$\{HOME\}|/home/[^/]+|/Users/[^/]+)`

# the host's root, a home, the runtime folders (the engine's socket is SB-COMPOSE-0002's)
sensitive(path) if regex.match(sprintf(`^(/|/home|/Users|/run|/var/run|/dev|%s)/?$`, [home]), path)

# a system folder or what's under it; the time zone files every image mounts aren't
sensitive(path) if {
	regex.match(`^(/etc|/root|/proc|/sys|/boot|/var/lib/(docker|containerd|kubelet))(/|$)`, path)
	not regex.match(`^/etc/(localtime|timezone)$`, path)
}

# a home's keys
sensitive(path) if regex.match(sprintf(`^%s/\.(ssh|aws|azure|kube|docker|gnupg|config/gcloud)(/|$)`, [home]), path)

deny contains res if {
	some [name, svc] in compose.services
	some v in compose.list(svc, "volumes")
	path := source(v)
	sensitive(path)
	res := result.new(sprintf("service %q mounts the host's %s%s", [name, path, mode(v)]), compose.cause_item(name, "volumes", path))
}
