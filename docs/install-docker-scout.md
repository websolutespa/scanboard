# Installing and upgrading Docker Scout

The `image` check runs `docker scout cves`, a Docker CLI plugin, beside Trivy (without the plugin, Trivy runs alone and
the result says so). It isn't open source: it's released under the
[Docker Subscription Service Agreement](https://www.docker.com/legal/docker-subscription-service-agreement/), like
Docker Desktop (see [Requirements and licences](../README.md#requirements-and-licences)). It needs a Docker account:
sign in with `docker login`.

**With Docker Desktop** (Windows, macOS, Linux), Scout is already installed and updates with Docker Desktop. Its
vulnerability data comes from Docker's servers, not from the plugin, so a plugin a release or two behind still sees
today's advisories. The scripts below are for a newer plugin than Docker Desktop's, or for Docker Engine without
Docker Desktop.

They install the latest release of the plugin, or upgrade to it, and do nothing when it's already the latest: run the
same script again to upgrade. They need the [GitHub CLI](https://cli.github.com/), signed in (`gh auth login`).

## Windows (PowerShell)

Installs into `%USERPROFILE%\.docker\cli-plugins`, which the Docker CLI searches before Docker Desktop's plugins: this
copy is used from then on, and Docker Desktop's updates no longer change it. Delete
`%USERPROFILE%\.docker\cli-plugins\docker-scout.exe` to go back to Docker Desktop's.

```powershell
$repo    = 'docker/scout-cli'
$plugins = Join-Path $(if ($env:DOCKER_CONFIG) { $env:DOCKER_CONFIG } else { "$env:USERPROFILE\.docker" }) 'cli-plugins'
$arch    = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
$current = [regex]::Match("$(docker scout version 2>$null)", 'version:?\s*v(\d+\.\d+\.\d+)').Groups[1].Value
$latest  = [regex]::Match("$(gh release view --repo $repo --json tagName -q .tagName 2>$null)", '\d+\.\d+\.\d+').Value
if (-not $latest) {
  Write-Warning 'Could not read the latest release: is gh installed and signed in (gh auth login)?'
} elseif ($current -ne $latest) {
  Write-Host "docker scout: $(if ($current) { $current } else { 'not installed' }) -> $latest"
  $zip = "docker-scout_${latest}_windows_$arch.zip"
  $tmp = Join-Path ([IO.Path]::GetTempPath()) "docker-scout-$latest" # not $env:TEMP: its 8.3 form breaks Remove-Item
  New-Item -ItemType Directory -Force $tmp | Out-Null
  gh release download --repo $repo -p $zip -D $tmp --clobber
  if ($LASTEXITCODE -eq 0) { tar -xf "$tmp\$zip" -C $tmp }
  if ($LASTEXITCODE -eq 0 -and (Test-Path "$tmp\docker-scout.exe")) {
    New-Item -ItemType Directory -Force $plugins | Out-Null
    Copy-Item "$tmp\docker-scout.exe" "$plugins\docker-scout.exe" -Force
  }
  Remove-Item -Recurse -Force $tmp
}
docker scout version | Select-String '^version'
```

## Linux and macOS (bash)

Installs into `~/.docker/cli-plugins`. On macOS with Docker Desktop, keep Docker Desktop's plugin: it links its own into
that folder.

```bash
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) PLATFORM=linux_amd64 ;;
  Linux-aarch64 | Linux-arm64) PLATFORM=linux_arm64 ;;
  Darwin-x86_64) PLATFORM=darwin_amd64 ;;
  Darwin-arm64) PLATFORM=darwin_arm64 ;;
  *) PLATFORM= && echo "No Docker Scout build for $(uname -sm)" >&2 ;;
esac
PLUGINS=${DOCKER_CONFIG:-$HOME/.docker}/cli-plugins
CURRENT=$(docker scout version 2>/dev/null | grep -oE 'version:? *v[0-9]+\.[0-9]+\.[0-9]+' | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
LATEST=$(gh release view --repo docker/scout-cli --json tagName -q .tagName 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
if [ -z "$LATEST" ]; then
  echo "Could not read the latest release: is gh installed and signed in (gh auth login)?" >&2
elif [ -n "$PLATFORM" ] && [ "$CURRENT" != "$LATEST" ]; then
  echo "docker scout: ${CURRENT:-not installed} -> $LATEST"
  TMP=$(mktemp -d)
  gh release download --repo docker/scout-cli -p "docker-scout_${LATEST}_${PLATFORM}.tar.gz" -D "$TMP" \
    && tar -xzf "$TMP/docker-scout_${LATEST}_${PLATFORM}.tar.gz" -C "$TMP" \
    && mkdir -p "$PLUGINS" \
    && install -m 755 "$TMP/docker-scout" "$PLUGINS/docker-scout"
  rm -rf "$TMP"
fi
docker scout version | grep '^version'
```

## Check

```bash
scanboard doctor
```

The `docker scout` line shows the version in use. `docker info` lists every plugin with the file it runs from.
