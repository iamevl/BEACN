# BEACN Linux Agent v0.7.1

Initial target platforms:

- Debian 12
- Ubuntu
- Raspberry Pi OS
- x86-64 and ARM64

## Endpoints

- `/status`
- `/hardware`
- `/docker`
- `/health`

The service listens on TCP 8767 and supervises an iperf3 server on TCP 5201.

## Install

```bash
sudo ./install.sh
```

## Verify

```bash
systemctl status beacn-agent --no-pager
curl http://127.0.0.1:8767/health
curl http://127.0.0.1:8767/docker
```

## Configuration

`/etc/beacn-agent/config.json`

The initial release runs as root so it can read the local Docker socket. The API
is intended for trusted LANs. Set `api_token` before exposing it beyond the LAN.

## Physical-drive collection foundation

The agent status contract now has an additive `storage` envelope and explicit
`storage_inventory` and `smart_health` capability names. Both capabilities are
disabled by default in the example configuration, so this release does not
inspect local disks or invoke `smartctl` unless an operator explicitly enables
both settings on a test agent.

When enabled, the collector discovers whole devices from `/sys/block`, creates
only allow-listed `/dev` paths locally, and invokes this fixed command without
a shell:

```text
<approved system smartctl path> --all --json=V --quiet=veryquiet <generated /dev path>
```

The command has an eight-second timeout and a 512 KiB combined per-stream
output limit. No alternate device type, arbitrary path, SSH command, or raw
smartctl output is exposed. A Linux agent normally runs as root today because
of its existing Docker-socket requirement; future deployment should grant the
least privilege needed for smartctl/device access and validate that policy on
the target distribution.

Collector outcomes use the Phase 1 envelope: `success`, `unsupported`,
`permission_denied`, or `failed`, with explicit reason codes for
`collector_missing`, `timeout`, and `malformed`. The existing filesystem
`disks` field remains unchanged and continues to represent mounted volumes.
