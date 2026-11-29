# Catecash local action server

An operator-controlled service on each Linux node. It detects the host from
`/etc/hostname`, checks `EXPECTED_HOST`, and exposes three actions over a
root-only Unix socket:

| Action | Effect |
| --- | --- |
| `block` | Drop inbound packets from a public IP or range until explicitly unblocked. |
| `temp-block` | Drop inbound packets for `seconds` (1–2,592,000), then unblock. |
| `unblock` | Remove the matching block owned by this server; repeated calls are safe. |

The `ip` field accepts a single address (`79.117.81.86`), a CIDR
(`79.117.0.0/16`), or an inclusive range
(`79.117.81.86-79.117.255.255`). Each request is limited to 65,536 addresses.
`79.117.0.0/16` covers every address from `79.117.0.0` through
`79.117.255.255`; the explicit range starts at `79.117.81.86`.

The service owns only the `inet catecash_actions` nftables table. Its
prerouting hook drops matching inbound packets before DNAT, covering host
listeners and traffic forwarded to containers. It does not modify UFW or
Hetzner Cloud firewall rules. On the current network, shared cloud firewalls
have allow rules rather than per-source deny rules, so changing them for an
individual IP would affect other nodes. This service acts at the host
firewall. It cannot stop packets before they reach the VM.

SQLite stores the requested state in `data/`. On startup, the server removes
expired entries and rebuilds its nft sets from that state. A one-second
expiry loop removes temporary blocks while the service runs. If it is down,
temporary blocks may remain until the service restarts. Back up the database
with the container stopped or using SQLite's backup API.

## Run on a Linux node

Requires Docker Compose, host networking, and a kernel with nftables. The
service runs as a container with `NET_ADMIN` in the host network namespace;
operators with access to its socket can change the host firewall. Keep the
socket directory root-only. Docker Desktop on macOS does not provide access
to the Mac host firewall, so use the Python tests for local development.

```sh
sudo install -d -m 0700 /run/catecash-actions
mkdir -p data
printf 'EXPECTED_HOST=%s\n' "$(cat /etc/hostname)" > .env
docker compose up --build -d
docker compose logs action-server
```

Run commands on the host as root (or through `sudo`):

```sh
sudo curl --unix-socket /run/catecash-actions/action.sock -H 'Content-Type: application/json' \
  -d '{"ip":"8.8.8.8","reason":"operator review"}' http://localhost/v1/block
sudo curl --unix-socket /run/catecash-actions/action.sock -H 'Content-Type: application/json' \
  -d '{"ip":"79.117.81.86-79.117.255.255","seconds":900,"reason":"cool off"}' http://localhost/v1/temp-block
sudo curl --unix-socket /run/catecash-actions/action.sock -H 'Content-Type: application/json' \
  -d '{"ip":"79.117.81.86-79.117.255.255"}' http://localhost/v1/unblock
sudo curl --unix-socket /run/catecash-actions/action.sock -H 'Content-Type: application/json' \
  -d '{"ip":"79.117.0.0/16","reason":"operator review"}' http://localhost/v1/block
sudo curl --unix-socket /run/catecash-actions/action.sock http://localhost/v1/blocks
```

These IPs are syntax examples. Before applying a real block, inspect the
source and confirm it is not an operator access IP or a named peer. The API
rejects private, loopback, link-local, and other non-global addresses. It
accepts one target per request. To remove a range block, pass the same range
or CIDR to `unblock`; unblocking one IP inside a blocked range does not create
an exception. Inspect firewall state with
`sudo nft list table inet catecash_actions`.

Stopping the container leaves active nft rules in place. To remove every
rule owned by the service after stopping it, run
`sudo nft delete table inet catecash_actions`; retained SQLite state will
restore unexpired blocks if the service starts again.

## Test

```sh
python3 -m unittest -v
```
