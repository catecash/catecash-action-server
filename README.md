# Catecash local action server

An operator-controlled service on each Linux node. It detects the host from
`/etc/hostname`, checks `EXPECTED_HOST`, and exposes actions over a
root-only Unix socket:

| Action | Effect |
| --- | --- |
| `block` | Drop inbound packets from a public IP or range until explicitly unblocked. |
| `temp-block` | Drop inbound packets for `seconds` (1–2,592,000), then unblock. |
| `unblock` | Remove the matching block owned by this server; repeated calls are safe. |
| `reboot` | Ask Hetzner Cloud to gracefully reboot a selected server. |

`GET /v1/servers` lists the Hetzner Cloud servers in the token's project with
their IDs, names, status, and public IPv4 address. `POST /v1/reboot` requires
both the numeric ID and exact name so an operator can verify the target before
restarting it. A successful response contains the Hetzner action ID and its
initial status; the reboot is asynchronous. This is for Hetzner Cloud servers,
not dedicated servers or Storage Boxes. If the target node is unreachable, use
the socket on a different healthy node running this service.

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
# Provision a dedicated Hetzner Cloud token in a root-restricted file outside
# this repository and outside the Docker build context.
sudo install -d -m 0700 /etc/catecash-actions
sudo install -m 0600 /path/to/hetzner-token /etc/catecash-actions/hetzner_api_key
printf 'EXPECTED_HOST=%s\nHETZNER_API_KEY_FILE=/etc/catecash-actions/hetzner_api_key\n' "$(cat /etc/hostname)" > .env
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
sudo curl --unix-socket /run/catecash-actions/action.sock http://localhost/v1/servers
sudo curl --unix-socket /run/catecash-actions/action.sock -H 'Content-Type: application/json' \
  -d '{"server_id":123456,"name":"exact-server-name"}' http://localhost/v1/reboot
```

The reboot endpoint uses the token mounted read-only at
`/run/secrets/hetzner_api_key`. The token must have write access to the Hetzner
project containing the target server. Keep the host token file restricted to
root, and give socket access only to operators authorized to restart any server
in that project. Do not put the token in `.env`, container environment
variables, images, or the repository. The `reboot` action asks the guest OS to
restart gracefully; use Hetzner's separate reset action for an unresponsive
guest.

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
