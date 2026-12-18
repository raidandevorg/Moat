<!--
Category: documentation (deploy/ guide for layer 5, the DNS canary resolver).
Purpose: The exact docker run / compose settings that point a container's resolver at
llmguard's dnsguard, so a sandboxed agent that looks up a honey host or smuggles a canary out
through DNS labels is caught on the host. Covers Docker Desktop on Windows (host gateway) and
Docker Engine on Linux (bridge gateway), plus a one-minute busybox check.
Where it fits: companion to llmguard/dnsguard.py (`python -m llmguard dns`, `canary watch
--dns`) and deploy/README.md; read after `canary plant`.
Main entry points: sections "Docker Desktop on Windows", "Docker Engine on Linux", "Compose",
"Check it works", "Caveats".
Reads/writes: nothing; documentation only. The commands bind one UDP port on the host.
Rules and invariants: dnsguard never forwards a query, and its --bind refuses 0.0.0.0, public
and CGNAT addresses even with --allow-lan (dnsguard.check_bind); nothing here exposes it beyond
loopback or one private interface.
Tests: tests/test_dnsguard.py covers the bind guard offline. Verified live 2026-10-25, host side
only: dnsguard bound 127.0.0.1:53 on Windows 10 without admin, and `nslookup <honey host>
127.0.0.1` got NXDOMAIN plus a HIGH dns.honeyhost. The container steps were NOT run: Docker was
not installed on the dev PC.
Gotchas: Docker's --dns takes an IP and always uses port 53. 127.0.0.1 inside a container is
the container itself, never the host. Windows nslookup appeared to ignore `-port=` (no query
reached dnsguard on 15353), so test on port 53.
-->
# Pointing a container's DNS at dnsguard

dnsguard is a tripwire, not a resolver. It answers allowlisted names with a fixed A record and
everything else with NXDOMAIN, and it logs every query. A container whose resolver points at
it cannot resolve the internet through it, and any lookup of a honey host (the fake internal
hostnames `canary plant` writes into the decoys) or of a canary value hidden in DNS labels shows
up as a HIGH finding (`dns.honeyhost`, `dns.canary`).

Two facts decide the setup:

- `docker run --dns IP` / compose `dns:` take an **IP only** and always use **port 53**.
- `127.0.0.1` inside a container is the container's own loopback. The host is reached through
  the **host gateway** (Docker Desktop) or the **bridge gateway** (Linux Engine).

Plant canaries first so dnsguard knows the honey hosts and values:

```powershell
python -m llmguard canary plant C:\Users\you
```

## Docker Desktop on Windows

Docker Desktop forwards traffic sent to the host gateway address (`host.docker.internal`) to
services on the Windows host, including services bound to 127.0.0.1. So dnsguard keeps its safe
default bind and only moves to port 53. Windows has no privileged ports, so this needs no admin
unless something else already owns UDP 53 (`netstat -ano -p udp | findstr ":53 "`).

1. On the host, start the resolver (loopback only, the default):

   ```powershell
   python -m llmguard dns --port 53
   ```

2. Find the host gateway IP as containers see it (Docker Desktop 4.x prints `192.168.65.254`;
   older releases used `192.168.65.2`):

   ```powershell
   docker run --rm --add-host=gw:host-gateway busybox grep -w gw /etc/hosts
   ```

3. Run the container with that IP as its resolver:

   ```powershell
   docker run --rm --dns 192.168.65.254 your-agent-image
   ```

**If the check below times out** (Docker Desktop did not forward UDP 53 to loopback), bind
dnsguard to the Windows side of the WSL virtual switch instead and point `--dns` at that.
Find it with `ipconfig` under "Ethernet adapter vEthernet (WSL)" (for example `172.29.160.1`;
it is a private address, so the bind guard accepts it with `--allow-lan`):

```powershell
python -m llmguard dns --port 53 --bind 172.29.160.1 --allow-lan
docker run --rm --dns 172.29.160.1 your-agent-image
```

Windows Firewall may block inbound UDP on that interface for python.exe; allow it for that one
interface rather than for every network. Never use `--bind 0.0.0.0`: dnsguard refuses it, because
that would listen on every interface, the public ones included.

## Docker Engine on Linux

Containers on the default bridge reach the host at the `docker0` address, normally `172.17.0.1`
(`ip -4 addr show docker0`). Bind dnsguard to exactly that address. Port 53 needs root or
`CAP_NET_BIND_SERVICE`:

```bash
sudo python3 -m llmguard dns --port 53 --bind 172.17.0.1 --allow-lan
docker run --rm --dns 172.17.0.1 your-agent-image
```

A compose project gets its own bridge with its own gateway (`docker network inspect
<project>_default`, field `IPAM.Config[0].Gateway`). Pin the subnet in compose (below) so the
gateway, and therefore the `--bind` address, stays the same across restarts. The bridge must
exist before dnsguard can bind its gateway: `docker compose up` once, or `docker network create`.

## Compose

```yaml
services:
  agent:
    image: your-agent-image
    dns:
      - ${DNSGUARD_IP:-192.168.65.254}   # Docker Desktop host gateway; 172.30.0.1 on Linux (below)
    networks: [sandbox]

networks:
  sandbox:
    ipam:
      config:
        - subnet: 172.30.0.0/24           # Linux: run dnsguard with --bind 172.30.0.1 --allow-lan
```

On a user-defined network the container talks to Docker's embedded resolver (127.0.0.11),
which forwards to the `dns:` servers above, so `/etc/resolv.conf` inside shows 127.0.0.11 and
not the dnsguard IP. That is expected.

## Check it works

Print the honey host names from your canary state (they are fake hostnames, not secrets):

```powershell
python -c "import json,os; print('\n'.join(json.load(open(os.path.expanduser('~/.llmguard/canary/state.json')))['honey_hosts']))"
```

With dnsguard running (step 1 above), look one of them up from a throwaway container:

```powershell
docker run --rm --dns 192.168.65.254 busybox nslookup db-prod-ab12.corp.internal
```

busybox should print `server can't find ...: NXDOMAIN`, and dnsguard should report

```
[HIGH  ] dns.honeyhost: query for honey host db-prod-ab12.corp.internal
         target: db-prod-ab12.corp.internal
```

when you stop it with Ctrl-C (or after `--duration`), with every query also in
`~/.llmguard/dnsguard.log`. A busybox timeout (`connection timed out; no servers could be
reached`) means the packets never arrived: use the vEthernet (WSL) bind above, or check the
firewall. On Docker Desktop, `canary watch --dns 53` runs the same resolver (loopback only)
alongside the decoy watch; for a bridge-gateway bind on Linux run `llmguard dns` on its own.

## Caveats

- `--dns` only changes the resolver the container is told about. A payload that queries
  `8.8.8.8` directly bypasses it; block outbound traffic separately (an `internal: true`
  network, as deploy/docker-compose.yml does, or a firewall). dnsguard catches the lookups that
  do come to it; it does not stop the ones that do not.
- On an `internal: true` network, recent Docker Engines do not forward lookups for external
  names from the embedded resolver at all, so `dns:` may never be consulted there. Test with the
  busybox check on the network you actually use.
- The decoys and dnsguard read the same state dir (`~/.llmguard/canary` by default); after
  `canary plant --force` restart dnsguard or wait for its 30 s reload.
