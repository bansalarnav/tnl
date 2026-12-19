# tnl

Expose a local HTTP service through your own public `tnld` server. The public endpoint uses HTTPS. Fully end to end encrypted.

## Benchmarks

Real-WAN comparison (3-rep median, 0 errors) against self-hosted OpenTunnel (`0.6.1`, ~13 ms WAN RTT, 743 Mbps raw TCP ceiling) and Cloudflare Quick Tunnels (`cloudflared 2026.11.2`, ~7.6 ms RTT to edge):

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="benchmarks/charts/throughput-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="benchmarks/charts/throughput-light.svg" />
  <img alt="Bulk payload throughput comparison: tnl vs OpenTunnel vs Cloudflare" src="benchmarks/charts/throughput-light.svg" />
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="benchmarks/charts/cpu-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="benchmarks/charts/cpu-light.svg" />
  <img alt="Client CPU cost per 100 MiB comparison: tnl vs OpenTunnel vs Cloudflare" src="benchmarks/charts/cpu-light.svg" />
</picture>

## Installation

Install the latest release on Linux or macOS:

Client:
```sh
curl -fsSL https://raw.githubusercontent.com/bansalarnav/tnl/main/install.sh | sh
```

Server:
```sh
curl -fsSL https://raw.githubusercontent.com/bansalarnav/tnl/main/install.sh | sh -s -- --server
```

### Build from source

Rust users can install either package directly from GitHub:

```sh
cargo install --git https://github.com/bansalarnav/tnl tnlc
cargo install --git https://github.com/bansalarnav/tnl tnld
```

## Setup

### 1. Set up the public server

The server needs Linux with systemd, a public IP address, and TCP port 443 open. Run the installer as the non-root user that should own the configuration:

```sh
curl -fsSL https://raw.githubusercontent.com/bansalarnav/tnl/main/install.sh | sh -s -- --server
```

Setup detects the server's public IP and defaults to a free `nip.io` domain. If you use your own domain, add the DNS records printed by the command. Certificate issuance and tunnel traffic require public TCP port 443 to reach the configured listen port. Re-running the server installer upgrades the binaries and restarts the configured service.

The server setup also configures `tnlc` for the same user automatically. This means the server machine can expose its own local ports immediately, for example with `tnlc expose 3000`. Re-running the installer also adds this configuration to servers installed with an older version.

Create credentials for a client:

```sh
tnld invite-client my-laptop
```

Copy the `tnl-login-v1...` value it prints.

### 2. Set up the local client

Install tnl on the local machine, then log in with the invitation from the server:

```sh
tnlc login 'tnl-login-v1...'
```

## Usage

If the local app is running on port 3000, expose it with:

```sh
tnlc expose 3000
```

The client prints the public HTTPS URL once it is ready. To request a memorable subdomain, add a name:

```sh
tnlc expose 3000 --name my-app
```

`tnlc` uses raw TCP data sockets. The data path relies on the visitor's end-to-end TLS and does not
add another encryption layer. HTTPS control sessions remain encrypted, and raw data sockets use
challenge-response authentication.

Keep this command running while the tunnel is in use. Manage the server with systemd:

```sh
sudo systemctl status tnld.service
sudo systemctl restart tnld.service
sudo systemctl stop tnld.service
sudo journalctl -u tnld.service -f
```

## Project structure

The relay and node are libraries, so tunnels can be embedded in other programs. The command-line
tools are thin wrappers around them.

- `tnl-core` in `core/`: the wire protocol, multiplexed control sessions, and data transport
  handshake shared by both sides
- `tnl-relay` in `relay/`: the public relay. It serves the registration API, routes visitors by TLS
  server name without decrypting them, and pools nodes' data transports. Authentication and TLS
  certificates are supplied by the embedder.
- `tnl-node` in `node/`: registers a tunnel, keeps it connected, and hands each visitor connection
  to a `Handler`. `ForwardTls` is a handler that obtains a Let's Encrypt certificate through the
  tunnel and forwards to a local port.
- `tnld`: the server command. It adds config files, client invitations, and ACME for the API hostname.
- `tnlc`: the client command

## Limitations

tnl currently does not work with any arbitary TCP protocol. For it to work, the protocol first must establish TLS with a `ClientHello` packet. A lot of protocols now allow you configure the connection so it works this way. For example, adding `sslnegotiation=direct` to your PostgreSQL connection string works.
