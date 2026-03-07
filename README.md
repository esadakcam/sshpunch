# sshpunch

`sshpunch` is a lightweight reverse SSH TCP tunnel in Go, designed for SSH access in hole-punching style deployments (NAT/firewall traversal via an outbound client connection).

It has two binaries:

- `cmd/server`: public-facing endpoint that accepts SSH connections.
- `cmd/client`: outbound agent that connects to the server and forwards traffic to a local SSH target (usually `127.0.0.1:22`).

## Important

Running sshpunch exposes your machine's SSH daemon to the internet. At a minimum, disable password and keyboard-interactive authentication and allow only public-key authentication.

## How It Works

The server and client keep one persistent framed TCP tunnel. This lets the client initiate outbound connectivity and keep the path open for inbound SSH sessions through the server.

Each incoming SSH connection is assigned a unique `StreamID`. Frames (`OPEN_SSH`, `SSH_DATA`, `SSH_CLOSE`) carry that `StreamID`, so multiple SSH sessions can be multiplexed concurrently over the same client tunnel.

High-level flow:

1. SSH user connects to server `--ssh-addr`.
2. Server allocates `StreamID` and sends `OPEN_SSH(StreamID)` to client.
3. Client opens local TCP connection to `--target-addr` and binds it to `StreamID`.
4. Data in both directions is exchanged as `SSH_DATA(StreamID, payload)`.
5. Closing one stream sends `SSH_CLOSE(StreamID)` and does not affect other active streams.

## Run

### 1. Start server

```bash
go run ./cmd/server --client-addr :9000 --ssh-addr :2222 --psk "change-me"
```

### 2. Start client (on machine with access to target sshd)

```bash
go run ./cmd/client --server-addr <SERVER_IP>:9000 --target-addr 127.0.0.1:22 --psk "change-me"
```

### 3. Connect through tunnel

```bash
ssh -p 2222 <user>@<SERVER_IP>
```

Multiple SSH connections can be opened in parallel; each will use a separate stream.

## Configuration

Server:

- `--client-addr` or `SSHPUNCH_CLIENT_ADDR` (default `:9000`)
- `--ssh-addr` or `SSHPUNCH_SSH_ADDR` (default `:2222`)
- `--keepalive-timeout` (default `30s`)
- `--psk` or `SSHPUNCH_PSK` (required)

Client:

- `--server-addr` or `SSHPUNCH_SERVER_ADDR` (required)
- `--target-addr` or `SSHPUNCH_TARGET_ADDR` (default `127.0.0.1:22`)
- `--keepalive` (default `10s`)
- `--psk` or `SSHPUNCH_PSK` (required)

## Test

```bash
go test ./...
```

## Notes

- Server and client must run compatible protocol versions. If frame format changes, deploy both together.
- Handshake authentication now uses PSK challenge-response (`AUTH_CHALLENGE`/`AUTH_RESPONSE`) with random nonce and HMAC-SHA256 proof.
- Transport payload is still raw TCP bytes (suitable for SSH); for confidentiality/integrity in transit, run this over a secure network or add transport encryption.
