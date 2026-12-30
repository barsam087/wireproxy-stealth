# wireproxy with WireGuard-over-TLS ("Stealth") transport

This repository is a patched build of
[`windtf/wireproxy`](https://github.com/windtf/wireproxy) that adds Proton
VPN-style WireGuard-over-TLS ("Stealth") transport, for use on networks where
**UDP is blocked**.

Upstream wireproxy only supports WireGuard over UDP. Proton's WireGuard
endpoint (for example `xxx.xxx.xxx.xxx:xxxx` in a Proton VPN config) listens on
UDP, so the handshake times out when UDP is blocked. The same server is
reachable on **TCP 443** and speaks Proton's "Stealth" transport: WireGuard
packets carried inside TLS using TunSafe-style framing. The patch below teaches
wireproxy that transport.

Upstream base: `windtf/wireproxy` master at commit
`e00074911d2e8b23bac6b74703fa1a2b522cff2b` (v1.0.8-dev).

---

## Protocol background

Proton's TCP/TLS WireGuard transport wraps the normal WireGuard datagrams in
two layers:

1. **TLS** on TCP 443. The server accepts a TLS handshake with a public SNI
   (a real-looking domain from Proton's list) and a self-signed/opaque
   certificate, so certificate verification is disabled client-side.
2. **TunSafe framing** inside the TLS stream. Each WireGuard packet is
   prefixed with a 2-byte big-endian header:
   - bits `[15:14]` = frame type: `0b00` normal (full WireGuard packet),
     `0b10` data (WireGuard data packet with its 16-byte header stripped)
   - bits `[13:0]` = payload length (max 16383)

   For `0b10` frames the receiver reconstructs the stripped 16-byte
   WireGuard data header (receiver index + incrementing counter) from the
   previously seen packet. This saves 14 bytes per packet so a full-MTU
   packet still fits in a single TCP segment.

The stream is bidirectional and order-preserving, so exactly one TLS
connection carries all WireGuard traffic for the peer.

---

## Changes made to wireproxy

Only four files differ from upstream: one new file and three small
modifications. Upstream's existing tunnels, DNS handling, health endpoint,
and proxy implementations are unchanged.

### 1. `stealth_bind.go` (new file)

Implements a `conn.Bind` for wireguard-go that sends/receives WireGuard
packets over the TLS + TunSafe transport.

**TunSafe framing**

- `tunSafeState` tracks the last sent/received WireGuard data prefix and
  counter per direction.
- `wgToTunSafe` / `wgToTunSafeNormal` / `wgToTunSafeData` convert an
  outgoing WireGuard packet into a normal or shortened data frame.
- `prepareWgPacket` / `onRecvPacket` / `parseTunSafeHeader` parse incoming
  frames and reconstruct the stripped header for data frames.
- `frameWriter` and `frameReader` provide mutex-protected packet I/O over
  an `io.Writer` / `io.Reader` (the TLS connection).

**TLS bind (`stealthBind`)**

- Implements wireguard-go's `conn.Bind` interface:
  `Open`, `Close`, `SetMark`, `Send`, `ParseEndpoint`, `BatchSize`.
- `NewStealthBind(serverAddr, sni)` takes the peer endpoint (`IP:port`,
  e.g. `134.82.75.136:443`) and an optional SNI. If SNI is empty it is
  derived deterministically from the server IPv4 address.
- `Open` is lazy, like Proton's implementation: it does not connect until
  the first packet is sent or received. `SetMark` is a no-op.
- `dialLocked` dials TCP with a 10 s timeout, disables Nagle, enables
  keepalive, then upgrades to TLS with:
  - `InsecureSkipVerify: true` (server uses a non-public/self-signed cert)
  - `ServerName: <SNI>`
  - `MinVersion: TLS 1.2`
  - 10 s handshake deadline
- `BatchSize()` returns `1` because TCP/TLS is a sequential stream.
- `stealthEndpoint` implements `conn.Endpoint` for the WireGuard peer.

**Reconnect handling (differs from the reference pVPN implementation)**

- The receive function runs an internal loop: on a read error it drops the
  connection and retries every 500 ms until `Close` is called, instead of
  returning an error and permanently killing wireguard-go's receive
  goroutine. It returns `net.ErrClosed` only once the bind is closed.
- `Send` retries once after a write failure by re-dialing the TLS
  connection.
- `Close` marks the bind closed and closes the active connection;
  wireguard-go may reopen the bind again (e.g. during endpoint updates),
  which resets the closed flag.

**SNI generation**

- `stealthSNIDomains` contains the 29 domains Proton's client uses for
  camouflage SNI (Google, Microsoft, Cloudflare, GitHub, Amazon, etc.).
- `generateStealthSNI(host)` picks `(ip[2]*256 + ip[3]) % len(list)` for
  IPv4 addresses, matching pVPN's deterministic selection. For
  `134.82.75.136` this resolves to `s3.amazonaws.com`.
- Can be overridden per config with `StealthSNI`.

References used while writing this: ProtonVPN's `wireguard-tunnel-tcp.dll`
(bundled with Proton VPN for Windows 5.1.10, a wireguard-go fork using
TunSafe's `StdNetBindTcp`), TunSafe's `docs/WireGuard TCP.txt`, and the
open-source Linux client [`YourDoritos/pVPN`](https://github.com/YourDoritos/pVPN)
(`internal/stealth/framing.go`, `tlsbind.go`, `stealth.go`).

### 2. `config.go`

- `DeviceConfig` gained two fields:

  ```go
  Stealth    bool
  StealthSNI string
  ```

- `ParseInterface` reads two new optional `[Interface]` keys:

  ```go
  if sectionKey, err := section.GetKey("Stealth"); err == nil {
      value := strings.ToLower(strings.TrimSpace(sectionKey.String()))
      device.Stealth = value == "true" || value == "yes" || value == "1" || value == "on"
  }

  if sectionKey, err := section.GetKey("StealthSNI"); err == nil {
      device.StealthSNI = strings.TrimSpace(sectionKey.String())
  }
  ```

No other config parsing was changed. The new keys work with `--configtest`.

### 3. `wireguard.go`

`StartWireguard` previously always used `conn.NewDefaultBind()` (UDP). It
now chooses the bind based on `deviceConfig.Stealth`:

```go
var bind conn.Bind = conn.NewDefaultBind()
if deviceConf.Stealth {
    var serverAddr string
    for _, peer := range deviceConf.Peers {
        if peer.Endpoint != nil {
            serverAddr = *peer.Endpoint
            break
        }
    }
    if serverAddr == "" {
        return nil, fmt.Errorf("Stealth requires a peer Endpoint")
    }
    stealthBind, err := NewStealthBind(serverAddr, deviceConf.StealthSNI)
    if err != nil {
        return nil, err
    }
    bind = stealthBind
}
dev := device.NewDevice(tun, bind, device.NewLogger(logLevel, ""))
```

When `Stealth` is not set, behaviour is identical to upstream.

### 4. `cmd/wireproxy/main.go`

wireproxy sandboxes itself with Landlock. Previously `lockNetwork` only
allowed **inbound** TCP binds on proxy ports (plus explicit tunnel targets),
so the new outbound TLS dial to the Stealth endpoint failed with
`connect: permission denied` inside the sandbox.

- `lockNetwork` now takes the parsed `*wireproxy.Configuration` instead of
  `conf.Routines`.
- If `conf.Device.Stealth` is true, the port of the first peer `Endpoint`
  is added as `landlock.ConnectTCP(port)` so the TLS transport may dial
  out. Bind rules for SOCKS5/HTTP/SNI/health ports are unchanged.
- Call site updated: `lockNetwork(conf.Routines, info)` →
  `lockNetwork(conf, info)`.

No other sandboxing (pledge, path restrictions, TLS file allowances) was
modified.

---

## Configuration

Add `Stealth = true` under `[Interface]` and point the peer `Endpoint` at
the server's **TCP** entry point (`ip:443`) instead of its UDP port.

### New `[Interface]` options

| Key | Values | Default | Description |
| --- | --- | --- | --- |
| `Stealth` | `true`/`yes`/`1`/`on` | `false` | Tunnel WireGuard over TLS instead of UDP |
| `StealthSNI` | domain name | auto | TLS SNI override; auto-picked from the server IPv4 |

Example `[Interface]` / `[Peer]` pair:

```ini
[Interface]
Address = 10.2.0.2/32
PrivateKey = <private key>
DNS = 10.2.0.1
Stealth = true
# StealthSNI = s3.amazonaws.com   # optional; auto-derived when omitted

[Peer]
PublicKey = <public key>
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 134.82.75.136:443
```

When `Stealth = true`, the peer `Endpoint` must be the server's TCP entry
point, not the UDP port. All other wireproxy options (SOCKS5, HTTP, SNI,
tunnels, health endpoint, `CheckAlive`, etc.) work as in upstream; see the
upstream documentation in the git history for the full sample config.

---

## Build and run

```bash
make
./wireproxy -c myconfig.conf
# or with the health endpoint:
./wireproxy -c myconfig.conf --info 0.0.0.0:9080
```

Docker:

```bash
docker build -t wireproxy-stealth:latest .
docker run --rm -p 127.0.0.1:25344:25344 -p 127.0.0.1:25345:25345 \
  -v /path/to/wireproxy.conf:/etc/wireproxy/config:ro \
  wireproxy-stealth:latest
```

A ready-to-run example setup (Proton VPN config, `wireproxy.conf`, and
`docker-compose.yml` with SOCKS5 on `127.0.0.1:25344`, HTTP on
`127.0.0.1:25345`, and health on `127.0.0.1:9080`) lives in the deployment
directory `E:\wiretest`.

---

## Verification performed

- `--configtest` accepted the new config (`Config OK`).
- Container logs show `peer(4c0i…usEo) - Received handshake response`.
- `GET /readyz` returns `200` with fresh timestamps; wireproxy's built-in
  ICMP check pings `8.8.8.8` and `8.8.4.4` **through the tunnel**:

  ```json
  {"8.8.4.4":1798595210,"8.8.8.8":1798595210}
  ```

- `curl -x http://127.0.0.1:25345 https://www.google.com/generate_204` →
  `204`
- `curl --socks5-hostname 127.0.0.1:25344 https://www.google.com/generate_204`
  → `204`
- Exit IP through the proxy: `134.82.75.143`, Marseille, FR, AS208172
  Proton AG.

---

## Notes and limitations

- **UDP path is untouched.** With `Stealth` omitted or false, wireproxy
  behaves exactly like upstream and uses UDP.
- One TLS connection is maintained per wireguard-go bind; if it breaks,
  the bind reconnects automatically and starts a fresh WireGuard handshake.
  Existing proxied TCP connections through the tunnel will reset across a
  reconnect.
- `BatchSize()` is 1 and framing state is per-connection, so a new TLS
  connection resets the TunSafe header state on both ends.
- Certificate verification is intentionally disabled (`InsecureSkipVerify`)
  because Proton's Stealth server does not present a verifiable certificate;
  authentication comes from WireGuard's own Noise handshake inside TLS.
- The SNI only mimics an HTTPS hostname; the TLS ClientHello is Go's
  standard `crypto/tls` one, not a browser-fingerprint (uTLS) hello. It
  worked from the tested network; if a middlebox starts fingerprinting the
  ClientHello, the next step would be to swap `crypto/tls` for
  `refraction-networking/utls` in `stealth_bind.go`.
- The default MTU stays `1420` (upstream default) and worked in testing,
  even though TLS + TCP overhead is larger than plain UDP.
- `StealthSNI` is shared by all peers; with multiple peers each uses the
  single bind endpoint, which is not a supported upstream scenario here.
