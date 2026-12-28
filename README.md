# Rbt.Tls — TLS 1.2 and 1.3 in F#

A from-scratch implementation of TLS (RFC 5246 and RFC 8446) in F#:
the record layer, handshake state machine, message/extension wire formats,
key schedule, AEAD record protection, session resumption and 0-RTT —
**everything except the cryptographic primitives**.

The primitives (hashing/HMAC, AEAD, (EC)DHE, signatures, CSPRNG) are accessed
exclusively through the `Crypto.CryptoProvider` abstraction. The protocol code
never references a concrete cipher. `BclCrypto` is a reference adapter wiring
those plug points to `System.Security.Cryptography`, included only so the stack
actually runs — swap it for any primitive library.

Interoperability is verified against **OpenSSL 3.5** in both roles (our client
vs `openssl s_server`, our server vs `openssl s_client`).

On Linux x64, build with `-p:RbtCryptoProject=/absolute/path/to/rbt-crypto/src/Rbt.Crypto/Rbt.Crypto.fsproj`
to use the OS machine code in `DefaultCrypto.provider`, the asynchronous client
and the interop driver. This builds and copies `librbtcrypto.so` next to the
application. The host supplies only randomness and X.509 handling; hashing,
AEAD, X25519, P-256, P-384, P-521 (including RFC 6979 signing), and RSA
2048–4096-bit verify/CRT-sign run natively in `librbtcrypto.so`. Without the
property the provider is `BclCrypto.provider`.

## Connecting

Reference `Rbt.Tls` (`src/Rbt.Tls.fsproj`, .NET 10). Create one client per trust
context, not one per connection. Over a connected TCP stream or proxy tunnel:

```fsharp
let client = Fsssl.AsyncStream.Client([ "http/1.1" ])
let connect host port stream cancellationToken =
    client.ConnectAsync(host, port, stream, cancellationToken)
```

The returned task completes with a full-duplex `Stream` that owns its transport.
On handshake failure the caller still owns the transport. The client verifies
DNS/IP SAN, system trust and server authentication purpose, without certificate
downloads or revocation checks. It offers only the protocols supplied for ALPN.
TLS 1.3 tickets are single-use, scoped to host and port and bounded by certificate
expiry, ticket lifetime and 24 hours since full authentication. No automatic 0-RTT.

## Accepting

A server chooses its certificate by the requested host name on every connection,
so a renewed certificate applies to the next one:

```fsharp
let identity = ServerCredential.ofCertificate certificate intermediates
let context = TlsPipeline.TlsServerContext([ "imap" ], fun host -> Some identity)
let accept (socket: Socket) cancellationToken =
    context.AcceptAsync(socket, ReadOnlyMemory.Empty, cancellationToken)
```

`host` is `None` when the client sent no name; returning `None` refuses with
`unrecognized_name`. The chain is sent as given: nothing is downloaded to complete
it. After STARTTLS, discard nothing silently: if bytes followed the command,
close the connection.

## Explicit policy

For explicit policy or a server, pass `applicationProtocols` to
`Connection.TlsConnection.CreateClient` or `CreateServer` and use
`AsyncStream.authenticate connection stream cancellationToken`. Inspect
`NegotiatedVersion`, `NegotiatedApplicationProtocol` and `Resumed` on the connection.
Cipher suites enable their respective versions. TLS 1.2 requires ECDHE, extended
master secret, secure renegotiation signalling and AEAD with ECDSA or RSA
authentication. No renegotiation, TLS 1.2 tickets or TLS 1.2 client certificates.
A server configured to require client authentication rejects TLS 1.2.
There is no retry with weaker settings after a failed handshake.

## Run

```bash
dotnet run -c Release            # loopback, resumption, 0-RTT, and security regressions
bash interop/negotiation.sh      # TLS 1.2/1.3, ALPN, AEAD suites, resumption
bash interop/sni.sh              # certificate selection by host name
bash interop/stageA.sh           # 1-RTT handshake vs OpenSSL, both roles
bash interop/stageB.sh           # mutual TLS (client certs) vs OpenSSL, both roles
bash interop/stageCD.sh          # PSK resumption + 0-RTT vs OpenSSL, both roles
```

The program also runs as a real TCP peer:

```bash
dotnet run -c Release -- server 4433            # TLS server on a socket
dotnet run -c Release -- client 127.0.0.1 4433  # TLS client over a socket
dotnet run -c Release -- server 4433 require    # require a client certificate
dotnet run -c Release -- server 4433 earlydata 2  # issue tickets, accept 0-RTT
dotnet run -c Release -- resume 127.0.0.1 4433 early  # resume + send 0-RTT data
```

The TCP modes are **interop demos**, not production clients: they deliberately
use `Policy.acceptAny` for self-signed peers. For real server authentication,
set `VerifyCertificate = Policy.systemDefault host` (or `Policy.server host
extraAnchors`). Setting `ServerName` only sends SNI; it does not validate identity.

## DTLS 1.2 (WebRTC subset)

`Fsssl.Dtls.Dtls12.DtlsConnection` implements DTLS 1.2 (RFC 6347) for
DTLS-SRTP, both roles, sans-IO:

```fsharp
let cfg = Dtls12.defaultConfig credential (DtlsFingerprint.verifier crypto [ sdpFingerprint ])
let conn = Dtls12.DtlsConnection.CreateServer(BclCrypto.provider, cfg)   // or CreateClient
let out = conn.Receive datagram          // { Datagrams; Events }: send Datagrams, act on Events
// timers: call conn.HandleTimeout() when the clock reaches conn.NextTimeout
// after HandshakeComplete: conn.SrtpKeys, conn.Send data -> one datagram, conn.Close()
```

- Suites ECDHE_ECDSA / ECDHE_RSA with AES_128_GCM_SHA256; groups P-256, P-384
  for the WebRTC profile.
- Mutual authentication against SDP fingerprints (`DtlsFingerprint`), no chain
  validation. Credentials: `BclCrypto.ecdsaCredential`, `rsaCredential`,
  `certificateCredential`, `selfSignedEcdsaCredential`.
- use_srtp, extended_master_secret (required by default), empty
  renegotiation_info, ec_point_formats, signature_algorithms; RFC 5705
  exporter (`ExportKeyingMaterial`, `SrtpKeys` for "EXTRACTOR-dtls_srtp").
- HelloVerifyRequest cookies (server), anti-replay window, MTU-aware
  fragmentation, reassembly of reordered/duplicated fragments, flight
  retransmission with exponential backoff on a caller-driven clock.
- No renegotiation, resumption, compression or legacy suites.

The datagram layer (`DtlsRecord`, `DtlsFlight`) is independent of the 1.2
handshake so a DTLS 1.3 state machine can reuse it.

```bash
dotnet run -c Release --project tests/Dtls.Tests            # unit + loopback + BouncyCastle interop
dotnet run -c Release --project tests/Dtls.Tests -- unit loopback   # without interop
```

The test project uses BouncyCastle.Cryptography as an independent interop
peer (test-only; the library does not reference it).

## Layout (compile order)

| File | Responsibility |
|------|----------------|
| `src/Bytes.fs` | Big-endian reader/writer, length-prefixed vectors |
| `src/Constants.fs` | Content/handshake/extension types, cipher suites, groups, signature schemes, alerts |
| `src/Crypto.fs` | **The crypto-primitive boundary**: `HashProvider`, `AeadProvider`, `KexProvider`, `CryptoProvider` |
| `src/Alert.fs` | Alert protocol + the internal `FatalAlert` exception |
| `src/Extensions.fs` | Extension framing + typed builders/parsers (key_share, supported_versions, pre_shared_key, early_data, …) |
| `src/Messages.fs` | Handshake message bodies (ClientHello … NewSessionTicket) |
| `src/Record.fs` | TLSPlaintext framing, fragmentation, incremental record reader |
| `src/Transcript.fs` | Handshake transcript hash (with HRR `message_hash` synthesis) |
| `src/KeySchedule.fs` | HKDF, HKDF-Expand-Label, Derive-Secret, the full secret tree (incl. PSK / early / resumption) |
| `src/RecordProtection.fs` | AEAD seal/open with nonce + sequence-number handling |
| `src/Connection.fs` | Client + server handshake state machine and public API |
| `src/Stream.fs` | `System.IO.Stream` adapter that drives a connection over any inner stream |
| `src/Tls12KeySchedule.fs` | TLS 1.2 PRF, (extended) master secret, key block, Finished, RFC 5705 exporter |
| `src/Dtls/DtlsRecord.fs` | DTLS record header, epochs, per-epoch `IRecordCipher`, anti-replay window |
| `src/Dtls/DtlsFlight.fs` | Handshake fragmentation/reassembly, MTU packing, flights, retransmission timer |
| `src/Dtls/DtlsFingerprint.fs` | SDP certificate fingerprints |
| `src/Dtls/Dtls12Protection.fs` | DTLS 1.2 AES-GCM record protection (explicit nonce) |
| `src/Dtls/Dtls12Messages.fs` | DTLS 1.2 handshake messages + 1.2-only extensions |
| `src/Dtls/Dtls12.fs` | DTLS 1.2 client/server state machine and public API |
| `src/BclCrypto.fs` | Reference primitive adapter (the only file that touches a real cipher) |
| `src/Policy.fs` | Swappable certificate-validation policies (X509Chain / accept-any) |
| `src/*Regression.fs` | Deterministic wire, authentication, resumption, certificate, and stream regression checks |
| `src/Program.fs` | Loopback tests + TCP client/server/resume modes |

## What is implemented

- **Record layer**: TLSPlaintext/TLSCiphertext framing, 2¹⁴ fragmentation,
  change_cipher_spec middlebox-compatibility (sent, and ignored on receipt).
- **1-RTT handshake (both roles)**: ClientHello, ServerHello, EncryptedExtensions,
  Certificate, CertificateVerify, Finished.
- **HelloRetryRequest**: server issues when no usable key_share is offered;
  client rebuilds ClientHello (new key_share + cookie echo, transcript
  `message_hash` substitution) — including when resuming, where the PSK is
  re-offered with a binder recomputed over the new transcript.
- **Mutual TLS**: CertificateRequest, client Certificate + CertificateVerify,
  server-side validation (both roles interop-tested).
- **Session resumption (PSK, psk_dhe_ke)**: NewSessionTicket issuance + storage,
  pre_shared_key offer with a correct binder over the partial transcript,
  server-side binder validation, resumed key schedule.
  Tickets expire on both sides; server resumption also respects the currently
  enabled cipher suites. The default store evicts expired entries.
- **0-RTT early data**: client sends early data under `client_early_traffic_secret`,
  `EndOfEarlyData` under the early key, server accepts/decrypts/rejects-and-skips.
  Both roles enforce ticket byte allowances; the server also applies its current
  limit. Rejected early data is discarded across HelloRetryRequest, bounded to
  1 MiB of ciphertext wire bytes (including record headers), not a record count.
  Client `Start()` rejects early data with an expired ticket or insufficient
  allowance with `ArgumentException`.
- **0-RTT anti-replay** (RFC 8446 §8.2, opt-in): a binder-keyed strike register
  plus an `obfuscated_ticket_age` freshness check gate early-data acceptance; a
  replayed flight is rejected (the handshake still completes as 1-RTT). Without
  it configured, 0-RTT relies on the caller's idempotent-data contract.
- **Key schedule**: early/handshake/master secrets, c/s handshake & application
  traffic secrets, finished keys, resumption master secret, traffic-key updates.
- **Post-handshake**: KeyUpdate (with peer-update request), NewSessionTicket,
  application data, alerts, close_notify.
- **Cipher suites**: AES-128-GCM-SHA256, AES-256-GCM-SHA384,
  ChaCha20-Poly1305-SHA256. **Groups**: X25519 where available, P-256 and P-384.

## The two pluggable seams

**Crypto primitives** — the protocol consumes one record:

```fsharp
type CryptoProvider =
    { Random: int -> byte[]
      Hash: HashAlgorithm -> HashProvider         // SHA-256 / SHA-384 + HMAC
      Aead: int -> AeadProvider                   // by cipher suite id
      Kex: int -> KexProvider                     // by named-group id
      VerifySignature: byte[] -> int -> byte[] -> byte[] -> bool }
```

HKDF itself is *not* a primitive — it is implemented in `KeySchedule.fs` on top
of the abstract HMAC. Only the indivisible operations (a hash, an AEAD, a DH
group operation, a signature) live behind the boundary.

**Certificate validation policy** — a plain `byte[] list -> bool` (DER chain,
leaf first) passed into `ClientConfig.VerifyCertificate` and
`ServerConfig.VerifyClientCertificate`. For server authentication, use
`Policy.systemDefault host` (DNS/IP identity plus OS-root trust), or
`Policy.server host extraAnchors` (also trusts the supplied roots). For
chain-only validation, such as client authentication, use
`Policy.chain extraAnchors false`. The `allowUnknownCa = true` option is
deliberately permissive and is **not** certificate pinning. `Policy.acceptAny`
and `rejectAll` remain available for explicit test policies.

**Server resumption state** — two interfaces let deployment shape vary without
touching the protocol:

- `ITicketStore` (`Issue`/`TryGet`) — `InMemoryTicketStore` for one node; a
  cluster supplies a shared KV, or *stateless self-encrypted tickets* where
  `Issue` seals the state into the ticket identity and `TryGet` unseals it.
  `StoredTicket.LifetimeSeconds` must be persisted with the ticket state;
  the connection rejects expired tickets even when an external store returns them.
- `IAntiReplayCache` (`CheckAndAdd`/`WindowMs`) — `InMemoryAntiReplayCache` for
  one node; a cluster supplies a shared/distributed strike register so a replay
  seen by any node is rejected by all.

The protocol calls only the interfaces; the cluster integration itself is left
abstract (implement the interface against your infrastructure).

## Notes / limits

- `BclCrypto.x25519Supported` probes OpenSSL 3 EVP (`libcrypto.so.3`) on Linux.
  Without that primitive the default client advertises only P-256 and P-384.
- 0-RTT anti-replay (RFC 8446 §8.2) is a *mitigation*, not a guarantee: the
  standing advice is still to put only replay-safe (idempotent) data in 0-RTT.
- `TlsStream` requires authenticated `close_notify` for clean EOF. Transport EOF
  without it, including a truncated record, raises `IOException`.
- Malformed peer cryptographic inputs fail the handshake rather than escaping
  as primitive-library exceptions. Wire parsers reject oversized records,
  duplicate extensions, malformed KeyUpdate bodies, invalid hello compression,
  and trailing hello bytes.
