# fsssl — TLS 1.3 in F#

A from-scratch implementation of the TLS 1.3 protocol (RFC 8446) in F#:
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

## Run

```bash
dotnet run -c Release            # in-memory loopback + resumption + 0-RTT tests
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

## Layout (compile order)

| File | Responsibility |
|------|----------------|
| `src/Bytes.fs` | Big-endian reader/writer, length-prefixed vectors |
| `src/Constants.fs` | Content/handshake/extension types, cipher suites, groups, signature schemes, alerts |
| `src/Crypto.fs` | **The crypto-primitive boundary**: `HashProvider`, `AeadProvider`, `KexProvider`, `CryptoProvider` |
| `src/Extensions.fs` | Extension framing + typed builders/parsers (key_share, supported_versions, pre_shared_key, early_data, …) |
| `src/Messages.fs` | Handshake message bodies (ClientHello … NewSessionTicket) |
| `src/Alert.fs` | Alert protocol + the internal `FatalAlert` exception |
| `src/Record.fs` | TLSPlaintext framing, fragmentation, incremental record reader |
| `src/Transcript.fs` | Handshake transcript hash (with HRR `message_hash` synthesis) |
| `src/KeySchedule.fs` | HKDF, HKDF-Expand-Label, Derive-Secret, the full secret tree (incl. PSK / early / resumption) |
| `src/RecordProtection.fs` | AEAD seal/open with nonce + sequence-number handling |
| `src/Connection.fs` | Client + server handshake state machine and public API |
| `src/Stream.fs` | `System.IO.Stream` adapter that drives a connection over any inner stream |
| `src/BclCrypto.fs` | Reference primitive adapter (the only file that touches a real cipher) |
| `src/Policy.fs` | Swappable certificate-validation policies (X509Chain / accept-any) |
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
- **0-RTT early data**: client sends early data under `client_early_traffic_secret`,
  `EndOfEarlyData` under the early key, server accepts/decrypts/rejects-and-skips.
- **0-RTT anti-replay** (RFC 8446 §8.2, opt-in): a binder-keyed strike register
  plus an `obfuscated_ticket_age` freshness check gate early-data acceptance; a
  replayed flight is rejected (the handshake still completes as 1-RTT). Without
  it configured, 0-RTT relies on the caller's idempotent-data contract.
- **Key schedule**: early/handshake/master secrets, c/s handshake & application
  traffic secrets, finished keys, resumption master secret, traffic-key updates.
- **Post-handshake**: KeyUpdate (with peer-update request), NewSessionTicket,
  application data, alerts, close_notify.
- **Cipher suites**: AES-128-GCM-SHA256, AES-256-GCM-SHA384,
  ChaCha20-Poly1305-SHA256. **Groups**: secp256r1 and secp384r1 in the reference
  adapter (the protocol is group-agnostic; add a `KexProvider` for x25519 etc.).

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
`ServerConfig.VerifyClientCertificate`. `Policy.fs` ships ready-made choices
(`Policy.systemDefault` for OS-trust-store X509 chain building,
`Policy.chain extraAnchors allowUnknownCa` for pinned/self-signed,
`Policy.acceptAny`/`rejectAll`), and you can supply any function of your own.

**Server resumption state** — two interfaces let deployment shape vary without
touching the protocol:

- `ITicketStore` (`Issue`/`TryGet`) — `InMemoryTicketStore` for one node; a
  cluster supplies a shared KV, or *stateless self-encrypted tickets* where
  `Issue` seals the state into the ticket identity and `TryGet` unseals it.
- `IAntiReplayCache` (`CheckAndAdd`/`WindowMs`) — `InMemoryAntiReplayCache` for
  one node; a cluster supplies a shared/distributed strike register so a replay
  seen by any node is rejected by all.

The protocol calls only the interfaces; the cluster integration itself is left
abstract (implement the interface against your infrastructure).

## Notes / limits

- The reference adapter implements secp256r1 + secp384r1 ECDHE and
  ECDSA/RSA-PSS verify; .NET exposes no managed X25519, so OpenSSL interop pins
  `-groups P-256`/`P-384`. Adding x25519 is just another `KexProvider` + verify
  case.
- 0-RTT anti-replay (RFC 8446 §8.2) is a *mitigation*, not a guarantee: the
  standing advice is still to put only replay-safe (idempotent) data in 0-RTT.
