namespace Fsssl

/// The TLS 1.3 key schedule (RFC 8446 §7.1) built on HKDF (RFC 5869), which is
/// itself expressed purely through the abstract HMAC primitive. None of the
/// secret derivation is a "crypto primitive" — it is all protocol logic.
module KeySchedule =

    open Bytes
    open Crypto

    /// HKDF-Extract(salt, IKM) = HMAC(salt, IKM); an empty salt is treated as a
    /// string of HashLen zero bytes.
    let hkdfExtract (h: HashProvider) (salt: byte[]) (ikm: byte[]) =
        let salt = if salt.Length = 0 then Array.zeroCreate h.OutputLength else salt
        h.Hmac salt ikm

    /// HKDF-Expand(PRK, info, L).
    let hkdfExpand (h: HashProvider) (prk: byte[]) (info: byte[]) (length: int) =
        let n = (length + h.OutputLength - 1) / h.OutputLength
        let out = ResizeArray<byte>()
        let mutable t = Array.empty<byte>
        for i in 1..n do
            let input = Array.concat [ t; info; [| byte i |] ]
            t <- h.Hmac prk input
            out.AddRange t
        out.GetRange(0, length).ToArray()

    /// HKDF-Expand-Label(Secret, Label, Context, Length) (RFC 8446 §7.1).
    let hkdfExpandLabel (h: HashProvider) (secret: byte[]) (label: string) (context: byte[]) (length: int) =
        let fullLabel = System.Text.Encoding.ASCII.GetBytes("tls13 " + label)
        let w = Writer()
        w.WriteU16 length
        w.WriteVectorBytes 1 fullLabel
        w.WriteVectorBytes 1 context
        hkdfExpand h secret w.Bytes length

    /// Derive-Secret(Secret, Label, Messages) = HKDF-Expand-Label using the
    /// transcript hash as context and HashLen as the output length.
    let deriveSecret (h: HashProvider) (secret: byte[]) (label: string) (transcriptHash: byte[]) =
        hkdfExpandLabel h secret label transcriptHash h.OutputLength

    /// The all-zero IKM / PSK used when no PSK is in play.
    let zeros (h: HashProvider) = Array.zeroCreate h.OutputLength : byte[]

    // ---- Named stages of the schedule ------------------------------------
    // These mirror the diagram in RFC 8446 §7.1. The transcript hashes passed
    // in must cover exactly the message ranges named in the spec.

    /// Early Secret = HKDF-Extract(0, PSK | 0).
    let earlySecret (h: HashProvider) (psk: byte[] option) =
        let ikm = match psk with Some p -> p | None -> zeros h
        hkdfExtract h (Array.zeroCreate 0) ikm

    /// Handshake Secret = HKDF-Extract(Derive-Secret(Early, "derived", ""), ECDHE).
    let handshakeSecret (h: HashProvider) (early: byte[]) (ecdhe: byte[]) =
        let emptyHash = h.Hash [||]
        let derived = deriveSecret h early "derived" emptyHash
        hkdfExtract h derived ecdhe

    /// Master Secret = HKDF-Extract(Derive-Secret(Handshake, "derived", ""), 0).
    let masterSecret (h: HashProvider) (handshake: byte[]) =
        let emptyHash = h.Hash [||]
        let derived = deriveSecret h handshake "derived" emptyHash
        hkdfExtract h derived (zeros h)

    /// Per-record AEAD key and IV from a traffic secret (RFC 8446 §7.3).
    let trafficKeyIv (h: HashProvider) (aead: AeadProvider) (secret: byte[]) =
        let key = hkdfExpandLabel h secret "key" [||] aead.KeyLength
        let iv = hkdfExpandLabel h secret "iv" [||] aead.NonceLength
        key, iv

    /// finished_key = HKDF-Expand-Label(BaseKey, "finished", "", HashLen).
    let finishedKey (h: HashProvider) (baseKey: byte[]) =
        hkdfExpandLabel h baseKey "finished" [||] h.OutputLength

    /// verify_data = HMAC(finished_key, Transcript-Hash(...)).
    let finishedVerifyData (h: HashProvider) (baseKey: byte[]) (transcriptHash: byte[]) =
        h.Hmac (finishedKey h baseKey) transcriptHash

    /// application_traffic_secret_N+1 from _N (KeyUpdate, RFC 8446 §7.2).
    let nextTrafficSecret (h: HashProvider) (secret: byte[]) =
        hkdfExpandLabel h secret "traffic upd" [||] h.OutputLength

    // ---- PSK / resumption / 0-RTT (RFC 8446 §4.2.11, §7.1) --------------

    /// binder_key = Derive-Secret(Early Secret, "res binder" | "ext binder", "").
    let binderKey (h: HashProvider) (early: byte[]) (external_: bool) =
        let label = if external_ then "ext binder" else "res binder"
        deriveSecret h early label (h.Hash [||])

    /// client_early_traffic_secret = Derive-Secret(Early, "c e traffic", CH).
    let clientEarlyTrafficSecret (h: HashProvider) (early: byte[]) (clientHelloHash: byte[]) =
        deriveSecret h early "c e traffic" clientHelloHash

    /// resumption_master_secret = Derive-Secret(Master, "res master", CH..client Finished).
    let resumptionMasterSecret (h: HashProvider) (master: byte[]) (transcriptHash: byte[]) =
        deriveSecret h master "res master" transcriptHash

    /// PSK for a future connection = HKDF-Expand-Label(resumption_master, "resumption", ticket_nonce).
    let pskFromResumption (h: HashProvider) (resumptionMaster: byte[]) (ticketNonce: byte[]) =
        hkdfExpandLabel h resumptionMaster "resumption" ticketNonce h.OutputLength
