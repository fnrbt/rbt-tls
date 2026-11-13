namespace Fsssl

/// AEAD protection of records (RFC 8446 §5.2). Wraps a traffic key/IV plus a
/// per-direction sequence number and turns content into TLSCiphertext records
/// (and back). The AEAD itself comes from the injected provider.
module RecordProtection =

    open Bytes
    open Constants
    open Crypto
    open Record

    /// Keying material for one direction. Sequence resets to 0 whenever the
    /// traffic secret rotates (handshake -> application, KeyUpdate).
    type RecordKeys =
        { Aead: AeadProvider
          Key: byte[]
          Iv: byte[]
          mutable Seq: uint64 }

    let create (aead: AeadProvider) (key: byte[]) (iv: byte[]) =
        { Aead = aead; Key = key; Iv = iv; Seq = 0UL }

    /// per-record nonce = static IV XOR left-padded 64-bit sequence number.
    let private nonce (iv: byte[]) (seq: uint64) =
        let n = Array.copy iv
        let len = n.Length
        for i in 0..7 do
            let shift = 8 * (7 - i)
            n.[len - 8 + i] <- n.[len - 8 + i] ^^^ byte (seq >>> shift)
        n

    /// Seal `content` of type `innerType` into a TLSCiphertext record.
    /// TLSInnerPlaintext = content || type || padding(0*). We add no padding.
    let protect (k: RecordKeys) (innerType: byte) (content: byte[]) =
        let inner = Array.append content [| innerType |]
        let cipherLen = inner.Length + k.Aead.TagLength
        // additional_data = opaque_type(23) || legacy_version || length(ciphertext)
        let header =
            [| ContentType.applicationData
               byte (legacyVersionTls12 >>> 8)
               byte legacyVersionTls12
               byte (cipherLen >>> 8)
               byte cipherLen |]
        let ct = k.Aead.Seal k.Key (nonce k.Iv k.Seq) header inner
        k.Seq <- k.Seq + 1UL
        Array.append header ct

    /// Open a TLSCiphertext record. `header` is the 5-byte record header (the
    /// AEAD aad); `ciphertext` is the encrypted_record. Returns the recovered
    /// inner content type and content, or None on authentication failure.
    let unprotect (k: RecordKeys) (header: byte[]) (ciphertext: byte[]) =
        if ciphertext.Length > maxFragment + 256 then AlertProtocol.fail Alert.recordOverflow
        match k.Aead.Open k.Key (nonce k.Iv k.Seq) header ciphertext with
        | None -> None
        | Some inner ->
            k.Seq <- k.Seq + 1UL
            // Strip zero padding; the last non-zero octet is the real type.
            let mutable i = inner.Length - 1
            while i >= 0 && inner.[i] = 0uy do
                i <- i - 1
            if i > maxFragment then AlertProtocol.fail Alert.recordOverflow
            if i < 0 then None else Some(inner.[i], Array.sub inner 0 i)

    /// Encrypt a payload into one or more records, fragmenting at maxFragment.
    let protectFragmented (k: RecordKeys) (innerType: byte) (payload: byte[]) =
        let out = Writer()
        if payload.Length = 0 then
            out.WriteBytes(protect k innerType payload)
        else
            let mutable off = 0
            while off < payload.Length do
                let n = min maxFragment (payload.Length - off)
                out.WriteBytes(protect k innerType (Array.sub payload off n))
                off <- off + n
        out.Bytes
