namespace Fsssl

/// AEAD protection of records (RFC 8446 §5.2). Wraps a traffic key/IV plus a
/// per-direction sequence number and turns content into TLSCiphertext records
/// (and back). The AEAD itself comes from the injected provider.
module RecordProtection =

#if !RBT
    open System
    open System.Buffers
#endif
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
#if !RBT
          Cipher: IAeadCipher
          NonceBuf: byte[]
          mutable WriteScratch: byte[]
          mutable Disposed: bool
#endif
          mutable Seq: uint64 }

    let create (aead: AeadProvider) (key: byte[]) (iv: byte[]) =
        { Aead = aead
          Key = key
          Iv = iv
#if !RBT
          Cipher = aead.CreateCipher key
          NonceBuf = Array.zeroCreate<byte> iv.Length
          WriteScratch = [||]
          Disposed = false
#endif
          Seq = 0UL }

    let dispose (k: RecordKeys) =
#if !RBT
        if not k.Disposed then
            k.Disposed <- true
            k.Cipher.Dispose()
#else
        ignore k
#endif

    /// per-record nonce = static IV XOR left-padded 64-bit sequence number.
    let private fillNonce (iv: byte[]) (seq: uint64) (dst: byte[]) =
        let len = iv.Length
        Array.blit iv 0 dst 0 len
        for i in 0..7 do
            let shift = 8 * (7 - i)
            dst.[len - 8 + i] <- dst.[len - 8 + i] ^^^ byte (seq >>> shift)

    let private nonce (iv: byte[]) (seq: uint64) =
        let n = Array.copy iv
        fillNonce iv seq n
        n

#if !RBT
    let private ensureWriteScratch (k: RecordKeys) =
        if k.WriteScratch.Length < maxFragment + 1 then
            k.WriteScratch <- Array.zeroCreate<byte> (maxFragment + 1)
        k.WriteScratch
#endif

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

#if !RBT
    /// Seal `plaintext` directly into `dest` as one or more TLSCiphertext
    /// records (fragmenting at maxFragment), using the cached IAeadCipher and
    /// avoiding per-record heap allocations.
    let protectInto (k: RecordKeys) (innerType: byte) (plaintext: ReadOnlySpan<byte>) (dest: IBufferWriter<byte>) =
        let tagLen = k.Aead.TagLength
        let scratch = ensureWriteScratch k
        let mutable off = 0
        let mutable wroteEmpty = false
        while off < plaintext.Length || (plaintext.IsEmpty && not wroteEmpty) do
            wroteEmpty <- true
            let n = min maxFragment (plaintext.Length - off)
            if n > 0 then
                plaintext.Slice(off, n).CopyTo(Span<byte>(scratch, 0, n))
            scratch.[n] <- innerType
            let innerLen = n + 1
            let cipherLen = innerLen + tagLen
            let totalLen = 5 + cipherLen
            let outSpan = dest.GetSpan(totalLen)
            outSpan.[0] <- ContentType.applicationData
            outSpan.[1] <- byte (legacyVersionTls12 >>> 8)
            outSpan.[2] <- byte legacyVersionTls12
            outSpan.[3] <- byte (cipherLen >>> 8)
            outSpan.[4] <- byte cipherLen
            fillNonce k.Iv k.Seq k.NonceBuf
            let aad : ReadOnlySpan<byte> = Span<byte>.op_Implicit(outSpan.Slice(0, 5))
            k.Cipher.Seal(
                ReadOnlySpan<byte>(k.NonceBuf),
                aad,
                ReadOnlySpan<byte>(scratch, 0, innerLen),
                outSpan.Slice(5, innerLen),
                outSpan.Slice(5 + innerLen, tagLen))
            k.Seq <- k.Seq + 1UL
            dest.Advance(totalLen)
            off <- off + n
#endif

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

#if !RBT
    /// Open a TLSCiphertext record directly into `dest` (must have length >=
    /// ciphertext.Length - k.Aead.TagLength). Returns ValueSome (innerType,
    /// plaintextLength) on success, ValueNone on authentication failure.
    let unprotectInto (k: RecordKeys) (header: ReadOnlySpan<byte>) (ciphertext: ReadOnlySpan<byte>) (dest: Span<byte>) : ValueOption<struct (byte * int)> =
        let tagLen = k.Aead.TagLength
        if ciphertext.Length > maxFragment + 256 then AlertProtocol.fail Alert.recordOverflow
        let ptLen = ciphertext.Length - tagLen
        if ptLen < 0 then ValueNone
        else
            fillNonce k.Iv k.Seq k.NonceBuf
            let ct = ciphertext.Slice(0, ptLen)
            let tag = ciphertext.Slice(ptLen, tagLen)
            let ptOut = dest.Slice(0, ptLen)
            if not (k.Cipher.Open(ReadOnlySpan<byte>(k.NonceBuf), header, ct, tag, ptOut)) then
                ValueNone
            else
                k.Seq <- k.Seq + 1UL
                let mutable i = ptLen - 1
                while i >= 0 && ptOut.[i] = 0uy do
                    i <- i - 1
                if i > maxFragment then AlertProtocol.fail Alert.recordOverflow
                if i < 0 then ValueNone
                else ValueSome(struct (ptOut.[i], i))
#endif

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
