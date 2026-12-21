namespace Fsssl

/// Full TLS 1.2 ECDHE handshakes. Connection negotiates the hellos and owns
/// record framing on input, handshake reassembly, alerts and application events.
module internal Tls12 =

#if !RBT
    open System
    open System.Buffers
#endif
    open Constants
    open Constants.CipherSuite
    open Crypto
    open Extensions
    open AlertProtocol
    open Tls12KeySchedule
    open Fsssl.Dtls.Dtls12Messages

    let schemeFitsSuite suite scheme =
        match suite with
        | TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        | TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        | TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 ->
            match scheme with
            | SignatureScheme.ecdsa_secp256r1_sha256
            | SignatureScheme.ecdsa_secp384r1_sha384
            | SignatureScheme.ecdsa_secp521r1_sha512 -> true
            | _ -> false
        | TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        | TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        | TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 ->
            match scheme with
            | SignatureScheme.rsa_pkcs1_sha256
            | SignatureScheme.rsa_pkcs1_sha384
            | SignatureScheme.rsa_pkcs1_sha512
            | SignatureScheme.rsa_pss_rsae_sha256
            | SignatureScheme.rsa_pss_rsae_sha384
            | SignatureScheme.rsa_pss_rsae_sha512 -> true
            | _ -> false
        | _ -> false

    // One direction, starting with its Finished. The sequence number used in
    // the AAD is local even when the peer chooses its own explicit GCM nonce.
    type private Cipher(aead: AeadProvider, key: byte[], iv: byte[]) =
        let explicitLength = aead.NonceLength - iv.Length
        let tagLength = aead.TagLength
        let overhead = explicitLength + tagLength
#if !RBT
        let cipher = aead.CreateCipher key
        let mutable disposed = false
#endif
        let mutable sequence = 0UL
        let aad = Array.zeroCreate<byte> 13
        let nonce = Array.zeroCreate<byte> aead.NonceLength
        do
            Array.blit iv 0 nonce 0 iv.Length
            aad.[9] <- byte (legacyVersionTls12 >>> 8)
            aad.[10] <- byte legacyVersionTls12

        let prepare kind length =
            if sequence = System.UInt64.MaxValue then fail Alert.internalError
            for i in 0..7 do
                aad.[i] <- byte (sequence >>> (8 * (7 - i)))
            sequence <- sequence + 1UL
            aad.[8] <- kind
            aad.[11] <- byte (length >>> 8)
            aad.[12] <- byte length
            if explicitLength = 0 then
                // RFC 7905: ChaCha uses the full write IV XOR padded sequence.
                for i in 0..7 do
                    nonce.[4 + i] <- iv.[4 + i] ^^^ aad.[i]

        member _.Dispose() =
#if !RBT
            if not disposed then
                disposed <- true
                cipher.Dispose()
#else
            ()
#endif

        member _.MaxPlaintextLength(fragmentLength: int) = fragmentLength - overhead

        member _.Encode(kind, payload: byte[]) =
            let count = 1 + (max 0 (payload.Length - 1)) / Record.maxFragment
            let records = Array.zeroCreate<byte> (payload.Length + count * (5 + overhead))
            let mutable dst = 0
            for i in 0 .. count - 1 do
                let src = i * Record.maxFragment
                let n = min Record.maxFragment (payload.Length - src)
                let part = if n = payload.Length then payload else Array.sub payload src n
                prepare kind n
                if explicitLength <> 0 then
                    // RFC 5288: salt || explicit nonce; send the sequence number.
                    Array.blit aad 0 nonce iv.Length explicitLength
                    Array.blit aad 0 records (dst + 5) explicitLength
                let ciphertext = aead.Seal key nonce aad part
                let size = n + overhead
                Array.blit aad 8 records dst 3
                records.[dst + 3] <- byte (size >>> 8)
                records.[dst + 4] <- byte size
                Array.blit ciphertext 0 records (dst + 5 + explicitLength) ciphertext.Length
                dst <- dst + 5 + size
            records

#if !RBT
        member _.EncodeInto(kind: byte, payload: ReadOnlySpan<byte>, dest: IBufferWriter<byte>) =
            let mutable off = 0
            let mutable wroteEmpty = false
            while off < payload.Length || (payload.IsEmpty && not wroteEmpty) do
                wroteEmpty <- true
                let n = min Record.maxFragment (payload.Length - off)
                let size = n + overhead
                let total = 5 + size
                let outSpan = dest.GetSpan(total)
                prepare kind n
                if explicitLength <> 0 then
                    Array.blit aad 0 nonce iv.Length explicitLength
                    ReadOnlySpan<byte>(aad, 0, explicitLength).CopyTo(outSpan.Slice(5, explicitLength))
                outSpan.[0] <- aad.[8]
                outSpan.[1] <- aad.[9]
                outSpan.[2] <- aad.[10]
                outSpan.[3] <- byte (size >>> 8)
                outSpan.[4] <- byte size
                cipher.Seal(
                    ReadOnlySpan<byte>(nonce),
                    ReadOnlySpan<byte>(aad),
                    payload.Slice(off, n),
                    outSpan.Slice(5 + explicitLength, n),
                    outSpan.Slice(5 + explicitLength + n, tagLength))
                dest.Advance(total)
                off <- off + n
#endif

        member _.Decode(kind, fragment: byte[]) =
            let length = fragment.Length - overhead
            if length < 0 then fail Alert.badRecordMac
            if length > Record.maxFragment then fail Alert.recordOverflow
            prepare kind length
            let ciphertext =
                if explicitLength = 0 then fragment
                else
                    Array.blit fragment 0 nonce iv.Length explicitLength
                    Array.sub fragment explicitLength (fragment.Length - explicitLength)
            match aead.Open key nonce aad ciphertext with
            | Some plaintext -> plaintext
            | None -> fail Alert.badRecordMac

#if !RBT
        member _.DecodeInto(kind: byte, fragment: ReadOnlySpan<byte>, dest: Span<byte>) : int =
            let length = fragment.Length - overhead
            if length < 0 then fail Alert.badRecordMac
            if length > Record.maxFragment then fail Alert.recordOverflow
            prepare kind length
            if explicitLength <> 0 then
                fragment.Slice(0, explicitLength).CopyTo(Span<byte>(nonce, iv.Length, explicitLength))
            let ct = fragment.Slice(explicitLength, length)
            let tag = fragment.Slice(explicitLength + length, tagLength)
            if not (cipher.Open(ReadOnlySpan<byte>(nonce), ReadOnlySpan<byte>(aad), ct, tag, dest.Slice(0, length))) then
                fail Alert.badRecordMac
            length
#endif

    type private Parameters =
        { Suite: int
          ClientRandom: byte[]
          ServerRandom: byte[]
          Groups: int list
          Schemes: int list }

    let private parameters (ch: Messages.ClientHello) (sh: Messages.ServerHello) =
        let offered extType =
            match tryFind extType ch.Extensions with
            | None -> fail Alert.handshakeFailure
            | Some e ->
                let r = Bytes.Reader(e.Data)
                let values = r.ReadVector 2
                if r.HasMore || values.Length = 0 then fail Alert.decodeError
                Bytes.readU16List values
        { Suite = sh.CipherSuite
          ClientRandom = ch.Random
          ServerRandom = sh.Random
          Groups = offered ExtensionType.supportedGroups
          Schemes = offered ExtensionType.signatureAlgorithms }

    let private groupAllowed p group =
        match group with
        | NamedGroup.secp256r1 | NamedGroup.secp384r1 | NamedGroup.secp521r1
        | NamedGroup.x25519 | NamedGroup.x448 -> List.contains group p.Groups
        | _ -> false

    let private signatureAllowed p scheme =
        schemeFitsSuite p.Suite scheme && List.contains scheme p.Schemes

    type private Pending =
        { IsClient: bool
          Hash: HashProvider
          Master: byte[]
          Read: Cipher
          Write: Cipher }

    type private Phase =
        | Initial
        | WaitCertificate of Parameters * (byte[] list -> bool)
        | WaitServerKeyExchange of Parameters * leaf: byte[]
        | WaitServerHelloDone of Parameters * group: int * point: byte[] * certRequested: bool
        | WaitClientKeyExchange of Parameters * KexProvider * privateKey: byte[]
        | WaitChangeCipherSpec of Pending
        | WaitFinished of Pending
        | Established of Cipher

    type Engine(crypto: CryptoProvider, transcript: Transcript.Transcript, output: ResizeArray<byte>,
                connected: unit -> unit, serverGroups: int list) =
        let mutable phase = Initial
        let mutable writer: Cipher option = None

        let encode kind payload =
            match writer with
            | Some cipher -> cipher.Encode(kind, payload)
            | None -> Record.encodePlaintextFragmented kind payload

        let emit kind body =
            let raw = Messages.frameHandshake kind body
            transcript.Add raw
            output.AddRange(encode ContentType.handshake raw)

        let finished (p: Pending) fromClient =
            finishedVerifyData p.Hash p.Master fromClient (transcript.Hash p.Hash)

        let sendFinished p =
            output.AddRange Record.changeCipherSpecRecord
            writer <- Some p.Write
            emit HandshakeType.finished (finished p p.IsClient)

        // RFC 7627 session_hash includes ClientKeyExchange, never CCS. The
        // client's Finished enters the transcript before computing the server's.
        let deriveKeys p preMaster isClient =
            let h = hashFor crypto p.Suite
            let aead = crypto.Aead p.Suite
            let fixedLength =
                match p.Suite with
                | TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
                | TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 -> 12
                | _ -> 4
            let master = extendedMasterSecret h preMaster (transcript.Hash h)
            let keys = aeadKeyBlock h master p.ClientRandom p.ServerRandom aead.KeyLength fixedLength
            let client = Cipher(aead, keys.ClientWriteKey, keys.ClientWriteIv)
            let server = Cipher(aead, keys.ServerWriteKey, keys.ServerWriteIv)
            let pending =
                { IsClient = isClient
                  Hash = h
                  Master = master
                  Read = if isClient then server else client
                  Write = if isClient then client else server }
            if isClient then sendFinished pending
            phase <- WaitChangeCipherSpec pending

        member _.Client(sh: Messages.ServerHello, raw: byte[], ch: Messages.ClientHello, verify: byte[] list -> bool) =
            let p = parameters ch sh
            transcript.Add raw
            phase <- WaitCertificate(p, verify)

        member _.Server(ch: Messages.ClientHello, sh: Messages.ServerHello, certs: byte[] list,
                        scheme: int, sign: byte[] -> byte[]) =
            let p = parameters ch sh
            if certs.IsEmpty || not (signatureAllowed p scheme) then fail Alert.handshakeFailure
            let group =
                match List.tryFind (groupAllowed p) serverGroups with
                | Some group -> group
                | None -> fail Alert.handshakeFailure
            let kex = crypto.Kex group
            let priv, point = kex.GenerateKeyPair()
            let paramBytes = ecdhParams group point
            let signature = sign (serverKeyExchangeSignedData ch.Random sh.Random paramBytes)
            let ske = { Group = group; Point = point; Params = paramBytes; Scheme = scheme; Signature = signature }
            emit HandshakeType.serverHello (Messages.serializeServerHello sh)
            emit HandshakeType.certificate (serializeCertificate certs)
            emit HandshakeType.serverKeyExchange (serializeServerKeyExchange ske)
            emit HandshakeType.serverHelloDone [||]
            phase <- WaitClientKeyExchange(p, kex, priv)

        member _.Handshake(kind: byte, body: byte[], raw: byte[]) =
            match phase with
            | WaitCertificate(p, verify) when kind = HandshakeType.certificate ->
                let chain = parseCertificate body
                if chain.IsEmpty || not (verify chain) then fail Alert.badCertificate
                transcript.Add raw
                phase <- WaitServerKeyExchange(p, chain.Head)
            | WaitServerKeyExchange(p, leaf) when kind = HandshakeType.serverKeyExchange ->
                let ske = parseServerKeyExchange body
                if ske.Point.Length = 0 || ske.Signature.Length = 0 then fail Alert.decodeError
                if not (groupAllowed p ske.Group && signatureAllowed p ske.Scheme) then fail Alert.illegalParameter
                let signed = serverKeyExchangeSignedData p.ClientRandom p.ServerRandom ske.Params
                if not (crypto.VerifySignature leaf ske.Scheme signed ske.Signature) then fail Alert.decryptError
                transcript.Add raw
                phase <- WaitServerHelloDone(p, ske.Group, ske.Point, false)
            | WaitServerHelloDone(p, group, point, false) when kind = HandshakeType.certificateRequest ->
                let req = parseCertificateRequest body
                if req.CertificateTypes.IsEmpty || req.SignatureSchemes.IsEmpty then fail Alert.decodeError
                transcript.Add raw
                phase <- WaitServerHelloDone(p, group, point, true)
            | WaitServerHelloDone(p, group, point, requested) when kind = HandshakeType.serverHelloDone ->
                if body.Length <> 0 then fail Alert.decodeError
                transcript.Add raw
                let kex = crypto.Kex group
                let priv, share = kex.GenerateKeyPair()
                let secret = kex.DeriveSharedSecret priv point
                if requested then emit HandshakeType.certificate (serializeCertificate [])
                emit HandshakeType.clientKeyExchange (serializeClientKeyExchange share)
                deriveKeys p secret true
            | WaitClientKeyExchange(p, kex, priv) when kind = HandshakeType.clientKeyExchange ->
                let secret = kex.DeriveSharedSecret priv (parseClientKeyExchange body)
                transcript.Add raw
                deriveKeys p secret false
            | WaitFinished p when kind = HandshakeType.finished ->
                if body.Length <> verifyDataLength then fail Alert.decodeError
                if not (Bytes.constantTimeEquals body (finished p (not p.IsClient))) then fail Alert.decryptError
                transcript.Add raw
                if not p.IsClient then sendFinished p
                phase <- Established p.Read
                connected ()
            | _ -> fail Alert.unexpectedMessage

        member _.Receive(record: Record.RawRecord, pendingHandshake: bool, route: byte -> byte[] -> unit) =
            if record.LegacyVersion <> legacyVersionTls12 then fail Alert.protocolVersion
            let kind = record.ContentType
            let content =
                match phase with
                | WaitFinished p -> p.Read.Decode(kind, record.Fragment)
                | Established reader -> reader.Decode(kind, record.Fragment)
                | _ ->
                    if record.Fragment.Length > Record.maxFragment then fail Alert.recordOverflow
                    record.Fragment
            if kind = ContentType.changeCipherSpec then
                match phase with
                | WaitChangeCipherSpec p when not pendingHandshake ->
                    if content.Length <> 1 || content.[0] <> 1uy then fail Alert.unexpectedMessage
                    phase <- WaitFinished p
                | _ -> fail Alert.unexpectedMessage
            elif kind = ContentType.alert then
                if content.Length <> 2 then fail Alert.decodeError
                route kind content
            elif kind = ContentType.applicationData then
                match phase with
                | Established _ when not pendingHandshake -> route kind content
                | _ -> fail Alert.unexpectedMessage
            elif kind = ContentType.handshake && content.Length <> 0 then
                match phase with
                | WaitChangeCipherSpec _ | Established _ -> fail Alert.unexpectedMessage
                | _ -> route kind content
            else fail Alert.unexpectedMessage

        member _.Encode(kind: byte, payload: byte[]) =
            if kind = ContentType.applicationData then
                match phase with
                | Established _ -> ()
                | _ -> fail Alert.unexpectedMessage
            encode kind payload

#if !RBT
        member _.EncodeInto(kind: byte, payload: ReadOnlySpan<byte>, dest: IBufferWriter<byte>) =
            if kind = ContentType.applicationData then
                match phase with
                | Established _ -> ()
                | _ -> fail Alert.unexpectedMessage
            match writer with
            | Some cipher -> cipher.EncodeInto(kind, payload, dest)
            | None -> fail Alert.unexpectedMessage

        /// Zero-copy fast path for Established TLS 1.2 records: decrypts
        /// ApplicationData directly into `plaintextOut` and returns bytes written.
        /// For alerts or non-Established states, delegates to `routeNonApp`.
        member _.ReceiveSpan(contentType: byte, legacyVersion: int, fragment: ReadOnlySpan<byte>, pendingHandshake: bool, plaintextOut: IBufferWriter<byte>) : ValueOption<int> =
            if legacyVersion <> legacyVersionTls12 then fail Alert.protocolVersion
            match phase with
            | Established reader when contentType = ContentType.applicationData && not pendingHandshake ->
                let maxPlain = reader.MaxPlaintextLength fragment.Length
                if maxPlain < 0 then fail Alert.badRecordMac
                let dest = plaintextOut.GetSpan(max 1 maxPlain)
                let written = reader.DecodeInto(contentType, fragment, dest)
                if written > 0 then plaintextOut.Advance(written)
                ValueSome written
            | _ -> ValueNone
#endif

        member _.Dispose() =
            let disposePending p =
                p.Read.Dispose()
                p.Write.Dispose()
            match phase with
            | WaitChangeCipherSpec p -> disposePending p
            | WaitFinished p -> disposePending p
            | Established reader -> reader.Dispose()
            | _ -> ()
            match writer with
            | Some w -> w.Dispose()
            | None -> ()
