namespace Fsssl

/// The negotiating TLS 1.2 / 1.3 connection state machine for both the client
/// and the server. It is byte-in / byte-out: feed it records received from the
/// transport, get back records to send plus high-level events. All record
/// protection, key scheduling and message framing are delegated to the modules
/// above; crypto primitives come from the injected CryptoProvider.
module Connection =

#if !RBT
    open System
    open System.Buffers
#endif
    open System.Collections.Generic
    open Bytes
    open Constants
    open Crypto
    open Extensions
    open Messages
    open Record
    open Transcript
    open KeySchedule
    open RecordProtection
    open AlertProtocol

    type Role =
        | Client
        | Server

    /// An end-entity identity used for authentication: a DER chain (leaf first),
    /// the signature scheme, and a signing closure (the private-key operation,
    /// a crypto primitive, stays with the caller).
    type Credential =
        { Chain: byte[] list
          SignatureScheme: int
          Sign: byte[] -> byte[] }

    /// Server-retained state for one issued ticket (the resumption PSK plus the
    /// parameters needed to validate a future offer). For a stateless design
    /// this would instead be sealed into the ticket itself.
    type StoredTicket =
        { Psk: byte[]
          CipherSuite: int
          AgeAdd: uint32
          IssuedAtUnixMs: int64
          ServerName: byte[] option
          ApplicationProtocol: string option
          /// Lifetime advertised in the issued NewSessionTicket.
          LifetimeSeconds: uint32
          MaxEarlyDataSize: int }

    let private ticketAlive now issued lifetime =
        issued <= now && lifetime > 0u && issued > now - int64 lifetime * 1000L

    /// Persistence for resumption PSKs. `Issue` mints a ticket identity for some
    /// state; `TryGet` recovers it. The seam where deployment shape lives: a
    /// single node uses `InMemoryTicketStore`; a cluster supplies its own
    /// implementation — a shared/distributed KV, or stateless self-encrypted
    /// tickets where `Issue` seals the state into the identity and `TryGet`
    /// unseals it (then the map can be empty). Must be thread-safe.
    type ITicketStore =
        /// Mint a ticket identity for `ticket`. `random n` is a CSPRNG the
        /// implementation may use (e.g. to generate a random id to key on).
        abstract member Issue: random: (int -> byte[]) * ticket: StoredTicket -> byte[]
        /// Recover the state for a presented identity, or None if unknown/invalid.
        abstract member TryGet: id: byte[] -> StoredTicket option

#if !RBT
    /// Default single-node ticket store: random ids in a concurrent map.
    type InMemoryTicketStore() =
        let map = System.Collections.Concurrent.ConcurrentDictionary<string, StoredTicket>()
        interface ITicketStore with
            member _.Issue(random, ticket) =
                let now = System.DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
                for kv in map do
                    if not (ticketAlive now kv.Value.IssuedAtUnixMs kv.Value.LifetimeSeconds) then
                        map.TryRemove kv.Key |> ignore
                let id = random 32
                map.[Bytes.toHex id] <- ticket
                id
            member _.TryGet id =
                let key = Bytes.toHex id
                match map.TryGetValue key with
                | true, v when ticketAlive (System.DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()) v.IssuedAtUnixMs v.LifetimeSeconds -> Some v
                | true, _ ->
                    map.TryRemove key |> ignore
                    None
                | _ -> None
#endif

    /// 0-RTT strike register (RFC 8446 §8.2), keyed on the PSK binder (unique per
    /// ClientHello). The other deployment seam: a single node uses
    /// `InMemoryAntiReplayCache`; a cluster supplies a shared/distributed
    /// implementation so a replay seen by any node is rejected by all.
    /// `WindowMs` is both the freshness bound and the minimum entry retention.
    type IAntiReplayCache =
        abstract member WindowMs: int64
        /// First sighting within the window -> true (accept); a repeat -> false
        /// (replay). Must be atomic across the deployment.
        abstract member CheckAndAdd: binder: byte[] * nowMs: int64 -> bool

#if !RBT
    /// Default single-node strike register: a concurrent map with lazy expiry.
    /// Entries are retained for 2 * windowMs because freshness accepts
    /// abs(reportedAge - expectedAge) <= windowMs (spanning 2 * windowMs).
    type InMemoryAntiReplayCache(windowMs: int64) =
        let seen = System.Collections.Concurrent.ConcurrentDictionary<string, int64>()
        interface IAntiReplayCache with
            member _.WindowMs = windowMs
            member _.CheckAndAdd(binder, nowMs) =
                for kv in seen do
                    if kv.Value < nowMs then seen.TryRemove kv.Key |> ignore
                seen.TryAdd(Bytes.toHex binder, nowMs + 2L * windowMs)
#endif

    /// What a client keeps from a NewSessionTicket so it can resume later.
    type ResumableSession =
        { CipherSuite: int
          Psk: byte[]
          Ticket: byte[]
          AgeAdd: uint32
          ObtainedAtUnixMs: int64
          ServerName: string option
          ApplicationProtocol: string option
          LifetimeSeconds: uint32
          MaxEarlyDataSize: int }

    /// Server-side configuration. The certificate chain and signing operation
    /// are supplied by the caller; signing itself is a crypto primitive.
    type ServerConfig =
        { /// DER-encoded X.509 chain, end-entity certificate first
          Certificate: byte[] list
          SignatureScheme: int
          /// sign the CertificateVerify content with the server private key
          Sign: byte[] -> byte[]
          CipherSuites: int list
          SupportedGroups: int list
          SupportedSignatureSchemes: int list
          /// when true, send a CertificateRequest and require client auth
          RequestClientCertificate: bool
          /// swappable policy validating the client's chain ([] = no cert sent)
          VerifyClientCertificate: byte[] list -> bool
          /// when Some, issue NewSessionTickets and accept resumption offers
          Tickets: ITicketStore option
          /// >0 advertises and accepts 0-RTT early data of up to this many bytes
          MaxEarlyDataSize: int
          /// when Some, enforce 0-RTT anti-replay (RFC 8446 §8.2); without it,
          /// 0-RTT is accepted on the caller's "data is idempotent" contract
          AntiReplay: IAntiReplayCache option }

    type ClientConfig =
        { ServerName: string option
          CipherSuites: int list
          SupportedGroups: int list
          SupportedSignatureSchemes: int list
          /// swappable policy for validating the server's certificate chain
          VerifyCertificate: byte[] list -> bool
          /// credential to present if the server requests client authentication
          ClientCertificate: Credential option
          /// which groups to actually send key_shares for (None = all supported).
          /// A strict subset advertises a group without a share, inviting a
          /// HelloRetryRequest — useful to avoid large speculative shares.
          KeyShareGroups: int list option
          /// a previously stored session to resume via PSK
          Resume: ResumableSession option
          /// 0-RTT data to send with ClientHello. Start rejects it unless Resume
          /// is unexpired and its early-data allowance covers the entire payload.
          EarlyData: byte[] option }

    /// High-level things that happened while processing a batch of records.
    type TlsEvent =
        | HandshakeComplete
        | ApplicationData of byte[]
        | PeerAlert of level: int * description: int
        | PeerClosed
        | SessionTicket of NewSessionTicket
        | EarlyDataAccepted
        | EarlyDataRejected
        | LocalFatalAlert of description: int

    /// Result of feeding records in: bytes to transmit, and events to act on.
    type IoResult =
        { Send: byte[]
          Events: TlsEvent list }

#if !RBT
    /// Allocation-free result of processing records directly from/into spans
    /// and IBufferWriter<byte>. `BytesConsumed` may be less than input length
    /// if a trailing record is incomplete.
    [<Struct>]
    type ReceiveSpanResult =
        { BytesConsumed: int
          PlaintextWritten: int
          HandshakeCompleted: bool
          PeerClosed: bool
          HasSessionTicket: bool
          FatalAlert: int voption
          LocalFatal: bool }
#endif

    /// Internal handshake progress.
    type private HsState =
        | C_WaitServerHello
        | C_WaitEncryptedExtensions
        | C_WaitCertOrCertReq
        | C_WaitCertificate
        | C_WaitCertVerify
        | C_WaitServerFinished
        | S_WaitClientHello
        | S_WaitClientHello2
        | S_ReadEarlyData
        | S_WaitClientCert
        | S_WaitClientCertVerify
        | S_WaitClientFinished
        | Handshaking12
        | Connected
        | Closed

    [<Literal>]
    let private serverCvContext = "TLS 1.3, server CertificateVerify"

    [<Literal>]
    let private clientCvContext = "TLS 1.3, client CertificateVerify"

    /// The exact byte string signed/verified by CertificateVerify
    /// (RFC 8446 §4.4.3): 64 spaces || context || 0x00 || transcript hash.
    let certVerifyContent (context: string) (transcriptHash: byte[]) =
        Array.concat
            [ Array.create 64 0x20uy
              Bytes.asciiBytes context
              [| 0uy |]
              transcriptHash ]

    let private checkSignature schemes scheme =
        if not (List.contains scheme schemes) || scheme = SignatureScheme.rsa_pkcs1_sha256 ||
           scheme = SignatureScheme.rsa_pkcs1_sha384 || scheme = SignatureScheme.rsa_pkcs1_sha512 then
            fail Alert.illegalParameter

    type TlsConnection private (role: Role, crypto: CryptoProvider, serverCfgOpt: ServerConfig option, clientCfgOpt: ClientConfig option, protocols: string list, selectCredential: (string option -> Credential option) option) =

        // --- transport buffers ---
        let records = RecordReader()
        let hsBuf = List<byte>() // reassembled handshake-message stream
        let outBuf = List<byte>() // records queued to send this call
        let events = List<TlsEvent>()
        let transcript = Transcript()

        // --- negotiated parameters ---
        let mutable state = match role with Client -> C_WaitServerHello | Server -> S_WaitClientHello
        let mutable cipherSuite = -1
        let mutable legacy: Tls12.Engine option = None
        let mutable applicationProtocol = None
        let mutable serverName = None

        let begin12 suite groups =
            let connected () =
                state <- Connected
                events.Add HandshakeComplete
            let engine = Tls12.Engine(crypto, transcript, outBuf, connected, groups)
            state <- Handshaking12
            cipherSuite <- suite
            legacy <- Some engine
            engine
        let mutable hashProv: HashProvider option = None
        let mutable aeadProv: AeadProvider option = None

        // --- key-exchange state ---
        // client: (group, private, share) for each offered share; server matches one.
        let mutable clientKeyShares: (int * byte[] * byte[]) list = []
        let mutable clientHelloMsg: ClientHello option = None
        let mutable clientHrrSeen = false

        // --- key schedule secrets ---
        let mutable handshakeSecretV: byte[] = [||]
        let mutable masterSecretV: byte[] = [||]
        let mutable clientHsSecret: byte[] = [||]
        let mutable serverHsSecret: byte[] = [||]
        let mutable readAppSecret: byte[] = [||]
        let mutable writeAppSecret: byte[] = [||]

        // --- record protection ---
        let mutable writeKeys: RecordKeys option = None
        let mutable readKeys: RecordKeys option = None

        // --- misc flags ---
        let mutable sentCcs = false
        let mutable clientAuthRequested = false
        let mutable serverCertChain: byte[] list = []
        let mutable clientCertChain: byte[] list = []

        // --- PSK resumption / 0-RTT ---
        let mutable resumptionMasterSecretV: byte[] = [||]
        let mutable negotiatedPsk: byte[] option = None // PSK feeding the key schedule
        let mutable offeredPsk: byte[] option = None // client: PSK we offered
        let mutable earlySecretPskV: byte[] = [||] // client: early secret from offered PSK
        let mutable pskAccepted = false
        let mutable selectedIdentityIndex = 0
        let mutable selectedTicket: StoredTicket option = None // server: accepted PSK
        let mutable selectedBinder: byte[] = [||] // server: binder of accepted PSK (anti-replay key)
        let mutable selectedObfAge = 0u // server: client-reported obfuscated_ticket_age
        let sessions = List<ResumableSession>() // client: tickets received this connection
        // 0-RTT
        let mutable earlyDataOffered = false
        let mutable earlyDataAccepted = false
        let mutable earlyKeys: RecordKeys option = None // early-data traffic keys
        let mutable handshakeReadKeys: RecordKeys option = None // server: client_hs (held during early read)
        // Bound discarded rejected 0-RTT by wire bytes, including record headers.
        // This 1 MiB cap applies across HRR and the subsequent handshake flight.
        let mutable earlySkipBudget = 0
        let mutable earlySkipping = false
        let mutable earlyBytesReceived = 0

        let startEarlySkipping () =
            if not earlySkipping then
                earlySkipBudget <- 1024 * 1024
                earlySkipping <- true

        let discardEarlyRecord (rc: RawRecord) =
            let size = rc.Header.Length + rc.Fragment.Length
            if size > earlySkipBudget then fail Alert.unexpectedMessage
            earlySkipBudget <- earlySkipBudget - size

#if RBT
        let nowMs () = 0L
#else
        let nowMs () = System.DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
#endif

        let clientCfg () = clientCfgOpt.Value
        let serverCfg () = serverCfgOpt.Value

        // server: the identity for this connection. Fixed at the first
        // ClientHello, so a renewal cannot change it across a HelloRetryRequest.
        let mutable serverCredential =
            serverCfgOpt
            |> Option.map (fun c -> { Chain = c.Certificate; SignatureScheme = c.SignatureScheme; Sign = c.Sign })

        // ---- low-level send helpers -------------------------------------

        let sendPlain (contentType: byte) (payload: byte[]) =
            outBuf.AddRange(encodePlaintextFragmented contentType payload)

        let sendEncrypted (innerType: byte) (payload: byte[]) =
            match writeKeys with
            | Some k -> outBuf.AddRange(protectFragmented k innerType payload)
            | None -> failwith "internal: no write keys for encrypted send"

        /// Frame, record in the transcript, and send a plaintext handshake msg.
        let emitHandshakePlain (msgType: byte) (body: byte[]) =
            let raw = frameHandshake msgType body
            transcript.Add raw
            sendPlain ContentType.handshake raw

        /// Frame, record in the transcript, and send an encrypted handshake msg.
        let emitHandshakeEncrypted (msgType: byte) (body: byte[]) =
            let raw = frameHandshake msgType body
            transcript.Add raw
            sendEncrypted ContentType.handshake raw

        /// Send an encrypted handshake message that is NOT part of the
        /// transcript (post-handshake messages: KeyUpdate, NewSessionTicket).
        let sendPostHandshake (msgType: byte) (body: byte[]) =
            sendEncrypted ContentType.handshake (frameHandshake msgType body)

        let sendCcsOnce () =
            if not sentCcs then
                outBuf.AddRange changeCipherSpecRecord
                sentCcs <- true

        // ---- negotiated-parameter setup ---------------------------------

        let setupNegotiated (cs: int) =
            cipherSuite <- cs
            hashProv <- Some(hashFor crypto cs)
            aeadProv <- Some(crypto.Aead cs)

        /// Derive the handshake-traffic secrets and install handshake keys.
        /// Read/write assignment depends on role.
        let deriveHandshakeKeys (ecdhe: byte[]) =
            let h = hashProv.Value
            let aead = aeadProv.Value
            let early = earlySecret h negotiatedPsk
            let hs = handshakeSecret h early ecdhe
            handshakeSecretV <- hs
            let th = transcript.Hash h // Transcript-Hash(ClientHello..ServerHello)
            clientHsSecret <- deriveSecret h hs "c hs traffic" th
            serverHsSecret <- deriveSecret h hs "s hs traffic" th
            let ck, civ = trafficKeyIv h aead clientHsSecret
            let sk, siv = trafficKeyIv h aead serverHsSecret
            match role with
            | Client ->
                writeKeys <- Some(create aead ck civ)
                readKeys <- Some(create aead sk siv)
            | Server ->
                writeKeys <- Some(create aead sk siv)
                readKeys <- Some(create aead ck civ)

        /// Derive master secret and the two application-traffic secrets, using
        /// Transcript-Hash(ClientHello..server Finished).
        let deriveApplicationSecrets () =
            let h = hashProv.Value
            let ms = masterSecret h handshakeSecretV
            masterSecretV <- ms
            let th = transcript.Hash h
            let cApp = deriveSecret h ms "c ap traffic" th
            let sApp = deriveSecret h ms "s ap traffic" th
            match role with
            | Client ->
                writeAppSecret <- cApp
                readAppSecret <- sApp
            | Server ->
                writeAppSecret <- sApp
                readAppSecret <- cApp

        let installAppWriteKeys () =
            let h = hashProv.Value
            let aead = aeadProv.Value
            let k, iv = trafficKeyIv h aead writeAppSecret
            match writeKeys with Some old -> RecordProtection.dispose old | None -> ()
            writeKeys <- Some(create aead k iv)

        let installAppReadKeys () =
            let h = hashProv.Value
            let aead = aeadProv.Value
            let k, iv = trafficKeyIv h aead readAppSecret
            match readKeys with Some old -> RecordProtection.dispose old | None -> ()
            readKeys <- Some(create aead k iv)

        // ---- alerts -----------------------------------------------------

        let sendAlert (level: int) (desc: int) =
            let payload = AlertProtocol.serialize { Level = level; Description = desc }
            match legacy, writeKeys with
            | Some engine, _ -> outBuf.AddRange(engine.Encode(ContentType.alert, payload))
            | _, Some k -> outBuf.AddRange(protect k ContentType.alert payload)
            | _ -> outBuf.AddRange(encodePlaintext ContentType.alert payload)

        let handleAlert (payload: byte[]) =
            let a = AlertProtocol.parse payload
            if a.Description = Alert.closeNotify then
                events.Add PeerClosed
                state <- Closed
            else
                events.Add(PeerAlert(a.Level, a.Description))
                if a.Level = AlertLevel.fatal then state <- Closed

        // ---- PSK / resumption helpers -----------------------------------

        /// Build a ClientHello carrying a pre_shared_key extension with a valid
        /// binder. The binder is an HMAC over Transcript-Hash(preceding messages
        /// ++ ClientHello up to but excluding the binders list) (RFC 8446
        /// §4.2.11.2). Returns the final message object and its framed bytes.
        let buildClientHelloWithBinder (chBase: ClientHello) (h: HashProvider) (bk: byte[]) (identity: byte[]) (obfAge: uint32) (preceding: byte[]) =
            let hashLen = h.OutputLength
            let mkExt (binder: byte[]) =
                preSharedKeyClientHello [ { Identity = identity; ObfuscatedAge = obfAge } ] [ binder ]
            let framedWith binder =
                frameHandshake HandshakeType.clientHello (serializeClientHello { chBase with Extensions = chBase.Extensions @ [ mkExt binder ] })
            let framed = framedWith (Array.zeroCreate hashLen) // placeholder fixes the layout
            let bindersLen = 2 + 1 + hashLen // binders vector len + entry len + binder
            let truncated = Array.sub framed 0 (framed.Length - bindersLen)
            let binder = finishedVerifyData h bk (h.Hash(Array.append preceding truncated))
            let final = framedWith binder
            { chBase with Extensions = chBase.Extensions @ [ mkExt binder ] }, final

        /// Client: remember a NewSessionTicket as a resumable session.
        let clientStoreTicket (t: NewSessionTicket) =
            let h = hashProv.Value
            let maxEarly =
                match tryFind ExtensionType.earlyData t.Extensions with
                | Some e -> parseEarlyDataMaxSize e.Data
                | None -> 0
            sessions.Add
                { CipherSuite = cipherSuite
                  Psk = pskFromResumption h resumptionMasterSecretV t.Nonce
                  Ticket = t.Ticket
                  AgeAdd = t.AgeAdd
                  ObtainedAtUnixMs = nowMs ()
                  ServerName = clientCfg().ServerName
                  ApplicationProtocol = applicationProtocol
                  LifetimeSeconds = t.LifetimeSeconds
                  MaxEarlyDataSize = maxEarly }

        /// Server: mint a ticket, retain its PSK, and send a NewSessionTicket.
        let serverIssueTicket () =
            match serverCfg().Tickets with
            | None -> ()
            | Some store ->
                let h = hashProv.Value
                let nonce = crypto.Random 8
                let ab = crypto.Random 4
                let ageAdd =
                    (uint32 ab.[0] <<< 24) ||| (uint32 ab.[1] <<< 16) ||| (uint32 ab.[2] <<< 8) ||| uint32 ab.[3]
                let stored =
                    { Psk = pskFromResumption h resumptionMasterSecretV nonce
                      CipherSuite = cipherSuite
                      AgeAdd = ageAdd
                      IssuedAtUnixMs = nowMs ()
                      ServerName = serverName
                      ApplicationProtocol = applicationProtocol
                      LifetimeSeconds = 7200u
                      MaxEarlyDataSize = serverCfg().MaxEarlyDataSize }
                let ticketId = store.Issue(crypto.Random, stored)
                let exts =
                    if serverCfg().MaxEarlyDataSize > 0 then [ earlyDataMaxSize (serverCfg().MaxEarlyDataSize) ] else []
                sendPostHandshake
                    HandshakeType.newSessionTicket
                    (serializeNewSessionTicket
                        { LifetimeSeconds = 7200u; AgeAdd = ageAdd; Nonce = nonce; Ticket = ticketId; Extensions = exts })

        /// Server: try to accept a PSK offer, validating its binder. Returns the
        /// stored ticket and its identity index, or None to fall back to a full
        /// handshake. Aborts (decrypt_error) if a known identity has a bad binder.
        let tryAcceptPsk (ch: ClientHello) (raw: byte[]) (preceding: byte[]) =
            match serverCfg().Tickets,
                  tryFind ExtensionType.preSharedKey ch.Extensions,
                  tryFind ExtensionType.pskKeyExchangeModes ch.Extensions with
            | Some store, Some pskExt, Some _ ->
                let identities, binders = parsePreSharedKeyClientHello pskExt.Data
                let known =
                    identities
                    |> List.mapi (fun i id -> i, store.TryGet id.Identity)
                    |> List.tryPick (fun (i, st) ->
                        st |> Option.bind (fun s ->
                            if ticketAlive (nowMs ()) s.IssuedAtUnixMs s.LifetimeSeconds
                               && Negotiation.is13 s.CipherSuite
                               && s.ServerName = serverName && s.ApplicationProtocol = applicationProtocol
                               && List.contains s.CipherSuite ch.CipherSuites
                               && List.contains s.CipherSuite (serverCfg().CipherSuites)
                               && i < binders.Length then Some(i, s) else None))
                match known with
                | Some(idx, stored) ->
                    let h = crypto.Hash(hashOfCipherSuite stored.CipherSuite)
                    let bindersLen = 2 + (binders |> List.sumBy (fun b -> 1 + b.Length))
                    let truncated = Array.sub raw 0 (raw.Length - bindersLen)
                    let bk = binderKey h (earlySecret h (Some stored.Psk)) false
                    let expected = finishedVerifyData h bk (h.Hash(Array.append preceding truncated))
                    if constantTimeEquals expected (List.item idx binders) then
                        Some(stored, idx, List.item idx binders, (List.item idx identities).ObfuscatedAge)
                    else
                        fail Alert.decryptError
                | _ -> None
            | _ -> None

        // =================================================================
        // Client handlers
        // =================================================================

        let clientHandleServerHello (sh: ServerHello) (raw: byte[]) =
            transcript.Add raw
            let cs = sh.CipherSuite
            if not (List.contains cs (clientCfg().CipherSuites)) then fail Alert.illegalParameter
            match tryFind ExtensionType.supportedVersions sh.Extensions with
            | Some e when parseSelectedVersion e.Data = tls13 -> ()
            | _ -> fail Alert.protocolVersion
            let serverShare =
                match tryFind ExtensionType.keyShare sh.Extensions with
                | Some e -> parseKeyShareServerHello e.Data
                | None -> fail Alert.missingExtension
            let _, priv, _ =
                match clientKeyShares |> List.tryFind (fun (g, _, _) -> g = serverShare.Group) with
                | Some t -> t
                | None -> fail Alert.illegalParameter
            let ecdhe = (crypto.Kex serverShare.Group).DeriveSharedSecret priv serverShare.KeyExchange
            // Only an actually offered identity with the negotiated hash can
            // authenticate the server without a certificate.
            (match tryFind ExtensionType.preSharedKey sh.Extensions with
             | Some e ->
                 match offeredPsk, clientCfg().Resume with
                 | Some psk, Some session
                     when e.Data.Length = 2 && parseSelectedIdentity e.Data = 0
                          && hashOfCipherSuite session.CipherSuite = hashOfCipherSuite cs ->
                     pskAccepted <- true
                     negotiatedPsk <- Some psk
                 | _ -> fail Alert.illegalParameter
             | None ->
                 pskAccepted <- false
                 negotiatedPsk <- None)
            setupNegotiated cs
            sendCcsOnce ()
            deriveHandshakeKeys ecdhe
            state <- C_WaitEncryptedExtensions

        let clientHandleHelloRetry (sh: ServerHello) (raw: byte[]) =
            if clientHrrSeen then fail Alert.unexpectedMessage
            clientHrrSeen <- true
            let cs = sh.CipherSuite
            if not (List.contains cs (clientCfg().CipherSuites)) then fail Alert.illegalParameter
            setupNegotiated cs
            let h = hashProv.Value
            // Replace ClientHello1 with message_hash, then add the HRR.
            transcript.ReplaceWithMessageHash h
            transcript.Add raw
            let g =
                match tryFind ExtensionType.keyShare sh.Extensions with
                | Some e -> parseKeyShareSelectedGroup e.Data
                | None -> fail Alert.missingExtension
            if not (List.contains g (clientCfg().SupportedGroups)) then fail Alert.illegalParameter
            let priv, share = (crypto.Kex g).GenerateKeyPair()
            clientKeyShares <- [ (g, priv, share) ]
            let ch1 = clientHelloMsg.Value
            let cookieEcho =
                match tryFind ExtensionType.cookie sh.Extensions with
                | Some c -> [ c ]
                | None -> []
            // A HelloRetryRequest rejects 0-RTT: drop early_data and stop sending.
            if earlyDataOffered then events.Add EarlyDataRejected
            earlyDataOffered <- false
            earlyKeys <- None
            // Carry over everything except key_share/cookie (re-set below),
            // pre_shared_key (re-bound below), and early_data (dropped). The
            // psk_key_exchange_modes extension is preserved.
            let carried =
                ch1.Extensions
                |> List.filter (fun e ->
                    e.ExtType <> ExtensionType.keyShare
                    && e.ExtType <> ExtensionType.cookie
                    && e.ExtType <> ExtensionType.preSharedKey
                    && e.ExtType <> ExtensionType.earlyData)
            let baseExts = carried @ [ keyShareClientHello [ { Group = g; KeyExchange = share } ] ] @ cookieEcho
            match offeredPsk, clientCfg().Resume with
            | Some _, Some session when hashOfCipherSuite session.CipherSuite = hashOfCipherSuite cs ->
                // Re-offer the PSK with a binder recomputed over the new
                // transcript (message_hash(CH1) ++ HelloRetryRequest ++ CH2).
                let chBase = { ch1 with Extensions = baseExts }
                let obfAge = uint32 (nowMs () - session.ObtainedAtUnixMs) + session.AgeAdd
                let chFinal, framed =
                    buildClientHelloWithBinder chBase h (binderKey h earlySecretPskV false) session.Ticket obfAge (transcript.Bytes)
                clientHelloMsg <- Some chFinal
                transcript.Add framed
                sendPlain ContentType.handshake framed
            | _ ->
                // Not resuming (or PSK hash no longer matches): plain ClientHello2.
                offeredPsk <- None
                let ch2 = { ch1 with Extensions = baseExts }
                clientHelloMsg <- Some ch2
                emitHandshakePlain HandshakeType.clientHello (serializeClientHello ch2)
            state <- C_WaitServerHello

        let clientHandleCertificate (body: byte[]) (raw: byte[]) =
            transcript.Add raw
            let cert = parseCertificate body
            let chain = cert.Entries |> List.map (fun e -> e.CertData)
            serverCertChain <- chain
            if List.isEmpty chain then fail Alert.certificateRequired
            if not (clientCfg().VerifyCertificate chain) then fail Alert.badCertificate
            state <- C_WaitCertVerify

        let clientHandleCertVerify (body: byte[]) (raw: byte[]) =
            let cv = parseCertificateVerify body
            let h = hashProv.Value
            // Signature covers the transcript up to and including Certificate.
            let signed = certVerifyContent serverCvContext (transcript.Hash h)
            checkSignature (clientCfg().SupportedSignatureSchemes) cv.Scheme
            let endEntity = List.head serverCertChain
            if not (crypto.VerifySignature endEntity cv.Scheme signed cv.Signature) then
                fail Alert.decryptError
            transcript.Add raw
            state <- C_WaitServerFinished

        let clientHandleServerFinished (body: byte[]) (raw: byte[]) =
            let h = hashProv.Value
            // verify_data over Transcript-Hash(ClientHello..CertificateVerify)
            let expected = finishedVerifyData h serverHsSecret (transcript.Hash h)
            if not (constantTimeEquals expected body) then fail Alert.decryptError
            transcript.Add raw
            deriveApplicationSecrets () // uses CH..server Finished
            // Signal the end of 0-RTT data. EndOfEarlyData is protected with the
            // early key; the rest of the client flight uses the handshake key.
            if earlyDataAccepted then
                let eoed = frameHandshake HandshakeType.endOfEarlyData [||]
                transcript.Add eoed
                match earlyKeys with
                | Some ek -> outBuf.AddRange(protect ek ContentType.handshake eoed)
                | None -> ()
            // If the server requested client auth, answer with Certificate (+
            // CertificateVerify when we actually hold a credential).
            if clientAuthRequested then
                match clientCfg().ClientCertificate with
                | Some cred ->
                    let entries = cred.Chain |> List.map (fun d -> { CertData = d; Extensions = [] })
                    emitHandshakeEncrypted
                        HandshakeType.certificate
                        (serializeCertificate { RequestContext = [||]; Entries = entries })
                    let signed = certVerifyContent clientCvContext (transcript.Hash h)
                    let cv = { Scheme = cred.SignatureScheme; Signature = cred.Sign signed }
                    emitHandshakeEncrypted HandshakeType.certificateVerify (serializeCertificateVerify cv)
                | None ->
                    emitHandshakeEncrypted
                        HandshakeType.certificate
                        (serializeCertificate { RequestContext = [||]; Entries = [] })
            // client Finished, still under the client handshake-traffic key.
            let cfData = finishedVerifyData h clientHsSecret (transcript.Hash h)
            emitHandshakeEncrypted HandshakeType.finished (serializeFinished cfData)
            // resumption_master_secret over CH..client Finished (for future tickets).
            resumptionMasterSecretV <- resumptionMasterSecret h masterSecretV (transcript.Hash h)
            // From now on the client reads/writes application-traffic keys.
            installAppWriteKeys ()
            installAppReadKeys ()
            state <- Connected
            events.Add HandshakeComplete

        // =================================================================
        // Server handlers
        // =================================================================

        let serverSendFlightAndFinish (ch: ClientHello) (cs: int) (group: int) (clientShares: KeyShareEntry list) =
            setupNegotiated cs
            let h = hashProv.Value
            let aead = aeadProv.Value
            let priv, share = (crypto.Kex group).GenerateKeyPair()
            let clientShare = (clientShares |> List.find (fun s -> s.Group = group)).KeyExchange
            let ecdhe = (crypto.Kex group).DeriveSharedSecret priv clientShare
            // 0-RTT anti-replay (RFC 8446 §8.2): the offer must be fresh (its
            // reported age must match the elapsed time since we issued the
            // ticket, within the window) and its binder must be unseen.
            let replaySafe () =
                match serverCfg().AntiReplay, selectedTicket with
                | Some cache, Some t ->
                    let now = nowMs ()
                    let reportedAge = int64 (selectedObfAge - t.AgeAdd) // uint32 wrap = mod 2^32
                    let expectedAge = now - t.IssuedAtUnixMs
                    abs (reportedAge - expectedAge) <= cache.WindowMs
                    && cache.CheckAndAdd(selectedBinder, now)
                | None, _ -> true // no anti-replay configured (idempotent-data contract)
                | _ -> true
            // Accept 0-RTT only when resuming, configured, offered, and not a replay.
            earlyDataAccepted <-
                pskAccepted && earlyDataOffered && serverCfg().MaxEarlyDataSize > 0
                && selectedIdentityIndex = 0
                && (selectedTicket |> Option.exists (fun t -> t.MaxEarlyDataSize > 0 && t.CipherSuite = cs))
                && replaySafe ()
            // Early read keys derive from Transcript-Hash(ClientHello) — compute
            // now, before ServerHello enters the transcript.
            if earlyDataAccepted then
                let early = earlySecret h negotiatedPsk
                let k, iv = trafficKeyIv h aead (clientEarlyTrafficSecret h early (transcript.Hash h))
                earlyKeys <- Some(create aead k iv)
            // ServerHello (echo the PSK selection when resuming).
            let sh =
                { Random = crypto.Random 32
                  LegacySessionIdEcho = ch.LegacySessionId
                  CipherSuite = cs
                  Extensions =
                    [ supportedVersionsServerHello tls13
                      keyShareServerHello { Group = group; KeyExchange = share } ]
                    @ (if pskAccepted then [ preSharedKeyServerHello selectedIdentityIndex ] else []) }
            emitHandshakePlain HandshakeType.serverHello (serializeServerHello sh)
            sendCcsOnce ()
            deriveHandshakeKeys ecdhe
            // EncryptedExtensions (advertise early_data acceptance when relevant).
            let eeExts =
                Negotiation.protocolExtension applicationProtocol
                @ (if earlyDataAccepted then [ earlyDataIndication () ] else [])
            emitHandshakeEncrypted HandshakeType.encryptedExtensions (serializeEncryptedExtensions eeExts)
            // Certificate flight only for a full (non-PSK) handshake.
            if not pskAccepted then
                if serverCfg().RequestClientCertificate then
                    emitHandshakeEncrypted
                        HandshakeType.certificateRequest
                        (serializeCertificateRequest
                            { RequestContext = [||]
                              Extensions = [ signatureAlgorithms (serverCfg().SupportedSignatureSchemes) ] })
                let credential = serverCredential.Value
                let entries = credential.Chain |> List.map (fun der -> { CertData = der; Extensions = [] })
                emitHandshakeEncrypted
                    HandshakeType.certificate
                    (serializeCertificate { RequestContext = [||]; Entries = entries })
                let signed = certVerifyContent serverCvContext (transcript.Hash h)
                let cv = { Scheme = credential.SignatureScheme; Signature = credential.Sign signed }
                emitHandshakeEncrypted HandshakeType.certificateVerify (serializeCertificateVerify cv)
            // server Finished
            let sfData = finishedVerifyData h serverHsSecret (transcript.Hash h)
            emitHandshakeEncrypted HandshakeType.finished (serializeFinished sfData)
            deriveApplicationSecrets ()
            installAppWriteKeys ()
            // Hold the client handshake-read keys; if 0-RTT is accepted, reads use
            // the early keys until EndOfEarlyData switches us over.
            handshakeReadKeys <- readKeys
            if earlyDataAccepted then
                readKeys <- earlyKeys
                state <- S_ReadEarlyData
                events.Add EarlyDataAccepted
            else
                if earlyDataOffered then
                    startEarlySkipping ()
                    events.Add EarlyDataRejected
                state <-
                    if pskAccepted then S_WaitClientFinished
                    elif serverCfg().RequestClientCertificate then S_WaitClientCert
                    else S_WaitClientFinished

        let serverHandleEndOfEarlyData (raw: byte[]) =
            transcript.Add raw
            // EndOfEarlyData itself is under the early key; from here on the
            // client protects with its handshake-traffic key.
            readKeys <- handshakeReadKeys
            state <-
                if serverCfg().RequestClientCertificate && not pskAccepted then S_WaitClientCert
                else S_WaitClientFinished

        let serverHandleClientCertificate (body: byte[]) (raw: byte[]) =
            transcript.Add raw
            let cert = parseCertificate body
            clientCertChain <- cert.Entries |> List.map (fun e -> e.CertData)
            if not (serverCfg().VerifyClientCertificate clientCertChain) then
                fail (if List.isEmpty clientCertChain then Alert.certificateRequired else Alert.badCertificate)
            // An empty client Certificate carries no CertificateVerify.
            state <- if List.isEmpty clientCertChain then S_WaitClientFinished else S_WaitClientCertVerify

        let serverHandleClientCertVerify (body: byte[]) (raw: byte[]) =
            let cv = parseCertificateVerify body
            let h = hashProv.Value
            let signed = certVerifyContent clientCvContext (transcript.Hash h)
            checkSignature (serverCfg().SupportedSignatureSchemes) cv.Scheme
            if not (crypto.VerifySignature (List.head clientCertChain) cv.Scheme signed cv.Signature) then
                fail Alert.decryptError
            transcript.Add raw
            state <- S_WaitClientFinished

        let serverHandleClientHello13 (ch: ClientHello) (raw: byte[]) (isSecond: bool) =
            let preceding = transcript.Bytes // PSK binder covers preceding msgs + truncated CH
            transcript.Add raw
            let chHasEarlyData = (tryFind ExtensionType.earlyData ch.Extensions).IsSome
            if isSecond && chHasEarlyData then fail Alert.illegalParameter
            earlyDataOffered <- (not isSecond) && chHasEarlyData
            // Resumption: validate any PSK offer (its binder) before suite choice.
            let pskOffer = tryAcceptPsk ch raw preceding
            let cs =
                match pskOffer with
                | Some(stored, _, _, _) -> stored.CipherSuite
                | None ->
                    serverCfg().CipherSuites
                    |> List.tryFind (fun c -> Negotiation.is13 c && List.contains c ch.CipherSuites)
                    |> Option.defaultWith (fun () -> fail Alert.handshakeFailure)
            if isSecond && cipherSuite <> cs then fail Alert.illegalParameter
            if pskOffer.IsNone then
                let offered =
                    tryFind ExtensionType.signatureAlgorithms ch.Extensions
                    |> Option.map (fun e -> parseSignatureAlgorithms e.Data)
                    |> Option.defaultWith (fun () -> fail Alert.missingExtension)
                checkSignature offered serverCredential.Value.SignatureScheme
            let clientShares =
                match tryFind ExtensionType.keyShare ch.Extensions with
                | Some e -> parseKeyShareClientHello e.Data
                | None -> []
            let clientGroups =
                match tryFind ExtensionType.supportedGroups ch.Extensions with
                | Some e -> parseSupportedGroups e.Data
                | None -> []
            let usableGroup =
                serverCfg().SupportedGroups
                |> List.tryFind (fun g -> clientShares |> List.exists (fun s -> s.Group = g))
            match usableGroup with
            | Some g ->
                // Commit the PSK only now that we are proceeding (not on a HRR).
                (match pskOffer with
                 | Some(stored, idx, binder, obfAge) ->
                     pskAccepted <- true
                     negotiatedPsk <- Some stored.Psk
                     selectedIdentityIndex <- idx
                     selectedTicket <- Some stored
                     selectedBinder <- binder
                     selectedObfAge <- obfAge
                 | None -> ())
                serverSendFlightAndFinish ch cs g clientShares
            | None when isSecond -> fail Alert.handshakeFailure
            | None ->
                // No usable key_share: ask for a group we share via HelloRetryRequest.
                let g =
                    serverCfg().SupportedGroups
                    |> List.tryFind (fun gg -> List.contains gg clientGroups)
                    |> Option.defaultWith (fun () -> fail Alert.handshakeFailure)
                setupNegotiated cs
                transcript.ReplaceWithMessageHash hashProv.Value
                let hrr =
                    { Random = helloRetryRequestRandom
                      LegacySessionIdEcho = ch.LegacySessionId
                      CipherSuite = cs
                      Extensions = [ supportedVersionsServerHello tls13; keyShareHelloRetry g ] }
                emitHandshakePlain HandshakeType.serverHello (serializeServerHello hrr)
                sendCcsOnce ()
                if earlyDataOffered then startEarlySkipping ()
                state <- S_WaitClientHello2

        let serverHandleClientHello body raw isSecond =
            let cfg = serverCfg ()
            let ch = parseClientHello body
            let version = Negotiation.selectVersion cfg.CipherSuites ch
            let name = tryFind ExtensionType.serverName ch.Extensions |> Option.map (fun e -> e.Data)
            let protocol = Negotiation.selectProtocol protocols ch.Extensions
            if isSecond && (version <> tls13 || name <> serverName || protocol <> applicationProtocol) then
                fail Alert.illegalParameter
            serverName <- name
            applicationProtocol <- protocol
            // Before resumption: a ticket for a host no longer served is refused.
            if not isSecond then
                match selectCredential with
                | None -> ()
                | Some select ->
                    match select (name |> Option.bind parseServerName) with
                    | Some credential when not credential.Chain.IsEmpty -> serverCredential <- Some credential
                    | _ -> fail Alert.unrecognizedName
            if version = tls13 then serverHandleClientHello13 ch raw isSecond
            else
                // Never relax a server's mutual authentication policy on 1.2.
                if cfg.RequestClientCertificate then fail Alert.handshakeFailure
                let credential = serverCredential.Value
                let sh = Negotiation.serverHello12 crypto cfg.CipherSuites credential.SignatureScheme protocol ch
                transcript.Add raw
                let engine = begin12 sh.CipherSuite cfg.SupportedGroups
                engine.Server(ch, sh, credential.Chain, credential.SignatureScheme, credential.Sign)

        let serverHandleClientFinished (body: byte[]) (raw: byte[]) =
            let h = hashProv.Value
            // verify_data over Transcript-Hash(ClientHello..server Finished)
            let expected = finishedVerifyData h clientHsSecret (transcript.Hash h)
            if not (constantTimeEquals expected body) then fail Alert.decryptError
            transcript.Add raw
            resumptionMasterSecretV <- resumptionMasterSecret h masterSecretV (transcript.Hash h)
            installAppReadKeys ()
            state <- Connected
            events.Add HandshakeComplete
            serverIssueTicket ()

        // =================================================================
        // Post-handshake messages (both roles)
        // =================================================================

        let updateReadKeys () =
            let h = hashProv.Value
            let aead = aeadProv.Value
            readAppSecret <- nextTrafficSecret h readAppSecret
            let k, iv = trafficKeyIv h aead readAppSecret
            match readKeys with Some old -> RecordProtection.dispose old | None -> ()
            readKeys <- Some(create aead k iv)

        let updateWriteKeys () =
            let h = hashProv.Value
            let aead = aeadProv.Value
            writeAppSecret <- nextTrafficSecret h writeAppSecret
            let k, iv = trafficKeyIv h aead writeAppSecret
            match writeKeys with Some old -> RecordProtection.dispose old | None -> ()
            writeKeys <- Some(create aead k iv)

        let handlePostHandshake (msgType: byte) (body: byte[]) =
            if msgType = HandshakeType.newSessionTicket then
                let t = parseNewSessionTicket body
                if role = Client && resumptionMasterSecretV.Length > 0 then clientStoreTicket t
                events.Add(SessionTicket t)
            elif msgType = HandshakeType.keyUpdate then
                let peerRequested = parseKeyUpdate body
                updateReadKeys ()
                if peerRequested then
                    sendPostHandshake HandshakeType.keyUpdate (serializeKeyUpdate false)
                    updateWriteKeys ()
            else
                fail Alert.unexpectedMessage

        // =================================================================
        // Dispatch
        // =================================================================

        let handleHandshake (msgType: byte) (body: byte[]) (raw: byte[]) =
            match role, state with
            | _, Handshaking12 -> legacy.Value.Handshake(msgType, body, raw)
            | _, Connected when legacy.IsSome -> fail Alert.unexpectedMessage
            | _, Connected -> handlePostHandshake msgType body
            | Client, C_WaitServerHello when msgType = HandshakeType.serverHello ->
                let sh = parseServerHello body
                let ch = clientHelloMsg.Value
                match tryFind ExtensionType.supportedVersions sh.Extensions with
                | Some e ->
                    if e.Data.Length <> 2 || parseSelectedVersion e.Data <> tls13 || not (Negotiation.is13 sh.CipherSuite) then
                        fail Alert.protocolVersion
                    if sh.LegacySessionIdEcho <> ch.LegacySessionId || (clientHrrSeen && sh.CipherSuite <> cipherSuite) ||
                       (tryFind ExtensionType.alpn sh.Extensions).IsSome || hsBuf.Count <> 0 then fail Alert.illegalParameter
                    if isHelloRetryRequest sh then clientHandleHelloRetry sh raw
                    else clientHandleServerHello sh raw
                | None ->
                    if clientHrrSeen || earlyDataOffered || isHelloRetryRequest sh then fail Alert.illegalParameter
                    Negotiation.validateServerHello12 ch sh
                    applicationProtocol <- Negotiation.selectedProtocol protocols sh.Extensions
                    let engine = begin12 sh.CipherSuite []
                    engine.Client(sh, raw, ch, clientCfg().VerifyCertificate)
            | Client, C_WaitEncryptedExtensions when msgType = HandshakeType.encryptedExtensions ->
                transcript.Add raw
                let exts = parseEncryptedExtensions body
                applicationProtocol <- Negotiation.selectedProtocol protocols exts
                match tryFind ExtensionType.earlyData exts with
                | Some e ->
                    if e.Data.Length <> 0 || not earlyDataOffered || not pskAccepted
                       || clientCfg().Resume.Value.CipherSuite <> cipherSuite
                       || clientCfg().Resume.Value.ApplicationProtocol <> applicationProtocol then
                        fail Alert.illegalParameter
                    earlyDataAccepted <- true
                    events.Add EarlyDataAccepted
                | None when earlyDataOffered ->
                    events.Add EarlyDataRejected
                | None -> ()
                // A resumed (PSK) server is authenticated by the PSK: no cert flight.
                state <- if pskAccepted then C_WaitServerFinished else C_WaitCertOrCertReq
            | Client, C_WaitCertOrCertReq when msgType = HandshakeType.certificateRequest ->
                transcript.Add raw
                clientAuthRequested <- true
                parseCertificateRequest body |> ignore
                state <- C_WaitCertificate
            | Client, (C_WaitCertOrCertReq | C_WaitCertificate) when msgType = HandshakeType.certificate ->
                clientHandleCertificate body raw
            | Client, C_WaitCertVerify when msgType = HandshakeType.certificateVerify ->
                clientHandleCertVerify body raw
            | Client, C_WaitServerFinished when msgType = HandshakeType.finished ->
                clientHandleServerFinished body raw
            | Server, S_WaitClientHello when msgType = HandshakeType.clientHello ->
                serverHandleClientHello body raw false
            | Server, S_WaitClientHello2 when msgType = HandshakeType.clientHello ->
                serverHandleClientHello body raw true
            | Server, S_ReadEarlyData when msgType = HandshakeType.endOfEarlyData ->
                serverHandleEndOfEarlyData raw
            | Server, S_WaitClientCert when msgType = HandshakeType.certificate ->
                serverHandleClientCertificate body raw
            | Server, S_WaitClientCertVerify when msgType = HandshakeType.certificateVerify ->
                serverHandleClientCertVerify body raw
            | Server, S_WaitClientFinished when msgType = HandshakeType.finished ->
                serverHandleClientFinished body raw
            | _ -> fail Alert.unexpectedMessage

        let maxHandshakeMessageBytes = 256 * 1024

        let processHandshakeMessages () =
            let mutable go = true
            while go do
                if hsBuf.Count < 4 then
                    go <- false
                else
                    let length = (int hsBuf.[1] <<< 16) ||| (int hsBuf.[2] <<< 8) ||| int hsBuf.[3]
                    if length > maxHandshakeMessageBytes then
                        fail Alert.decodeError
                    elif hsBuf.Count < 4 + length then
                        go <- false
                    else
                        let raw = Array.init (4 + length) (fun i -> hsBuf.[i])
                        hsBuf.RemoveRange(0, 4 + length)
                        handleHandshake raw.[0] (Array.sub raw 4 length) raw

        let routeInner (innerType: byte) (content: byte[]) =
            if innerType = ContentType.handshake then
                if hsBuf.Count + content.Length > maxHandshakeMessageBytes + 4 + maxFragment then
                    fail Alert.decodeError
                hsBuf.AddRange content
                processHandshakeMessages ()
            elif innerType = ContentType.applicationData then
                // 0-RTT data arrives during S_ReadEarlyData, before Connected.
                if state = S_ReadEarlyData then
                    let limit = min (serverCfg().MaxEarlyDataSize) selectedTicket.Value.MaxEarlyDataSize
                    if content.Length > limit - earlyBytesReceived then fail Alert.unexpectedMessage
                    earlyBytesReceived <- earlyBytesReceived + content.Length
                    events.Add(ApplicationData content)
                elif state = Connected then events.Add(ApplicationData content)
                else fail Alert.unexpectedMessage
            elif innerType = ContentType.alert then
                handleAlert content
            else
                fail Alert.unexpectedMessage

        let dispatchRecord (rc: RawRecord) =
            if state = Closed then fail Alert.unexpectedMessage
            elif legacy.IsSome then legacy.Value.Receive(rc, hsBuf.Count <> 0, routeInner)
            elif rc.ContentType = ContentType.changeCipherSpec then
                if rc.Fragment <> [|1uy|] || state = Connected || state = S_WaitClientHello || hsBuf.Count <> 0 then
                    fail Alert.unexpectedMessage
            elif rc.ContentType = ContentType.applicationData then
                match readKeys with
                | None when state = S_WaitClientHello2 && earlySkipping -> discardEarlyRecord rc
                | None -> fail Alert.unexpectedMessage
                | Some k ->
                    match unprotect k rc.Header rc.Fragment with
                    | Some(innerType, content) ->
                        if state <> S_ReadEarlyData then earlySkipping <- false
                        routeInner innerType content
                    | None when earlySkipping ->
                        // Rejected 0-RTT uses a different key and does not
                        // consume a handshake sequence number.
                        discardEarlyRecord rc
                    | None -> fail Alert.badRecordMac
            elif rc.ContentType = ContentType.handshake then
                if readKeys.IsSome then fail Alert.unexpectedMessage
                else routeInner ContentType.handshake rc.Fragment
            elif rc.ContentType = ContentType.alert then
                if readKeys.IsSome then fail Alert.unexpectedMessage
                handleAlert rc.Fragment
            else
                fail Alert.unexpectedMessage

        // =================================================================
        // Public API
        // =================================================================

        static member CreateClient(crypto: CryptoProvider, config: ClientConfig, ?applicationProtocols: string list) =
            new TlsConnection(Client, crypto, None, Some config, defaultArg applicationProtocols [], None)

        static member CreateServer(crypto: CryptoProvider, config: ServerConfig, ?applicationProtocols: string list) =
            new TlsConnection(Server, crypto, Some config, None, defaultArg applicationProtocols [], None)

        /// A server that chooses its identity per connection. `selectCredential`
        /// gets the requested host name exactly as sent (None without SNI), once,
        /// on the first ClientHello; None refuses with unrecognized_name. The
        /// config's Certificate, SignatureScheme and Sign are not used.
        static member CreateServer(crypto: CryptoProvider, config: ServerConfig, selectCredential: string option -> Credential option, ?applicationProtocols: string list) =
            new TlsConnection(Server, crypto, Some config, None, defaultArg applicationProtocols [], Some selectCredential)

        member _.Role = role
        member _.NegotiatedApplicationProtocol = applicationProtocol
        member _.NegotiatedVersion =
            if legacy.IsSome then legacyVersionTls12
            elif cipherSuite >= 0 then tls13
            else 0

        /// Consume the newest ticket, dropping superseded tickets from the same flight.
        member _.TakeSession() =
            if sessions.Count = 0 then None
            else
                let newest = sessions.[sessions.Count - 1]
                sessions.Clear()
                Some newest

        member _.State = state.ToString()
        member _.IsHandshakeComplete = state = Connected
        member _.IsClosed = state = Closed
        member _.NegotiatedCipherSuite = cipherSuite
        /// Resumable sessions learned from NewSessionTickets this connection.
        member _.Sessions = List.ofSeq sessions
        /// Whether this handshake used a PSK (resumption) rather than full auth.
        member _.Resumed = pskAccepted
        /// Whether the peer accepted offered 0-RTT early data.
        member _.EarlyDataWasAccepted = earlyDataAccepted

        /// Client only: build the initial ClientHello (+ compatibility CCS).
        member _.Start() : byte[] =
            if role <> Client then invalidOp "Start() is only valid for a client"
            if clientHelloMsg.IsSome then invalidOp "ClientHello already sent"
            let cfg = clientCfg ()
            let enable13 = List.exists Negotiation.is13 cfg.CipherSuites
            let enable12 = List.exists Negotiation.is12 cfg.CipherSuites && cfg.EarlyData.IsNone
            if not enable13 && not enable12 then invalidArg "config" "No supported TLS cipher suite"
            let resume =
                cfg.Resume
                |> Option.filter (fun s ->
                    enable13 && Negotiation.is13 s.CipherSuite && s.ServerName = cfg.ServerName &&
                    List.contains s.CipherSuite cfg.CipherSuites &&
                    (s.ApplicationProtocol |> Option.forall (fun p -> List.contains p protocols)) &&
                    ticketAlive (nowMs ()) s.ObtainedAtUnixMs s.LifetimeSeconds)
            match cfg.EarlyData, resume with
            | Some data, Some session when session.MaxEarlyDataSize > 0 && data.Length <= session.MaxEarlyDataSize -> ()
            | Some _, _ -> invalidArg "config" "Early data requires a valid ticket with sufficient early-data allowance"
            | None, _ -> ()
            let shareGroups =
                match cfg.KeyShareGroups with
                | _ when not enable13 -> []
                | Some gs -> gs |> List.filter (fun g -> List.contains g cfg.SupportedGroups)
                | None -> cfg.SupportedGroups
            let shares =
                shareGroups
                |> List.map (fun g ->
                    let priv, share = (crypto.Kex g).GenerateKeyPair()
                    (g, priv, share))
            clientKeyShares <- shares
            let baseExts =
                Negotiation.clientExtensions enable12 enable13
                @ [ supportedGroups cfg.SupportedGroups
                    signatureAlgorithms cfg.SupportedSignatureSchemes
                    if enable13 then
                        keyShareClientHello (shares |> List.map (fun (g, _, s) -> { Group = g; KeyExchange = s }))
                    if not protocols.IsEmpty then Negotiation.alpn protocols ]
                @ (match cfg.ServerName with
                   | Some host -> [ Extensions.serverName host ]
                   | None -> [])
            let chBase =
                { Random = crypto.Random 32
                  LegacySessionId = if enable13 then crypto.Random 32 else [||]
                  CipherSuites = cfg.CipherSuites |> List.filter (fun cs -> Negotiation.is13 cs || (enable12 && Negotiation.is12 cs))
                  Extensions = baseExts }
            match resume with
            | None ->
                clientHelloMsg <- Some chBase
                emitHandshakePlain HandshakeType.clientHello (serializeClientHello chBase)
                // A real TLS 1.2 peer must not see a compatibility CCS before key exchange.
                if not enable12 then sendCcsOnce ()
            | Some session ->
                // Resumption: offer a PSK (psk_key_exchange_modes precedes, and
                // pre_shared_key must be the last extension).
                let h = crypto.Hash(hashOfCipherSuite session.CipherSuite)
                offeredPsk <- Some session.Psk
                earlySecretPskV <- earlySecret h (Some session.Psk)
                let wantEarly = cfg.EarlyData.IsSome && session.MaxEarlyDataSize > 0
                let chPre =
                    { chBase with
                        Extensions =
                            baseExts
                            @ (if wantEarly then [ earlyDataIndication () ] else []) }
                let obfAge = uint32 (nowMs () - session.ObtainedAtUnixMs) + session.AgeAdd
                let chFinal, framed =
                    buildClientHelloWithBinder chPre h (binderKey h earlySecretPskV false) session.Ticket obfAge [||]
                clientHelloMsg <- Some chFinal
                transcript.Add framed
                sendPlain ContentType.handshake framed
                if not enable12 then sendCcsOnce ()
                // 0-RTT: derive early keys over Transcript-Hash(CH) and send data.
                match cfg.EarlyData with
                | Some data when wantEarly ->
                    earlyDataOffered <- true
                    let aead = crypto.Aead session.CipherSuite
                    let k, iv = trafficKeyIv h aead (clientEarlyTrafficSecret h earlySecretPskV (transcript.Hash h))
                    let ek = create aead k iv // retained so EndOfEarlyData uses the same key/seq
                    earlyKeys <- Some ek
                    outBuf.AddRange(protectFragmented ek ContentType.applicationData data)
                | _ -> ()
            state <- C_WaitServerHello
            let r = outBuf.ToArray()
            outBuf.Clear()
            r

        /// Feed received transport bytes; get records to send and events.
        member _.Receive(data: byte[]) : IoResult =
            events.Clear()
            records.Feed data
            (try
                let mutable go = true
                while go do
                    match records.TryRead() with
                    | None -> go <- false
                    | Some rc -> dispatchRecord rc
             with
             | FatalAlert desc ->
                 outBuf.Clear()
                 sendAlert AlertLevel.fatal desc
                 state <- Closed
                 events.Add(LocalFatalAlert desc)
             | :? DecodeEndOfStream ->
                 outBuf.Clear()
                 sendAlert AlertLevel.fatal Alert.decodeError
                 state <- Closed
                 events.Add(LocalFatalAlert Alert.decodeError))
            let send = outBuf.ToArray()
            outBuf.Clear()
            { Send = send; Events = List.ofSeq events }

        /// Encrypt application data into record(s) once Connected.
        member _.Send(data: byte[]) : byte[] =
            if state <> Connected then invalidOp "handshake not complete"
            match legacy with
            | Some engine -> engine.Encode(ContentType.applicationData, data)
            | None -> protectFragmented writeKeys.Value ContentType.applicationData data

        /// Initiate a key update; if `requestPeerUpdate`, the peer rotates too.
        member _.SendKeyUpdate(requestPeerUpdate: bool) : byte[] =
            if legacy.IsSome then invalidOp "KeyUpdate requires TLS 1.3"
            if state <> Connected then invalidOp "handshake not complete"
            let raw = frameHandshake HandshakeType.keyUpdate (serializeKeyUpdate requestPeerUpdate)
            let out = protect writeKeys.Value ContentType.handshake raw
            updateWriteKeys ()
            out

#if !RBT
        /// Zero-copy record processing directly from `input` into `plaintextOut`
        /// (application data) and `sendOut` (handshake replies, KeyUpdate, alerts).
        /// Leaves any incomplete trailing record unconsumed (`BytesConsumed < input.Length`).
        member _.ReceiveInto(input: ReadOnlySpan<byte>, plaintextOut: IBufferWriter<byte>, sendOut: IBufferWriter<byte>) : ReceiveSpanResult =
            events.Clear()
            let mutable consumed = 0
            let mutable plainWritten = 0
            let mutable handshakeCompleted = false
            let mutable peerClosed = false
            let mutable hasTicket = false
            let mutable fatalAlert = ValueNone
            let mutable localFatal = false

            let flushOutBuf () =
                if outBuf.Count > 0 then
                    let n = outBuf.Count
                    let dst = sendOut.GetSpan(n)
                    for i in 0 .. n - 1 do
                        dst.[i] <- outBuf.[i]
                    sendOut.Advance(n)
                    outBuf.Clear()

            let drainEvents () =
                for i in 0 .. events.Count - 1 do
                    match events.[i] with
                    | HandshakeComplete -> handshakeCompleted <- true
                    | ApplicationData bytes when bytes.Length > 0 ->
                        let dst = plaintextOut.GetSpan(bytes.Length)
                        ReadOnlySpan<byte>(bytes).CopyTo(dst)
                        plaintextOut.Advance(bytes.Length)
                        plainWritten <- plainWritten + bytes.Length
                    | PeerClosed -> peerClosed <- true
                    | SessionTicket _ -> hasTicket <- true
                    | LocalFatalAlert code ->
                        fatalAlert <- ValueSome code
                        localFatal <- true
                    | PeerAlert(level, code) when level = AlertLevel.fatal || code <> Alert.userCanceled ->
                        fatalAlert <- ValueSome code
                        localFatal <- false
                    | _ -> ()
                events.Clear()

            try
                let mutable go = true
                while go && state <> Closed do
                    let rem = input.Slice(consumed)
                    match Record.tryPeekHeader rem with
                    | ValueNone -> go <- false
                    | ValueSome(struct (contentType, legacyVersion, fragLen)) ->
                        let total = 5 + fragLen
                        let header = rem.Slice(0, 5)
                        let fragment = rem.Slice(5, fragLen)
                        if state = Connected && contentType = ContentType.applicationData then
                            match legacy, readKeys with
                            | Some engine, _ ->
                                match engine.ReceiveSpan(contentType, legacyVersion, fragment, hsBuf.Count <> 0, plaintextOut) with
                                | ValueSome written -> plainWritten <- plainWritten + written
                                | ValueNone ->
                                    let rc =
                                        { ContentType = contentType
                                          LegacyVersion = legacyVersion
                                          Header = header.ToArray()
                                          Fragment = fragment.ToArray() }
                                    dispatchRecord rc
                            | None, Some k ->
                                let maxPlain = max 1 (fragLen - k.Aead.TagLength)
                                let dst = plaintextOut.GetSpan(maxPlain)
                                match RecordProtection.unprotectInto k header fragment dst with
                                | ValueSome(struct (innerType, innerLen)) ->
                                    if innerType = ContentType.applicationData then
                                        if innerLen > 0 then
                                            plaintextOut.Advance(innerLen)
                                            plainWritten <- plainWritten + innerLen
                                    elif innerLen > 0 then
                                        let ctrl = dst.Slice(0, innerLen).ToArray()
                                        routeInner innerType ctrl
                                    else
                                        routeInner innerType [||]
                                | ValueNone -> fail Alert.badRecordMac
                            | None, None -> fail Alert.unexpectedMessage
                        else
                            let rc =
                                { ContentType = contentType
                                  LegacyVersion = legacyVersion
                                  Header = header.ToArray()
                                  Fragment = fragment.ToArray() }
                            dispatchRecord rc
                        consumed <- consumed + total
                        if outBuf.Count > 0 then flushOutBuf ()
                        if events.Count > 0 then drainEvents ()
                        if fatalAlert.IsSome then go <- false
            with
            | FatalAlert desc ->
                outBuf.Clear()
                sendAlert AlertLevel.fatal desc
                state <- Closed
                flushOutBuf ()
                fatalAlert <- ValueSome desc
                localFatal <- true
            | :? DecodeEndOfStream
            | :? System.IO.EndOfStreamException ->
                outBuf.Clear()
                sendAlert AlertLevel.fatal Alert.decodeError
                state <- Closed
                flushOutBuf ()
                fatalAlert <- ValueSome Alert.decodeError
                localFatal <- true

            flushOutBuf ()
            drainEvents ()
            { BytesConsumed = consumed
              PlaintextWritten = plainWritten
              HandshakeCompleted = handshakeCompleted
              PeerClosed = peerClosed
              HasSessionTicket = hasTicket
              FatalAlert = fatalAlert
              LocalFatal = localFatal }

        /// Encrypt application data directly into `ciphertextOut` once Connected.
        member _.SendInto(data: ReadOnlySpan<byte>, ciphertextOut: IBufferWriter<byte>) =
            if state <> Connected then invalidOp "handshake not complete"
            match legacy with
            | Some engine -> engine.EncodeInto(ContentType.applicationData, data, ciphertextOut)
            | None -> protectInto writeKeys.Value ContentType.applicationData data ciphertextOut

        /// Emit a close_notify alert directly into `ciphertextOut` and mark Closed.
        member _.CloseInto(ciphertextOut: IBufferWriter<byte>) =
            let payload = AlertProtocol.serialize { Level = AlertLevel.warning; Description = Alert.closeNotify }
            match legacy, writeKeys with
            | Some engine, _ ->
                if state = Connected then
                    engine.EncodeInto(ContentType.alert, ReadOnlySpan<byte>(payload), ciphertextOut)
                else
                    let bytes = engine.Encode(ContentType.alert, payload)
                    let dst = ciphertextOut.GetSpan(bytes.Length)
                    ReadOnlySpan<byte>(bytes).CopyTo(dst)
                    ciphertextOut.Advance(bytes.Length)
            | _, Some k -> protectInto k ContentType.alert (ReadOnlySpan<byte>(payload)) ciphertextOut
            | _ ->
                let bytes = encodePlaintext ContentType.alert payload
                let dst = ciphertextOut.GetSpan(bytes.Length)
                ReadOnlySpan<byte>(bytes).CopyTo(dst)
                ciphertextOut.Advance(bytes.Length)
            state <- Closed

        /// Emit a close_notify alert and mark the connection closed.
        member _.Close() : byte[] =
            let payload = AlertProtocol.serialize { Level = AlertLevel.warning; Description = Alert.closeNotify }
            let out =
                match legacy, writeKeys with
                | Some engine, _ -> engine.Encode(ContentType.alert, payload)
                | _, Some k -> protect k ContentType.alert payload
                | _ -> encodePlaintext ContentType.alert payload
            state <- Closed
            out

        interface IDisposable with
            member _.Dispose() =
                match writeKeys with Some k -> RecordProtection.dispose k | None -> ()
                match readKeys with Some k -> RecordProtection.dispose k | None -> ()
                match earlyKeys with Some k -> RecordProtection.dispose k | None -> ()
                match handshakeReadKeys with Some k -> RecordProtection.dispose k | None -> ()
                match legacy with Some engine -> engine.Dispose() | None -> ()
#else
        /// Emit a close_notify alert and mark the connection closed.
        member _.Close() : byte[] =
            let payload = AlertProtocol.serialize { Level = AlertLevel.warning; Description = Alert.closeNotify }
            let out =
                match legacy, writeKeys with
                | Some engine, _ -> engine.Encode(ContentType.alert, payload)
                | _, Some k -> protect k ContentType.alert payload
                | _ -> encodePlaintext ContentType.alert payload
            state <- Closed
            out
#endif
