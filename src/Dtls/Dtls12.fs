namespace Fsssl.Dtls

/// DTLS 1.2 (RFC 6347) for WebRTC, both roles, sans-IO: feed it received
/// datagrams and timer expiries, get back datagrams to send and events.
///
/// Scope is deliberately the WebRTC subset: ECDHE_{ECDSA,RSA}_WITH_AES_128_GCM_SHA256,
/// mutual authentication with self-signed certificates checked by a caller
/// policy (normally an SDP fingerprint, see `DtlsFingerprint.verifier`),
/// use_srtp + the RFC 5705 exporter for SRTP keys, extended_master_secret,
/// empty renegotiation_info. No resumption, renegotiation or compression.
///
/// Layering: `DtlsRecord` (epochs, replay window) and `DtlsFlight`
/// (fragmentation, reassembly, retransmission) are version-independent; this
/// module is only the 1.2 handshake logic and key schedule wiring on top.
module Dtls12 =

    open System.Collections.Generic
    open Fsssl
    open Fsssl.Bytes
    open Fsssl.Constants
    open Fsssl.Crypto
    open Fsssl.Extensions
    open Fsssl.AlertProtocol
    open Fsssl.Transcript
    open Fsssl.Tls12KeySchedule
    open Fsssl.Dtls.DtlsRecord
    open Fsssl.Dtls.DtlsFlight
    open Fsssl.Dtls.Dtls12Messages

    type Role =
        | Client
        | Server

    /// SRTP protection profiles (RFC 5764 §4.1.2, RFC 7714 §14.2).
    module SrtpProfile =
        [<Literal>]
        let AES128_CM_HMAC_SHA1_80 = 0x0001

        [<Literal>]
        let AES128_CM_HMAC_SHA1_32 = 0x0002

        [<Literal>]
        let AEAD_AES_128_GCM = 0x0007

        [<Literal>]
        let AEAD_AES_256_GCM = 0x0008

        /// (master key length, master salt length) for a profile.
        let keyAndSaltLength (profile: int) =
            match profile with
            | AES128_CM_HMAC_SHA1_80
            | AES128_CM_HMAC_SHA1_32 -> 16, 14
            | AEAD_AES_128_GCM -> 16, 12
            | AEAD_AES_256_GCM -> 32, 12
            | _ -> invalidArg "profile" (sprintf "unknown SRTP profile 0x%04x" profile)

    /// SRTP master keys split per RFC 5764 §4.2 from "EXTRACTOR-dtls_srtp".
    type SrtpKeyingMaterial =
        { Profile: int
          ClientWriteKey: byte[]
          ServerWriteKey: byte[]
          ClientWriteSalt: byte[]
          ServerWriteSalt: byte[] }

    /// Our certificate and private-key operation. `Sign scheme data` signs the
    /// raw `data` (it hashes internally) with one of `SignatureSchemes`, which
    /// lists the schemes the key can produce in preference order. ECDSA keys
    /// give ECDHE_ECDSA, RSA keys ECDHE_RSA.
    type DtlsCredential =
        { CertificateChain: byte[] list
          SignatureSchemes: int list
          Sign: int -> byte[] -> byte[] }

    type DtlsConfig =
        { Credential: DtlsCredential
          /// Peer chain (DER, leaf first) -> accept? For WebRTC use
          /// `DtlsFingerprint.verifier crypto [ sdpFingerprint ]`.
          VerifyPeerCertificate: byte[] list -> bool
          CipherSuites: int list
          SupportedGroups: int list
          /// schemes accepted for the peer's signatures (also advertised)
          SignatureSchemes: int list
          /// use_srtp profiles in preference order; [] = don't negotiate SRTP
          SrtpProfiles: int list
          /// server: send CertificateRequest and require a client certificate
          RequireClientCertificate: bool
          /// server: answer a cookie-less ClientHello with HelloVerifyRequest
          HelloVerifyRequest: bool
          /// refuse peers that do not negotiate RFC 7627
          RequireExtendedMasterSecret: bool
          /// largest datagram we emit (handshake flights are fragmented to fit)
          Mtu: int
          InitialRetransmitMs: int
          MaxRetransmitMs: int
          /// handshake fails with `HandshakeTimedOut` after this many resends
          MaxRetransmissions: int
          /// monotonic milliseconds; timeouts are expressed on this clock
          Clock: unit -> int64 }

    let defaultCipherSuites =
        [ CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
          CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 ]

    let defaultSignatureSchemes =
        [ SignatureScheme.ecdsa_secp256r1_sha256
          SignatureScheme.rsa_pss_rsae_sha256
          SignatureScheme.rsa_pkcs1_sha256
          SignatureScheme.ecdsa_secp384r1_sha384
          SignatureScheme.rsa_pss_rsae_sha384
          SignatureScheme.rsa_pkcs1_sha384 ]

    /// WebRTC defaults around a credential and a peer-verification policy.
    let defaultConfig (credential: DtlsCredential) (verifyPeer: byte[] list -> bool) =
        { Credential = credential
          VerifyPeerCertificate = verifyPeer
          CipherSuites = defaultCipherSuites
          SupportedGroups = [ NamedGroup.secp256r1; NamedGroup.secp384r1 ]
          SignatureSchemes = defaultSignatureSchemes
          SrtpProfiles = [ SrtpProfile.AES128_CM_HMAC_SHA1_80; SrtpProfile.AES128_CM_HMAC_SHA1_32 ]
          RequireClientCertificate = true
          HelloVerifyRequest = true
          RequireExtendedMasterSecret = true
          Mtu = 1200
          InitialRetransmitMs = 1000
          MaxRetransmitMs = 60000
          MaxRetransmissions = 7
          Clock = fun () -> System.Environment.TickCount64 }

    type DtlsEvent =
        | HandshakeComplete
        | ApplicationData of byte[]
        | PeerAlert of level: int * description: int
        | PeerClosed
        | LocalFatalAlert of description: int
        | HandshakeTimedOut

    type DtlsOutput =
        { Datagrams: byte[] list
          Events: DtlsEvent list }

    let private isEcdsaScheme s =
        s = SignatureScheme.ecdsa_secp256r1_sha256
        || s = SignatureScheme.ecdsa_secp384r1_sha384
        || s = SignatureScheme.ecdsa_secp521r1_sha512

    let private isRsaScheme s =
        s = SignatureScheme.rsa_pkcs1_sha256
        || s = SignatureScheme.rsa_pkcs1_sha384
        || s = SignatureScheme.rsa_pkcs1_sha512
        || s = SignatureScheme.rsa_pss_rsae_sha256
        || s = SignatureScheme.rsa_pss_rsae_sha384
        || s = SignatureScheme.rsa_pss_rsae_sha512

    /// Does a signature scheme authenticate the given 1.2 suite's key type?
    let private schemeFitsSuite suite scheme =
        match suite with
        | CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 -> isEcdsaScheme scheme
        | CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 -> isRsaScheme scheme
        | _ -> false

    let private supportedSuite suite =
        suite = CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        || suite = CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256

    /// AES-GCM fixed IV (salt) length for TLS 1.2 (RFC 5288 §3).
    [<Literal>]
    let private fixedIvLength = 4

    [<Literal>]
    let private maxBufferedRecords = 32

    type private State =
        | C_WaitServerHello
        | C_WaitCertificate
        | C_WaitServerKeyExchange
        | C_WaitCertRequestOrDone
        | C_WaitServerHelloDone
        | C_WaitFinished
        | S_WaitClientHello
        | S_WaitClientCertificate
        | S_WaitClientKeyExchange
        | S_WaitCertificateVerify
        | S_WaitFinished
        | Connected
        | Closed

    /// One DTLS 1.2 association. Not thread-safe: callers serialize Receive /
    /// HandleTimeout / Send / Close (e.g. under one lock per peer).
    type DtlsConnection private (role: Role, crypto: CryptoProvider, config: DtlsConfig) =
        do
            if config.Mtu < 256 then invalidArg "config" "Mtu must be at least 256"
            if config.Credential.CertificateChain.IsEmpty then invalidArg "config" "credential has no certificate"
            if not (List.forall supportedSuite config.CipherSuites) then
                invalidArg "config" "only ECDHE_{ECDSA,RSA}_WITH_AES_128_GCM_SHA256 are supported"

        let layer = RecordLayer()
        let timer =
            RetransmitTimer(int64 config.InitialRetransmitMs, int64 config.MaxRetransmitMs, config.MaxRetransmissions)
        let flight = FlightTransport(layer, config.Mtu, timer)
        let transcript = Transcript()
        let hash = crypto.Hash SHA256 // the PRF / transcript hash of every supported suite

        let outgoing = List<byte[]>()
        let events = List<DtlsEvent>()
        let futureRecords = List<RawRecord>()
        let earlyAppData = List<byte[]>()

        let mutable state = match role with Client -> C_WaitServerHello | Server -> S_WaitClientHello
        let mutable readEpoch = 0
        let mutable writeEpoch = 0
        let mutable pendingRead: IRecordCipher option = None
        let mutable retransmittedThisDatagram = false
        let mutable handshakeDone = false

        // negotiated
        let mutable clientRandom: byte[] = [||]
        let mutable serverRandom: byte[] = [||]
        let mutable cipherSuite = 0
        let mutable group = 0
        let mutable ems = false
        let mutable srtpProfile: int option = None
        let mutable master: byte[] = [||]
        let mutable peerChain: byte[] list = []
        let mutable keyBlock: AeadKeyBlock option = None

        // client
        let mutable clientHelloRaw: byte[] = [||]
        let mutable helloVerifies = 0
        let mutable serverPoint: byte[] = [||]
        let mutable certRequest: CertificateRequest option = None
        // server
        let cookieSecret = crypto.Random 32
        let mutable serverKexPrivate: byte[] = [||]

        let now () = config.Clock()
        let send (datagrams: byte[] list) = outgoing.AddRange datagrams
        let isClient = (role = Client)

        let addToTranscript (m: HandshakeMessage) =
            transcript.Add(encodeMessage m.MsgType m.MessageSeq m.Body)

        let credentialFitsSuite suite =
            config.Credential.SignatureSchemes |> List.exists (schemeFitsSuite suite)

        let ccsPayload = [| 1uy |]

        /// pre_master_secret -> master secret -> traffic keys (both directions).
        let deriveKeys (preMaster: byte[]) =
            master <-
                if ems then extendedMasterSecret hash preMaster (transcript.Hash hash)
                else masterSecret hash preMaster clientRandom serverRandom
            let aead = crypto.Aead cipherSuite
            let kb = aeadKeyBlock hash master clientRandom serverRandom aead.KeyLength fixedIvLength
            keyBlock <- Some kb
            let clientCipher = Dtls12Protection.gcm aead kb.ClientWriteKey kb.ClientWriteIv
            let serverCipher = Dtls12Protection.gcm aead kb.ServerWriteKey kb.ServerWriteIv
            if isClient then
                layer.InstallWrite(1, clientCipher)
                pendingRead <- Some serverCipher
            else
                layer.InstallWrite(1, serverCipher)
                pendingRead <- Some clientCipher

        let finishedFor fromClient =
            finishedVerifyData hash master fromClient (transcript.Hash hash)

        let completeHandshake () =
            state <- Connected
            handshakeDone <- true
            events.Add HandshakeComplete
            for d in earlyAppData do
                events.Add(ApplicationData d)
            earlyAppData.Clear()

        let checkPeerChain (chain: byte[] list) =
            if not (config.VerifyPeerCertificate chain) then fail Alert.badCertificate
            peerChain <- chain

        // ---- client ------------------------------------------------------

        let buildClientHello (cookie: byte[]) =
            let exts =
                [ yield Extensions.supportedGroups config.SupportedGroups
                  yield ecPointFormats ()
                  yield Extensions.signatureAlgorithms config.SignatureSchemes
                  yield extendedMasterSecretExtension ()
                  yield emptyRenegotiationInfo ()
                  if not config.SrtpProfiles.IsEmpty then yield useSrtp config.SrtpProfiles [||] ]
            serializeClientHello
                { Version = dtls12
                  Random = clientRandom
                  SessionId = [||]
                  Cookie = cookie
                  CipherSuites = config.CipherSuites
                  Extensions = exts }

        let sendClientHello (cookie: byte[]) =
            clientHelloRaw <- flight.AddMessage(0, HandshakeType.clientHello, buildClientHello cookie)
            send (flight.SendFlight(now (), true))

        let onServerHello (body: byte[]) =
            let sh = parseServerHello body
            if sh.Version <> dtls12 then fail Alert.protocolVersion
            if not (List.contains sh.CipherSuite config.CipherSuites) then fail Alert.illegalParameter
            for e in sh.Extensions do
                match e.ExtType with
                | t when t = ExtensionType.renegotiationInfo ->
                    if e.Data <> [| 0uy |] then fail Alert.handshakeFailure
                | t when t = ExtensionType.extendedMasterSecret ->
                    if e.Data.Length <> 0 then fail Alert.decodeError
                    ems <- true
                | t when t = ExtensionType.ecPointFormats ->
                    if not (Array.contains 0uy (parseEcPointFormats e.Data)) then fail Alert.illegalParameter
                | t when t = ExtensionType.useSrtp && not config.SrtpProfiles.IsEmpty ->
                    match parseUseSrtp e.Data with
                    | [ p ], [||] when List.contains p config.SrtpProfiles -> srtpProfile <- Some p
                    | _ -> fail Alert.illegalParameter
                | _ -> fail Alert.unsupportedExtension
            if not ems && config.RequireExtendedMasterSecret then fail Alert.handshakeFailure
            cipherSuite <- sh.CipherSuite
            serverRandom <- sh.Random
            transcript.Add clientHelloRaw

        let onServerKeyExchange (body: byte[]) =
            let ske = parseServerKeyExchange body
            if not (List.contains ske.Group config.SupportedGroups) then fail Alert.illegalParameter
            if not (List.contains ske.Scheme config.SignatureSchemes && schemeFitsSuite cipherSuite ske.Scheme) then
                fail Alert.illegalParameter
            let signed = serverKeyExchangeSignedData clientRandom serverRandom ske.Params
            if not (crypto.VerifySignature peerChain.Head ske.Scheme signed ske.Signature) then
                fail Alert.decryptError
            group <- ske.Group
            serverPoint <- ske.Point

        /// Flight 5: [Certificate] ClientKeyExchange [CertificateVerify] CCS Finished.
        let sendClientFinalFlight () =
            match certRequest with
            | Some _ ->
                let raw =
                    flight.AddMessage(0, HandshakeType.certificate, serializeCertificate config.Credential.CertificateChain)
                transcript.Add raw
            | None -> ()
            let kex = crypto.Kex group
            let priv, pub = kex.GenerateKeyPair()
            let preMaster = kex.DeriveSharedSecret priv serverPoint
            transcript.Add(flight.AddMessage(0, HandshakeType.clientKeyExchange, serializeClientKeyExchange pub))
            deriveKeys preMaster
            match certRequest with
            | Some cr ->
                let scheme =
                    match config.Credential.SignatureSchemes |> List.tryFind (fun s -> List.contains s cr.SignatureSchemes) with
                    | Some s -> s
                    | None -> fail Alert.handshakeFailure
                let signature = config.Credential.Sign scheme transcript.Bytes
                let cv = Messages.serializeCertificateVerify { Scheme = scheme; Signature = signature }
                transcript.Add(flight.AddMessage(0, HandshakeType.certificateVerify, cv))
            | None -> ()
            flight.AddRecord(0, ContentType.changeCipherSpec, ccsPayload)
            writeEpoch <- 1
            transcript.Add(flight.AddMessage(1, HandshakeType.finished, finishedFor true))
            send (flight.SendFlight(now (), true))
            state <- C_WaitFinished

        let clientMessage (m: HandshakeMessage) =
            match state, m.MsgType with
            | C_WaitServerHello, t when t = HandshakeType.helloVerifyRequest ->
                let _, cookie = parseHelloVerifyRequest m.Body
                helloVerifies <- helloVerifies + 1
                if helloVerifies > 2 || cookie.Length = 0 then fail Alert.unexpectedMessage
                sendClientHello cookie
            | C_WaitServerHello, t when t = HandshakeType.serverHello ->
                onServerHello m.Body
                addToTranscript m
                state <- C_WaitCertificate
            | C_WaitCertificate, t when t = HandshakeType.certificate ->
                let chain = parseCertificate m.Body
                if chain.IsEmpty then fail Alert.handshakeFailure
                checkPeerChain chain
                addToTranscript m
                state <- C_WaitServerKeyExchange
            | C_WaitServerKeyExchange, t when t = HandshakeType.serverKeyExchange ->
                onServerKeyExchange m.Body
                addToTranscript m
                state <- C_WaitCertRequestOrDone
            | C_WaitCertRequestOrDone, t when t = HandshakeType.certificateRequest ->
                certRequest <- Some(parseCertificateRequest m.Body)
                addToTranscript m
                state <- C_WaitServerHelloDone
            | (C_WaitCertRequestOrDone | C_WaitServerHelloDone), t when t = HandshakeType.serverHelloDone ->
                if m.Body.Length <> 0 then fail Alert.decodeError
                addToTranscript m
                sendClientFinalFlight ()
            | C_WaitFinished, t when t = HandshakeType.finished ->
                if not (constantTimeEquals m.Body (finishedFor false)) then fail Alert.decryptError
                addToTranscript m
                // The server's final flight arrived: nothing of ours needs resending.
                flight.DropFlight()
                completeHandshake ()
            | _ -> fail Alert.unexpectedMessage

        // ---- server ------------------------------------------------------

        let cookieFor (clientHelloBody: byte[]) =
            hash.Hmac cookieSecret (clientHelloWithoutCookie clientHelloBody)

        /// Flight 4: ServerHello Certificate ServerKeyExchange [CertificateRequest] ServerHelloDone.
        let onClientHello (m: HandshakeMessage) (ch: ClientHello) =
            // DTLS versions count down: 0xFEFD (1.2) < 0xFEFF (1.0).
            if ch.Version > dtls12 then fail Alert.protocolVersion
            let ext t = tryFind t ch.Extensions
            let renegotiation =
                match ext ExtensionType.renegotiationInfo with
                | Some e ->
                    if e.Data <> [| 0uy |] then fail Alert.handshakeFailure
                    true
                | None -> List.contains CipherSuite.TLS_EMPTY_RENEGOTIATION_INFO_SCSV ch.CipherSuites
            ems <- (ext ExtensionType.extendedMasterSecret).IsSome
            if not ems && config.RequireExtendedMasterSecret then fail Alert.handshakeFailure
            let pointFormats = ext ExtensionType.ecPointFormats
            match pointFormats with
            | Some e when not (Array.contains 0uy (parseEcPointFormats e.Data)) -> fail Alert.illegalParameter
            | _ -> ()
            let clientGroups =
                match ext ExtensionType.supportedGroups with
                | Some e -> parseSupportedGroups e.Data
                | None -> [ NamedGroup.secp256r1 ]
            group <-
                match config.SupportedGroups |> List.tryFind (fun g -> List.contains g clientGroups) with
                | Some g -> g
                | None -> fail Alert.handshakeFailure
            let clientSchemes =
                match ext ExtensionType.signatureAlgorithms with
                | Some e -> parseSignatureAlgorithms e.Data
                | None -> []
            cipherSuite <-
                match
                    config.CipherSuites
                    |> List.tryFind (fun cs -> List.contains cs ch.CipherSuites && credentialFitsSuite cs)
                with
                | Some cs -> cs
                | None -> fail Alert.handshakeFailure
            let scheme =
                match
                    config.Credential.SignatureSchemes
                    |> List.tryFind (fun s -> schemeFitsSuite cipherSuite s && List.contains s clientSchemes)
                with
                | Some s -> s
                | None -> fail Alert.handshakeFailure
            match ext ExtensionType.useSrtp with
            | Some e when not config.SrtpProfiles.IsEmpty ->
                let offered, _mki = parseUseSrtp e.Data
                srtpProfile <- config.SrtpProfiles |> List.tryFind (fun p -> List.contains p offered)
            | _ -> ()

            clientRandom <- ch.Random
            serverRandom <- crypto.Random 32
            addToTranscript m
            let shExts =
                [ if renegotiation then yield emptyRenegotiationInfo ()
                  if ems then yield extendedMasterSecretExtension ()
                  if pointFormats.IsSome then yield ecPointFormats ()
                  match srtpProfile with
                  | Some p -> yield useSrtp [ p ] [||]
                  | None -> () ]
            flight.NextSendSeq <- m.MessageSeq
            let sh =
                serializeServerHello
                    { Version = dtls12
                      Random = serverRandom
                      SessionId = [||]
                      CipherSuite = cipherSuite
                      Extensions = shExts }
            transcript.Add(flight.AddMessage(0, HandshakeType.serverHello, sh))
            transcript.Add(
                flight.AddMessage(0, HandshakeType.certificate, serializeCertificate config.Credential.CertificateChain)
            )
            let kex = crypto.Kex group
            let priv, pub = kex.GenerateKeyPair()
            serverKexPrivate <- priv
            let ps = ecdhParams group pub
            let signature = config.Credential.Sign scheme (serverKeyExchangeSignedData clientRandom serverRandom ps)
            let ske =
                serializeServerKeyExchange
                    { Group = group
                      Point = pub
                      Params = ps
                      Scheme = scheme
                      Signature = signature }
            transcript.Add(flight.AddMessage(0, HandshakeType.serverKeyExchange, ske))
            if config.RequireClientCertificate then
                let cr =
                    serializeCertificateRequest
                        { CertificateTypes = [ ClientCertificateType.ecdsaSign; ClientCertificateType.rsaSign ]
                          SignatureSchemes = config.SignatureSchemes }
                transcript.Add(flight.AddMessage(0, HandshakeType.certificateRequest, cr))
            transcript.Add(flight.AddMessage(0, HandshakeType.serverHelloDone, [||]))
            send (flight.SendFlight(now (), true))
            state <- if config.RequireClientCertificate then S_WaitClientCertificate else S_WaitClientKeyExchange

        let serverMessage (m: HandshakeMessage) =
            match state, m.MsgType with
            | S_WaitClientHello, t when t = HandshakeType.clientHello ->
                let ch = parseClientHello m.Body
                if config.HelloVerifyRequest
                   && not (ch.Cookie.Length > 0 && constantTimeEquals ch.Cookie (cookieFor m.Body)) then
                    // Stateless cookie exchange (RFC 6347 §4.2.1): HelloVerifyRequest
                    // reuses the ClientHello's message_seq; HVR and the first
                    // ClientHello stay out of the transcript.
                    flight.NextSendSeq <- m.MessageSeq
                    flight.AddMessage(0, HandshakeType.helloVerifyRequest, serializeHelloVerifyRequest dtls10 (cookieFor m.Body))
                    |> ignore
                    send (flight.SendFlight(now (), false))
                else
                    onClientHello m ch
            | S_WaitClientCertificate, t when t = HandshakeType.certificate ->
                let chain = parseCertificate m.Body
                if chain.IsEmpty then fail Alert.handshakeFailure
                checkPeerChain chain
                addToTranscript m
                state <- S_WaitClientKeyExchange
            | S_WaitClientKeyExchange, t when t = HandshakeType.clientKeyExchange ->
                let point = parseClientKeyExchange m.Body
                let preMaster = (crypto.Kex group).DeriveSharedSecret serverKexPrivate point
                addToTranscript m
                deriveKeys preMaster
                state <- if peerChain.IsEmpty then S_WaitFinished else S_WaitCertificateVerify
            | S_WaitCertificateVerify, t when t = HandshakeType.certificateVerify ->
                let cv = Messages.parseCertificateVerify m.Body
                if not (List.contains cv.Scheme config.SignatureSchemes) then fail Alert.illegalParameter
                if not (crypto.VerifySignature peerChain.Head cv.Scheme transcript.Bytes cv.Signature) then
                    fail Alert.decryptError
                addToTranscript m
                state <- S_WaitFinished
            | S_WaitFinished, t when t = HandshakeType.finished ->
                if not (constantTimeEquals m.Body (finishedFor true)) then fail Alert.decryptError
                addToTranscript m
                // Flight 6 is final: kept (no timer) and resent only if the
                // client's flight 5 shows up again.
                flight.AddRecord(0, ContentType.changeCipherSpec, ccsPayload)
                writeEpoch <- 1
                transcript.Add(flight.AddMessage(1, HandshakeType.finished, finishedFor false))
                send (flight.SendFlight(now (), false))
                completeHandshake ()
            | _ -> fail Alert.unexpectedMessage

        // ---- record dispatch --------------------------------------------

        let handleMessage (m: HandshakeMessage) =
            if state = Connected then
                () // no renegotiation: post-handshake handshake messages are ignored
            else
                // Finished is the only handshake message protected by epoch 1.
                let expectedEpoch = if m.MsgType = HandshakeType.finished then 1 else 0
                if m.Epoch <> expectedEpoch then fail Alert.unexpectedMessage
                if isClient then clientMessage m else serverMessage m

        let rec drain () =
            if state <> Closed then
                match flight.Reassembler.TryNext() with
                | Some m ->
                    handleMessage m
                    drain ()
                | None -> ()

        let retransmitOnce () =
            if not retransmittedThisDatagram && state <> Closed then
                retransmittedThisDatagram <- true
                send (flight.Retransmit())

        let handleAlert (payload: byte[]) =
            if payload.Length <> 2 then fail Alert.decodeError
            let a = AlertProtocol.parse payload
            if a.Description = Alert.closeNotify then
                events.Add PeerClosed
                if state = Connected then
                    let alert = AlertProtocol.serialize { Level = AlertLevel.warning; Description = Alert.closeNotify }
                    send [ layer.Seal(writeEpoch, ContentType.alert, alert) ]
                state <- Closed
            else
                events.Add(PeerAlert(a.Level, a.Description))
                if a.Level = AlertLevel.fatal then state <- Closed

        let rec processRecord (r: RawRecord) =
            let h = r.Header
            if state = Closed || (h.Version <> dtls12 && h.Version <> dtls10) then
                ()
            elif h.Epoch = readEpoch || h.Epoch < readEpoch then
                match layer.Open r with
                | None -> ()
                | Some payload ->
                    let current = h.Epoch = readEpoch
                    match h.ContentType with
                    | ct when ct = ContentType.handshake ->
                        if flight.ReceiveRecord(h.Epoch, payload, current) then retransmitOnce ()
                        if current then drain ()
                    | ct when ct = ContentType.changeCipherSpec ->
                        if payload <> ccsPayload then fail Alert.unexpectedMessage
                    | ct when ct = ContentType.alert ->
                        // after the epoch switch, unprotected alerts are ignored
                        if current then handleAlert payload
                    | ct when ct = ContentType.applicationData && h.Epoch = 1 ->
                        if state = Connected then events.Add(ApplicationData payload)
                        elif earlyAppData.Count < maxBufferedRecords then earlyAppData.Add payload
                    | _ -> ()
                    activateReadEpochIfReady ()
            elif h.Epoch = readEpoch + 1 && futureRecords.Count < maxBufferedRecords then
                // e.g. Finished overtaking the flight before it: keep until keys are live
                futureRecords.Add r

        /// Epoch 1 becomes readable once the handshake expects the peer Finished.
        and activateReadEpochIfReady () =
            match pendingRead with
            | Some cipher when state = C_WaitFinished || state = S_WaitFinished ->
                pendingRead <- None
                layer.InstallRead(1, cipher)
                readEpoch <- 1
                let buffered = List.ofSeq futureRecords
                futureRecords.Clear()
                for r in buffered do
                    processRecord r
            | _ -> ()

        let run (action: unit -> unit) =
            events.Clear()
            outgoing.Clear()
            (try
                action ()
             with
             | FatalAlert desc ->
                 if state <> Closed then
                     let alert = AlertProtocol.serialize { Level = AlertLevel.fatal; Description = desc }
                     outgoing.Add(layer.Seal(writeEpoch, ContentType.alert, alert))
                 state <- Closed
                 timer.Stop()
                 events.Add(LocalFatalAlert desc)
             | :? DecodeEndOfStream
             | :? System.IO.EndOfStreamException ->
                 if state <> Closed then
                     let alert = AlertProtocol.serialize { Level = AlertLevel.fatal; Description = Alert.decodeError }
                     outgoing.Add(layer.Seal(writeEpoch, ContentType.alert, alert))
                 state <- Closed
                 timer.Stop()
                 events.Add(LocalFatalAlert Alert.decodeError)
             | :? System.TimeoutException ->
                 state <- Closed
                 events.Add HandshakeTimedOut
             | :? System.ArgumentException
             | :? System.FormatException
             | :? System.Security.Cryptography.CryptographicException ->
                 // Malformed peer input that slipped past the parsers must not
                 // escape the sans-IO API: fail the connection instead.
                 if state <> Closed then
                     let alert = AlertProtocol.serialize { Level = AlertLevel.fatal; Description = Alert.internalError }
                     outgoing.Add(layer.Seal(writeEpoch, ContentType.alert, alert))
                 state <- Closed
                 timer.Stop()
                 events.Add(LocalFatalAlert Alert.internalError))
            let r =
                { Datagrams = List.ofSeq outgoing
                  Events = List.ofSeq events }
            outgoing.Clear()
            events.Clear()
            r

        static member CreateClient(crypto: CryptoProvider, config: DtlsConfig) =
            DtlsConnection(Client, crypto, config)

        static member CreateServer(crypto: CryptoProvider, config: DtlsConfig) =
            DtlsConnection(Server, crypto, config)

        member _.Role = role
        /// True once the handshake completed (stays true after close).
        member _.IsHandshakeComplete = handshakeDone
        /// Handshake complete and not closed: application data can flow.
        member _.IsConnected = state = Connected
        member _.IsClosed = state = Closed
        member _.State = state.ToString()
        member _.NegotiatedCipherSuite = cipherSuite
        member _.NegotiatedGroup = group
        member _.ExtendedMasterSecret = ems
        /// SRTP profile chosen via use_srtp, if any.
        member _.SrtpProfile = srtpProfile
        /// The peer's DER chain (leaf first) once received and accepted.
        member _.PeerCertificateChain = peerChain

        /// Absolute time (on `config.Clock`) at which `HandleTimeout` must be
        /// called, or None when no retransmission is pending.
        member _.NextTimeout = if state = Closed then None else timer.Deadline

        /// Client: emit the first flight. Server: no-op (it waits for ClientHello).
        member _.Start() : DtlsOutput =
            run (fun () ->
                if isClient && clientRandom.Length = 0 then
                    clientRandom <- crypto.Random 32
                    sendClientHello [||])

        /// Process one received datagram (possibly several records).
        member _.Receive(datagram: byte[]) : DtlsOutput =
            run (fun () ->
                retransmittedThisDatagram <- false
                for r in parseDatagram datagram do
                    processRecord r)

        /// Retransmit the current flight if its timer has expired.
        member _.HandleTimeout() : DtlsOutput =
            run (fun () ->
                if state <> Closed then
                    match flight.OnTimeout(now ()) with
                    | Some datagrams -> send datagrams
                    | None -> ())

        /// Protect one application-data record (one datagram). Message
        /// boundaries are preserved: one Send = one record (SCTP relies on it).
        member _.Send(data: byte[]) : byte[] =
            if state <> Connected then invalidOp "DTLS handshake not complete"
            if data.Length > maxPlaintext then invalidArg "data" "exceeds the 2^14-byte DTLS record limit"
            layer.Seal(1, ContentType.applicationData, data)

        /// Send close_notify and close.
        member _.Close() : byte[] list =
            if state = Closed then
                []
            else
                let alert = AlertProtocol.serialize { Level = AlertLevel.warning; Description = Alert.closeNotify }
                let d = layer.Seal(writeEpoch, ContentType.alert, alert)
                state <- Closed
                timer.Stop()
                [ d ]

        /// RFC 5705 exporter; requires a completed handshake (still usable
        /// after close, e.g. to finish tearing down SRTP state).
        member _.ExportKeyingMaterial(label: string, context: byte[] option, length: int) =
            if not handshakeDone then invalidOp "DTLS handshake not complete"
            exportKeyingMaterial hash master clientRandom serverRandom label context length

        /// SRTP master keys/salts for the negotiated profile (RFC 5764 §4.2).
        member this.SrtpKeys: SrtpKeyingMaterial option =
            match srtpProfile with
            | Some p when handshakeDone ->
                let k, s = SrtpProfile.keyAndSaltLength p
                let km = this.ExportKeyingMaterial("EXTRACTOR-dtls_srtp", None, 2 * (k + s))
                Some
                    { Profile = p
                      ClientWriteKey = Array.sub km 0 k
                      ServerWriteKey = Array.sub km k k
                      ClientWriteSalt = Array.sub km (2 * k) s
                      ServerWriteSalt = Array.sub km (2 * k + s) s }
            | _ -> None
