namespace Fsssl.Dtls

/// DTLS 1.2 handshake message bodies (RFC 5246 §7.4, RFC 6347 §4.2.1,
/// RFC 8422 for ECDHE) and the 1.2-only extensions WebRTC needs. Generic
/// extension framing, supported_groups, signature_algorithms and the
/// CertificateVerify body are shared with the TLS 1.3 code.
module Dtls12Messages =

    open Fsssl
    open Fsssl.Bytes
    open Fsssl.Constants
    open Fsssl.Extensions

    let private decodeEnd (r: Reader) = if r.HasMore then AlertProtocol.fail Alert.decodeError

    // ---- ClientHello (with the DTLS cookie field) ------------------------

    type ClientHello =
        { Version: int
          Random: byte[]
          SessionId: byte[]
          Cookie: byte[]
          CipherSuites: int list
          Extensions: Extension list }

    let serializeClientHello (ch: ClientHello) =
        let w = Writer()
        w.WriteU16 ch.Version
        w.WriteBytes ch.Random
        w.WriteVectorBytes 1 ch.SessionId
        w.WriteVectorBytes 1 ch.Cookie
        w.WriteVector 2 (fun v ->
            for cs in ch.CipherSuites do
                v.WriteU16 cs)
        w.WriteVectorBytes 1 [| 0uy |]
        writeExtensions w ch.Extensions
        w.Bytes

    let parseClientHello (body: byte[]) =
        let r = Reader(body)
        let version = r.ReadU16()
        let random = r.ReadBytes 32
        let sid = r.ReadVector 1
        let cookie = r.ReadVector 1
        let suites = readU16List (r.ReadVector 2)
        let compression = r.ReadVector 1
        if not (Array.contains 0uy compression) then AlertProtocol.fail Alert.illegalParameter
        let exts = if r.HasMore then readExtensions r else []
        decodeEnd r
        if sid.Length > 32 then AlertProtocol.fail Alert.illegalParameter
        { Version = version
          Random = random
          SessionId = sid
          Cookie = cookie
          CipherSuites = suites
          Extensions = exts }

    /// The ClientHello body with the cookie removed: the input the server's
    /// stateless cookie MAC covers, so a ClientHello retransmitted with the
    /// cookie must match its first transmission exactly.
    let clientHelloWithoutCookie (body: byte[]) =
        let r = Reader(body)
        r.ReadBytes 34 |> ignore
        r.ReadVector 1 |> ignore
        let prefixLen = r.Position
        let cookieLen = r.ReadU8()
        Array.append (Array.sub body 0 prefixLen) (Array.sub body (prefixLen + 1 + cookieLen) (body.Length - prefixLen - 1 - cookieLen))

    // ---- HelloVerifyRequest ---------------------------------------------

    let serializeHelloVerifyRequest (version: int) (cookie: byte[]) =
        let w = Writer()
        w.WriteU16 version
        w.WriteVectorBytes 1 cookie
        w.Bytes

    let parseHelloVerifyRequest (body: byte[]) =
        let r = Reader(body)
        let version = r.ReadU16()
        let cookie = r.ReadVector 1
        decodeEnd r
        version, cookie

    // ---- ServerHello -----------------------------------------------------

    type ServerHello =
        { Version: int
          Random: byte[]
          SessionId: byte[]
          CipherSuite: int
          Extensions: Extension list }

    let serializeServerHello (sh: ServerHello) =
        let w = Writer()
        w.WriteU16 sh.Version
        w.WriteBytes sh.Random
        w.WriteVectorBytes 1 sh.SessionId
        w.WriteU16 sh.CipherSuite
        w.WriteU8 0
        writeExtensions w sh.Extensions
        w.Bytes

    let parseServerHello (body: byte[]) =
        let r = Reader(body)
        let version = r.ReadU16()
        let random = r.ReadBytes 32
        let sid = r.ReadVector 1
        let cs = r.ReadU16()
        if r.ReadU8() <> 0 then AlertProtocol.fail Alert.illegalParameter
        let exts = if r.HasMore then readExtensions r else []
        decodeEnd r
        { Version = version
          Random = random
          SessionId = sid
          CipherSuite = cs
          Extensions = exts }

    // ---- Certificate (1.2 form: no context, no per-entry extensions) ------

    let serializeCertificate (chain: byte[] list) =
        let w = Writer()
        w.WriteVector 3 (fun v ->
            for c in chain do
                v.WriteVectorBytes 3 c)
        w.Bytes

    let parseCertificate (body: byte[]) =
        let r = Reader(body)
        let list = r.ReadSubReader 3
        decodeEnd r
        [ while list.HasMore do
              let c = list.ReadVector 3
              if c.Length = 0 then AlertProtocol.fail Alert.decodeError
              yield c ]

    // ---- ServerKeyExchange (ECDHE, RFC 8422 §5.4) -------------------------

    [<Literal>]
    let private namedCurveType = 3

    /// ServerECDHParams: curve_type(named_curve) || namedcurve || point<1..255>.
    let ecdhParams (group: int) (point: byte[]) =
        let w = Writer()
        w.WriteU8 namedCurveType
        w.WriteU16 group
        w.WriteVectorBytes 1 point
        w.Bytes

    type ServerKeyExchange =
        { Group: int
          Point: byte[]
          /// exact ServerECDHParams bytes as they were signed
          Params: byte[]
          Scheme: int
          Signature: byte[] }

    let serializeServerKeyExchange (ske: ServerKeyExchange) =
        let w = Writer()
        w.WriteBytes ske.Params
        w.WriteU16 ske.Scheme
        w.WriteVectorBytes 2 ske.Signature
        w.Bytes

    let parseServerKeyExchange (body: byte[]) =
        let r = Reader(body)
        if r.ReadU8() <> namedCurveType then AlertProtocol.fail Alert.handshakeFailure
        let group = r.ReadU16()
        let point = r.ReadVector 1
        let paramsLen = r.Position
        let scheme = r.ReadU16()
        let signature = r.ReadVector 2
        decodeEnd r
        { Group = group
          Point = point
          Params = Array.sub body 0 paramsLen
          Scheme = scheme
          Signature = signature }

    /// The bytes covered by the ServerKeyExchange signature.
    let serverKeyExchangeSignedData (clientRandom: byte[]) (serverRandom: byte[]) (paramsBytes: byte[]) =
        Array.concat [ clientRandom; serverRandom; paramsBytes ]

    // ---- CertificateRequest (1.2 form) -----------------------------------

    module ClientCertificateType =
        let rsaSign = 1
        let ecdsaSign = 64

    type CertificateRequest =
        { CertificateTypes: int list
          SignatureSchemes: int list }

    let serializeCertificateRequest (cr: CertificateRequest) =
        let w = Writer()
        w.WriteVector 1 (fun v ->
            for t in cr.CertificateTypes do
                v.WriteU8 t)
        w.WriteVector 2 (fun v ->
            for s in cr.SignatureSchemes do
                v.WriteU16 s)
        w.WriteVectorBytes 2 [||] // certificate_authorities: none (self-signed peers)
        w.Bytes

    let parseCertificateRequest (body: byte[]) =
        let r = Reader(body)
        let types = r.ReadVector 1 |> Array.map int |> List.ofArray
        let schemes = readU16List (r.ReadVector 2)
        r.ReadVector 2 |> ignore
        decodeEnd r
        { CertificateTypes = types
          SignatureSchemes = schemes }

    // ---- ClientKeyExchange (ECDHE) ---------------------------------------

    let serializeClientKeyExchange (point: byte[]) =
        let w = Writer()
        w.WriteVectorBytes 1 point
        w.Bytes

    let parseClientKeyExchange (body: byte[]) =
        let r = Reader(body)
        let point = r.ReadVector 1
        decodeEnd r
        if point.Length = 0 then AlertProtocol.fail Alert.decodeError
        point

    // ---- Extensions (1.2 only) -------------------------------------------

    /// use_srtp (RFC 5764 §4.1.1): SRTPProtectionProfiles<2..2^16-1> || srtp_mki<0..255>.
    let useSrtp (profiles: int list) (mki: byte[]) =
        let w = Writer()
        w.WriteVector 2 (fun v ->
            for p in profiles do
                v.WriteU16 p)
        w.WriteVectorBytes 1 mki
        { ExtType = ExtensionType.useSrtp; Data = w.Bytes }

    let parseUseSrtp (data: byte[]) =
        let r = Reader(data)
        let profiles = readU16List (r.ReadVector 2)
        let mki = r.ReadVector 1
        decodeEnd r
        profiles, mki

    /// ec_point_formats: only uncompressed (0).
    let ecPointFormats () =
        { ExtType = ExtensionType.ecPointFormats; Data = [| 1uy; 0uy |] }

    let parseEcPointFormats (data: byte[]) =
        let r = Reader(data)
        let formats = r.ReadVector 1
        decodeEnd r
        formats

    let extendedMasterSecretExtension () =
        { ExtType = ExtensionType.extendedMasterSecret; Data = [||] }

    /// Initial-handshake renegotiation_info: an empty renegotiated_connection.
    let emptyRenegotiationInfo () =
        { ExtType = ExtensionType.renegotiationInfo; Data = [| 0uy |] }
