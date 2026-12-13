namespace Fsssl

/// Handshake message bodies (RFC 8446 §4) with serialization and parsing.
/// Each `serialize*` produces just the message body; `frameHandshake` wraps a
/// body with the 1-byte type + 3-byte length Handshake header.
module Messages =

    open Bytes
    open Constants
    open Extensions

    // ---- Handshake envelope ---------------------------------------------

    /// Handshake: msg_type(1) || length(3) || body.
    let frameHandshake (msgType: byte) (body: byte[]) =
        let w = Writer()
        w.WriteByte msgType
        w.WriteVectorBytes 3 body
        w.Bytes

    // ---- ClientHello -----------------------------------------------------

    type ClientHello =
        { Random: byte[] // 32 bytes
          LegacySessionId: byte[]
          CipherSuites: int list
          Extensions: Extension list }

    let serializeClientHello (ch: ClientHello) =
        let w = Writer()
        w.WriteU16 legacyVersionTls12
        w.WriteBytes ch.Random
        w.WriteVectorBytes 1 ch.LegacySessionId
        w.WriteVector 2 (fun v ->
            for cs in ch.CipherSuites do
                v.WriteU16 cs)
        w.WriteVectorBytes 1 [| 0uy |] // legacy_compression_methods = { null }
        writeExtensions w ch.Extensions
        w.Bytes

    let parseClientHello (body: byte[]) =
        let r = Reader(body)
        if r.ReadU16() <> legacyVersionTls12 then AlertProtocol.fail Alert.protocolVersion
        let rnd = r.ReadBytes 32
        let sid = r.ReadVector 1
        if sid.Length > 32 then AlertProtocol.fail Alert.illegalParameter
        let suites = readU16List (r.ReadVector 2)
        let compression = r.ReadVector 1
        if compression.Length <> 1 || compression.[0] <> 0uy then
            AlertProtocol.fail Alert.illegalParameter
        let exts = if r.HasMore then readExtensions r else []
        if r.HasMore then AlertProtocol.fail Alert.decodeError
        { Random = rnd
          LegacySessionId = sid
          CipherSuites = suites
          Extensions = exts }

    // ---- ServerHello (also carries HelloRetryRequest) --------------------

    type ServerHello =
        { Random: byte[] // 32 bytes
          LegacySessionIdEcho: byte[]
          CipherSuite: int
          Extensions: Extension list }

    let serializeServerHello (sh: ServerHello) =
        let w = Writer()
        w.WriteU16 legacyVersionTls12
        w.WriteBytes sh.Random
        w.WriteVectorBytes 1 sh.LegacySessionIdEcho
        w.WriteU16 sh.CipherSuite
        w.WriteU8 0 // legacy_compression_method
        writeExtensions w sh.Extensions
        w.Bytes

    let parseServerHello (body: byte[]) =
        let r = Reader(body)
        if r.ReadU16() <> legacyVersionTls12 then AlertProtocol.fail Alert.protocolVersion
        let rnd = r.ReadBytes 32
        let sid = r.ReadVector 1
        if sid.Length > 32 then AlertProtocol.fail Alert.illegalParameter
        let cs = r.ReadU16()
        if r.ReadU8() <> 0 then AlertProtocol.fail Alert.illegalParameter
        let exts = if r.HasMore then readExtensions r else []
        if r.HasMore then AlertProtocol.fail Alert.decodeError
        { Random = rnd
          LegacySessionIdEcho = sid
          CipherSuite = cs
          Extensions = exts }

    let isHelloRetryRequest (sh: ServerHello) =
        constantTimeEquals sh.Random helloRetryRequestRandom

    // ---- EncryptedExtensions --------------------------------------------

    let serializeEncryptedExtensions (exts: Extension list) =
        let w = Writer()
        writeExtensions w exts
        w.Bytes

    let parseEncryptedExtensions (body: byte[]) = readExtensions (Reader(body))

    // ---- Certificate -----------------------------------------------------

    type CertificateEntry = { CertData: byte[]; Extensions: Extension list }

    type Certificate =
        { RequestContext: byte[]
          Entries: CertificateEntry list }

    let serializeCertificate (c: Certificate) =
        let w = Writer()
        w.WriteVectorBytes 1 c.RequestContext
        w.WriteVector 3 (fun v ->
            for e in c.Entries do
                v.WriteVectorBytes 3 e.CertData
                writeExtensions v e.Extensions)
        w.Bytes

    let parseCertificate (body: byte[]) =
        let r = Reader(body)
        let ctx = r.ReadVector 1
        let list = r.ReadSubReader 3
        let entries =
            [ while list.HasMore do
                  let cert = list.ReadVector 3
                  let exts = readExtensions list
                  yield { CertData = cert; Extensions = exts } ]
        { RequestContext = ctx; Entries = entries }

    // ---- CertificateVerify ----------------------------------------------

    type CertificateVerify = { Scheme: int; Signature: byte[] }

    let serializeCertificateVerify (cv: CertificateVerify) =
        let w = Writer()
        w.WriteU16 cv.Scheme
        w.WriteVectorBytes 2 cv.Signature
        w.Bytes

    let parseCertificateVerify (body: byte[]) =
        let r = Reader(body)
        let scheme = r.ReadU16()
        let sg = r.ReadVector 2
        { Scheme = scheme; Signature = sg }

    // ---- Finished --------------------------------------------------------
    // Body is exactly verify_data (Hash.length), filling the message.

    let serializeFinished (verifyData: byte[]) = verifyData
    let parseFinished (body: byte[]) = body

    // ---- CertificateRequest ---------------------------------------------

    type CertificateRequest =
        { RequestContext: byte[]
          Extensions: Extension list }

    let serializeCertificateRequest (cr: CertificateRequest) =
        let w = Writer()
        w.WriteVectorBytes 1 cr.RequestContext
        writeExtensions w cr.Extensions
        w.Bytes

    let parseCertificateRequest (body: byte[]) =
        let r = Reader(body)
        let ctx = r.ReadVector 1
        let exts = readExtensions r
        { RequestContext = ctx; Extensions = exts }

    // ---- KeyUpdate -------------------------------------------------------

    let serializeKeyUpdate (requestUpdate: bool) =
        [| (if requestUpdate then 1uy else 0uy) |]

    let parseKeyUpdate (body: byte[]) =
        if body.Length <> 1 then AlertProtocol.fail Alert.decodeError
        match body.[0] with
        | 0uy -> false
        | 1uy -> true
        | _ -> AlertProtocol.fail Alert.illegalParameter

    // ---- NewSessionTicket ------------------------------------------------

    type NewSessionTicket =
        { LifetimeSeconds: uint32
          AgeAdd: uint32
          Nonce: byte[]
          Ticket: byte[]
          Extensions: Extension list }

    let serializeNewSessionTicket (t: NewSessionTicket) =
        let w = Writer()
        w.WriteU32 t.LifetimeSeconds
        w.WriteU32 t.AgeAdd
        w.WriteVectorBytes 1 t.Nonce
        w.WriteVectorBytes 2 t.Ticket
        writeExtensions w t.Extensions
        w.Bytes

    let parseNewSessionTicket (body: byte[]) =
        let r = Reader(body)
        let life = r.ReadU32()
        let age = r.ReadU32()
        let nonce = r.ReadVector 1
        let ticket = r.ReadVector 2
        let exts = readExtensions r
        { LifetimeSeconds = life
          AgeAdd = age
          Nonce = nonce
          Ticket = ticket
          Extensions = exts }
