namespace Fsssl

/// Generic extension framing plus typed builders/parsers for the extensions
/// this implementation actually negotiates. Extensions whose contents depend on
/// the enclosing handshake message (key_share, supported_versions, ...) get one
/// builder per context.
module Extensions =

    open Bytes
    open Constants

    /// A raw extension as it appears on the wire. Contents are interpreted by
    /// the typed helpers below depending on which message carried them.
    type Extension = { ExtType: int; Data: byte[] }

    /// extensions<...> block: a u16-length-prefixed sequence of (u16 type, u16 data).
    let writeExtensions (w: Writer) (exts: Extension list) =
        w.WriteVector 2 (fun v ->
            for e in exts do
                v.WriteU16 e.ExtType
                v.WriteVectorBytes 2 e.Data)

    let readExtensions (r: Reader) : Extension list =
        let body = r.ReadSubReader 2
        let seen = ResizeArray<int>()
        [ while body.HasMore do
              let t = body.ReadU16()
              let mutable dup = false
              for i = 0 to seen.Count - 1 do
                  if seen.[i] = t then dup <- true
              if dup then AlertProtocol.fail Alert.illegalParameter
              seen.Add t
              let d = body.ReadVector 2
              yield { ExtType = t; Data = d } ]

    let tryFind (extType: int) (exts: Extension list) =
        exts |> List.tryFind (fun e -> e.ExtType = extType)

    // ---- key_share (RFC 8446 §4.2.8) -------------------------------------

    type KeyShareEntry = { Group: int; KeyExchange: byte[] }

    /// CH: client_shares is a u16 vector of KeyShareEntry.
    let keyShareClientHello (entries: KeyShareEntry list) =
        let w = Writer()
        w.WriteVector 2 (fun v ->
            for e in entries do
                v.WriteU16 e.Group
                v.WriteVectorBytes 2 e.KeyExchange)
        { ExtType = ExtensionType.keyShare; Data = w.Bytes }

    /// SH: server_share is a single KeyShareEntry (no list length prefix).
    let keyShareServerHello (entry: KeyShareEntry) =
        let w = Writer()
        w.WriteU16 entry.Group
        w.WriteVectorBytes 2 entry.KeyExchange
        { ExtType = ExtensionType.keyShare; Data = w.Bytes }

    /// HelloRetryRequest: key_share carries only the selected_group.
    let keyShareHelloRetry (group: int) =
        let w = Writer()
        w.WriteU16 group
        { ExtType = ExtensionType.keyShare; Data = w.Bytes }

    let parseKeyShareClientHello (data: byte[]) =
        let r = Reader(data)
        let inner = r.ReadSubReader 2
        [ while inner.HasMore do
              let g = inner.ReadU16()
              let ke = inner.ReadVector 2
              yield { Group = g; KeyExchange = ke } ]

    let parseKeyShareServerHello (data: byte[]) =
        let r = Reader(data)
        let g = r.ReadU16()
        let ke = r.ReadVector 2
        { Group = g; KeyExchange = ke }

    let parseKeyShareSelectedGroup (data: byte[]) = Reader(data).ReadU16()

    // ---- supported_versions (RFC 8446 §4.2.1) ----------------------------

    /// CH: a u8 vector of u16 versions.
    let supportedVersionsClientHello (versions: int list) =
        let w = Writer()
        w.WriteVector 1 (fun v ->
            for ver in versions do
                v.WriteU16 ver)
        { ExtType = ExtensionType.supportedVersions; Data = w.Bytes }

    /// SH / HRR: the single selected_version.
    let supportedVersionsServerHello (version: int) =
        let w = Writer()
        w.WriteU16 version
        { ExtType = ExtensionType.supportedVersions; Data = w.Bytes }

    let parseSupportedVersionsClientHello (data: byte[]) =
        let r = Reader(data)
        let inner = r.ReadSubReader 1
        [ while inner.HasMore do
              yield inner.ReadU16() ]

    let parseSelectedVersion (data: byte[]) = Reader(data).ReadU16()

    // ---- supported_groups (RFC 8446 §4.2.7) ------------------------------

    let supportedGroups (groups: int list) =
        let w = Writer()
        w.WriteVector 2 (fun v ->
            for g in groups do
                v.WriteU16 g)
        { ExtType = ExtensionType.supportedGroups; Data = w.Bytes }

    let parseSupportedGroups (data: byte[]) =
        let r = Reader(data)
        readU16List (r.ReadVector 2)

    // ---- signature_algorithms (RFC 8446 §4.2.3) --------------------------

    let signatureAlgorithms (schemes: int list) =
        let w = Writer()
        w.WriteVector 2 (fun v ->
            for s in schemes do
                v.WriteU16 s)
        { ExtType = ExtensionType.signatureAlgorithms; Data = w.Bytes }

    let parseSignatureAlgorithms (data: byte[]) =
        let r = Reader(data)
        readU16List (r.ReadVector 2)

    // ---- server_name / SNI (RFC 6066) ------------------------------------

    let serverName (host: string) =
        let nameBytes = Bytes.asciiBytes host
        let w = Writer()
        // ServerNameList: u16 vector of { name_type(0) host_name<1..2^16-1> }
        w.WriteVector 2 (fun v ->
            v.WriteU8 0 // host_name
            v.WriteVectorBytes 2 nameBytes)
        { ExtType = ExtensionType.serverName; Data = w.Bytes }

    let parseServerName (data: byte[]) =
        let r = Reader(data)
        let inner = r.ReadSubReader 2
        let mutable result = None
        while inner.HasMore && result.IsNone do
            let nameType = inner.ReadU8()
            let name = inner.ReadVector 2
            if nameType = 0 then
                result <- Some(Bytes.asciiString name)
        result

    // ---- psk_key_exchange_modes (RFC 8446 §4.2.9) ------------------------

    let pskKeyExchangeModes (modes: byte list) =
        let w = Writer()
        w.WriteVector 1 (fun v ->
            for m in modes do
                v.WriteByte m)
        { ExtType = ExtensionType.pskKeyExchangeModes; Data = w.Bytes }

    // ---- cookie (RFC 8446 §4.2.2) ----------------------------------------

    let cookie (data: byte[]) =
        let w = Writer()
        w.WriteVectorBytes 2 data
        { ExtType = ExtensionType.cookie; Data = w.Bytes }

    let parseCookie (data: byte[]) = Reader(data).ReadVector 2

    // ---- pre_shared_key (RFC 8446 §4.2.11) -------------------------------

    type PskIdentity = { Identity: byte[]; ObfuscatedAge: uint32 }

    /// ClientHello form: OfferedPsks { identities; binders }. The binder bytes
    /// are passed in already computed (they depend on the partial transcript).
    let preSharedKeyClientHello (identities: PskIdentity list) (binders: byte[] list) =
        let w = Writer()
        w.WriteVector 2 (fun v ->
            for id in identities do
                v.WriteVectorBytes 2 id.Identity
                v.WriteU32 id.ObfuscatedAge)
        w.WriteVector 2 (fun v ->
            for b in binders do
                v.WriteVectorBytes 1 b)
        { ExtType = ExtensionType.preSharedKey; Data = w.Bytes }

    /// ServerHello form: just the selected_identity index.
    let preSharedKeyServerHello (selectedIdentity: int) =
        let w = Writer()
        w.WriteU16 selectedIdentity
        { ExtType = ExtensionType.preSharedKey; Data = w.Bytes }

    let parsePreSharedKeyClientHello (data: byte[]) =
        let r = Reader(data)
        let idReader = r.ReadSubReader 2
        let identities =
            [ while idReader.HasMore do
                  let identity = idReader.ReadVector 2
                  let age = idReader.ReadU32()
                  yield { Identity = identity; ObfuscatedAge = age } ]
        let binderReader = r.ReadSubReader 2
        let binders =
            [ while binderReader.HasMore do
                  yield binderReader.ReadVector 1 ]
        identities, binders

    let parseSelectedIdentity (data: byte[]) = Reader(data).ReadU16()

    // ---- early_data (RFC 8446 §4.2.10) -----------------------------------

    /// Empty form for ClientHello and EncryptedExtensions (0-RTT signalling).
    let earlyDataIndication () = { ExtType = ExtensionType.earlyData; Data = [||] }

    /// NewSessionTicket form: max_early_data_size.
    let earlyDataMaxSize (n: int) =
        let w = Writer()
        w.WriteU32(uint32 n)
        { ExtType = ExtensionType.earlyData; Data = w.Bytes }

    let parseEarlyDataMaxSize (data: byte[]) = int (Reader(data).ReadU32())
