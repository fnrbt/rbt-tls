namespace Fsssl

/// Pure F# X.509 certificate parser, PEM bundle loader, SAN matcher, and chain
/// verifier built on `Der`. Zero BCL X.509/ASN.1/crypto dependencies, so the
/// exact same code runs on .NET and compiles under rbtc for rbt-os.
module X509 =

    open Der
    open Constants

    type PublicKey =
        | Rsa of modulus: byte[] * exponent: int
        | Ec of curveOid: string * point: byte[]

    type SigAlg =
        | RsaPkcs1Sha256
        | RsaPkcs1Sha384
        | RsaPkcs1Sha512
        | RsaPssSha256
        | RsaPssSha384
        | RsaPssSha512
        | EcdsaSha256
        | EcdsaSha384
        | EcdsaSha512

    type SanEntry =
        | DnsName of string
        | IpAddress of byte[]

    type BasicConstraints = { IsCa: bool; PathLen: int option }

    type Certificate =
        { Raw: byte[]
          TbsRaw: Slice
          Version: int
          Serial: byte[]
          TbsSigAlg: SigAlg
          OuterSigAlg: SigAlg
          IssuerRaw: Slice
          NotBeforeUnixSec: int64
          NotAfterUnixSec: int64
          SubjectRaw: Slice
          PublicKey: PublicKey
          BasicConstraints: BasicConstraints option
          KeyUsage: int option
          ExtKeyUsage: string list
          San: SanEntry list
          HasUnhandledCriticalExt: bool
          Signature: Slice }

    /// KeyUsage bit positions (RFC 5280 §4.2.1.3, MSB-first bit numbering stored as byte mask).
    let kuDigitalSignature = 0x80
    let kuKeyCertSign = 0x04

    let oidServerAuth = "1.3.6.1.5.5.7.3.1"
    let oidP256 = "1.2.840.10045.3.1.7"
    let oidP384 = "1.3.132.0.34"
    let oidP521 = "1.3.132.0.35"

    type PrimitiveVerifier =
        { Hash: int -> byte[] -> byte[]
          VerifyP256: byte[] -> byte[] -> byte[] -> bool
          VerifyP384: byte[] -> byte[] -> byte[] -> bool
          VerifyP521: byte[] -> byte[] -> byte[] -> bool
          VerifyRsa: bool -> int -> byte[] -> int -> byte[] -> byte[] -> bool }

    // -----------------------------------------------------------------------
    // PEM bundle decoding (pure ASCII + strict Base64)
    // -----------------------------------------------------------------------

    let private b64Val (b: byte) : int =
        if b >= 65uy && b <= 90uy then int b - 65
        elif b >= 97uy && b <= 122uy then int b - 97 + 26
        elif b >= 48uy && b <= 57uy then int b - 48 + 52
        elif b = 43uy then 62 // '+'
        elif b = 47uy then 63 // '/'
        else -1

    let private decodeBase64 (src: byte[]) (off: int) (len: int) : Result<byte[], string> =
        let out = ResizeArray<byte>((len * 3) / 4 + 4)
        let mutable bits = 0
        let mutable acc = 0
        let mutable pad = 0
        let mutable i = off
        let endPos = off + len
        let mutable err = ""
        while err = "" && i < endPos do
            let b = src.[i]
            i <- i + 1
            if b = 32uy || b = 9uy || b = 10uy || b = 13uy then ()
            elif b = 61uy then // '='
                pad <- pad + 1
                if pad > 2 then err <- "PEM: invalid Base64 padding"
            elif pad > 0 then
                err <- "PEM: data after Base64 padding"
            else
                let v = b64Val b
                if v < 0 then err <- "PEM: invalid Base64 character"
                else
                    acc <- (acc <<< 6) ||| v
                    bits <- bits + 6
                    if bits >= 8 then
                        bits <- bits - 8
                        out.Add(byte (acc >>> bits))
        if err <> "" then Error err
        elif bits = 6 || (pad > 0 && bits <> 2 * pad) then Error "PEM: truncated Base64"
        else Ok (out.ToArray())

    let private findAscii (hay: byte[]) (start: int) (needle: string) : int =
        let nlen = needle.Length
        let limit = hay.Length - nlen
        let mutable found = -1
        let mutable i = start
        while found < 0 && i <= limit do
            let mutable eq = true
            let mutable j = 0
            while eq && j < nlen do
                if hay.[i + j] <> byte needle.[j] then eq <- false
                j <- j + 1
            if eq then found <- i
            i <- i + 1
        found

    /// Extract all CERTIFICATE DER blocks from a PEM bundle.
    let parsePemBundle (pem: byte[]) : Result<byte[] list, string> =
        let beginMark = "-----BEGIN CERTIFICATE-----"
        let endMark = "-----END CERTIFICATE-----"
        let certs = ResizeArray<byte[]>()
        let mutable pos = 0
        let mutable err = ""
        while err = "" && pos < pem.Length do
            let b = findAscii pem pos beginMark
            if b < 0 then
                pos <- pem.Length
            else
                let bodyStart = b + beginMark.Length
                let e = findAscii pem bodyStart endMark
                if e < 0 then
                    err <- "PEM: missing END CERTIFICATE marker"
                else
                    match decodeBase64 pem bodyStart (e - bodyStart) with
                    | Error msg -> err <- msg
                    | Ok der ->
                        if der.Length = 0 then err <- "PEM: empty certificate block"
                        else certs.Add der
                    pos <- e + endMark.Length
        if err <> "" then Error err
        elif certs.Count = 0 then Error "PEM: no certificates found"
        else Ok (List.ofSeq certs)

    // -----------------------------------------------------------------------
    // UTC time parsing (UTCTime / GeneralizedTime -> Unix seconds)
    // -----------------------------------------------------------------------

    let private isLeap (y: int) =
        y % 4 = 0 && (y % 100 <> 0 || y % 400 = 0)

    let private daysInMonth (y: int) (m: int) =
        match m with
        | 2 -> if isLeap y then 29 else 28
        | 4 | 6 | 9 | 11 -> 30
        | _ -> 31

    // Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
    let private daysFromCivil (y0: int) (m: int) (d: int) : int64 =
        let y = int64 (if m <= 2 then y0 - 1 else y0)
        let era = (if y >= 0L then y else y - 399L) / 400L
        let yoe = y - era * 400L
        let mp = int64 (if m > 2 then m - 3 else m + 9)
        let doy = (153L * mp + 2L) / 5L + int64 d - 1L
        let doe = yoe * 365L + yoe / 4L - yoe / 100L + doy
        era * 146097L + doe - 719468L

    let private readDigits (s: Slice) (off: int) (count: int) : Result<int, string> =
        let mutable v = 0
        let mutable ok = true
        let mutable i = 0
        while ok && i < count do
            let b = sliceByte s (off + i)
            if b < 48uy || b > 57uy then ok <- false
            else v <- v * 10 + int (b - 48uy)
            i <- i + 1
        if ok then Ok v else Error "X509: non-digit in time field"

    let private parseTime (r: Reader) : Result<int64, string> =
        match r.ReadRawTlv() with
        | Error e -> Error e
        | Ok (tag, _, c) ->
            let parsed =
                if tag = TagUtcTime && c.Len = 13 && sliceByte c 12 = byte 'Z' then
                    der {
                        let! yy = readDigits c 0 2
                        let y = if yy >= 50 then 1900 + yy else 2000 + yy
                        let! mo = readDigits c 2 2
                        let! da = readDigits c 4 2
                        let! hh = readDigits c 6 2
                        let! mi = readDigits c 8 2
                        let! ss = readDigits c 10 2
                        return (y, mo, da, hh, mi, ss)
                    }
                elif tag = TagGeneralizedTime && c.Len = 15 && sliceByte c 14 = byte 'Z' then
                    der {
                        let! y = readDigits c 0 4
                        let! mo = readDigits c 4 2
                        let! da = readDigits c 6 2
                        let! hh = readDigits c 8 2
                        let! mi = readDigits c 10 2
                        let! ss = readDigits c 12 2
                        return (y, mo, da, hh, mi, ss)
                    }
                else
                    Error "X509: invalid time encoding"
            match parsed with
            | Error e -> Error e
            | Ok (y, mo, da, hh, mi, ss) ->
                if mo < 1 || mo > 12 || da < 1 || da > daysInMonth y mo
                   || hh < 0 || hh > 23 || mi < 0 || mi > 59 || ss < 0 || ss > 59 then
                    Error "X509: invalid calendar time"
                else
                    let days = daysFromCivil y mo da
                    Ok (days * 86400L + int64 (hh * 3600 + mi * 60 + ss))

    // -----------------------------------------------------------------------
    // AlgorithmIdentifier and SubjectPublicKeyInfo parsing
    // -----------------------------------------------------------------------

    let private hashAlgOfOid (oid: string) : Result<int, string> =
        match oid with
        | "2.16.840.1.101.3.4.2.1" -> Ok 3 // SHA-256
        | "2.16.840.1.101.3.4.2.2" -> Ok 4 // SHA-384
        | "2.16.840.1.101.3.4.2.3" -> Ok 5 // SHA-512
        | _ -> Error (sprintf "X509: unsupported hash OID %s" oid)

    let private parsePssParams (r: Reader) : Result<SigAlg, string> =
        r.ReadSequence(fun p -> der {
            let! hashAlg =
                p.TryExplicit 0 (fun h ->
                    h.ReadSequence(fun alg -> der {
                        let! oid = alg.ReadOid()
                        if alg.HasMore then do! alg.ReadNull()
                        return! hashAlgOfOid oid
                    }))
            let hId = match hashAlg with Some v -> v | None -> 1
            let! mgfOk =
                p.TryExplicit 1 (fun m ->
                    m.ReadSequence(fun alg -> der {
                        let! mgfOid = alg.ReadOid()
                        if mgfOid <> "1.2.840.113549.1.1.8" then
                            return! Error "X509: unsupported PSS MGF"
                        else
                            let! inner =
                                alg.ReadSequence(fun ih -> der {
                                    let! oid = ih.ReadOid()
                                    if ih.HasMore then do! ih.ReadNull()
                                    return! hashAlgOfOid oid
                                })
                            if inner <> hId then return! Error "X509: mismatched PSS MGF hash"
                            else return true
                    }))
            let! saltLenOpt = p.TryExplicit 2 (fun s -> s.ReadIntegerInt64())
            let! trailerOpt = p.TryExplicit 3 (fun t -> t.ReadIntegerInt64())
            let expectedSalt = match hId with 3 -> 32L | 4 -> 48L | 5 -> 64L | _ -> -1L
            let saltLen = match saltLenOpt with Some v -> v | None -> 20L
            let trailer = match trailerOpt with Some v -> v | None -> 1L
            if mgfOk.IsNone && hId <> 1 then return! Error "X509: missing PSS MGF1 params"
            elif trailer <> 1L then return! Error "X509: invalid PSS trailer field"
            elif saltLen <> expectedSalt then return! Error "X509: unsupported PSS salt length"
            else
                return!
                    match hId with
                    | 3 -> Ok RsaPssSha256
                    | 4 -> Ok RsaPssSha384
                    | 5 -> Ok RsaPssSha512
                    | _ -> Error "X509: unsupported PSS hash"
        })

    let private parseSigAlg (r: Reader) : Result<SigAlg, string> =
        r.ReadSequence(fun s -> der {
            let! oid = s.ReadOid()
            match oid with
            | "1.2.840.113549.1.1.11" ->
                if s.HasMore then do! s.ReadNull()
                return RsaPkcs1Sha256
            | "1.2.840.113549.1.1.12" ->
                if s.HasMore then do! s.ReadNull()
                return RsaPkcs1Sha384
            | "1.2.840.113549.1.1.13" ->
                if s.HasMore then do! s.ReadNull()
                return RsaPkcs1Sha512
            | "1.2.840.113549.1.1.10" ->
                return! parsePssParams s
            | "1.2.840.10045.4.3.2" ->
                return EcdsaSha256
            | "1.2.840.10045.4.3.3" ->
                return EcdsaSha384
            | "1.2.840.10045.4.3.4" ->
                return EcdsaSha512
            | _ ->
                return! Error (sprintf "X509: unsupported signature algorithm %s" oid)
        })

    let private parseSpki (r: Reader) : Result<PublicKey, string> =
        r.ReadSequence(fun s -> der {
            let! alg =
                s.ReadSequence(fun a -> der {
                    let! oid = a.ReadOid()
                    match oid with
                    | "1.2.840.113549.1.1.1" ->
                        do! a.ReadNull()
                        return None
                    | "1.2.840.10045.2.1" ->
                        let! curve = a.ReadOid()
                        return Some curve
                    | _ ->
                        return! Error (sprintf "X509: unsupported public key OID %s" oid)
                })
            let! bits = s.ReadBitStringAligned()
            match alg with
            | None ->
                let kr = Reader(bits.Buf, bits.Off, bits.Len)
                let! pk =
                    kr.ReadSequence(fun rs -> der {
                        let! modulus = rs.ReadIntegerUnsigned 512
                        let! expBytes = rs.ReadIntegerUnsigned 4
                        if modulus.Length < 256 || (modulus.Length = 256 && modulus.[0] < 0x80uy) then
                            return! Error "X509: RSA modulus out of range (2048..4096 bits)"
                        else
                            let e =
                                let mutable acc = 0L
                                for i = 0 to expBytes.Length - 1 do
                                    acc <- (acc <<< 8) ||| int64 expBytes.[i]
                                acc
                            if e < 3L || (e &&& 1L) = 0L || e > 2147483647L then
                                return! Error "X509: invalid RSA exponent"
                            else
                                return Rsa(modulus, int e)
                    })
                if kr.HasMore then return! Error "X509: trailing bytes after RSA public key"
                else return pk
            | Some curveOid ->
                let expectedLen =
                    if curveOid = oidP256 then 65
                    elif curveOid = oidP384 then 97
                    elif curveOid = oidP521 then 133
                    else -1
                if expectedLen < 0 then
                    return! Error (sprintf "X509: unsupported EC curve %s" curveOid)
                elif bits.Len <> expectedLen || sliceByte bits 0 <> 4uy then
                    return! Error "X509: invalid uncompressed EC public key"
                else
                    return Ec(curveOid, toBytes bits)
        })

    // -----------------------------------------------------------------------
    // X.509 extensions
    // -----------------------------------------------------------------------

    let private parseBasicConstraints (v: Slice) : Result<BasicConstraints, string> =
        let r = Reader(v.Buf, v.Off, v.Len)
        let res =
            r.ReadSequence(fun s -> der {
                let! isCa =
                    match s.PeekTag() with
                    | Some t when t = TagBoolean -> s.ReadBoolean()
                    | _ -> Ok false
                let! pathLen =
                    match s.PeekTag() with
                    | Some t when t = TagInteger ->
                        match s.ReadIntegerInt64() with
                        | Ok n when n >= 0L && n <= 1000L -> Ok (Some (int n))
                        | Ok _ -> Error "X509: invalid pathLenConstraint"
                        | Error e -> Error e
                    | _ -> Ok None
                return { IsCa = isCa; PathLen = pathLen }
            })
        if r.HasMore then Error "X509: trailing bytes in BasicConstraints" else res

    let private parseKeyUsage (v: Slice) : Result<int, string> =
        let r = Reader(v.Buf, v.Off, v.Len)
        match r.ReadBitString() with
        | Error e -> Error e
        | Ok (_, bits) ->
            if r.HasMore then Error "X509: trailing bytes in KeyUsage"
            elif bits.Len = 0 then Ok 0
            else Ok (int (sliceByte bits 0))

    let private parseExtKeyUsage (v: Slice) : Result<string list, string> =
        let r = Reader(v.Buf, v.Off, v.Len)
        let res =
            r.ReadSequence(fun s ->
                let oids = ResizeArray<string>()
                let mutable err = ""
                while err = "" && s.HasMore do
                    match s.ReadOid() with
                    | Ok oid -> oids.Add oid
                    | Error e -> err <- e
                if err <> "" then Error err else Ok (List.ofSeq oids))
        if r.HasMore then Error "X509: trailing bytes in ExtKeyUsage" else res

    let private parseAsciiString (c: Slice) : string =
        let chars = Array.zeroCreate<char> c.Len
        for i = 0 to c.Len - 1 do
            chars.[i] <- char c.Buf.[c.Off + i]
        System.String(chars)

    let private parseSan (v: Slice) : Result<SanEntry list, string> =
        let r = Reader(v.Buf, v.Off, v.Len)
        let res =
            r.ReadSequence(fun s ->
                let entries = ResizeArray<SanEntry>()
                let mutable err = ""
                while err = "" && s.HasMore do
                    match s.ReadRawTlv() with
                    | Error e -> err <- e
                    | Ok (tag, _, c) ->
                        if tag = tagCtxPrim 2 then // dNSName (IA5String)
                            entries.Add(DnsName(parseAsciiString c))
                        elif tag = tagCtxPrim 7 then // iPAddress (OCTET STRING)
                            if c.Len = 4 || c.Len = 16 then
                                entries.Add(IpAddress(toBytes c))
                            else
                                err <- "X509: invalid iPAddress SAN length"
                        // Other GeneralName tags ignored safely.
                if err <> "" then Error err else Ok (List.ofSeq entries))
        if r.HasMore then Error "X509: trailing bytes in SubjectAltName" else res

    let private isKnownMetadataOid (oid: string) =
        oid = "2.5.29.14" // subjectKeyIdentifier
        || oid = "2.5.29.35" // authorityKeyIdentifier
        || oid = "1.3.6.1.5.5.7.1.1" // authorityInfoAccess
        || oid = "2.5.29.31" // cRLDistributionPoints
        || oid = "2.5.29.32" // certificatePolicies
        || oid = "1.3.6.1.4.1.11129.2.4.2" // SCT list

    /// Parse a single DER-encoded X.509 certificate strictly.
    let parseCertificate (derBytes: byte[]) : Result<Certificate, string> =
        parseExact derBytes (fun r ->
            r.ReadSequence(fun cert -> der {
                let! tbsRaw, tbs =
                    cert.ReadSequenceWithRaw(fun t -> der {
                        let! verOpt = t.TryExplicit 0 (fun v -> v.ReadIntegerInt64())
                        let version = match verOpt with Some v -> v | None -> 0L
                        if version < 0L || version > 2L then
                            return! Error "X509: unsupported certificate version"
                        else
                            let! serial = t.ReadIntegerUnsigned 32
                            let! tbsSigAlg = parseSigAlg t
                            let! issuerRaw = t.ReadRawSequence()
                            let! notBefore, notAfter =
                                t.ReadSequence(fun v -> der {
                                    let! nb = parseTime v
                                    let! na = parseTime v
                                    return nb, na
                                })
                            let! subjectRaw = t.ReadRawSequence()
                            let! spki = parseSpki t
                            // Optional issuerUniqueID [1] and subjectUniqueID [2]
                            let! _ = t.TryImplicit 1
                            let! _ = t.TryImplicit 2
                            let! exts =
                                t.TryExplicit 3 (fun ex ->
                                    ex.ReadSequence(fun listR ->
                                        let mutable bc = None
                                        let mutable ku = None
                                        let mutable eku = []
                                        let mutable san = []
                                        let mutable unhandledCrit = false
                                        let mutable seenOids : string list = []
                                        let mutable err = ""
                                        while err = "" && listR.HasMore do
                                            let one =
                                                listR.ReadSequence(fun e -> der {
                                                    let! oid = e.ReadOid()
                                                    if seenOids |> List.exists (fun s -> s = oid) then
                                                        return! Error ("X509: duplicate extension OID " + oid)
                                                    else
                                                        seenOids <- oid :: seenOids
                                                        let! critical =
                                                            match e.PeekTag() with
                                                            | Some tag when tag = TagBoolean -> e.ReadBoolean()
                                                            | _ -> Ok false
                                                        let! value = e.ReadOctetString()
                                                        match oid with
                                                        | "2.5.29.19" ->
                                                            let! parsed = parseBasicConstraints value
                                                            bc <- Some parsed
                                                        | "2.5.29.15" ->
                                                            let! parsed = parseKeyUsage value
                                                            ku <- Some parsed
                                                        | "2.5.29.37" ->
                                                            let! parsed = parseExtKeyUsage value
                                                            eku <- parsed
                                                        | "2.5.29.17" ->
                                                            let! parsed = parseSan value
                                                            san <- parsed
                                                        | _ ->
                                                            if critical then
                                                                unhandledCrit <- true
                                                })
                                            match one with
                                            | Ok () -> ()
                                            | Error msg -> err <- msg
                                        if err <> "" then Error err
                                        else Ok (bc, ku, eku, san, unhandledCrit)))
                            let bc, ku, eku, san, unhandledCrit =
                                match exts with
                                | Some v -> v
                                | None -> None, None, [], [], false
                            return (int version, serial, tbsSigAlg, issuerRaw, notBefore, notAfter, subjectRaw, spki, bc, ku, eku, san, unhandledCrit)
                    })
                let! outerSigAlg = parseSigAlg cert
                let! sigBits = cert.ReadBitStringAligned()
                let (ver, serial, tbsSigAlg, issuerRaw, notBefore, notAfter, subjectRaw, spki, bc, ku, eku, san, unhandledCrit) = tbs
                if outerSigAlg <> tbsSigAlg then
                    return! Error "X509: mismatched TBS and outer signature algorithms"
                else
                    return
                        { Raw = derBytes
                          TbsRaw = tbsRaw
                          Version = ver
                          Serial = serial
                          TbsSigAlg = tbsSigAlg
                          OuterSigAlg = outerSigAlg
                          IssuerRaw = issuerRaw
                          NotBeforeUnixSec = notBefore
                          NotAfterUnixSec = notAfter
                          SubjectRaw = subjectRaw
                          PublicKey = spki
                          BasicConstraints = bc
                          KeyUsage = ku
                          ExtKeyUsage = eku
                          San = san
                          HasUnhandledCriticalExt = unhandledCrit
                          Signature = sigBits }
            }))

    // -----------------------------------------------------------------------
    // Hostname / IP matching (SAN-only, strict RFC 6125 wildcard rules)
    // -----------------------------------------------------------------------

    let private asciiLower (c: char) =
        if c >= 'A' && c <= 'Z' then char (int c + 32) else c

    let private dnsEqual (a: string) (b: string) =
        if a.Length <> b.Length then false
        else
            let mutable eq = true
            let mutable i = 0
            while eq && i < a.Length do
                if asciiLower a.[i] <> asciiLower b.[i] then eq <- false
                i <- i + 1
            eq

    let private validDnsLabelChars (s: string) =
        let mutable ok = s.Length > 0 && s.Length <= 253
        let mutable labelLen = 0
        let mutable i = 0
        while ok && i < s.Length do
            let c = asciiLower s.[i]
            if c = '.' then
                if labelLen = 0 || s.[i - 1] = '-' then ok <- false
                labelLen <- 0
            elif (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (c = '-' && labelLen > 0) then
                labelLen <- labelLen + 1
                if labelLen > 63 then ok <- false
            else
                ok <- false
            i <- i + 1
        ok && labelLen > 0 && s.[s.Length - 1] <> '-'

    let private matchDnsPattern (host: string) (pattern: string) : bool =
        let h = if host.EndsWith(".") then host.Substring(0, host.Length - 1) else host
        let p = if pattern.EndsWith(".") then pattern.Substring(0, pattern.Length - 1) else pattern
        if not (validDnsLabelChars h) then false
        elif p.StartsWith("*.") then
            let suffix = p.Substring(2)
            // Require at least two labels in suffix (reject `*.com`, `*`).
            let mutable dots = 0
            for i = 0 to suffix.Length - 1 do
                if suffix.[i] = '.' then dots <- dots + 1
            if dots < 1 || not (validDnsLabelChars suffix) then false
            else
                // Host must have strictly one label before '.' followed by exact suffix.
                let firstDot = h.IndexOf('.')
                firstDot > 0 && dnsEqual (h.Substring(firstDot + 1)) suffix
        elif p.Contains("*") then false
        else validDnsLabelChars p && dnsEqual h p

    let private tryParseIpv4 (s: string) : byte[] option =
        let out = Array.zeroCreate<byte> 4
        let mutable part = 0
        let mutable value = 0
        let mutable digits = 0
        let mutable ok = s.Length > 0
        let mutable i = 0
        while ok && i <= s.Length do
            if i = s.Length || s.[i] = '.' then
                if digits = 0 || digits > 3 || value > 255 || part >= 4 then ok <- false
                else
                    out.[part] <- byte value
                    part <- part + 1
                    value <- 0
                    digits <- 0
            elif s.[i] >= '0' && s.[i] <= '9' then
                if digits = 1 && value = 0 then ok <- false // reject leading zero
                value <- value * 10 + (int s.[i] - 48)
                digits <- digits + 1
            else ok <- false
            i <- i + 1
        if ok && part = 4 then Some out else None

    let private hexVal (c: char) =
        if c >= '0' && c <= '9' then int c - 48
        elif c >= 'a' && c <= 'f' then int c - 97 + 10
        elif c >= 'A' && c <= 'F' then int c - 65 + 10
        else -1

    let private parseIpv6Groups (s: string) : int[] option =
        if s.Length = 0 then Some [||]
        else
            let groups = ResizeArray<int>()
            let mutable ok = true
            let mutable i = 0
            while ok && i <= s.Length do
                let mutable v = 0
                let mutable digits = 0
                while ok && i < s.Length && s.[i] <> ':' do
                    let h = hexVal s.[i]
                    if h < 0 || digits >= 4 then ok <- false
                    else
                        v <- (v <<< 4) ||| h
                        digits <- digits + 1
                        i <- i + 1
                if digits = 0 then ok <- false
                else groups.Add v
                if i < s.Length && s.[i] = ':' then i <- i + 1
                elif i = s.Length then i <- i + 1
            if ok then Some (groups.ToArray()) else None

    let private tryParseIpv6 (s: string) : byte[] option =
        if not (s.Contains(":")) then None
        else
            let dbl = s.IndexOf("::")
            let ok, left, right =
                if dbl < 0 then
                    match parseIpv6Groups s with
                    | Some g when g.Length = 8 -> true, g, [||]
                    | _ -> false, [||], [||]
                elif s.IndexOf("::", dbl + 2) >= 0 then
                    false, [||], [||]
                else
                    let ls = s.Substring(0, dbl)
                    let rs = s.Substring(dbl + 2)
                    match parseIpv6Groups ls, parseIpv6Groups rs with
                    | Some l, Some r when l.Length + r.Length < 8 -> true, l, r
                    | _ -> false, [||], [||]
            if not ok then None
            else
                let out = Array.zeroCreate<byte> 16
                let writeGroup idx v =
                    out.[idx * 2] <- byte (v >>> 8)
                    out.[idx * 2 + 1] <- byte v
                for i = 0 to left.Length - 1 do writeGroup i left.[i]
                let rightStart = 8 - right.Length
                for i = 0 to right.Length - 1 do writeGroup (rightStart + i) right.[i]
                Some out

    let private bytesEqual (a: byte[]) (b: byte[]) =
        if a.Length <> b.Length then false
        else
            let mutable eq = true
            let mutable i = 0
            while eq && i < a.Length do
                if a.[i] <> b.[i] then eq <- false
                i <- i + 1
            eq

    /// Match a host (DNS name or IPv4/IPv6 literal) against SAN entries only (never CN).
    let matchesHost (host: string) (cert: Certificate) : bool =
        if System.String.IsNullOrEmpty host then false
        else
            let ipOpt =
                match tryParseIpv4 host with
                | Some ip -> Some ip
                | None -> tryParseIpv6 host
            match ipOpt with
            | Some ip ->
                cert.San |> List.exists (function IpAddress b -> bytesEqual b ip | _ -> false)
            | None ->
                cert.San |> List.exists (function DnsName pattern -> matchDnsPattern host pattern | _ -> false)

    // -----------------------------------------------------------------------
    // Primitive signature verification bridge
    // -----------------------------------------------------------------------

    let private sigInfo (alg: SigAlg) : int * bool =
        match alg with
        | RsaPkcs1Sha256 -> 3, false
        | RsaPkcs1Sha384 -> 4, false
        | RsaPkcs1Sha512 -> 5, false
        | RsaPssSha256 -> 3, true
        | RsaPssSha384 -> 4, true
        | RsaPssSha512 -> 5, true
        | EcdsaSha256 -> 3, false
        | EcdsaSha384 -> 4, false
        | EcdsaSha512 -> 5, false

    let verifyCertSig (v: PrimitiveVerifier) (pub: PublicKey) (alg: SigAlg) (tbs: byte[]) (signature: byte[]) : bool =
        let hashAlg, pss = sigInfo alg
        match pub, alg with
        | Rsa(modulus, exponent), (RsaPkcs1Sha256 | RsaPkcs1Sha384 | RsaPkcs1Sha512 | RsaPssSha256 | RsaPssSha384 | RsaPssSha512) ->
            v.VerifyRsa pss hashAlg modulus exponent (v.Hash hashAlg tbs) signature
        | Ec(curveOid, point), (EcdsaSha256 | EcdsaSha384 | EcdsaSha512) ->
            let digest = v.Hash hashAlg tbs
            let coordBytes, fn =
                if curveOid = oidP256 then 32, v.VerifyP256
                elif curveOid = oidP384 then 48, v.VerifyP384
                elif curveOid = oidP521 then 66, v.VerifyP521
                else 0, (fun _ _ _ -> false)
            if coordBytes = 0 then false
            else
                match decodeEcdsaSignature coordBytes signature with
                | Ok raw -> fn point digest raw
                | Error _ -> false
        | _ -> false

    /// Verify a TLS CertificateVerify / ServerKeyExchange signature against a DER leaf cert.
    let verifyTlsSignature (v: PrimitiveVerifier) (leafDer: byte[]) (scheme: int) (data: byte[]) (signature: byte[]) : bool =
        match parseCertificate leafDer with
        | Error _ -> false
        | Ok cert ->
            match cert.PublicKey, scheme with
            | Ec(oid, point), s when s = SignatureScheme.ecdsa_secp256r1_sha256 && oid = oidP256 ->
                match decodeEcdsaSignature 32 signature with
                | Ok raw -> v.VerifyP256 point (v.Hash 3 data) raw
                | Error _ -> false
            | Ec(oid, point), s when s = SignatureScheme.ecdsa_secp384r1_sha384 && oid = oidP384 ->
                match decodeEcdsaSignature 48 signature with
                | Ok raw -> v.VerifyP384 point (v.Hash 4 data) raw
                | Error _ -> false
            | Ec(oid, point), s when s = SignatureScheme.ecdsa_secp521r1_sha512 && oid = oidP521 ->
                match decodeEcdsaSignature 66 signature with
                | Ok raw -> v.VerifyP521 point (v.Hash 5 data) raw
                | Error _ -> false
            | Rsa(modulus, exponent), s when s = SignatureScheme.rsa_pss_rsae_sha256 ->
                v.VerifyRsa true 3 modulus exponent (v.Hash 3 data) signature
            | Rsa(modulus, exponent), s when s = SignatureScheme.rsa_pss_rsae_sha384 ->
                v.VerifyRsa true 4 modulus exponent (v.Hash 4 data) signature
            | Rsa(modulus, exponent), s when s = SignatureScheme.rsa_pss_rsae_sha512 ->
                v.VerifyRsa true 5 modulus exponent (v.Hash 5 data) signature
            | Rsa(modulus, exponent), s when s = SignatureScheme.rsa_pkcs1_sha256 ->
                v.VerifyRsa false 3 modulus exponent (v.Hash 3 data) signature
            | Rsa(modulus, exponent), s when s = SignatureScheme.rsa_pkcs1_sha384 ->
                v.VerifyRsa false 4 modulus exponent (v.Hash 4 data) signature
            | Rsa(modulus, exponent), s when s = SignatureScheme.rsa_pkcs1_sha512 ->
                v.VerifyRsa false 5 modulus exponent (v.Hash 5 data) signature
            | _ -> false

    // -----------------------------------------------------------------------
    // X.509 certification path verification (explicit trust anchors, no ambient store)
    // -----------------------------------------------------------------------

    let private isCa (c: Certificate) =
        match c.BasicConstraints with
        | Some bc -> bc.IsCa
        | None -> false

    let private checkValidity (nowUnixSec: int64) (c: Certificate) =
        nowUnixSec >= c.NotBeforeUnixSec && nowUnixSec <= c.NotAfterUnixSec

    let private canSignCerts (c: Certificate) =
        isCa c && (match c.KeyUsage with Some ku -> (ku &&& kuKeyCertSign) <> 0 | None -> true)

    let private allowsServerAuth (c: Certificate) =
        match c.ExtKeyUsage with
        | [] -> true
        | ekus -> ekus |> List.contains oidServerAuth

    let private issuerMatches (verifySig: PublicKey -> SigAlg -> byte[] -> byte[] -> bool)
                              (nowUnixSec: int64) (requireServerAuth: bool)
                              (intermediateCount: int) (subject: Certificate) (issuer: Certificate) =
        not issuer.HasUnhandledCriticalExt
        && checkValidity nowUnixSec issuer
        && canSignCerts issuer
        && (not requireServerAuth || allowsServerAuth issuer)
        && (match issuer.BasicConstraints with
            | Some { PathLen = Some pl } -> intermediateCount <= pl
            | _ -> true)
        && sliceEqual subject.IssuerRaw issuer.SubjectRaw
        && verifySig issuer.PublicKey subject.OuterSigAlg (toBytes subject.TbsRaw) (toBytes subject.Signature)

    /// Verify a peer-supplied DER certificate chain (leaf first) against explicit CA anchors.
    /// Returns the minimum NotAfter Unix timestamp across the verified path on success.
    let verifyChain (verifySig: PublicKey -> SigAlg -> byte[] -> byte[] -> bool)
                    (anchors: Certificate list)
                    (nowUnixSec: int64)
                    (host: string option)
                    (derChain: byte[] list) : Result<int64, string> =
        if anchors |> List.isEmpty then Error "X509: no trust anchors configured"
        elif anchors |> List.exists (fun a -> not (isCa a)) then Error "X509: trust anchor is not a CA certificate"
        else
            let maxChain = 16
            let maxSignatures = 64
            if List.length derChain > maxChain then
                Error "X509: certificate chain length exceeded"
            else
                match derChain with
                | [] -> Error "X509: empty certificate chain"
                | leafDer :: restDers ->
                    match parseCertificate leafDer with
                    | Error e -> Error e
                    | Ok leaf ->
                        let requireServerAuth = host.IsSome
                        if leaf.HasUnhandledCriticalExt then
                            Error "X509: leaf has unhandled critical extension"
                        elif not (checkValidity nowUnixSec leaf) then
                            Error "X509: leaf certificate expired or not yet valid"
                        elif (match leaf.KeyUsage with Some ku -> (ku &&& kuDigitalSignature) = 0 | None -> false) then
                            Error "X509: leaf KeyUsage lacks digitalSignature"
                        elif requireServerAuth && not (allowsServerAuth leaf) then
                            Error "X509: leaf ExtKeyUsage lacks serverAuth"
                        elif (match host with Some h -> not (matchesHost h leaf) | None -> false) then
                            Error "X509: leaf certificate does not match host"
                        else
                            let intermediates =
                                restDers
                                |> List.choose (fun d -> match parseCertificate d with Ok c -> Some c | Error _ -> None)
                            let maxDepth = 8
                            let mutable sigChecks = 0
                            let boundedVerifySig pk alg tbs sigBytes =
                                if sigChecks >= maxSignatures then false
                                else
                                    sigChecks <- sigChecks + 1
                                    verifySig pk alg tbs sigBytes
                            let rec build (current: Certificate) (intermediatesUsed: int) (minExpiry: int64) (visited: byte[] list) =
                                if intermediatesUsed > maxDepth then Error "X509: chain depth exceeded"
                                elif sigChecks >= maxSignatures then Error "X509: signature verification limit exceeded"
                                else
                                    // Prefer direct match against an explicit trust anchor.
                                    match anchors |> List.tryFind (fun a -> issuerMatches boundedVerifySig nowUnixSec requireServerAuth intermediatesUsed current a) with
                                    | Some anchor ->
                                        Ok (min minExpiry anchor.NotAfterUnixSec)
                                    | None ->
                                        let candidates =
                                            intermediates
                                            |> List.filter (fun ic ->
                                                sigChecks < maxSignatures
                                                && not (visited |> List.exists (fun v -> bytesEqual v ic.Raw))
                                                && issuerMatches boundedVerifySig nowUnixSec requireServerAuth intermediatesUsed current ic)
                                        let rec tryNext = function
                                            | [] ->
                                                if sigChecks >= maxSignatures then Error "X509: signature verification limit exceeded"
                                                else Error "X509: unable to build trusted chain"
                                            | ic :: tail ->
                                                if sigChecks >= maxSignatures then Error "X509: signature verification limit exceeded"
                                                else
                                                    match build ic (intermediatesUsed + 1) (min minExpiry ic.NotAfterUnixSec) (ic.Raw :: visited) with
                                                    | Ok expiry -> Ok expiry
                                                    | Error _ -> tryNext tail
                                        tryNext candidates
                            build leaf 0 leaf.NotAfterUnixSec [ leaf.Raw ]
