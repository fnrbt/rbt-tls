namespace Fsssl

open System
open System.Net
open System.Security.Cryptography
open System.Security.Cryptography.X509Certificates
open System.Text

module X509Regression =

    let private primVerifier: X509.PrimitiveVerifier =
        let hash alg (data: byte[]) =
            match alg with
            | 3 -> SHA256.HashData data
            | 4 -> SHA384.HashData data
            | 5 -> SHA512.HashData data
            | _ -> invalidArg "alg" "unsupported hash"
        let verifyEc curveOid coordBytes hashAlg (point: byte[]) (digest: byte[]) (raw: byte[]) =
            if point.Length <> 1 + 2 * coordBytes || point.[0] <> 4uy || raw.Length <> 2 * coordBytes then false
            else
                let mutable ep = ECParameters()
                ep.Curve <- ECCurve.CreateFromValue curveOid
                ep.Q <- ECPoint(X = Array.sub point 1 coordBytes, Y = Array.sub point (1 + coordBytes) coordBytes)
                use ec = ECDsa.Create ep
                let hn = match hashAlg with 3 -> HashAlgorithmName.SHA256 | 4 -> HashAlgorithmName.SHA384 | _ -> HashAlgorithmName.SHA512
                ec.VerifyHash(digest, raw, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
        let verifyRsa pss alg (modulus: byte[]) (exponent: int) (digest: byte[]) (sigBytes: byte[]) =
            let mutable rp = RSAParameters()
            rp.Modulus <- modulus
            let eb = BitConverter.GetBytes exponent |> Array.rev
            let start = Array.tryFindIndex (fun b -> b <> 0uy) eb |> Option.defaultValue 3
            rp.Exponent <- Array.sub eb start (4 - start)
            use rsa = RSA.Create rp
            let hn = match alg with 3 -> HashAlgorithmName.SHA256 | 4 -> HashAlgorithmName.SHA384 | _ -> HashAlgorithmName.SHA512
            let pad = if pss then RSASignaturePadding.Pss else RSASignaturePadding.Pkcs1
            rsa.VerifyHash(digest, sigBytes, hn, pad)
        { Hash = hash
          VerifyP256 = verifyEc X509.oidP256 32 3
          VerifyP384 = verifyEc X509.oidP384 48 4
          VerifyP521 = verifyEc X509.oidP521 66 5
          VerifyRsa = verifyRsa }

    let private runDerTests (check: string -> bool -> unit) =
        let isErr = function Error _ -> true | Ok _ -> false
        // Negative strict DER tests
        check "DER rejects indefinite length"
            (isErr (Der.parseExact [| 0x30uy; 0x80uy; 0x00uy; 0x00uy |] (fun r -> r.ReadRawSequence())))
        check "DER rejects non-minimal long length"
            (isErr (Der.parseExact [| 0x04uy; 0x81uy; 0x01uy; 0xAAuy |] (fun r -> r.ReadOctetString())))
        check "DER rejects leading-zero length byte"
            (isErr (Der.parseExact [| 0x04uy; 0x82uy; 0x00uy; 0x80uy |] (fun r -> r.ReadOctetString())))
        check "DER rejects redundant INTEGER leading 0x00"
            (isErr (Der.parseExact [| 0x02uy; 0x02uy; 0x00uy; 0x7Fuy |] (fun r -> r.ReadIntegerUnsigned 4)))
        check "DER rejects negative INTEGER where unsigned expected"
            (isErr (Der.parseExact [| 0x02uy; 0x01uy; 0xFFuy |] (fun r -> r.ReadIntegerUnsigned 4)))
        check "DER rejects non-zero BIT STRING unused bits"
            (isErr (Der.parseExact [| 0x03uy; 0x02uy; 0x01uy; 0xFFuy |] (fun r -> r.ReadBitString())))
        check "DER rejects trailing bytes inside SEQUENCE"
            (isErr (Der.parseExact [| 0x30uy; 0x03uy; 0x05uy; 0x00uy; 0x00uy |] (fun r -> r.ReadSequence(fun s -> s.ReadNull()))))
        check "DER rejects non-canonical BOOLEAN 0x01"
            (isErr (Der.parseExact [| 0x01uy; 0x01uy; 0x01uy |] (fun r -> r.ReadBoolean())))
        // ECDSA signature DER round-trip (leading zero + high-bit 0x80 cases)
        for coord in [ 32; 48; 66 ] do
            let raw = Array.zeroCreate<byte> (2 * coord)
            raw.[0] <- 0x80uy // needs 0x00 sign guard
            raw.[coord - 1] <- 0x42uy
            raw.[coord + 2] <- 0x01uy // leading zeros
            raw.[2 * coord - 1] <- 0x99uy
            let der = Der.encodeEcdsaSignature coord raw
            match Der.decodeEcdsaSignature coord der with
            | Ok decoded -> check (sprintf "DER ECDSA round-trip (%dB)" coord) (decoded = raw)
            | Error msg -> check (sprintf "DER ECDSA round-trip (%dB): %s" coord msg) false

    let private makeCa (cn: string) (key: AsymmetricAlgorithm) (hashAlg: HashAlgorithmName) (isCa: bool) (pathLen: int option) (notBefore: DateTimeOffset) (notAfter: DateTimeOffset) (issuer: (X509Certificate2 * AsymmetricAlgorithm) option) =
        let req =
            match key with
            | :? ECDsa as ec -> CertificateRequest($"CN={cn}", ec, hashAlg)
            | :? RSA as rsa -> CertificateRequest($"CN={cn}", rsa, hashAlg, RSASignaturePadding.Pkcs1)
            | _ -> failwith "unsupported key"
        if isCa then
            let hasPath, pl = match pathLen with Some n -> true, n | None -> false, 0
            req.CertificateExtensions.Add(X509BasicConstraintsExtension(true, hasPath, pl, true))
            req.CertificateExtensions.Add(X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign ||| X509KeyUsageFlags.CrlSign, true))
        else
            req.CertificateExtensions.Add(X509BasicConstraintsExtension(false, false, 0, true))
            req.CertificateExtensions.Add(X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true))
        match issuer with
        | None -> req.CreateSelfSigned(notBefore, notAfter)
        | Some (parent, parentKey) ->
            let serial = RandomNumberGenerator.GetBytes 12
            serial.[0] <- serial.[0] &&& 0x7Fuy ||| 0x01uy
            let gen =
                match parentKey with
                | :? ECDsa as ec -> X509SignatureGenerator.CreateForECDsa ec
                | :? RSA as r -> X509SignatureGenerator.CreateForRSA(r, RSASignaturePadding.Pkcs1)
                | _ -> failwith "unsupported issuer key"
            req.Create(parent.SubjectName, gen, notBefore, notAfter, serial)

    let private makeLeaf (cn: string) (dnsNames: string list) (ips: string list) (key: AsymmetricAlgorithm) (hashAlg: HashAlgorithmName) (pss: bool) (addEku: bool) (unknownCrit: bool) (notBefore: DateTimeOffset) (notAfter: DateTimeOffset) (issuer: X509Certificate2) (issuerKey: AsymmetricAlgorithm) =
        let req =
            match key with
            | :? ECDsa as ec -> CertificateRequest($"CN={cn}", ec, hashAlg)
            | :? RSA as rsa ->
                let pad = if pss then RSASignaturePadding.Pss else RSASignaturePadding.Pkcs1
                CertificateRequest($"CN={cn}", rsa, hashAlg, pad)
            | _ -> failwith "unsupported key"
        req.CertificateExtensions.Add(X509BasicConstraintsExtension(false, false, 0, true))
        req.CertificateExtensions.Add(X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true))
        if addEku then
            let oids = OidCollection()
            oids.Add(Oid("1.3.6.1.5.5.7.3.1")) |> ignore
            req.CertificateExtensions.Add(X509EnhancedKeyUsageExtension(oids, false))
        if not (List.isEmpty dnsNames) || not (List.isEmpty ips) then
            let san = SubjectAlternativeNameBuilder()
            for d in dnsNames do san.AddDnsName d
            for ip in ips do san.AddIpAddress(IPAddress.Parse ip)
            req.CertificateExtensions.Add(san.Build())
        if unknownCrit then
            req.CertificateExtensions.Add(X509Extension(Oid("1.3.6.1.4.1.55555.99.1"), [| 0x05uy; 0x00uy |], true))
        let serial = RandomNumberGenerator.GetBytes 12
        serial.[0] <- serial.[0] &&& 0x7Fuy ||| 0x01uy
        let gen =
            match issuerKey with
            | :? ECDsa as ec -> X509SignatureGenerator.CreateForECDsa ec
            | :? RSA as r ->
                let pad = if pss then RSASignaturePadding.Pss else RSASignaturePadding.Pkcs1
                X509SignatureGenerator.CreateForRSA(r, pad)
            | _ -> failwith "unsupported issuer key"
        req.Create(issuer.SubjectName, gen, notBefore, notAfter, serial)

    let run () : int =
        let mutable failures = 0
        let check name ok =
            if ok then printfn "  [PASS] %s" name
            else
                printfn "  [FAIL] %s" name
                failures <- failures + 1
        let isOk = function Ok _ -> true | Error _ -> false
        let isErr = function Error _ -> true | Ok _ -> false

        runDerTests check

        let now = DateTimeOffset.UtcNow
        let nowSec = now.ToUnixTimeSeconds()
        let nb = now.AddDays(-1.0)
        let na = now.AddDays(30.0)

        // Root CA (P-256) -> Intermediate CA (P-384, pathLen=0) -> Leaves
        use rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256)
        use rootCert = makeCa "Test Root" rootKey HashAlgorithmName.SHA256 true None nb na None
        use interKey = ECDsa.Create(ECCurve.NamedCurves.nistP384)
        use interCert = makeCa "Test Inter" interKey HashAlgorithmName.SHA384 true (Some 0) nb na (Some (rootCert, rootKey))
        use inter2Key = ECDsa.Create(ECCurve.NamedCurves.nistP256)
        use inter2Cert = makeCa "Test Inter2" inter2Key HashAlgorithmName.SHA256 true None nb na (Some (interCert, interKey))
        use otherRootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256)
        use otherRootCert = makeCa "Other Root" otherRootKey HashAlgorithmName.SHA256 true None nb na None
        use nonCaKey = ECDsa.Create(ECCurve.NamedCurves.nistP256)
        use nonCaCert = makeCa "Not a CA" nonCaKey HashAlgorithmName.SHA256 false None nb na None

        // PEM bundle round-trip
        let pem = Encoding.ASCII.GetBytes(rootCert.ExportCertificatePem() + "\n" + otherRootCert.ExportCertificatePem() + "\n")
        match X509.parsePemBundle pem with
        | Ok ders -> check "X509 PEM bundle parses 2 certs" (ders.Length = 2 && ders.[0] = rootCert.RawData && ders.[1] = otherRootCert.RawData)
        | Error e -> check (sprintf "X509 PEM bundle: %s" e) false

        let rootParsed = X509.parseCertificate rootCert.RawData |> Result.defaultWith failwith
        let nonCaParsed = X509.parseCertificate nonCaCert.RawData |> Result.defaultWith failwith
        let verify = X509.verifyCertSig primVerifier
        let verifyWith host chain = X509.verifyChain verify [ rootParsed ] nowSec (Some host) chain

        // P-256, P-384, P-521, RSA-2048 PKCS#1, RSA-2048 PSS leaves
        use leafP256Key = ECDsa.Create(ECCurve.NamedCurves.nistP256)
        use leafP256 = makeLeaf "host.example.test" [ "host.example.test"; "*.wild.example.test" ] [ "127.0.0.1" ] leafP256Key HashAlgorithmName.SHA256 false true false nb na interCert interKey
        use leafP384Key = ECDsa.Create(ECCurve.NamedCurves.nistP384)
        use leafP384 = makeLeaf "p384.example.test" [ "p384.example.test" ] [] leafP384Key HashAlgorithmName.SHA384 false true false nb na interCert interKey
        use leafP521Key = ECDsa.Create(ECCurve.NamedCurves.nistP521)
        use leafP521 = makeLeaf "p521.example.test" [ "p521.example.test" ] [] leafP521Key HashAlgorithmName.SHA512 false true false nb na interCert interKey
        use rsaRootKey = RSA.Create 2048
        use rsaRootCert = makeCa "RSA Root" rsaRootKey HashAlgorithmName.SHA256 true None nb na None
        let rsaRootParsed = X509.parseCertificate rsaRootCert.RawData |> Result.defaultWith failwith
        use rsaLeafKey = RSA.Create 2048
        use rsaPkcs1 = makeLeaf "rsa.example.test" [ "rsa.example.test" ] [] rsaLeafKey HashAlgorithmName.SHA256 false true false nb na rsaRootCert rsaRootKey
        use rsaPss = makeLeaf "pss.example.test" [ "pss.example.test" ] [] rsaLeafKey HashAlgorithmName.SHA256 true true false nb na rsaRootCert rsaRootKey

        check "X509 valid P-256 leaf via P-384 inter + P-256 root"
            (isOk (verifyWith "host.example.test" [ leafP256.RawData; interCert.RawData ]))
        check "X509 cross-check matches Policy.server"
            (Policy.server "host.example.test" [ rootCert.RawData ] [ leafP256.RawData; interCert.RawData ])
        check "X509 valid P-384 leaf"
            (isOk (verifyWith "p384.example.test" [ leafP384.RawData; interCert.RawData ]))
        check "X509 valid P-521 leaf"
            (isOk (verifyWith "p521.example.test" [ leafP521.RawData; interCert.RawData ]))
        check "X509 valid RSA-2048 PKCS#1 chain"
            (isOk (X509.verifyChain verify [ rsaRootParsed ] nowSec (Some "rsa.example.test") [ rsaPkcs1.RawData ]))
        check "X509 valid RSA-2048 PSS chain"
            (isOk (X509.verifyChain verify [ rsaRootParsed ] nowSec (Some "pss.example.test") [ rsaPss.RawData ]))

        // Wildcard & IPv4 SAN matching
        check "X509 wildcard matches single label" (isOk (verifyWith "a.wild.example.test" [ leafP256.RawData; interCert.RawData ]))
        check "X509 wildcard rejects bare domain" (isErr (verifyWith "wild.example.test" [ leafP256.RawData; interCert.RawData ]))
        check "X509 wildcard rejects multi-label" (isErr (verifyWith "a.b.wild.example.test" [ leafP256.RawData; interCert.RawData ]))
        check "X509 IPv4 SAN matches" (isOk (verifyWith "127.0.0.1" [ leafP256.RawData; interCert.RawData ]))
        check "X509 IPv4 SAN rejects wrong IP" (isErr (verifyWith "127.0.0.2" [ leafP256.RawData; interCert.RawData ]))
        check "X509 wrong DNS SAN rejected" (isErr (verifyWith "other.example.test" [ leafP256.RawData; interCert.RawData ]))

        // Negative chain checks
        use cnOnly = makeLeaf "cnonly.example.test" [] [] leafP256Key HashAlgorithmName.SHA256 false true false nb na interCert interKey
        check "X509 CN-only cert rejected" (isErr (verifyWith "cnonly.example.test" [ cnOnly.RawData; interCert.RawData ]))

        use expired = makeLeaf "exp.example.test" [ "exp.example.test" ] [] leafP256Key HashAlgorithmName.SHA256 false true false (now.AddDays(-10.0)) (now.AddDays(-1.0)) interCert interKey
        check "X509 expired leaf rejected" (isErr (verifyWith "exp.example.test" [ expired.RawData; interCert.RawData ]))

        use notYet = makeLeaf "future.example.test" [ "future.example.test" ] [] leafP256Key HashAlgorithmName.SHA256 false true false (now.AddDays(2.0)) (now.AddDays(10.0)) interCert interKey
        check "X509 not-yet-valid leaf rejected" (isErr (verifyWith "future.example.test" [ notYet.RawData; interCert.RawData ]))

        check "X509 missing intermediate rejected" (isErr (verifyWith "host.example.test" [ leafP256.RawData ]))

        use untrusted = makeLeaf "host.example.test" [ "host.example.test" ] [] leafP256Key HashAlgorithmName.SHA256 false true false nb na otherRootCert otherRootKey
        check "X509 untrusted root rejected" (isErr (verifyWith "host.example.test" [ untrusted.RawData; otherRootCert.RawData ]))

        check "X509 non-CA anchor rejected" (isErr (X509.verifyChain verify [ nonCaParsed ] nowSec (Some "Not a CA") [ nonCaCert.RawData ]))

        use critLeaf = makeLeaf "crit.example.test" [ "crit.example.test" ] [] leafP256Key HashAlgorithmName.SHA256 false true true nb na interCert interKey
        check "X509 unknown critical extension rejected" (isErr (verifyWith "crit.example.test" [ critLeaf.RawData; interCert.RawData ]))

        use deepLeaf = makeLeaf "deep.example.test" [ "deep.example.test" ] [] leafP256Key HashAlgorithmName.SHA256 false true false nb na inter2Cert inter2Key
        check "X509 pathLenConstraint=0 enforced" (isErr (verifyWith "deep.example.test" [ deepLeaf.RawData; inter2Cert.RawData; interCert.RawData ]))

        // verifyTlsSignature checks
        let data = Encoding.ASCII.GetBytes "tls-cert-verify-test"
        let p256Sig = leafP256Key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)
        check "X509 verifyTlsSignature P-256"
            (X509.verifyTlsSignature primVerifier leafP256.RawData Constants.SignatureScheme.ecdsa_secp256r1_sha256 data p256Sig)
        let p384Sig = leafP384Key.SignData(data, HashAlgorithmName.SHA384, DSASignatureFormat.Rfc3279DerSequence)
        check "X509 verifyTlsSignature P-384"
            (X509.verifyTlsSignature primVerifier leafP384.RawData Constants.SignatureScheme.ecdsa_secp384r1_sha384 data p384Sig)
        let p521Sig = leafP521Key.SignData(data, HashAlgorithmName.SHA512, DSASignatureFormat.Rfc3279DerSequence)
        check "X509 verifyTlsSignature P-521"
            (X509.verifyTlsSignature primVerifier leafP521.RawData Constants.SignatureScheme.ecdsa_secp521r1_sha512 data p521Sig)
        let rsaSig = rsaLeafKey.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)
        check "X509 verifyTlsSignature RSA-PSS"
            (X509.verifyTlsSignature primVerifier rsaPss.RawData Constants.SignatureScheme.rsa_pss_rsae_sha256 data rsaSig)

        // Chain length cap (> 16 certs rejected)
        let tooLongChain = leafP256.RawData :: List.replicate 16 interCert.RawData
        check "X509 chain length > 16 rejected" (isErr (verifyWith "host.example.test" tooLongChain))

        // Signature verification budget cap (<= 64 calls)
        let mutable sigCount = 0
        let countingVerify pk alg tbs sigBytes =
            sigCount <- sigCount + 1
            false
        let manyInters = leafP256.RawData :: List.replicate 15 interCert.RawData
        check "X509 verifyChain caps signature verifications"
            (isErr (X509.verifyChain countingVerify [ rootParsed ] nowSec (Some "host.example.test") manyInters) && sigCount <= 64)

        failures
