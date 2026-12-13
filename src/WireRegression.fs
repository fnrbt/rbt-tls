namespace Fsssl

module WireRegression =
    open Bytes
    open Constants
    open Messages
    open Extensions
    open Record
    open RecordProtection
    open AlertProtocol

    let run () =
        let mutable failures = 0
        let check name action =
            try
                action ()
                printfn "  [PASS] %s" name
            with ex ->
                failures <- failures + 1
                printfn "  [FAIL] %s: %s" name ex.Message
        let rejects description action =
            let rejected =
                try
                    action ()
                    false
                with FatalAlert actual when actual = description -> true
            if not rejected then failwithf "expected TLS alert %d" description
        if BclCrypto.x25519Supported then
            let kex = BclCrypto.provider.Kex NamedGroup.x25519
            let alice = System.Convert.FromHexString "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
            let bobShare = System.Convert.FromHexString "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
            check "X25519 agrees on the RFC 7748 section 6.1 shared secret" (fun () ->
                let expected = System.Convert.FromHexString "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
                if kex.DeriveSharedSecret alice bobShare <> expected then
                    failwith "incorrect X25519 shared secret")
            check "X25519 rejects malformed and low-order shares" (fun () ->
                let one = Array.zeroCreate 32
                one.[0] <- 1uy
                for share in [ Array.zeroCreate 31; Array.zeroCreate 33; Array.zeroCreate 32; one ] do
                    rejects Alert.illegalParameter (fun () -> kex.DeriveSharedSecret alice share |> ignore)
                rejects Alert.illegalParameter (fun () -> kex.DeriveSharedSecret (Array.zeroCreate 31) bobShare |> ignore))
        let hello compression extensions =
            let w = Writer()
            w.WriteU16 legacyVersionTls12
            w.WriteBytes(Array.zeroCreate 32)
            w.WriteVectorBytes 1 [||]
            w.WriteVector 2 (fun v -> v.WriteU16 CipherSuite.TLS_AES_128_GCM_SHA256)
            w.WriteVectorBytes 1 compression
            writeExtensions w extensions
            w.Bytes
        let versions = supportedVersionsClientHello [ tls13 ]
        check "ClientHello rejects non-null and malformed compression vectors" (fun () ->
            for compression in [ [| 1uy |]; [||]; [| 0uy; 0uy |] ] do
                rejects Alert.illegalParameter (fun () -> parseClientHello (hello compression [ versions ]) |> ignore))
        check "ServerHello rejects non-null compression" (fun () ->
            let body = serializeServerHello {
                Random = Array.zeroCreate 32
                LegacySessionIdEcho = [||]
                CipherSuite = CipherSuite.TLS_AES_128_GCM_SHA256
                Extensions = [ supportedVersionsServerHello tls13 ] }
            body.[37] <- 1uy
            rejects Alert.illegalParameter (fun () -> parseServerHello body |> ignore))
        check "ClientHello rejects trailing bytes outside extensions" (fun () ->
            let body = Array.append (hello [| 0uy |] [ versions ]) [| 0uy |]
            rejects Alert.decodeError (fun () -> parseClientHello body |> ignore))
        check "Conflicting duplicate extensions are rejected" (fun () ->
            let body = hello [| 0uy |] [ versions; supportedVersionsClientHello [ legacyVersionTls12 ] ]
            rejects Alert.illegalParameter (fun () -> parseClientHello body |> ignore))
        check "Unknown duplicate extensions are rejected too" (fun () ->
            let e = { ExtType = 0xFFFF; Data = [||] }
            rejects Alert.illegalParameter (fun () -> parseClientHello (hello [| 0uy |] [ versions; e; e ]) |> ignore))
        check "Malformed KeyUpdate bodies are rejected" (fun () ->
            for body in [ [||]; [| 0uy; 0uy |]; [| 1uy; 0uy |] ] do
                rejects Alert.decodeError (fun () -> parseKeyUpdate body |> ignore)
            rejects Alert.illegalParameter (fun () -> parseKeyUpdate [| 2uy |] |> ignore)
            if parseKeyUpdate [| 0uy |] || not (parseKeyUpdate [| 1uy |]) then
                failwith "valid KeyUpdate request values were misinterpreted")
        check "Oversized record headers fail without buffering their payload" (fun () ->
            for kind, length in [ ContentType.handshake, maxFragment + 1; ContentType.applicationData, maxFragment + 257 ] do
                let reader = RecordReader()
                reader.Feed [| kind; 3uy; 3uy; byte (length >>> 8); byte length |]
                rejects Alert.recordOverflow (fun () -> reader.TryRead() |> ignore))
        check "Oversized authenticated plaintext is rejected" (fun () ->
            let aead = BclCrypto.provider.Aead CipherSuite.TLS_AES_128_GCM_SHA256
            let key = Array.zeroCreate aead.KeyLength
            let iv = Array.zeroCreate aead.NonceLength
            let wire = protect (create aead key iv) ContentType.applicationData (Array.zeroCreate (maxFragment + 1))
            let reader = RecordReader()
            reader.Feed wire
            let record = reader.TryRead().Value
            rejects Alert.recordOverflow (fun () -> unprotect (create aead key iv) record.Header record.Fragment |> ignore))
        check "Maximum-size protected application record round-trips" (fun () ->
            let aead = BclCrypto.provider.Aead CipherSuite.TLS_AES_128_GCM_SHA256
            let key = Array.zeroCreate aead.KeyLength
            let iv = Array.zeroCreate aead.NonceLength
            let payload = Array.init maxFragment (fun i -> byte i)
            let wire = protect (create aead key iv) ContentType.applicationData payload
            let reader = RecordReader()
            reader.Feed wire
            let record = reader.TryRead().Value
            match unprotect (create aead key iv) record.Header record.Fragment with
            | Some(kind, content) when kind = ContentType.applicationData && content = payload -> ()
            | _ -> failwith "maximum legal payload was changed or rejected")
        failures
