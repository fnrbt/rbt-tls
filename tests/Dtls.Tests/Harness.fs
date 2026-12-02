module Dtls.Tests.Harness

open System
open System.Collections.Generic
open System.Security.Cryptography
open System.Security.Cryptography.X509Certificates

let mutable failures = 0

let check (name: string) (ok: bool) =
    if ok then printfn "  [PASS] %s" name
    else
        failures <- failures + 1
        printfn "  [FAIL] %s" name

let checkEq name (expected: 'a) (actual: 'a) =
    if expected <> actual then printfn "         expected %A\n         actual   %A" expected actual
    check name (expected = actual)

let hex (s: string) = Convert.FromHexString(s.Replace(" ", "").Replace("\n", ""))

/// A self-signed identity usable by both stacks: DER + PKCS#8 + the BCL key.
type Identity =
    { Der: byte[]
      Pkcs8: byte[]
      IsRsa: bool
      Credential: Fsssl.Dtls.Dtls12.DtlsCredential }

let ecdsaIdentity () =
    let key = ECDsa.Create(ECCurve.NamedCurves.nistP256)
    let req = CertificateRequest("CN=dtls-test-ec", key, HashAlgorithmName.SHA256)
    use cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1.0), DateTimeOffset.UtcNow.AddDays(10.0))
    let der = cert.Export X509ContentType.Cert
    { Der = der
      Pkcs8 = key.ExportPkcs8PrivateKey()
      IsRsa = false
      Credential = Fsssl.BclCrypto.ecdsaCredential key [ der ] }

let rsaIdentity () =
    let key = RSA.Create 2048
    let req = CertificateRequest("CN=dtls-test-rsa", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
    use cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1.0), DateTimeOffset.UtcNow.AddDays(10.0))
    let der = cert.Export X509ContentType.Cert
    { Der = der
      Pkcs8 = key.ExportPkcs8PrivateKey()
      IsRsa = true
      Credential = Fsssl.BclCrypto.rsaCredential key [ der ] }

/// Impairs one direction of a datagram link: drops, duplicates and reorders
/// (holds a datagram back and releases it after the next one). Deterministic
/// per seed. Thread-safe.
type LossyLink(seed: int, dropRate: float, dupRate: float, reorderRate: float, deliver: byte[] -> unit) =
    let rng = Random(seed)
    let gate = obj ()
    let mutable held: byte[] option = None
    member val Sent = 0 with get, set
    member val Dropped = 0 with get, set

    member this.Send(d: byte[]) =
        lock gate (fun () ->
            this.Sent <- this.Sent + 1
            let r = rng.NextDouble()
            if r < dropRate then
                this.Dropped <- this.Dropped + 1
            elif r < dropRate + reorderRate && held.IsNone then
                held <- Some d
            else
                deliver d
                if rng.NextDouble() < dupRate then deliver d
                match held with
                | Some h ->
                    held <- None
                    deliver h
                | None -> ())

    /// Release a datagram still held for reordering (end of a burst).
    member _.Flush() =
        lock gate (fun () ->
            match held with
            | Some h ->
                held <- None
                deliver h
            | None -> ())

let tryTake (q: System.Collections.Concurrent.BlockingCollection<byte[]>) (ms: int) =
    let mutable d: byte[] = null
    if q.TryTake(&d, ms) then Some d else None
