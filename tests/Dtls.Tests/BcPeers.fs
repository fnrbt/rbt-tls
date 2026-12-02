module Dtls.Tests.BcPeers

/// BouncyCastle DTLS 1.2 client and server used as the independent interop peer.

open System
open System.Collections.Generic
open System.Collections.Concurrent
open Org.BouncyCastle.Security
open Org.BouncyCastle.Crypto
open Org.BouncyCastle.Tls
open Org.BouncyCastle.Tls.Crypto
open Org.BouncyCastle.Tls.Crypto.Impl.BC
open Dtls.Tests.Harness

/// DatagramTransport over a blocking queue (in) and a send callback (out).
type QueueTransport(inbox: BlockingCollection<byte[]>, send: byte[] -> unit, mtu: int) =
    interface DatagramTransport with
        member _.GetReceiveLimit() = 65535
        member _.GetSendLimit() = mtu

        member _.Receive(buf: byte[], off: int, len: int, waitMillis: int) =
            match tryTake inbox waitMillis with
            | Some d ->
                let n = min len d.Length
                Buffer.BlockCopy(d, 0, buf, off, n)
                n
            | None -> -1

        member _.Receive(buffer: Span<byte>, waitMillis: int) =
            match tryTake inbox waitMillis with
            | Some d ->
                let n = min buffer.Length d.Length
                d.AsSpan(0, n).CopyTo(buffer)
                n
            | None -> -1

        member _.Send(buf: byte[], off: int, len: int) = send (Array.sub buf off len)
        member _.Send(buffer: ReadOnlySpan<byte>) = send (buffer.ToArray())
        member _.Close() = ()

let private srtpProfiles = [| SrtpProtectionProfile.SRTP_AES128_CM_HMAC_SHA1_80 |]

let private signer (crypto: BcTlsCrypto) (ctx: TlsContext) (id: Identity) =
    let key = PrivateKeyFactory.CreateKey id.Pkcs8
    let chain = Certificate([| BcTlsCertificate(crypto, id.Der) :> TlsCertificate |])
    let sigAlg =
        if id.IsRsa then SignatureAndHashAlgorithm(HashAlgorithm.sha256, SignatureAlgorithm.rsa)
        else SignatureAndHashAlgorithm(HashAlgorithm.sha256, SignatureAlgorithm.ecdsa)
    BcDefaultTlsCredentialedSigner(TlsCryptoParameters(ctx), crypto, key, chain, sigAlg) :> TlsCredentialedSigner

let private certificateRequest () =
    let algs = List<SignatureAndHashAlgorithm>()
    algs.Add(SignatureAndHashAlgorithm(HashAlgorithm.sha256, SignatureAlgorithm.ecdsa))
    algs.Add(SignatureAndHashAlgorithm(HashAlgorithm.sha256, SignatureAlgorithm.rsa))
    algs.Add SignatureAndHashAlgorithm.rsa_pss_rsae_sha256
    CertificateRequest([| ClientCertificateType.ecdsa_sign; ClientCertificateType.rsa_sign |], algs, null)

type BcServer(crypto: BcTlsCrypto, id: Identity) =
    inherit DefaultTlsServer(crypto)
    member val Exported: byte[] = null with get, set
    member val PeerCertificate: byte[] = null with get, set
    member val SelectedSuite = 0 with get, set
    member val SrtpOffered = false with get, set

    member private this.Ctx: TlsContext = this.m_context
    override _.GetSupportedVersions() = ProtocolVersion.DTLSv12.Only()

    override _.GetCipherSuites() =
        if id.IsRsa then [| CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 |]
        else [| CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 |]

    override this.GetECDsaSignerCredentials() = signer crypto this.Ctx id
    override this.GetRsaSignerCredentials() = signer crypto this.Ctx id
    override _.GetCertificateRequest() = certificateRequest ()
    override _.GetHandshakeTimeoutMillis() = 60000
    override _.RequiresExtendedMasterSecret() = true

    override this.NotifyClientCertificate(cert: Certificate) =
        if cert = null || cert.IsEmpty then raise (TlsFatalAlert AlertDescription.certificate_required)
        this.PeerCertificate <- cert.GetCertificateAt(0).GetEncoded()

    override this.ProcessClientExtensions(exts) =
        base.ProcessClientExtensions exts
        this.SrtpOffered <- not (isNull (TlsSrtpUtilities.GetUseSrtpExtension exts))

    override this.GetServerExtensions() =
        let exts = base.GetServerExtensions()
        if this.SrtpOffered then TlsSrtpUtilities.AddUseSrtpExtension(exts, UseSrtpData(srtpProfiles, [||]))
        exts

    override this.NotifyHandshakeComplete() =
        base.NotifyHandshakeComplete()
        this.SelectedSuite <- this.Ctx.SecurityParameters.CipherSuite
        this.Exported <- this.Ctx.ExportKeyingMaterial("EXTRACTOR-dtls_srtp", null, 60)

type BcClient(crypto: BcTlsCrypto, id: Identity) =
    inherit DefaultTlsClient(crypto)
    member val Exported: byte[] = null with get, set
    member val PeerCertificate: byte[] = null with get, set
    member val SelectedSuite = 0 with get, set

    member val Ctx: TlsContext = null with get, set

    override this.Init(context: TlsClientContext) =
        base.Init context
        this.Ctx <- context

    override _.GetSupportedVersions() = ProtocolVersion.DTLSv12.Only()

    override _.GetCipherSuites() =
        [| CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
           CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 |]

    override _.GetHandshakeTimeoutMillis() = 60000
    override _.RequiresExtendedMasterSecret() = true

    override this.GetClientExtensions() =
        let exts = base.GetClientExtensions()
        TlsSrtpUtilities.AddUseSrtpExtension(exts, UseSrtpData(srtpProfiles, [||]))
        exts

    override this.GetAuthentication() =
        let self = this
        { new TlsAuthentication with
            member _.NotifyServerCertificate(sc: TlsServerCertificate) =
                self.PeerCertificate <- sc.Certificate.GetCertificateAt(0).GetEncoded()
            member _.GetClientCredentials(_: CertificateRequest) = signer crypto self.Ctx id }

    override this.NotifyHandshakeComplete() =
        base.NotifyHandshakeComplete()
        this.SelectedSuite <- this.Ctx.SecurityParameters.CipherSuite
        this.Exported <- this.Ctx.ExportKeyingMaterial("EXTRACTOR-dtls_srtp", null, 60)
