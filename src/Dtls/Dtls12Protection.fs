namespace Fsssl.Dtls

/// DTLS 1.2 AEAD record protection (RFC 5288 §3 / RFC 6347 §4.1.2.1) as an
/// `IRecordCipher` for the record layer: AES-GCM with a 4-byte implicit salt
/// from the key block and an 8-byte explicit nonce carried in each record.
module Dtls12Protection =

    open Fsssl.Bytes
    open Fsssl.Crypto
    open Fsssl.Dtls.DtlsRecord

    [<Literal>]
    let explicitNonceLength = 8

    /// additional_data = seq_num(epoch || sequence) || type || version || length(plaintext).
    let private additionalData (h: RecordHeader) (plaintextLength: int) =
        let w = Writer()
        w.WriteBytes(epochAndSequence h.Epoch h.Sequence)
        w.WriteByte h.ContentType
        w.WriteU16 h.Version
        w.WriteU16 plaintextLength
        w.Bytes

    /// The explicit nonce is the record's own epoch || sequence number, which
    /// is unique per key (the record layer never reuses a sequence number).
    let gcm (aead: AeadProvider) (key: byte[]) (salt: byte[]) =
        if salt.Length + explicitNonceLength <> aead.NonceLength then
            invalidArg "salt" "AEAD nonce must be salt || 8-byte explicit nonce"
        { new IRecordCipher with
            member _.Overhead = explicitNonceLength + aead.TagLength

            member _.Seal(h, plaintext) =
                let explicitNonce = epochAndSequence h.Epoch h.Sequence
                let nonce = Array.append salt explicitNonce
                Array.append explicitNonce (aead.Seal key nonce (additionalData h plaintext.Length) plaintext)

            member _.Open(h, fragment) =
                let ptLen = fragment.Length - explicitNonceLength - aead.TagLength
                if ptLen < 0 then
                    None
                else
                    let nonce = Array.append salt (Array.sub fragment 0 explicitNonceLength)
                    let ct = Array.sub fragment explicitNonceLength (fragment.Length - explicitNonceLength)
                    aead.Open key nonce (additionalData h ptLen) ct }
