namespace Fsssl

/// The TLS 1.2 key schedule (RFC 5246 §5, §6.3, §7.4.9; RFC 7627; RFC 5705),
/// shared by TLS 1.2 and DTLS 1.2. Like the 1.3 schedule it is pure protocol
/// logic over the abstract HMAC from `Crypto.HashProvider`.
module Tls12KeySchedule =

    open Fsssl.Crypto

    let private ascii (s: string) = System.Text.Encoding.ASCII.GetBytes s

    /// P_hash(secret, seed) truncated to `length` bytes (RFC 5246 §5).
    let pHash (h: HashProvider) (secret: byte[]) (seed: byte[]) (length: int) =
        let out = Array.zeroCreate<byte> length
        let mutable a = h.Hmac secret seed // A(1)
        let mutable written = 0
        while written < length do
            let block = h.Hmac secret (Array.append a seed)
            let n = min block.Length (length - written)
            Array.blit block 0 out written n
            written <- written + n
            a <- h.Hmac secret a
        out

    /// PRF(secret, label, seed) = P_<hash>(secret, label || seed). TLS 1.2
    /// uses the cipher suite's PRF hash (SHA-256 for every suite here).
    let prf (h: HashProvider) (secret: byte[]) (label: string) (seed: byte[]) (length: int) =
        pHash h secret (Array.append (ascii label) seed) length

    [<Literal>]
    let masterSecretLength = 48

    [<Literal>]
    let verifyDataLength = 12

    /// master_secret = PRF(pre_master_secret, "master secret", client_random || server_random).
    let masterSecret (h: HashProvider) (preMaster: byte[]) (clientRandom: byte[]) (serverRandom: byte[]) =
        prf h preMaster "master secret" (Array.append clientRandom serverRandom) masterSecretLength

    /// RFC 7627: master_secret = PRF(pre_master_secret, "extended master secret",
    /// session_hash), session_hash = Hash(handshake messages through ClientKeyExchange).
    let extendedMasterSecret (h: HashProvider) (preMaster: byte[]) (sessionHash: byte[]) =
        prf h preMaster "extended master secret" sessionHash masterSecretLength

    /// Traffic keys for an AEAD suite (no MAC keys): key_block =
    /// PRF(master_secret, "key expansion", server_random || client_random) split as
    /// client_write_key | server_write_key | client_write_IV | server_write_IV.
    type AeadKeyBlock =
        { ClientWriteKey: byte[]
          ServerWriteKey: byte[]
          ClientWriteIv: byte[]
          ServerWriteIv: byte[] }

    let aeadKeyBlock (h: HashProvider) (master: byte[]) (clientRandom: byte[]) (serverRandom: byte[]) (keyLength: int) (fixedIvLength: int) =
        let total = 2 * keyLength + 2 * fixedIvLength
        let kb = prf h master "key expansion" (Array.append serverRandom clientRandom) total
        { ClientWriteKey = Array.sub kb 0 keyLength
          ServerWriteKey = Array.sub kb keyLength keyLength
          ClientWriteIv = Array.sub kb (2 * keyLength) fixedIvLength
          ServerWriteIv = Array.sub kb (2 * keyLength + fixedIvLength) fixedIvLength }

    /// Finished.verify_data = PRF(master_secret, finished_label, Hash(handshake_messages))[12].
    let finishedVerifyData (h: HashProvider) (master: byte[]) (fromClient: bool) (transcriptHash: byte[]) =
        let label = if fromClient then "client finished" else "server finished"
        prf h master label transcriptHash verifyDataLength

    /// RFC 5705 keying material exporter. Without a context the seed is
    /// client_random || server_random; with one, its u16 length and bytes follow.
    let exportKeyingMaterial
        (h: HashProvider)
        (master: byte[])
        (clientRandom: byte[])
        (serverRandom: byte[])
        (label: string)
        (context: byte[] option)
        (length: int)
        =
        let seed =
            match context with
            | None -> Array.append clientRandom serverRandom
            | Some c ->
                if c.Length > 0xFFFF then invalidArg "context" "exporter context too long"
                Array.concat [ clientRandom; serverRandom; [| byte (c.Length >>> 8); byte c.Length |]; c ]
        prf h master label seed length
