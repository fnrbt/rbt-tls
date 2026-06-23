namespace Fsssl

/// The TLS alert protocol (RFC 8446 §6) and the exception we use internally to
/// signal a fatal protocol error that should be turned into an alert record.
module AlertProtocol =

    open Bytes

    type Alert = { Level: int; Description: int }

    let serialize (a: Alert) = [| byte a.Level; byte a.Description |]

    let parse (data: byte[]) =
        let r = Reader(data)
        { Level = r.ReadU8(); Description = r.ReadU8() }

    /// Raised inside the state machine to abort the connection with a fatal
    /// alert. The connection driver catches it, emits the alert to the peer and
    /// transitions to a closed/failed state.
    exception FatalAlert of description: int

    let fail (description: int) : 'a = raise (FatalAlert description)
