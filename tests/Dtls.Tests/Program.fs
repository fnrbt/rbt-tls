module Dtls.Tests.Program

[<EntryPoint>]
let main argv =
    let only = Set.ofArray argv
    let want s = only.IsEmpty || only.Contains s
    if want "unit" then UnitTests.run ()
    if want "loopback" then LoopbackTests.run ()
    if want "interop" then InteropTests.run ()
    printfn "\nRESULT: %s (%d failure(s))" (if Harness.failures = 0 then "OK" else "FAILED") Harness.failures
    if Harness.failures = 0 then 0 else 1
