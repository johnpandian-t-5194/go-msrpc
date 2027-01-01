# What this fork changes

The branch `s247` is oiweiwei/go-msrpc v1.6.7 with the changes below, on go-smb2.fork v1.1.0 and gokrb5.fork v9.0.11. Its tags are `v1.6.7-s247.<n>`; a tag is never moved.
Import paths and the `module` line are the original ones, so `go.mod` uses it with `replace`.

Packages that the program does not need are removed, in a commit of their own.

- Every goroutine begins with a guard: a fault ends the call and the connection, not the process.
- No memory is taken for a length that the server only claims.
- An error keeps the one underneath (`errors.As`, `errors.Is`).
- No variable of the environment is read, and nothing is written to a log.

| Where | Change |
|---|---|
| `dcerpc` | a fault of the server in place of an answer ends its call alone (`fault.go`, `FaultError`): the connection stays open when the fault is whole, has no signature and is no error of the protocol itself; content is taken out of a response alone, because only its signature is compared; a length in a packet that cannot be right, and packets of less than 1,432 bytes, are errors (`ErrLength`); all packets of one answer have at most 4 MB of content and what stands around an array of that length together (`content.go`, `MostContent`, `TooLargeError`), and the connection is closed behind a longer one; guards (`guard.go`); an answer that is cut short is an error; a decoder's error is kept; a connection whose first bind fails is closed; a time limit that has fired blocks nothing; numbers in another floating point format than IEEE are refused; `WithLogger` is gone |
| `ndr` | at most 4 MB for one answer (`MostBytes`); `float.go` in place of `go-math` |
| `ssp/ntlm` | the signature of an answer with packet privacy is compared; no version of Windows in any message; no names in the first one; a server that grants no signing, or no key for it, is refused; version 1 is gone |
| `ssp/krb5` | an answer has to carry the number that follows, the direction of the server, the key of the server and its own header once more inside the encryption (RFC 4121, 4.2.4), and a signature is compared in the same way; the time in the server's proof has to be that of our message (RFC 4120, 3.2.5); a server counts from its own number; the AES types with SHA-2 (RFC 8009) can encrypt and sign; AES alone; channel binding (`Config.ChannelBindings`, the same bytes as for NTLM); a login name with an `@` goes out with the name type "enterprise"; no `krb5.conf` and no ticket file of the machine; the client is destroyed after each login |
| `ssp/credential` | `WholeName()`: neither `\` nor `@` splits the name; types of `gokrb5/v8` are gone |
| `ssp`, `ssp/crypto` | Netlogon and DES are gone |
| `msrpc/dcom/wmio` | a text with one byte a letter becomes UTF-8; sizes, places, references, depth and memory of an object are bound; a class has no values and is no fault |
| `msrpc/dcom` | addresses of a server that are cut are no fault |
| `msrpc/binxml` | sizes, depth and length of the text of an event are bound, and an event with a broken mark ends; values of the type `SizeT` are read |
| `msrpc/dtyp` | `SystemTime.AsTime` faulted always; fractions of a second were wrong |
| `internal/zerolog` | the calls of the log library, writing nothing |
| `text/encoding/utf16le` | without `golang.org/x/text` |
