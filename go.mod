// Changed by ZOHO Corporation, see README.md in third_party.

module github.com/oiweiwei/go-msrpc

go 1.27.0

require (
	github.com/jcmturner/gofork v1.7.6
	github.com/oiweiwei/go-smb2.fork v1.1.0
	github.com/oiweiwei/gokrb5.fork/v9 v9.0.11
	golang.org/x/crypto v0.62.0
)

require (
	github.com/geoffgarside/ber v1.1.0 // indirect
	github.com/jcmturner/aescts/v2 v2.0.0 // indirect
)

replace (
	github.com/oiweiwei/go-smb2.fork => github.com/johnpandian-t-5194/go-smb2.fork v1.1.0-s247.1
	github.com/oiweiwei/gokrb5.fork/v9 => github.com/johnpandian-t-5194/gokrb5.fork/v9 v9.0.11-s247.1
)
