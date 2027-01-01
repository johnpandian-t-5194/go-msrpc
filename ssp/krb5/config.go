// Changed by ZOHO Corporation, see README.md in third_party.

package krb5

import (
	"encoding/binary"
	"errors"
	"strings"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"

	"github.com/oiweiwei/gokrb5.fork/v9/client"
	"github.com/oiweiwei/gokrb5.fork/v9/config"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/etypeID"
	"github.com/oiweiwei/gokrb5.fork/v9/iana/flags"

	"github.com/oiweiwei/go-msrpc/ssp/credential"
	"github.com/oiweiwei/go-msrpc/ssp/gssapi"
)

// The generic credential.
type Credential = credential.Credential

type KRB5Config interface {
	ResolveRealm(string) string
}

// The Kerberos Version 5 Configuration.
type Config struct {
	// IsServer.
	IsServer bool
	// The client credential.
	Credential Credential
	// The kerberos config file.
	KRB5Config KRB5Config
	// The kerberos config file path.
	KRB5ConfigPath string
	// The credentials cache file path.
	CCachePath string
	// The GSSAPI flags.
	Flags []int
	// The Kerberos Options.
	APOptions []int

	// common.
	DCEStyle bool

	// service settings.

	// SName used provide a specific service name to the
	// service settings.
	SName string
	// MaxClockSkew returns the maximum acceptable clock skew
	// between the service and the issue time of kerberos tickets.
	// If none is defined a duration of 5 minutes is returned.
	MaxClockSkew time.Duration
	// Dialer used to configure the service to use a specific
	// dialer.
	KDCDialer client.KDCDialer

	// client settings.

	// DisablePAFXFAST used to configure the client to not use
	// PA_FX_FAST.
	DisablePAFXFAST bool
	// AssumePreAuthentication used to configure the client to
	// assume pre-authentication is required.
	AssumePreAuthentication bool
	// AnyServiceClassSPN used to match service tickets only
	// by hostname.
	AnyServiceClassSPN bool

	// ChannelBindings is gss_channel_bindings_struct as ntlm.Config has it;
	// its MD5 goes out in the authenticator (RFC 4121 4.1.1.2).
	ChannelBindings []byte
}

func (c *Config) Accept(ff []byte, apOptions asn1.BitString) {
	if len(ff) > 24 {
		c.Flags = append(c.Flags, int(gssapi.Delegation))
	}
	if len(ff) >= 24 {
		f := binary.LittleEndian.Uint32(ff[20:24])

		if f&uint32(gssapi.Anonymity) != 0 {
			c.Flags = append(c.Flags, int(gssapi.Anonymity))
		}

		if f&uint32(gssapi.Confidentiality) != 0 {
			c.Flags = append(c.Flags, int(gssapi.Confidentiality))
		}

		if f&uint32(gssapi.Integrity) != 0 {
			c.Flags = append(c.Flags, int(gssapi.Integrity))
		}

		if f&uint32(gssapi.Identify) != 0 {
			c.Flags = append(c.Flags, int(gssapi.Identify))
		}

		if f&uint32(gssapi.Datagram) != 0 {
			c.Flags = append(c.Flags, int(gssapi.Datagram))
		}

		if f&uint32(gssapi.ReplayDetection) != 0 {
			c.Flags = append(c.Flags, int(gssapi.ReplayDetection))
		}

		if f&uint32(gssapi.Sequencing) != 0 {
			c.Flags = append(c.Flags, int(gssapi.Sequencing))
		}

		if f&uint32(gssapi.DCEStyle) != 0 {
			c.Flags = append(c.Flags, int(gssapi.DCEStyle))
			c.DCEStyle = true
		}
	}

	if apOptions.At(flags.APOptionMutualRequired) != 0 {
		c.APOptions = append(c.APOptions, flags.APOptionMutualRequired)
	}
}

func (c *Config) GetKRB5Config() *config.Config {

	conf, _ := c.KRB5Config.(*config.Config)
	return conf
}

func (c *Config) FlagIsSet(f gssapi.Cap) bool {
	for _, flag := range c.Flags {
		if flag == (int)(f) {
			return true
		}
	}
	return false
}

// NewConfig function returns the default configuration. No file and
// no environment variable of the machine is read.
func NewConfig() *Config {

	c := config.New()

	return &Config{
		KRB5Config:         ParsedLibDefaults(c),
		DCEStyle:           true,
		DisablePAFXFAST:    true,
		AnyServiceClassSPN: true,
	}
}

func LoadKRB5Conf(p string) (*config.Config, error) {

	if p == "" {
		return nil, errors.New("neither Kerberos settings nor a path to them")
	}

	c, err := config.Load(p)
	if err != nil {
		return nil, err
	}
	return ParsedLibDefaults(c), nil
}

func ParsedLibDefaults(c *config.Config) *config.Config {
	l := c.LibDefaults
	l.DefaultTGSEnctypeIDs = parseETypes(l.DefaultTGSEnctypes, l.AllowWeakCrypto)
	l.DefaultTktEnctypeIDs = parseETypes(l.DefaultTktEnctypes, l.AllowWeakCrypto)
	l.PermittedEnctypeIDs = parseETypes(l.PermittedEnctypes, l.AllowWeakCrypto)
	c.LibDefaults = l
	return c
}

func parseETypes(s []string, w bool) []int32 {
	var eti []int32
	for _, et := range s {
		if !w {
			var weak bool
			for _, wet := range strings.Fields(config.WeakETypeList) {
				if et == wet {
					weak = true
					break
				}
			}
			if weak {
				continue
			}
		}
		i := etypeID.EtypeSupported(et)
		if i != 0 {
			eti = append(eti, i)
		}
	}
	return eti
}

func IsValidCredential(cred any) bool {

	if _, ok := cred.(credential.Keytab); ok {
		return true
	}

	if _, ok := cred.(credential.Password); ok {
		return true
	}

	if _, ok := cred.(credential.EncryptionKey); ok {
		return true
	}

	if _, ok := cred.(credential.CCache); ok {
		return true
	}

	return false
}

// ClientSettings function returns the set of options for the
// kerberos client.
func (c *Config) ClientSettings() []func(*client.Settings) {

	o := make([]func(*client.Settings), 0, 3)

	if c.DisablePAFXFAST {
		o = append(o, client.DisablePAFXFAST(c.DisablePAFXFAST))
	}

	if c.AssumePreAuthentication {
		o = append(o, client.AssumePreAuthentication(c.AssumePreAuthentication))
	}

	if c.KDCDialer != nil {
		o = append(o, client.Dialer(c.KDCDialer))
	}

	if c.AnyServiceClassSPN {
		o = append(o, client.AnyServiceClassSPN(c.AnyServiceClassSPN))
	}

	return o
}
