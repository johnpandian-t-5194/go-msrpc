// Changed by ZOHO Corporation, see README.md in third_party.

package credential

type Option interface {
	is_CredentialOption()
}

type wkstOpt string

func (wkstOpt) is_CredentialOption() {}

// Workstation option.
func Workstation(s string) Option {
	return wkstOpt(s)
}

type allowEmptyPassword struct{}

func (allowEmptyPassword) is_CredentialOption() {}

// Allow empty password option.
func AllowEmptyPassword() Option {
	return allowEmptyPassword{}
}

type wholeName struct{}

func (wholeName) is_CredentialOption() {}

// WholeName option takes the user name as it is: neither "\\" nor "@" splits it, and only the Domain option gives a domain.
// Kerberos sends a whole name with an "@" with the name type "enterprise".
func WholeName() Option {
	return wholeName{}
}

type domainOpt string

func (domainOpt) is_CredentialOption() {}

func Domain(s string) Option {
	return domainOpt(s)
}
