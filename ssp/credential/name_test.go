// Added by ZOHO Corporation, see README.md in third_party.

package credential

import "testing"

func TestNames(t *testing.T) {
	for _, c := range []struct {
		name         string
		opts         []Option
		user, domain string
	}{
		{`DOMAIN\user`, nil, "user", "DOMAIN"},
		{"user@domain.test", nil, "user", "domain.test"},
		{"first.last@mail.example", []Option{WholeName()}, "first.last@mail.example", ""},
		{"first.last@mail.example", []Option{Domain("PLAYED.TEST"), WholeName()}, "first.last@mail.example", "PLAYED.TEST"},
		{"first.last@mail.example", []Option{WholeName(), Domain("PLAYED.TEST")}, "first.last@mail.example", "PLAYED.TEST"},
	} {
		if p := NewFromPassword(c.name, "not-a-secret", c.opts...); p.UserName() != c.user || p.DomainName() != c.domain {
			t.Errorf("%s: user %q, domain %q", c.name, p.UserName(), p.DomainName())
		}
	}
}
