// Changed by ZOHO Corporation, see README.md in third_party.

package credential

import (
	"fmt"

	"github.com/oiweiwei/gokrb5.fork/v9/credentials"
)

type CCache interface {
	Credential
	// CCache.
	CCache() *credentials.CCache
}

type ccacheCred struct {
	userCred
	ccache    *credentials.CCache
	ccacheErr error
}

func (cred *ccacheCred) CCache() *credentials.CCache {
	if cred != nil {
		return cred.ccache
	}
	return nil
}

func (cred *ccacheCred) IsEmpty() bool {
	return cred == nil || cred.ccache == nil || len(cred.ccache.Credentials) == 0
}

func (cred *ccacheCred) Validate() error {
	if cred != nil && cred.ccacheErr != nil {
		return cred.ccacheErr
	}
	return nil
}

func NewFromCCache(un string, ccache any, opts ...Option) CCache {
	switch ccache := ccache.(type) {
	case *credentials.CCache:
		return NewFromCCacheV9(un, ccache, opts...)
	}
	return &ccacheCred{
		ccacheErr: fmt.Errorf("invalid type %T for ccache", ccache),
	}
}

func NewFromCCacheV9(un string, ccache *credentials.CCache, opts ...Option) CCache {
	return &ccacheCred{
		userCred: parseUser(un, opts...),
		ccache:   ccache,
	}
}
