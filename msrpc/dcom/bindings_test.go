// Added by ZOHO Corporation, see README.md in third_party.

package dcom

import "testing"

func TestAddressesOfAServerThatAreCut(t *testing.T) {
	whole := []uint16{7, 'a', 'b', 0, 7, 'c', 0, 0, 9, 0xffff, 'd', 0, 0}
	a := &DualStringArray{StringArray: whole, SecurityOffset: 8}
	if s := a.GetStringBindings(); len(s) != 2 || s[0].NetworkAddr != "ab" || s[1].NetworkAddr != "c" || s[1].TowerID != 7 {
		t.Errorf("%v", s)
	}
	if s := a.GetSecurityBindings(); len(s) != 1 || s[0].AuthnType != 9 || s[0].PrincipalName != "d" {
		t.Errorf("%v", s)
	}
	for n := range whole {
		for offset := range uint16(20) {
			a := &DualStringArray{StringArray: whole[:n], SecurityOffset: offset}
			a.GetStringBindings()
			a.GetSecurityBindings()
		}
	}
}
