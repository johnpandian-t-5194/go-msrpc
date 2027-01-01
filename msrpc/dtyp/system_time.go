// Changed by ZOHO Corporation, see README.md in third_party.

package dtyp

import "time"

func (s *SystemTime) AsTime() time.Time {
	return time.Date(int(s.Year), time.Month(s.Month), int(s.Day), int(s.Hour), int(s.Minute), int(s.Second), int(s.Milliseconds)*int(time.Millisecond), time.UTC)
}
