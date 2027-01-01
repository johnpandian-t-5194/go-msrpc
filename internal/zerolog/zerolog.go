// Added by ZOHO Corporation, see README.md in third_party.

// Package zerolog has the calls of github.com/rs/zerolog that this library makes and writes nothing.
package zerolog

import (
	"fmt"
	"time"
)

// Logger is a log that nothing reaches.
type Logger struct{}

// Event is one line of that log.
type Event struct{}

// LogObjectMarshaler adds its own values to a line.
type LogObjectMarshaler interface{ MarshalZerologObject(*Event) }

func (Logger) Debug() *Event    { return nil }
func (Logger) Info() *Event     { return nil }
func (Logger) Warn() *Event     { return nil }
func (Logger) Error() *Event    { return nil }
func (Logger) Err(error) *Event { return nil }

func (e *Event) Err(error) *Event                      { return e }
func (e *Event) Int(string, int) *Event                { return e }
func (e *Event) Uint8(string, uint8) *Event            { return e }
func (e *Event) Uint16(string, uint16) *Event          { return e }
func (e *Event) Uint32(string, uint32) *Event          { return e }
func (e *Event) Bool(string, bool) *Event              { return e }
func (e *Event) Dur(string, time.Duration) *Event      { return e }
func (e *Event) Str(string, string) *Event             { return e }
func (e *Event) Stringer(string, fmt.Stringer) *Event  { return e }
func (e *Event) Interface(string, any) *Event          { return e }
func (e *Event) EmbedObject(LogObjectMarshaler) *Event { return e }
func (e *Event) Msg(string)                            {}
func (e *Event) Msgf(string, ...any)                   {}
