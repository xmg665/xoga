// Copied from github.com/apernet/hysteria core/v2 v2.14.0 internal/congestion/bbr
// (MIT License, Copyright (c) 2023 Toby; see ../LICENSE.md).

package bbr

import "github.com/apernet/quic-go/monotime"

// A Clock returns the current time
type Clock interface {
	Now() monotime.Time
}

// DefaultClock implements the Clock interface using the Go stdlib clock.
type DefaultClock struct{}

var _ Clock = DefaultClock{}

// Now gets the current time
func (DefaultClock) Now() monotime.Time {
	return monotime.Now()
}
