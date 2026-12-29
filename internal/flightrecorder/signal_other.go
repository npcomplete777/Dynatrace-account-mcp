//go:build !unix

package flightrecorder

import "context"

func watchSignals(_ context.Context, _ func()) func() {
	return func() {}
}
