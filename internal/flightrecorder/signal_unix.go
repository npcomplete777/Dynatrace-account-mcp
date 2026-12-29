//go:build unix

package flightrecorder

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

func watchSignals(ctx context.Context, onTrigger func()) func() {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGUSR1)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-sigCh:
				onTrigger()
			case <-ctx.Done():
				return
			case <-done:
				return
			}
		}
	}()
	return func() {
		signal.Stop(sigCh)
		close(done)
	}
}
