package flightrecorder_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dynatrace-account-mcp/internal/flightrecorder"
)

func TestFlightRecorderSnapshotCooldownAndRotation(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	rec, err := flightrecorder.Start(ctx, flightrecorder.Config{
		Dir:      dir,
		MinAge:   time.Second,
		MaxBytes: 1 << 20,
		Cooldown: 5 * time.Second,
		MaxFiles: 2,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer rec.Close()

	// 1. Non-forced snapshot writes a non-empty Go execution trace file.
	p1, err := rec.WriteSnapshot("panic_handler", false)
	if err != nil || p1 == "" {
		t.Fatalf("first WriteSnapshot = (%q, %v)", p1, err)
	}
	st, err := os.Stat(p1)
	if err != nil || st.Size() == 0 {
		t.Fatalf("snapshot stat err=%v size=%d", err, st.Size())
	}

	// 2. Immediate non-forced snapshot is suppressed by cooldown.
	pCool, err := rec.WriteSnapshot("circuit_open", false)
	if err != nil || pCool != "" {
		t.Fatalf("cooldown WriteSnapshot = (%q, %v), want suppressed empty path", pCool, err)
	}

	// 3. Forced snapshots bypass cooldown and rotate older traces past MaxFiles=2.
	time.Sleep(2 * time.Millisecond)
	if _, err := rec.WriteSnapshot("manual_1", true); err != nil {
		t.Fatalf("forced 1: %v", err)
	}
	time.Sleep(2 * time.Millisecond)
	if _, err := rec.WriteSnapshot("manual_2", true); err != nil {
		t.Fatalf("forced 2: %v", err)
	}

	matches, err := filepath.Glob(filepath.Join(dir, "dt-mcp-trace-*.out"))
	if err != nil {
		t.Fatalf("Glob: %v", err)
	}
	if len(matches) != 2 {
		t.Fatalf("retained trace files = %d, want MaxFiles=2 (%v)", len(matches), matches)
	}
}
