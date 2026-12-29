// Package flightrecorder wraps Go's runtime/trace.FlightRecorder with
// os.Root kernel-confined snapshot persistence, cooldown rate-limiting,
// bounded file rotation, and SIGUSR1 / anomaly triggers.
package flightrecorder

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime/trace"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMinAge   = 5 * time.Second
	defaultMaxBytes = 4 << 20 // 4 MiB circular trace window
	defaultCooldown = 30 * time.Second
	defaultMaxFiles = 5
)

// Config configures the continuous execution trace flight recorder.
type Config struct {
	Dir      string
	MinAge   time.Duration
	MaxBytes uint64
	Cooldown time.Duration
	MaxFiles int
	Logger   *slog.Logger
}

// Recorder manages an active runtime/trace.FlightRecorder and an os.Root
// directory handle for traversal-proof trace snapshots.
type Recorder struct {
	fr       *trace.FlightRecorder
	root     *os.Root
	dir      string
	cooldown time.Duration
	maxFiles int
	logger   *slog.Logger

	mu         sync.Mutex
	closed     bool
	lastDumpNs atomic.Int64
	stopSig    func()
}

var activeRecorder atomic.Pointer[Recorder]

// Start initializes and starts the process-wide FlightRecorder, registering a
// SIGUSR1 snapshot handler on Unix platforms until ctx is canceled or Close is called.
func Start(ctx context.Context, cfg Config) (*Recorder, error) {
	dir := strings.TrimSpace(cfg.Dir)
	if dir == "" {
		dir = filepath.Join(os.TempDir(), "dynatrace-mcp-traces")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create flight recorder dir: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open flight recorder os.Root: %w", err)
	}

	minAge := cfg.MinAge
	if minAge <= 0 {
		minAge = defaultMinAge
	}
	maxBytes := cfg.MaxBytes
	if maxBytes == 0 {
		maxBytes = defaultMaxBytes
	}
	cooldown := cfg.Cooldown
	if cooldown <= 0 {
		cooldown = defaultCooldown
	}
	maxFiles := cfg.MaxFiles
	if maxFiles <= 0 {
		maxFiles = defaultMaxFiles
	}
	lg := cfg.Logger
	if lg == nil {
		lg = slog.Default()
	}

	fr := trace.NewFlightRecorder(trace.FlightRecorderConfig{
		MinAge:   minAge,
		MaxBytes: maxBytes,
	})
	if err := fr.Start(); err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("start trace.FlightRecorder: %w", err)
	}

	r := &Recorder{
		fr:       fr,
		root:     root,
		dir:      dir,
		cooldown: cooldown,
		maxFiles: maxFiles,
		logger:   lg,
	}
	r.stopSig = watchSignals(ctx, func() {
		if path, serr := r.WriteSnapshot("sigusr1", true); serr == nil {
			lg.Info("flight recorder snapshot written on SIGUSR1", "path", path)
		} else {
			lg.Warn("flight recorder SIGUSR1 snapshot failed", "err", serr)
		}
	})
	activeRecorder.Store(r)
	lg.Info("Go runtime flight recorder active",
		"dir", dir, "min_age", minAge.String(), "max_bytes", maxBytes, "max_files", maxFiles)
	return r, nil
}

// Snapshot triggers a best-effort trace dump on the active process-wide
// FlightRecorder (if enabled), respecting the snapshot cooldown window.
func Snapshot(reason string) {
	r := activeRecorder.Load()
	if r == nil {
		return
	}
	if path, err := r.WriteSnapshot(reason, false); err == nil && path != "" {
		r.logger.Warn("flight recorder captured incident execution trace",
			"reason", reason, "path", path)
	}
}

// WriteSnapshot flushes the rolling execution trace ring buffer into a file
// confined within r.root. When force is false, snapshots within r.cooldown of
// the previous dump return ("", nil) without touching disk.
func (r *Recorder) WriteSnapshot(reason string, force bool) (string, error) {
	if r == nil {
		return "", nil
	}
	now := time.Now()
	if !force {
		prev := r.lastDumpNs.Load()
		if prev > 0 && now.Sub(time.Unix(0, prev)) < r.cooldown {
			return "", nil
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || !r.fr.Enabled() {
		return "", errors.New("flight recorder is stopped")
	}
	if !force {
		prev := r.lastDumpNs.Load()
		if prev > 0 && now.Sub(time.Unix(0, prev)) < r.cooldown {
			return "", nil
		}
	}

	slug := sanitizeSlug(reason)
	filename := fmt.Sprintf("dt-mcp-trace-%s-%s.out", now.UTC().Format("20060102T150405.000Z"), slug)

	f, err := r.root.OpenFile(filename, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", fmt.Errorf("create trace snapshot file: %w", err)
	}
	_, werr := r.fr.WriteTo(f)
	cerr := f.Close()
	if werr != nil {
		_ = r.root.Remove(filename)
		return "", fmt.Errorf("write flight recorder trace: %w", werr)
	}
	if cerr != nil {
		return "", fmt.Errorf("close trace snapshot: %w", cerr)
	}

	r.lastDumpNs.Store(now.UnixNano())
	r.rotateLocked()
	return filepath.Join(r.dir, filename), nil
}

func (r *Recorder) rotateLocked() {
	entries, err := fs.ReadDir(r.root.FS(), ".")
	if err != nil {
		return
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "dt-mcp-trace-") && strings.HasSuffix(e.Name(), ".out") {
			names = append(names, e.Name())
		}
	}
	if len(names) <= r.maxFiles {
		return
	}
	slices.Sort(names) // ISO-8601 UTC timestamps sort chronologically
	excess := len(names) - r.maxFiles
	for i := range excess {
		_ = r.root.Remove(names[i])
	}
}

// Close stops the FlightRecorder and releases the underlying os.Root descriptor.
func (r *Recorder) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	activeRecorder.CompareAndSwap(r, nil)
	if r.stopSig != nil {
		r.stopSig()
	}
	r.fr.Stop()
	return r.root.Close()
}

func sanitizeSlug(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 32; i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			b.WriteByte(c)
		case c >= 'A' && c <= 'Z':
			b.WriteByte(c + ('a' - 'A'))
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_-")
	if out == "" {
		return "incident"
	}
	return out
}
