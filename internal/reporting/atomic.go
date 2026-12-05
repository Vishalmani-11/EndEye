package reporting

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// writeAtomic writes a report to path via a private temporary file in the same
// directory, syncs it, and renames it into place. A failed write never leaves a
// partial report at the destination.
func writeAtomic(path string, write func(io.Writer) error) error {
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".endeye-report-*")
	if err != nil {
		return fmt.Errorf("create temp report file: %w", err)
	}
	tmpPath := file.Name()
	cleanup := func() {
		file.Close()
		os.Remove(tmpPath)
	}
	if err := file.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("set report permissions: %w", err)
	}
	if err := write(file); err != nil {
		cleanup()
		return fmt.Errorf("write report: %w", err)
	}
	if err := file.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync report file: %w", err)
	}
	if err := file.Close(); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("close report file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("rename report file: %w", err)
	}
	return nil
}
