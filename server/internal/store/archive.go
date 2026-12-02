package store

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ExportArchive checkpoints SQLite WAL and writes a portable .tar.gz archive of the entire node directory.
func (s *Store) ExportArchive(out io.Writer) error {
	// Ensure WAL changes are flushed into myu.db before snapshotting.
	if _, err := s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return fmt.Errorf("checkpoint sqlite wal: %w", err)
	}

	gz := gzip.NewWriter(out)
	defer gz.Close()
	tw := tar.NewWriter(gz)
	defer tw.Close()

	addFile := func(relPath string) error {
		fullPath := filepath.Join(s.dataDir, relPath)
		info, err := os.Stat(fullPath)
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(relPath)
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		f, err := os.Open(fullPath)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(tw, f)
		return err
	}

	for _, top := range []string{"config.json", "myu.db"} {
		if err := addFile(top); err != nil {
			return fmt.Errorf("archive %s: %w", top, err)
		}
	}

	assetsDir := filepath.Join(s.dataDir, "assets")
	entries, err := os.ReadDir(assetsDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read assets dir: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if err := addFile(filepath.Join("assets", e.Name())); err != nil {
			return fmt.Errorf("archive asset %s: %w", e.Name(), err)
		}
	}

	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

// ImportArchive safely extracts a portable node .tar.gz archive into destDir (with ZipSlip protection).
func ImportArchive(r io.Reader, destDir string) error {
	if err := os.MkdirAll(filepath.Join(destDir, "assets"), 0700); err != nil {
		return fmt.Errorf("create dest dir: %w", err)
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return err
	}

	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		cleaned := filepath.Clean(filepath.FromSlash(hdr.Name))
		if filepath.IsAbs(cleaned) || strings.HasPrefix(cleaned, "..") {
			return fmt.Errorf("archive contains unsafe path %q", hdr.Name)
		}
		target := filepath.Join(absDest, cleaned)
		if !strings.HasPrefix(target, absDest+string(os.PathSeparator)) {
			return fmt.Errorf("archive path escapes destination %q", hdr.Name)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(f, io.LimitReader(tr, 256*1024*1024)); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	return nil
}
