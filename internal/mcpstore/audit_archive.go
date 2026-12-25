package mcpstore

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// MaxArchiveUncompressedBytes enforces a streaming decompression ceiling against zip/tar bombs.
	MaxArchiveUncompressedBytes int64 = 256 << 20 // 256 MiB
	// MaxArchiveEntries caps total file entries inside a single .tgz or .whl archive.
	MaxArchiveEntries = 50000
)

var (
	// ErrArchivePathTraversal indicates a tar-slip or zip-slip path escape attempt.
	ErrArchivePathTraversal = errors.New("archive entry attempts path traversal (tar-slip / zip-slip)")
	// ErrArchiveBomb indicates an archive exceeded uncompressed byte or entry count ceilings.
	ErrArchiveBomb = errors.New("archive exceeded uncompressed size or entry ceiling")
)

// ValidateZipArchiveSafety inspects a .whl/.zip archive fail-closed against zip-slip, symlinks,
// and zip-bomb uncompressed byte ceilings without extracting to disk.
func ValidateZipArchiveSafety(zipPath string, maxUncompressed int64) error {
	if maxUncompressed <= 0 {
		maxUncompressed = MaxArchiveUncompressedBytes
	}
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("open zip archive: %w", err)
	}
	defer r.Close()

	if len(r.File) > MaxArchiveEntries {
		return fmt.Errorf("%w: %d entries exceeds cap %d", ErrArchiveBomb, len(r.File), MaxArchiveEntries)
	}

	var total int64
	for _, f := range r.File {
		if err := validateSafeArchivePath(f.Name); err != nil {
			return err
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink entry %q in zip archive is forbidden", ErrSymlinkEscape, f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		n, copyErr := io.Copy(io.Discard, io.LimitReader(rc, maxUncompressed-total+1))
		_ = rc.Close()
		if copyErr != nil {
			return copyErr
		}
		total += n
		if total > maxUncompressed {
			return fmt.Errorf("%w: uncompressed bytes exceeded %d", ErrArchiveBomb, maxUncompressed)
		}
	}
	return nil
}

// ValidateTarGzArchiveSafety inspects a .tgz/.tar.gz archive fail-closed against tar-slip,
// symlink escapes, and tar-bomb uncompressed byte ceilings without extracting to disk.
func ValidateTarGzArchiveSafety(tgzPath string, maxUncompressed int64) error {
	if maxUncompressed <= 0 {
		maxUncompressed = MaxArchiveUncompressedBytes
	}
	f, err := os.Open(tgzPath)
	if err != nil {
		return fmt.Errorf("open tgz archive: %w", err)
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip reader: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var total int64
	entries := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar header: %w", err)
		}
		entries++
		if entries > MaxArchiveEntries {
			return fmt.Errorf("%w: entry count exceeded %d", ErrArchiveBomb, MaxArchiveEntries)
		}
		if err := validateSafeArchivePath(hdr.Name); err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			if err := validateSafeArchivePath(hdr.Linkname); err != nil {
				return fmt.Errorf("%w: tar link %q -> %q escapes root", ErrSymlinkEscape, hdr.Name, hdr.Linkname)
			}
		}
		n, copyErr := io.Copy(io.Discard, io.LimitReader(tr, maxUncompressed-total+1))
		if copyErr != nil {
			return copyErr
		}
		total += n
		if total > maxUncompressed {
			return fmt.Errorf("%w: uncompressed bytes exceeded %d", ErrArchiveBomb, maxUncompressed)
		}
	}
	return nil
}

func validateSafeArchivePath(name string) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("%w: empty entry name", ErrArchivePathTraversal)
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "\\") || strings.Contains(name, "\x00") {
		return fmt.Errorf("%w: absolute or NUL path %q", ErrArchivePathTraversal, name)
	}
	// Reject Windows drive prefixes like C:\foo
	if len(name) >= 2 && name[1] == ':' {
		return fmt.Errorf("%w: drive-prefixed path %q", ErrArchivePathTraversal, name)
	}
	clean := filepath.Clean(filepath.FromSlash(strings.ReplaceAll(name, "\\", "/")))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) {
		return fmt.Errorf("%w: traversal path %q", ErrArchivePathTraversal, name)
	}
	return nil
}
