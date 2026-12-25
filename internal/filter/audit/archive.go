package audit

import (
	"archive/zip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	// MaxArchiveCompressedBytes caps raw uploaded .zip size (10 MiB).
	MaxArchiveCompressedBytes int64 = 10 << 20
	// MaxArchiveUncompressedBytes caps total actual streamed decompressed bytes (25 MiB).
	MaxArchiveUncompressedBytes int64 = 25 << 20
	// MaxArchiveEntries caps total zip entries including directories.
	MaxArchiveEntries = 500
	// MaxInlineJSONFiles caps inline files[] count in JSON audit requests.
	MaxInlineJSONFiles = 100
	// maxArchivePathBytes caps total normalized relative path length.
	maxArchivePathBytes = 1024
	// maxArchiveSegmentBytes caps each single path segment length.
	maxArchiveSegmentBytes = 255
	// zipFlagEncrypted is bit 0 (traditional ZipCrypto/encrypted entry).
	zipFlagEncrypted uint16 = 0x1
	// zipFlagStrongEncrypt is bit 6 (strong encryption).
	zipFlagStrongEncrypt uint16 = 0x40
	// zipMethodWinZipAES is WinZip AE-1/AE-2 AES encryption method ID.
	zipMethodWinZipAES uint16 = 99
	// zipExtraWinZipAES is the WinZip AES extra field header ID.
	zipExtraWinZipAES uint16 = 0x9901
)

var (
	// ErrArchiveTooLarge indicates the compressed upload exceeded the configured limit.
	ErrArchiveTooLarge = errors.New("archive compressed payload exceeds maximum allowed size")
	// ErrArchiveUncompressedLimit indicates actual streamed decompressed bytes exceeded the budget.
	ErrArchiveUncompressedLimit = errors.New("archive decompressed content exceeds maximum allowed size")
	// ErrArchiveFileCountLimit indicates total archive entries (including directories) exceeded the limit.
	ErrArchiveFileCountLimit = errors.New("archive entry count exceeds maximum allowed limit")
	// ErrEmptyArchive indicates the archive contained zero regular files.
	ErrEmptyArchive = errors.New("archive contains no regular files to audit")
	// ErrEncryptedArchive indicates the outer Upload Envelope uses encryption (unsupported over HTTP).
	ErrEncryptedArchive = errors.New("encrypted outer zip archives are not supported over HTTP; decrypt on the caller side and upload an unencrypted zip or inline files[]")
	// ErrUnsupportedCompression indicates an archive entry uses a compression method other than Store or Deflate.
	ErrUnsupportedCompression = errors.New("archive entry uses unsupported compression method; only Store and Deflate are allowed")
	// ErrInvalidArchivePath indicates an unsafe, malformed, colliding, or special-mode archive entry.
	ErrInvalidArchivePath = errors.New("invalid or unsafe upload path")
	// ErrFileTooLarge indicates a single inline uploaded file exceeded MaxInspectFileBytes.
	ErrFileTooLarge = errors.New("uploaded file exceeds maximum allowed size (2 MiB)")
)

// InlineUploadFile represents a single relative file supplied directly via JSON files[].
type InlineUploadFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// ValidateRelativeUploadPath enforces strict anti-traversal path rules shared by zip extraction
// and inline JSON files[]. Returns a clean slash-separated relative path without trailing slash.
func ValidateRelativeUploadPath(rawPath string, allowTrailingSlash bool) (string, error) {
	if rawPath == "" {
		return "", fmt.Errorf("%w: empty path", ErrInvalidArchivePath)
	}
	for _, r := range rawPath {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: control character forbidden in path", ErrInvalidArchivePath)
		}
	}
	if strings.ContainsRune(rawPath, '\\') {
		return "", fmt.Errorf("%w: backslash forbidden in path", ErrInvalidArchivePath)
	}
	if strings.HasPrefix(rawPath, "/") {
		return "", fmt.Errorf("%w: leading slash forbidden", ErrInvalidArchivePath)
	}
	if strings.Contains(rawPath, "//") {
		return "", fmt.Errorf("%w: empty path segment", ErrInvalidArchivePath)
	}
	if len(rawPath) >= 2 && rawPath[1] == ':' && ((rawPath[0] >= 'a' && rawPath[0] <= 'z') || (rawPath[0] >= 'A' && rawPath[0] <= 'Z')) {
		return "", fmt.Errorf("%w: Windows drive prefix forbidden", ErrInvalidArchivePath)
	}
	if len(rawPath) > maxArchivePathBytes {
		return "", fmt.Errorf("%w: path exceeds %d bytes", ErrInvalidArchivePath, maxArchivePathBytes)
	}

	hasTrailingSlash := strings.HasSuffix(rawPath, "/")
	if hasTrailingSlash && !allowTrailingSlash {
		return "", fmt.Errorf("%w: trailing slash forbidden on file path", ErrInvalidArchivePath)
	}
	trimmed := strings.TrimSuffix(rawPath, "/")
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty normalized path", ErrInvalidArchivePath)
	}

	segs := strings.Split(trimmed, "/")
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: illegal path segment %q", ErrInvalidArchivePath, seg)
		}
		if len(seg) > maxArchiveSegmentBytes {
			return "", fmt.Errorf("%w: path segment exceeds %d bytes", ErrInvalidArchivePath, maxArchiveSegmentBytes)
		}
	}
	return trimmed, nil
}

func hasWinZipAESExtra(extra []byte) bool {
	for len(extra) >= 4 {
		headerID := binary.LittleEndian.Uint16(extra[0:2])
		dataSize := int(binary.LittleEndian.Uint16(extra[2:4]))
		extra = extra[4:]
		if headerID == zipExtraWinZipAES {
			return true
		}
		if dataSize > len(extra) {
			return false
		}
		extra = extra[dataSize:]
	}
	return false
}

func isZipEntryEncrypted(f *zip.File) bool {
	if f.Flags&(zipFlagEncrypted|zipFlagStrongEncrypt) != 0 {
		return true
	}
	if f.Method == zipMethodWinZipAES {
		return true
	}
	return hasWinZipAESExtra(f.Extra)
}

func checkPathCollision(cleanPath string, isDir bool, filePaths, dirPaths map[string]bool) error {
	key := strings.ToLower(cleanPath)
	if filePaths[key] {
		return fmt.Errorf("%w: duplicate or colliding path %q", ErrInvalidArchivePath, cleanPath)
	}
	if !isDir && dirPaths[key] {
		return fmt.Errorf("%w: file collides with directory %q", ErrInvalidArchivePath, cleanPath)
	}
	// Reject if any ancestor directory matches an existing regular file.
	for idx := strings.IndexByte(key, '/'); idx >= 0; {
		ancestor := key[:idx]
		if filePaths[ancestor] {
			return fmt.Errorf("%w: path %q collides with existing file ancestor", ErrInvalidArchivePath, cleanPath)
		}
		next := strings.IndexByte(key[idx+1:], '/')
		if next < 0 {
			break
		}
		idx = idx + 1 + next
	}
	return nil
}

func registerParentDirs(cleanPath string, dirPaths map[string]bool) {
	for idx := strings.IndexByte(cleanPath, '/'); idx >= 0; {
		dirPaths[strings.ToLower(cleanPath[:idx])] = true
		next := strings.IndexByte(cleanPath[idx+1:], '/')
		if next < 0 {
			break
		}
		idx = idx + 1 + next
	}
}

// ExtractUploadArchive streams an unencrypted outer Upload Envelope zip into a 0700 temp file,
// validates every entry strictly (encryption before compression, mode, path, collisions, actual
// streamed decompressed budget), and extracts into a 0700 ephemeral directory.
// Nested archives inside the extracted directory are never unpacked (ADR-0064).
func ExtractUploadArchive(
	ctx context.Context,
	src io.Reader,
	maxCompressed int64,
	maxUncompressed int64,
	maxEntries int,
) (extractDir string, cleanup func(), err error) {
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if maxCompressed <= 0 {
		maxCompressed = MaxArchiveCompressedBytes
	}
	if maxUncompressed <= 0 {
		maxUncompressed = MaxArchiveUncompressedBytes
	}
	if maxEntries <= 0 {
		maxEntries = MaxArchiveEntries
	}

	workDir, err := os.MkdirTemp("", "faradai-upload-*")
	if err != nil {
		return "", nil, fmt.Errorf("create upload scratch workspace: %w", err)
	}
	if err := os.Chmod(workDir, 0o700); err != nil {
		_ = removeAllWithRetry(workDir)
		return "", nil, fmt.Errorf("secure upload workspace: %w", err)
	}
	cleanupFn := func() {
		_ = removeAllWithRetry(workDir)
	}
	fail := func(e error) (string, func(), error) {
		cleanupFn()
		return "", nil, e
	}

	zipPath := filepath.Join(workDir, "envelope.zip")
	zipFile, err := os.OpenFile(zipPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return fail(fmt.Errorf("create temp archive file: %w", err))
	}

	written, copyErr := io.Copy(zipFile, io.LimitReader(src, maxCompressed+1))
	closeErr := zipFile.Close()
	if copyErr != nil {
		return fail(copyErr)
	}
	if closeErr != nil {
		return fail(closeErr)
	}
	if written > maxCompressed {
		return fail(ErrArchiveTooLarge)
	}
	if written == 0 {
		return fail(ErrEmptyArchive)
	}

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fail(fmt.Errorf("%w: invalid zip archive", ErrInvalidArchivePath))
	}
	defer zr.Close()

	// 1. Entry count check before iterating members.
	if len(zr.File) > maxEntries {
		return fail(ErrArchiveFileCountLimit)
	}

	extractDir = filepath.Join(workDir, "payload")
	if err := os.Mkdir(extractDir, 0o700); err != nil {
		return fail(fmt.Errorf("create extract directory: %w", err))
	}
	extractRoot, err := os.OpenRoot(extractDir)
	if err != nil {
		return fail(fmt.Errorf("open extract root: %w", err))
	}
	defer extractRoot.Close()

	copyBuf := make([]byte, 32*1024)
	filePaths := make(map[string]bool)
	dirPaths := make(map[string]bool)
	var totalDecompressed int64
	regularFileCount := 0

	for _, f := range zr.File {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}

		// 2. Encryption check BEFORE compression method.
		if isZipEntryEncrypted(f) {
			return fail(ErrEncryptedArchive)
		}

		// 3. Compression method check (Store / Deflate only).
		if f.Method != zip.Store && f.Method != zip.Deflate {
			return fail(ErrUnsupportedCompression)
		}

		// 4. Mode check regardless of IsDir() (catches trailing-slash symlinks, FIFOs, sockets, devices).
		if f.Mode()&(os.ModeType&^os.ModeDir) != 0 {
			return fail(fmt.Errorf("%w: special file mode forbidden", ErrInvalidArchivePath))
		}

		isDir := f.FileInfo().IsDir()
		cleanPath, pathErr := ValidateRelativeUploadPath(f.Name, isDir)
		if pathErr != nil {
			return fail(pathErr)
		}
		if err := checkPathCollision(cleanPath, isDir, filePaths, dirPaths); err != nil {
			return fail(err)
		}

		if isDir {
			rc, openErr := f.Open()
			if openErr != nil {
				return fail(fmt.Errorf("%w: cannot open directory entry", ErrInvalidArchivePath))
			}
			dirBytes, drainErr := io.CopyBuffer(io.Discard, io.LimitReader(rc, 1), copyBuf[:1])
			_ = rc.Close()
			if drainErr != nil {
				return fail(fmt.Errorf("%w: invalid directory stream", ErrInvalidArchivePath))
			}
			if dirBytes > 0 {
				return fail(fmt.Errorf("%w: directory entry contains unexpected payload", ErrInvalidArchivePath))
			}
			dirPaths[strings.ToLower(cleanPath)] = true
			registerParentDirs(cleanPath, dirPaths)
			if err := extractRoot.MkdirAll(cleanPath, 0o700); err != nil {
				return fail(fmt.Errorf("create extracted directory: %w", err))
			}
			continue
		}

		if parent := path.Dir(cleanPath); parent != "." {
			if err := extractRoot.MkdirAll(parent, 0o700); err != nil {
				return fail(fmt.Errorf("create parent directory: %w", err))
			}
		}

		rc, openErr := f.Open()
		if openErr != nil {
			return fail(fmt.Errorf("%w: cannot open archive entry", ErrInvalidArchivePath))
		}

		outFile, createErr := extractRoot.OpenFile(cleanPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
		if createErr != nil {
			_ = rc.Close()
			return fail(fmt.Errorf("%w: cannot create extracted file", ErrInvalidArchivePath))
		}

		// Write at most MaxInspectFileBytes+1 to disk so AuditDirectoryWithOptions marks oversized
		// text files INCOMPLETE, while continuing to drain remaining decompressed bytes into
		// io.Discard against the global maxUncompressed budget.
		maxDiskWrite := MaxInspectFileBytes + 1
		remainingBudget := maxUncompressed - totalDecompressed
		if remainingBudget < 0 {
			remainingBudget = 0
		}

		readLimit := remainingBudget + 1
		diskCap := maxDiskWrite
		if readLimit < diskCap {
			diskCap = readLimit
		}

		wroteToDisk, writeErr := io.CopyBuffer(outFile, io.LimitReader(rc, diskCap), copyBuf)
		closeOutErr := outFile.Close()
		totalDecompressed += wroteToDisk

		if writeErr != nil {
			_ = rc.Close()
			return fail(fmt.Errorf("%w: read archive entry failed", ErrInvalidArchivePath))
		}
		if closeOutErr != nil {
			_ = rc.Close()
			return fail(fmt.Errorf("close extracted file: %w", closeOutErr))
		}
		if totalDecompressed > maxUncompressed {
			_ = rc.Close()
			return fail(ErrArchiveUncompressedLimit)
		}

		// If the entry hit the per-file disk cap, drain remaining bytes against the global budget.
		if wroteToDisk >= maxDiskWrite {
			leftoverBudget := maxUncompressed - totalDecompressed
			drained, drainErr := io.CopyBuffer(io.Discard, io.LimitReader(rc, leftoverBudget+1), copyBuf)
			_ = rc.Close()
			totalDecompressed += drained
			if drainErr != nil {
				return fail(fmt.Errorf("%w: drain oversized archive entry failed", ErrInvalidArchivePath))
			}
			if totalDecompressed > maxUncompressed {
				return fail(ErrArchiveUncompressedLimit)
			}
		} else {
			_ = rc.Close()
		}

		filePaths[strings.ToLower(cleanPath)] = true
		registerParentDirs(cleanPath, dirPaths)
		regularFileCount++
	}

	if regularFileCount == 0 {
		return fail(ErrEmptyArchive)
	}

	return extractDir, cleanupFn, nil
}

// StageInlineFiles writes validated inline JSON files[] into a 0700 ephemeral directory.
func StageInlineFiles(ctx context.Context, files []InlineUploadFile) (string, func(), error) {
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if len(files) == 0 {
		return "", nil, ErrEmptyArchive
	}
	if len(files) > MaxInlineJSONFiles {
		return "", nil, fmt.Errorf("%w: exceeds max %d inline files", ErrArchiveFileCountLimit, MaxInlineJSONFiles)
	}

	stageDir, err := os.MkdirTemp("", "faradai-inline-*")
	if err != nil {
		return "", nil, fmt.Errorf("create inline staging directory: %w", err)
	}
	if err := os.Chmod(stageDir, 0o700); err != nil {
		_ = removeAllWithRetry(stageDir)
		return "", nil, fmt.Errorf("secure inline staging directory: %w", err)
	}
	cleanupFn := func() {
		_ = removeAllWithRetry(stageDir)
	}
	fail := func(e error) (string, func(), error) {
		cleanupFn()
		return "", nil, e
	}

	stageRoot, err := os.OpenRoot(stageDir)
	if err != nil {
		return fail(fmt.Errorf("open inline staging root: %w", err))
	}
	defer stageRoot.Close()

	filePaths := make(map[string]bool, len(files))
	dirPaths := make(map[string]bool)

	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		if int64(len(f.Content)) > MaxInspectFileBytes {
			return fail(ErrFileTooLarge)
		}
		cleanPath, pathErr := ValidateRelativeUploadPath(f.Path, false)
		if pathErr != nil {
			return fail(pathErr)
		}
		if err := checkPathCollision(cleanPath, false, filePaths, dirPaths); err != nil {
			return fail(err)
		}

		if parent := path.Dir(cleanPath); parent != "." {
			if err := stageRoot.MkdirAll(parent, 0o700); err != nil {
				return fail(fmt.Errorf("create parent directory: %w", err))
			}
		}
		outFile, createErr := stageRoot.OpenFile(cleanPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
		if createErr != nil {
			return fail(fmt.Errorf("create staged file: %w", createErr))
		}
		_, writeErr := outFile.Write([]byte(f.Content))
		closeErr := outFile.Close()
		if writeErr != nil {
			return fail(fmt.Errorf("write staged file: %w", writeErr))
		}
		if closeErr != nil {
			return fail(fmt.Errorf("close staged file: %w", closeErr))
		}
		filePaths[strings.ToLower(cleanPath)] = true
		registerParentDirs(cleanPath, dirPaths)
	}

	return stageDir, cleanupFn, nil
}
