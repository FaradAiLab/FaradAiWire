package audit

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// FileKind classifies a discovered file before scanning.
type FileKind string

const (
	FileKindText    FileKind = "text"
	FileKindBinary  FileKind = "binary"
	FileKindArchive FileKind = "archive"
)

var opaqueBinaryExtensions = map[string]bool{
	".exe":   true,
	".dll":   true,
	".so":    true,
	".dylib": true,
	".bin":   true,
	".elf":   true,
	".o":     true,
	".a":     true,
	".wasm":  true,
	".pyc":   true,
	".pyo":   true,
}

var opaqueArchiveExtensions = map[string]bool{
	".zip": true,
	".tar": true,
	".gz":  true,
	".tgz": true,
	".whl": true,
	".jar": true,
	".7z":  true,
	".rar": true,
	".bz2": true,
	".xz":  true,
}

var zeroByteSlice = []byte{0}

func checkOpaqueArchive(path string, info os.FileInfo) (bool, string) {
	if isArch, desc := checkOpaqueArchiveByName(path); isArch {
		return true, desc
	}
	if info.Size() < 2 {
		return false, ""
	}
	var buf [512]byte
	n, err := readFileHeaderInto(path, buf[:])
	if err != nil || n == 0 {
		return false, ""
	}
	return checkOpaqueArchiveHeader(path, info.Size(), buf[:n])
}

func checkOpaqueArchiveByName(path string) (bool, string) {
	lower := strings.ToLower(filepath.Base(path))
	if strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tar.bz2") || strings.HasSuffix(lower, ".tar.xz") {
		return true, fmt.Sprintf("Archive (%s)", filepath.Ext(lower))
	}
	ext := strings.ToLower(filepath.Ext(path))
	if opaqueArchiveExtensions[ext] {
		return true, fmt.Sprintf("Archive Extension %s", ext)
	}
	return false, ""
}

// checkOpaqueArchiveHeader checks file extension and a pre-read magic header slice
// to detect compressed archives without ever unpacking them or re-opening the file.
func checkOpaqueArchiveHeader(path string, size int64, header []byte) (bool, string) {
	if isArch, desc := checkOpaqueArchiveByName(path); isArch {
		return true, desc
	}
	n := len(header)
	if size < 2 || n == 0 {
		return false, ""
	}
	ext := strings.ToLower(filepath.Ext(path))

	// ZIP / JAR / WHL (PK\x03\x04 or empty PK\x05\x06)
	if n >= 4 && ((bytes.Equal(header[:4], []byte{'P', 'K', 0x03, 0x04})) ||
		(bytes.Equal(header[:4], []byte{'P', 'K', 0x05, 0x06}))) {
		return true, "ZIP Archive"
	}
	// GZIP (\x1f\x8b)
	if n >= 2 && header[0] == 0x1f && header[1] == 0x8b {
		return true, "GZIP Archive"
	}
	// 7-Zip (7z\xbc\xaf\x27\x1c)
	if n >= 6 && bytes.Equal(header[:6], []byte{0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c}) {
		return true, "7-Zip Archive"
	}
	// RAR (Rar!\x1a\x07)
	if n >= 6 && bytes.Equal(header[:6], []byte{'R', 'a', 'r', '!', 0x1a, 0x07}) {
		return true, "RAR Archive"
	}
	// XZ (\xfd7zXZ\x00)
	if n >= 6 && bytes.Equal(header[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}) {
		return true, "XZ Archive"
	}
	// BZIP2 (BZh)
	if n >= 3 && bytes.Equal(header[:3], []byte{'B', 'Z', 'h'}) && ext != ".txt" && ext != ".md" {
		return true, "BZIP2 Archive"
	}
	// TAR (ustar magic at offset 257)
	if n >= 263 && bytes.Equal(header[257:262], []byte{'u', 's', 't', 'a', 'r'}) {
		return true, "TAR Archive"
	}
	return false, ""
}

func checkOpaqueBinary(path string, info os.FileInfo) (bool, string) {
	ext := strings.ToLower(filepath.Ext(path))
	if opaqueBinaryExtensions[ext] {
		return true, fmt.Sprintf("Extension %s", ext)
	}
	if info.Size() < 4 {
		return false, ""
	}
	var buf [512]byte
	n, err := readFileHeaderInto(path, buf[:])
	if err != nil || n == 0 {
		return false, ""
	}
	return checkOpaqueBinaryHeader(path, info.Size(), buf[:n])
}

// checkOpaqueBinaryHeader inspects file extension and pre-read magic bytes
// to detect compiled executables, shared libraries, bytecode (.pyc), or high null-byte payloads.
func checkOpaqueBinaryHeader(path string, size int64, header []byte) (bool, string) {
	ext := strings.ToLower(filepath.Ext(path))
	if opaqueBinaryExtensions[ext] {
		return true, fmt.Sprintf("Extension %s", ext)
	}
	n := len(header)
	if size < 4 || n == 0 {
		return false, ""
	}

	// 1. ELF Binary (Linux / Unix executable)
	if n >= 4 && bytes.Equal(header[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		return true, "ELF Executable"
	}

	// 2. Mach-O Binary (macOS 32/64-bit & universal binary / Java Class)
	if n >= 4 {
		magic := binary.BigEndian.Uint32(header[:4])
		switch magic {
		case 0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe:
			return true, "Mach-O / JVM Binary"
		}
	}

	// 3. Windows PE / Portable Executable (starts with 'MZ', even if disguised as .txt/.md)
	if n >= 2 && header[0] == 'M' && header[1] == 'Z' && isLikelyPEHeader(header, ext) {
		return true, "Windows PE Executable"
	}

	// 4. WebAssembly (.wasm magic: \x00asm)
	if n >= 4 && bytes.Equal(header[:4], []byte{0x00, 0x61, 0x73, 0x6d}) {
		return true, "WebAssembly Module"
	}

	// 5. Python bytecode magic (\x0d\x0d\x0a in bytes 1..3 for Python 3.x .pyc)
	if n >= 16 && header[2] == 0x0d && header[3] == 0x0a && hasBinaryBytes(header[:16]) {
		return true, "Python Bytecode"
	}

	// 6. Heuristic check: High null-byte concentration (>30%) indicates non-text binary
	if n >= 64 && bytes.Count(header, zeroByteSlice)*10 > n*3 {
		return true, "Opaque Binary Stream"
	}

	return false, ""
}

func isLikelyPEHeader(header []byte, ext string) bool {
	if len(header) >= 64 {
		peOff := binary.LittleEndian.Uint32(header[60:64])
		if peOff >= 64 && uint64(peOff)+2 <= uint64(len(header)) && header[peOff] == 'P' && header[peOff+1] == 'E' {
			return true
		}
		if hasBinaryBytes(header[:64]) {
			return true
		}
	}
	return ext != ".txt" && ext != ".md" && hasBinaryBytes(header)
}

func hasBinaryBytes(b []byte) bool {
	for _, c := range b {
		if c == 0x00 || (c < 0x09 && c != 0x00) || (c > 0x0d && c < 0x20) {
			return true
		}
	}
	return false
}

func readFileHeaderInto(path string, buf []byte) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() {
		return 0, fmt.Errorf("non-regular file mode %s", info.Mode().Type())
	}

	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return n, err
	}
	return n, nil
}
