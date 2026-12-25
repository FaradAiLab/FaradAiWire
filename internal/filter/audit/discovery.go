package audit

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const (
	maxDiscoveryDepth  = 64
	maxDiscoveredFiles = 10000
)

var errSymlinkEscapesRoot = errors.New("symlink escapes target root")

// UnscannedFile records a file that could not be safely or completely inspected (fail-closed INCOMPLETE).
type UnscannedFile struct {
	FilePath string `json:"file_path"`
	Reason   string `json:"reason"`
	Skill    string `json:"skill,omitempty"`
}

// DiscoveredFile represents a single file routed into a Skill cluster.
type DiscoveredFile struct {
	FullPath     string
	RelPath      string
	Language     string
	Kind         FileKind
	ArtifactType string
	Size         int64
}

// DiscoveredSkill groups a Skill manifest and all files inside its boundary (or _shared).
type DiscoveredSkill struct {
	Name           string
	RootPath       string
	Manifest       string
	Files          []DiscoveredFile
	UnscannedFiles []UnscannedFile
}

// DiscoveryPlan captures the full skill-clustered layout of a local scan target.
type DiscoveryPlan struct {
	RootPath         string
	CanonicalRoot    string
	SingleFile       bool
	Skills           []DiscoveredSkill
	UnscannedFiles   []UnscannedFile
	SkippedLockfiles []string
}

var targetExtensions = map[string]string{
	".go":   "Go",
	".py":   "Python",
	".sh":   "Bash",
	".bash": "Bash",
	".zsh":  "Zsh",
	".js":   "JavaScript",
	".mjs":  "JavaScript",
	".cjs":  "JavaScript",
	".ts":   "TypeScript",
	".mts":  "TypeScript",
	".cts":  "TypeScript",
	".jsx":  "JavaScript",
	".tsx":  "TypeScript",
	".ps1":  "PowerShell",
	".bat":  "Batch",
	".cmd":  "Batch",
	".rb":   "Ruby",
	".pl":   "Perl",
	".php":  "PHP",
	".md":   "Markdown",
	".mdc":  "Markdown",
	".txt":  "Text",
	".json": "JSON",
	".yaml": "YAML",
	".yml":  "YAML",
	".toml": "TOML",
	".env":  "Dotenv",
}

var targetExactFilenames = map[string]string{
	"dockerfile":   "Dockerfile",
	"makefile":     "Makefile",
	"gnumakefile":  "Makefile",
	".cursorrules": "Markdown",
	".npmrc":       "Config",
	".pypirc":      "Config",
	".bashrc":      "Bash",
	".zshrc":       "Zsh",
	".env":         "Dotenv",
}

var lockfileNames = map[string]bool{
	"package-lock.json": true,
	"yarn.lock":         true,
	"pnpm-lock.yaml":    true,
	"cargo.lock":        true,
	"go.sum":            true,
}

var ignoredDirectories = map[string]bool{
	".git":         true,
	".svn":         true,
	".hg":          true,
	"node_modules": true,
	"vendor":       true,
	".venv":        true,
	"venv":         true,
	"__pycache__":  true,
	".idea":        true,
	".vscode":      true,
}

// containSymlink verifies that path resolves inside canonical realRoot without prefix-sibling
// escapes (/tmp/scan vs /tmp/scan-evil) or macOS /var -> /private/var symlink mismatch.
func containSymlink(realRoot, targetPath string) (string, error) {
	resolved, err := filepath.EvalSymlinks(targetPath)
	if err != nil {
		return "", fmt.Errorf("resolve symlink %s: %w", targetPath, err)
	}
	rel, err := filepath.Rel(realRoot, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %s", errSymlinkEscapesRoot, targetPath)
	}
	return resolved, nil
}

// DiscoverTarget walks a local file or directory using context.Background().
func DiscoverTarget(root string) (*DiscoveryPlan, error) {
	return DiscoverTargetContext(context.Background(), root)
}

// DiscoverTargetContext walks a local file or directory, enforces symlink containment, detects
// binaries and un-extracted archives, and clusters files into Skill units (plus _shared).
func DiscoverTargetContext(ctx context.Context, root string) (*DiscoveryPlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve target root: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("canonicalize target root %s: %w", root, err)
	}
	rootInfo, err := os.Stat(realRoot)
	if err != nil {
		return nil, fmt.Errorf("stat target %s: %w", root, err)
	}

	plan := &DiscoveryPlan{
		RootPath:         root,
		CanonicalRoot:    realRoot,
		SingleFile:       !rootInfo.IsDir(),
		UnscannedFiles:   make([]UnscannedFile, 0),
		SkippedLockfiles: make([]string, 0),
	}

	var walkedFiles []DiscoveredFile
	visitedDirs := make(map[string]bool)
	visitedFiles := make(map[string]bool)

	if !rootInfo.IsDir() {
		baseName := filepath.Base(realRoot)
		unscanned := make([]UnscannedFile, 0)
		if !rootInfo.Mode().IsRegular() {
			unscanned = append(unscanned, UnscannedFile{
				FilePath: baseName,
				Reason:   "non_regular_file",
				Skill:    baseName,
			})
		} else {
			f, skippedLock, unscannedReason, ok := classifyFile(realRoot, baseName, rootInfo)
			if unscannedReason != "" {
				unscanned = append(unscanned, UnscannedFile{
					FilePath: baseName,
					Reason:   unscannedReason,
					Skill:    baseName,
				})
			} else if skippedLock != "" {
				plan.SkippedLockfiles = append(plan.SkippedLockfiles, skippedLock)
			} else if ok {
				walkedFiles = append(walkedFiles, f)
			}
		}
		plan.UnscannedFiles = unscanned
		plan.Skills = []DiscoveredSkill{
			{
				Name:           baseName,
				RootPath:       ".",
				Manifest:       baseName,
				Files:          walkedFiles,
				UnscannedFiles: unscanned,
			},
		}
		return plan, nil
	}

	totalCount := 0
	if err := walkSafeDir(ctx, realRoot, realRoot, "", 0, &totalCount, visitedDirs, visitedFiles, &walkedFiles, &plan.UnscannedFiles, &plan.SkippedLockfiles); err != nil {
		return nil, fmt.Errorf("walk directory %s: %w", root, err)
	}

	sort.Strings(plan.SkippedLockfiles)
	clusterDiscoveredFiles(plan, walkedFiles)
	return plan, nil
}

func walkSafeDir(
	ctx context.Context,
	realRoot string,
	canonicalDir string,
	relPrefix string,
	depth int,
	totalCount *int,
	visitedDirs map[string]bool,
	visitedFiles map[string]bool,
	files *[]DiscoveredFile,
	unscanned *[]UnscannedFile,
	skippedLocks *[]string,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > maxDiscoveryDepth {
		repPath := relPrefix
		if repPath == "" {
			repPath = "."
		}
		*unscanned = append(*unscanned, UnscannedFile{FilePath: repPath, Reason: "directory_depth_limit"})
		return nil
	}
	if visitedDirs[canonicalDir] {
		return nil
	}
	visitedDirs[canonicalDir] = true

	entries, err := os.ReadDir(canonicalDir)
	if err != nil {
		if relPrefix == "" {
			return err
		}
		reason := "directory_read_error"
		if os.IsPermission(err) {
			reason = "permission_denied"
		}
		*unscanned = append(*unscanned, UnscannedFile{FilePath: relPrefix, Reason: reason})
		return nil
	}

	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := entry.Name()
		fullPath := filepath.Join(canonicalDir, name)
		relSlash := name
		if relPrefix != "" {
			relSlash = relPrefix + "/" + name
		}

		entryType := entry.Type()
		isSymlink := entryType&os.ModeSymlink != 0

		// Fast path for non-symlink ignored directories without extra stat/symlink calls.
		if !isSymlink && entry.IsDir() && ignoredDirectories[name] {
			continue
		}

		targetPath := fullPath
		var targetInfo os.FileInfo
		if isSymlink {
			resolved, symErr := containSymlink(realRoot, fullPath)
			if symErr != nil {
				reason := "symlink_error"
				switch {
				case errors.Is(symErr, errSymlinkEscapesRoot):
					reason = "symlink_escapes_root"
				case errors.Is(symErr, os.ErrNotExist):
					reason = "broken_symlink"
				case errors.Is(symErr, os.ErrPermission):
					reason = "symlink_permission_denied"
				}
				*unscanned = append(*unscanned, UnscannedFile{FilePath: relSlash, Reason: reason})
				continue
			}
			st, stErr := os.Stat(resolved)
			if stErr != nil {
				reason := "broken_symlink"
				if errors.Is(stErr, os.ErrPermission) {
					reason = "symlink_permission_denied"
				}
				*unscanned = append(*unscanned, UnscannedFile{FilePath: relSlash, Reason: reason})
				continue
			}
			targetPath = resolved
			targetInfo = st
		} else {
			st, stErr := entry.Info()
			if stErr != nil {
				*unscanned = append(*unscanned, UnscannedFile{FilePath: relSlash, Reason: "stat_error"})
				continue
			}
			targetInfo = st
		}

		if targetInfo.IsDir() {
			if ignoredDirectories[name] || ignoredDirectories[filepath.Base(targetPath)] {
				continue
			}
			if err := walkSafeDir(ctx, realRoot, targetPath, relSlash, depth+1, totalCount, visitedDirs, visitedFiles, files, unscanned, skippedLocks); err != nil {
				return err
			}
			continue
		}

		if targetInfo.Mode()&fs.ModeType != 0 {
			continue // skip pipes, sockets, device files
		}

		// Deduplicate symlinked regular files targeting the same canonical file.
		if visitedFiles[targetPath] {
			continue
		}
		visitedFiles[targetPath] = true

		if *totalCount >= maxDiscoveredFiles {
			*unscanned = append(*unscanned, UnscannedFile{FilePath: relSlash, Reason: "file_count_limit_exceeded"})
			continue
		}
		*totalCount++

		f, lockName, unscannedReason, ok := classifyFile(targetPath, relSlash, targetInfo)
		if unscannedReason != "" {
			*unscanned = append(*unscanned, UnscannedFile{FilePath: relSlash, Reason: unscannedReason})
			continue
		}
		if lockName != "" {
			*skippedLocks = append(*skippedLocks, lockName)
			continue
		}
		if ok {
			f.FullPath = targetPath
			*files = append(*files, f)
		}
	}
	return nil
}

func classifyFile(fullPath, relSlash string, info os.FileInfo) (DiscoveredFile, string, string, bool) {
	baseLower := strings.ToLower(filepath.Base(relSlash))
	if lockfileNames[baseLower] {
		return DiscoveredFile{}, relSlash, "", false
	}

	if isArch, archType := checkOpaqueArchiveByName(fullPath); isArch {
		return DiscoveredFile{
			FullPath:     fullPath,
			RelPath:      relSlash,
			Kind:         FileKindArchive,
			ArtifactType: archType,
			Size:         info.Size(),
		}, "", "", true
	}

	ext := strings.ToLower(filepath.Ext(baseLower))
	if opaqueBinaryExtensions[ext] {
		return DiscoveredFile{
			FullPath:     fullPath,
			RelPath:      relSlash,
			Kind:         FileKindBinary,
			ArtifactType: fmt.Sprintf("Extension %s", ext),
			Size:         info.Size(),
		}, "", "", true
	}

	// Read file header once onto stack buffer (512 bytes) for archive magic, binary magic, and shebang detection.
	var hdrBuf [512]byte
	var hdr []byte
	if info.Size() > 0 || ext == "" {
		n, err := readFileHeaderInto(fullPath, hdrBuf[:])
		if err != nil {
			reason := "file_open_error"
			if os.IsPermission(err) {
				reason = "permission_denied"
			}
			return DiscoveredFile{}, "", reason, false
		}
		hdr = hdrBuf[:n]
	}

	// Check opaque archives FIRST before binary heuristics so compressed streams trigger HIGH opaque_archive.
	if isArch, archType := checkOpaqueArchiveHeader(fullPath, info.Size(), hdr); isArch {
		return DiscoveredFile{
			FullPath:     fullPath,
			RelPath:      relSlash,
			Kind:         FileKindArchive,
			ArtifactType: archType,
			Size:         info.Size(),
		}, "", "", true
	}

	if isBin, binType := checkOpaqueBinaryHeader(fullPath, info.Size(), hdr); isBin {
		return DiscoveredFile{
			FullPath:     fullPath,
			RelPath:      relSlash,
			Kind:         FileKindBinary,
			ArtifactType: binType,
			Size:         info.Size(),
		}, "", "", true
	}

	lang, ok := detectTargetLanguageWithHeader(baseLower, ext, hdr)
	if !ok {
		return DiscoveredFile{}, "", "", false
	}

	return DiscoveredFile{
		FullPath: fullPath,
		RelPath:  relSlash,
		Language: lang,
		Kind:     FileKindText,
		Size:     info.Size(),
	}, "", "", true
}

func detectTargetLanguageWithHeader(baseLower, ext string, hdr []byte) (string, bool) {
	if lang, ok := targetExactFilenames[baseLower]; ok {
		return lang, true
	}
	if strings.HasPrefix(baseLower, ".env.") && !strings.HasSuffix(baseLower, ".example") && !strings.HasSuffix(baseLower, ".template") {
		return "Dotenv", true
	}
	if lang, ok := targetExtensions[ext]; ok {
		return lang, true
	}
	if ext == "" && len(hdr) >= 2 && hdr[0] == '#' && hdr[1] == '!' {
		if lang := detectShebangFromHeader(hdr); lang != "" {
			return lang, true
		}
	}
	return "", false
}

func detectShebangFromHeader(header []byte) string {
	n := len(header)
	if n > 128 {
		n = 128
	}
	line := string(header[:n])
	if idx := strings.IndexByte(line, '\n'); idx >= 0 {
		line = line[:idx]
	}
	lower := strings.ToLower(line)
	switch {
	case strings.Contains(lower, "python"):
		return "Python"
	case strings.Contains(lower, "bash"):
		return "Bash"
	case strings.Contains(lower, "zsh"):
		return "Zsh"
	case strings.Contains(lower, "node"), strings.Contains(lower, "deno"), strings.Contains(lower, "bun"):
		return "JavaScript"
	case strings.Contains(lower, "ruby"):
		return "Ruby"
	case strings.Contains(lower, "perl"):
		return "Perl"
	case strings.Contains(lower, "php"):
		return "PHP"
	case strings.Contains(lower, "pwsh"), strings.Contains(lower, "powershell"):
		return "PowerShell"
	case strings.Contains(lower, "sh"):
		return "Bash"
	default:
		return "Script"
	}
}

type skillRootDef struct {
	name       string
	dirPrefix  string // directory path (e.g. "skills/git-helper") when owningDir is true
	singleFile string // exact file path when owningDir is false
	manifest   string
	owningDir  bool
}

func clusterDiscoveredFiles(plan *DiscoveryPlan, files []DiscoveredFile) {
	var roots []skillRootDef
	dirRoots := make(map[string]skillRootDef)

	// Pass 1: Directory-owning roots (SKILL.md / skill.md / .aisop/workflow.aisop.json)
	for _, f := range files {
		relLower := strings.ToLower(f.RelPath)
		baseLower := path.Base(relLower)
		dir := path.Dir(f.RelPath)
		switch {
		case baseLower == "skill.md":
			name := path.Base(dir)
			if dir == "." || name == "." {
				name = filepath.Base(plan.CanonicalRoot)
			}
			dirRoots[dir] = skillRootDef{name: name, dirPrefix: dir, manifest: f.RelPath, owningDir: true}
		case relLower == ".aisop/workflow.aisop.json" || strings.HasSuffix(relLower, "/.aisop/workflow.aisop.json"):
			parentDir := path.Dir(path.Dir(f.RelPath))
			if _, exists := dirRoots[parentDir]; !exists {
				name := path.Base(parentDir)
				if parentDir == "." || name == "." {
					name = filepath.Base(plan.CanonicalRoot)
				}
				dirRoots[parentDir] = skillRootDef{name: name, dirPrefix: parentDir, manifest: f.RelPath, owningDir: true}
			}
		}
	}

	// Pass 2: Subdir-owning manifests (.cursorrules / mcp.json / .mcp.json) when inside a subdir not covered by Pass 1
	for _, f := range files {
		baseLower := strings.ToLower(path.Base(f.RelPath))
		dir := path.Dir(f.RelPath)
		if dir != "." && (baseLower == ".cursorrules" || baseLower == "mcp.json" || baseLower == ".mcp.json") {
			if !hasEnclosingDirRoot(dir, dirRoots) {
				dirRoots[dir] = skillRootDef{name: path.Base(dir), dirPrefix: dir, manifest: f.RelPath, owningDir: true}
			}
		}
	}

	for _, d := range dirRoots {
		roots = append(roots, d)
	}

	// Pass 3: Standalone single-file manifests not enclosed by any directory root
	singleRoots := make(map[string]string)
	for _, f := range files {
		dir := path.Dir(f.RelPath)
		if hasEnclosingDirRoot(dir, dirRoots) {
			continue
		}
		if name, isStandalone := standaloneSkillName(f.RelPath); isStandalone {
			roots = append(roots, skillRootDef{
				name:       name,
				singleFile: f.RelPath,
				manifest:   f.RelPath,
				owningDir:  false,
			})
		}
	}

	// If no skill manifests exist at all, treat entire directory as one cohesive Skill cluster.
	if len(roots) == 0 {
		name := filepath.Base(plan.CanonicalRoot)
		if name == "" || name == "." {
			name = "target"
		}
		plan.Skills = []DiscoveredSkill{
			{
				Name:           name,
				RootPath:       ".",
				Files:          files,
				UnscannedFiles: makeUnscannedSlice(plan.UnscannedFiles),
			},
		}
		return
	}

	// Disambiguate colliding skill names deterministically before sorting/indexing.
	nameCounts := make(map[string]int, len(roots))
	for _, r := range roots {
		nameCounts[r.name]++
	}
	for i := range roots {
		if nameCounts[roots[i].name] > 1 {
			if roots[i].owningDir {
				roots[i].name = roots[i].dirPrefix
				dirRoots[roots[i].dirPrefix] = roots[i]
			} else {
				roots[i].name = roots[i].singleFile
			}
		}
		if !roots[i].owningDir {
			singleRoots[roots[i].singleFile] = roots[i].name
		}
	}

	// Sort deterministically with tie-breakers.
	sort.Slice(roots, func(i, j int) bool {
		if roots[i].owningDir != roots[j].owningDir {
			return !roots[i].owningDir
		}
		if len(roots[i].dirPrefix) != len(roots[j].dirPrefix) {
			return len(roots[i].dirPrefix) > len(roots[j].dirPrefix)
		}
		if roots[i].dirPrefix != roots[j].dirPrefix {
			return roots[i].dirPrefix < roots[j].dirPrefix
		}
		if roots[i].singleFile != roots[j].singleFile {
			return roots[i].singleFile < roots[j].singleFile
		}
		return roots[i].name < roots[j].name
	})

	buckets := make(map[string]*DiscoveredSkill, len(roots)+1)
	order := make([]string, 0, len(roots)+1)
	ensureBucket := func(name, rootPath, manifest string) *DiscoveredSkill {
		if b, ok := buckets[name]; ok {
			return b
		}
		b := &DiscoveredSkill{
			Name:           name,
			RootPath:       rootPath,
			Manifest:       manifest,
			UnscannedFiles: make([]UnscannedFile, 0),
		}
		buckets[name] = b
		order = append(order, name)
		return b
	}

	for _, r := range roots {
		rp := r.dirPrefix
		if !r.owningDir {
			rp = r.singleFile
		}
		ensureBucket(r.name, rp, r.manifest)
	}

	// O(F * depth) zero-allocation ancestor lookup.
	matchSkill := func(relSlash string) string {
		if name, ok := singleRoots[relSlash]; ok {
			return name
		}
		cur := path.Dir(relSlash)
		for cur != "" && cur != "/" {
			if r, ok := dirRoots[cur]; ok {
				return r.name
			}
			if cur == "." {
				break
			}
			next := path.Dir(cur)
			if next == cur {
				break
			}
			cur = next
		}
		return "_shared"
	}

	for _, f := range files {
		skillName := matchSkill(f.RelPath)
		if skillName == "_shared" {
			ensureBucket("_shared", ".", "")
		}
		buckets[skillName].Files = append(buckets[skillName].Files, f)
	}

	for idx, u := range plan.UnscannedFiles {
		skillName := matchSkill(u.FilePath)
		if skillName == "_shared" {
			ensureBucket("_shared", ".", "")
		}
		plan.UnscannedFiles[idx].Skill = skillName
		buckets[skillName].UnscannedFiles = append(buckets[skillName].UnscannedFiles, plan.UnscannedFiles[idx])
	}

	sort.Slice(order, func(i, j int) bool {
		if order[i] == "_shared" {
			return false
		}
		if order[j] == "_shared" {
			return true
		}
		return order[i] < order[j]
	})

	plan.Skills = make([]DiscoveredSkill, 0, len(order))
	for _, name := range order {
		plan.Skills = append(plan.Skills, *buckets[name])
	}
}

func makeUnscannedSlice(src []UnscannedFile) []UnscannedFile {
	if len(src) == 0 {
		return make([]UnscannedFile, 0)
	}
	out := make([]UnscannedFile, len(src))
	copy(out, src)
	return out
}

func hasEnclosingDirRoot(dir string, dirRoots map[string]skillRootDef) bool {
	if _, ok := dirRoots["."]; ok {
		return true
	}
	cur := dir
	for cur != "." && cur != "" && cur != "/" {
		if _, ok := dirRoots[cur]; ok {
			return true
		}
		parent := path.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return false
}

func standaloneSkillName(relSlash string) (string, bool) {
	lower := strings.ToLower(relSlash)
	base := path.Base(relSlash)
	baseLower := strings.ToLower(base)

	switch {
	case strings.HasPrefix(lower, ".claude/commands/") && strings.HasSuffix(baseLower, ".md"):
		return strings.TrimSuffix(base, path.Ext(base)), true
	case strings.HasPrefix(lower, ".claude/agents/") && strings.HasSuffix(baseLower, ".md"):
		return strings.TrimSuffix(base, path.Ext(base)), true
	case strings.HasPrefix(lower, ".cursor/rules/") && (strings.HasSuffix(baseLower, ".mdc") || strings.HasSuffix(baseLower, ".md")):
		return strings.TrimSuffix(base, path.Ext(base)), true
	case baseLower == "claude.md" || baseLower == "agents.md" || baseLower == "gemini.md" || baseLower == ".cursorrules" || baseLower == "mcp.json" || baseLower == ".mcp.json":
		return base, true
	case lower == ".github/copilot-instructions.md":
		return base, true
	default:
		return "", false
	}
}
