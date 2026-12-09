package config

import (
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

// reloadDebounce collapses the burst of events editors emit for a single save.
const reloadDebounce = 500 * time.Millisecond

// ConfigWatcher monitors configuration file changes using fsnotify.
//
// It watches the config file's parent directory rather than the file itself. Watching the file binds to
// its inode, so atomic saves (write temp + rename, used by editors and deploy tooling) and Kubernetes
// ConfigMap updates (an atomic swap of the ..data symlink) would silently end hot-reload after the first
// change on inotify-based platforms.
type ConfigWatcher struct {
	provider   *YAMLConfigProvider
	watcher    *fsnotify.Watcher
	mu         sync.Mutex
	lastReload time.Time
	resolved   string // symlink-free path of the config file at the last observed state
}

// NewConfigWatcher initializes a watcher for the config file.
func NewConfigWatcher(provider *YAMLConfigProvider) (*ConfigWatcher, error) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}
	return &ConfigWatcher{
		provider: provider,
		watcher:  watcher,
	}, nil
}

// Watch starts listening for filesystem events in a background goroutine and invokes onChange when a reload happens.
func (w *ConfigWatcher) Watch(onChange func(*Config)) error {
	target, err := filepath.Abs(w.provider.filePath)
	if err != nil {
		w.watcher.Close()
		return err
	}
	target = filepath.Clean(target)

	// Watch the parent directory so renames and symlink swaps of the config file keep being observed.
	if err := w.watcher.Add(filepath.Dir(target)); err != nil {
		w.watcher.Close()
		return err
	}
	w.mu.Lock()
	w.resolved = resolveConfigPath(target)
	w.mu.Unlock()

	go func() {
		for {
			select {
			case event, ok := <-w.watcher.Events:
				if !ok {
					return
				}
				// Watch for modifications or creations (atomic saves surface as Create on the target name)
				if !event.Has(fsnotify.Write) && !event.Has(fsnotify.Create) {
					continue
				}

				resolved := resolveConfigPath(target)
				w.mu.Lock()
				relevant := filepath.Clean(event.Name) == target
				// Kubernetes ConfigMap: the config name never changes, only what it resolves to.
				if !relevant && resolved != "" && resolved != w.resolved {
					relevant = true
				}
				if !relevant {
					w.mu.Unlock()
					continue
				}
				// Debounce multiple rapid events from editors
				if time.Since(w.lastReload) < reloadDebounce {
					w.mu.Unlock()
					continue
				}
				w.lastReload = time.Now()
				if resolved != "" {
					w.resolved = resolved
				}
				w.mu.Unlock()

				slog.Info("Configuration change detected on filesystem", slog.String("file", event.Name))
				cfg, err := w.provider.Load()
				if err != nil {
					slog.Warn("Error loading updated configuration (retaining active config)", slog.String("error", err.Error()))
					continue
				}

				// Invoke reload callback
				onChange(cfg)
			case err, ok := <-w.watcher.Errors:
				if !ok {
					return
				}
				slog.Error("Filesystem watcher error", slog.String("error", err.Error()))
			}
		}
	}()

	return nil
}

// resolveConfigPath returns the symlink-free path of the config file, or "" when it cannot be resolved
// (for example mid-swap), in which case callers keep their previous state.
func resolveConfigPath(target string) string {
	resolved, err := filepath.EvalSymlinks(target)
	if err != nil {
		return ""
	}
	return resolved
}

// Close stops the fsnotify watcher.
func (w *ConfigWatcher) Close() error {
	return w.watcher.Close()
}
