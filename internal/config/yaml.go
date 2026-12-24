package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

var windowsPathRegex = regexp.MustCompile(`"([A-Za-z]:\\[^"\r\n]+)"`)

func sanitizeWindowsYAMLPaths(data []byte) []byte {
	return windowsPathRegex.ReplaceAllFunc(data, func(match []byte) []byte {
		return []byte(strings.ReplaceAll(string(match), `\`, `/`))
	})
}

// YAMLConfigProvider implements Provider for local YAML files.
type YAMLConfigProvider struct {
	filePath string
}

// NewYAMLConfigProvider creates a new YAMLConfigProvider for the given file path.
// If filePath is empty, discovery follows ADR-0062 precedence:
// ~/.faradaiwire/config.yaml (or $FARADAI_WIRE_HOME/config.yaml), then ./config.yaml,
// or auto-initializes the default standalone configuration.
func NewYAMLConfigProvider(filePath string) *YAMLConfigProvider {
	defaultPath := filepath.Join(DefaultFaradAiWireDir(), "config.yaml")
	if filePath == "" {
		if info, err := os.Stat(defaultPath); err == nil && !info.IsDir() {
			filePath = defaultPath
		} else if info, err := os.Stat("config.yaml"); err == nil && !info.IsDir() {
			filePath = "config.yaml"
		} else if createdPath, err := EnsureDefaultRuntimeConfig(); err == nil {
			filePath = createdPath
		} else {
			filePath = "config.yaml"
		}
	} else if filepath.Clean(filePath) == filepath.Clean(defaultPath) {
		if _, err := os.Stat(filePath); os.IsNotExist(err) {
			if createdPath, cErr := EnsureDefaultRuntimeConfig(); cErr == nil {
				filePath = createdPath
			}
		}
	}
	return &YAMLConfigProvider{filePath: filePath}
}

// Load reads and parses the YAML configuration file.
func (y *YAMLConfigProvider) Load() (*Config, error) {
	data, err := os.ReadFile(y.filePath)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		sanitized := sanitizeWindowsYAMLPaths(data)
		if retryErr := yaml.Unmarshal(sanitized, &cfg); retryErr == nil {
			if vErr := cfg.Validate(); vErr != nil {
				return nil, vErr
			}
			cfg.ConfigPath = y.filePath
			return &cfg, nil
		}
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cfg.ConfigPath = y.filePath

	return &cfg, nil
}

// Watch satisfies the Provider interface. Active filesystem monitoring is performed via ConfigWatcher.
func (y *YAMLConfigProvider) Watch(onChange func(*Config)) error {
	return nil
}

// GetFilePath returns the path to the active configuration file.
func (y *YAMLConfigProvider) GetFilePath() string {
	return y.filePath
}
