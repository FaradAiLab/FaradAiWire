package config

import "testing"

func TestDiscoveryConfig_GetEffectiveOllamaURL_ContainerAware(t *testing.T) {
	orig := isRunningInContainer
	defer func() { isRunningInContainer = orig }()

	t.Setenv("FARADAI_WIRE_GUARD_OLLAMA_URL", "")

	isRunningInContainer = func() bool { return false }
	if got := (DiscoveryConfig{}).GetEffectiveOllamaURL(); got != "http://127.0.0.1:11434" {
		t.Errorf("native host default = %q, want %q", got, "http://127.0.0.1:11434")
	}

	isRunningInContainer = func() bool { return true }
	if got := (DiscoveryConfig{}).GetEffectiveOllamaURL(); got != "http://host.docker.internal:11434" {
		t.Errorf("container default = %q, want %q", got, "http://host.docker.internal:11434")
	}

	if got := (DiscoveryConfig{OllamaURL: "http://custom:11434/"}).GetEffectiveOllamaURL(); got != "http://custom:11434" {
		t.Errorf("explicit OllamaURL inside container = %q, want %q", got, "http://custom:11434")
	}

	t.Setenv("FARADAI_WIRE_GUARD_OLLAMA_URL", "http://env-ollama:11434/")
	if got := (DiscoveryConfig{OllamaURL: "http://custom:11434"}).GetEffectiveOllamaURL(); got != "http://env-ollama:11434" {
		t.Errorf("env override inside container = %q, want %q", got, "http://env-ollama:11434")
	}
}
