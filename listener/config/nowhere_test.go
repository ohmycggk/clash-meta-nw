package config

import (
	"encoding/json"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestNowhereUDPModeConfigKeys pins the udp-mode key on both Nowhere 3
// configuration structs. The inbound option layer validates the value, but the
// key has to survive decoding first, and a typo here would silently leave the
// feature at its socket default for YAML users.
func TestNowhereUDPModeConfigKeys(t *testing.T) {
	t.Run("yaml", func(t *testing.T) {
		var cfg struct {
			Portal NowhereServer `yaml:"portal"`
			Egress NowhereEgress `yaml:"egress"`
		}
		raw := []byte("portal:\n  udp-mode: target\negress:\n  udp-mode: socket\n")
		if err := yaml.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("yaml.Unmarshal: %v", err)
		}
		if cfg.Portal.UDPMode != "target" {
			t.Fatalf("portal udp-mode = %q, want %q", cfg.Portal.UDPMode, "target")
		}
		if cfg.Egress.UDPMode != "socket" {
			t.Fatalf("egress udp-mode = %q, want %q", cfg.Egress.UDPMode, "socket")
		}
	})

	t.Run("json", func(t *testing.T) {
		var cfg struct {
			Portal NowhereServer `json:"portal"`
			Egress NowhereEgress `json:"egress"`
		}
		raw := []byte(`{"portal":{"udp-mode":"socket"},"egress":{"udp-mode":"target"}}`)
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		if cfg.Portal.UDPMode != "socket" {
			t.Fatalf("portal udp-mode = %q, want %q", cfg.Portal.UDPMode, "socket")
		}
		if cfg.Egress.UDPMode != "target" {
			t.Fatalf("egress udp-mode = %q, want %q", cfg.Egress.UDPMode, "target")
		}
	})

	t.Run("omitted stays empty", func(t *testing.T) {
		var cfg struct {
			Portal NowhereServer `yaml:"portal"`
			Egress NowhereEgress `yaml:"egress"`
		}
		if err := yaml.Unmarshal([]byte("portal: {}\negress: {}\n"), &cfg); err != nil {
			t.Fatalf("yaml.Unmarshal: %v", err)
		}
		if cfg.Portal.UDPMode != "" || cfg.Egress.UDPMode != "" {
			t.Fatalf("omitted udp-mode decoded as %q/%q, want empty", cfg.Portal.UDPMode, cfg.Egress.UDPMode)
		}
	})
}
