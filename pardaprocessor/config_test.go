package pardaprocessor

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/confmap/confmaptest"

	"github.com/Kshitiz1403/parda/detect"
	"github.com/Kshitiz1403/parda/redact"
)

func load(t *testing.T, name string) (*Config, error) {
	t.Helper()
	all, err := confmaptest.LoadConf("testdata/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	sub, err := all.Sub(name)
	if err != nil {
		t.Fatal(err)
	}
	cfg := createDefaultConfig().(*Config)
	if err := sub.Unmarshal(cfg); err != nil {
		return nil, err
	}
	return cfg, confmap.Validate(cfg)
}

func TestConfig(t *testing.T) {
	got, err := load(t, "parda")
	if err != nil || !reflect.DeepEqual(got, createDefaultConfig()) {
		t.Errorf("an empty section gave %+v, %v", got, err)
	}

	got, err = load(t, "parda/full")
	want := &Config{
		Actions: map[detect.Kind]redact.Action{
			detect.PAN: redact.Hash, detect.APIKey: redact.Drop,
			detect.Aadhaar: redact.Mask, detect.Card: redact.Mask, // from the default policy
		},
		Keys:          map[string]redact.Action{"password": redact.Redact, "user.phone": redact.Mask, "merchant_id": redact.Keep},
		MinConfidence: detect.High,
		HashKey:       "0123456789abcdef0123456789abcdef",
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, %v\nwant %+v", got, err, want)
	}
	if s := fmt.Sprintf("%v %+v", got, got); strings.Contains(s, "0123456789abcdef") {
		t.Errorf("printing the configuration shows the hash key: %s", s)
	}
}

// A mistake in the policy must stop the Collector from starting.
func TestConfigErrors(t *testing.T) {
	for name, want := range map[string]string{
		"parda/unknown_kind":       `unknown kind "adhaar"`,
		"parda/unknown_action":     `unknown action "maks"`,
		"parda/unknown_setting":    "invalid keys: action",
		"parda/unknown_confidence": `unknown confidence "certain"`,
		"parda/hash_without_key":   "HashKey of at least 32 bytes",
	} {
		if _, err := load(t, name); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got error %v, want one with %q", name, err, want)
		}
	}
}
