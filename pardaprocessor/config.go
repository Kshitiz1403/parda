package pardaprocessor

import (
	"go.opentelemetry.io/collector/config/configopaque"

	"github.com/Kshitiz1403/parda/detect"
	"github.com/Kshitiz1403/parda/redact"
)

// Config is the configuration of the processor. See [redact.Policy] for what
// each setting means.
type Config struct {
	// Actions sets the action for each kind of value. Kinds left out keep the
	// action from [redact.DefaultPolicy].
	Actions map[detect.Kind]redact.Action `mapstructure:"actions"`

	// Keys sets the action for the whole value of an attribute.
	Keys map[string]redact.Action `mapstructure:"keys"`

	// MinConfidence is the lowest confidence to act on.
	MinConfidence detect.Confidence `mapstructure:"min_confidence"`

	// HashKey is the secret for the hash action, at least 32 bytes.
	HashKey configopaque.String `mapstructure:"hash_key"`

	// prevent unkeyed literal initialization
	_ struct{}
}

// Validate reports a policy that can't be used, so that the Collector refuses
// to start instead of letting data through.
func (c *Config) Validate() error {
	_, err := c.redactor()
	return err
}

func (c *Config) redactor() (*redact.Redactor, error) {
	return redact.New(redact.Policy{
		Kinds:         c.Actions,
		Keys:          c.Keys,
		MinConfidence: c.MinConfidence,
		HashKey:       []byte(c.HashKey),
	})
}
