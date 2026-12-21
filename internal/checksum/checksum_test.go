package checksum

import "testing"

func TestVerhoeff(t *testing.T) {
	for digits, want := range map[string]bool{
		"2363":         true, // worked example from the Wikipedia article
		"312345678909": true, // Presidio's Aadhaar test values
		"399876543211": true,
		"400123456787": true,
		"123456789012": false,
		"":             false,
	} {
		if got := Verhoeff([]byte(digits)); got != want {
			t.Errorf("Verhoeff(%q) = %v, want %v", digits, got, want)
		}
	}
}

func TestLuhn(t *testing.T) {
	for digits, want := range map[string]bool{
		"4111111111111111": true, // public test cards
		"378282246310005":  true,
		"30569309025904":   true,
		"4111111111111112": false,
		"0":                false,
		"":                 false,
	} {
		if got := Luhn([]byte(digits)); got != want {
			t.Errorf("Luhn(%q) = %v, want %v", digits, got, want)
		}
	}
}

// Both schemes promise to catch any single wrong digit, so exactly one of the
// ten possible last digits may pass.
func TestExactlyOneCheckDigitPasses(t *testing.T) {
	body := []byte("31234567890")
	for name, scheme := range map[string]struct {
		valid func([]byte) bool
		digit func([]byte) byte
	}{
		"verhoeff": {Verhoeff, VerhoeffDigit},
		"luhn":     {Luhn, LuhnDigit},
	} {
		for d := byte('0'); d <= '9'; d++ {
			full := append(append([]byte{}, body...), d)
			if got, want := scheme.valid(full), d == scheme.digit(body); got != want {
				t.Errorf("%s: %s valid = %v, want %v", name, full, got, want)
			}
		}
	}
}
