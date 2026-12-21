// Command bench compares Parda with other detectors on made-up telemetry.
// See README.md for how to run it and how far to trust the numbers.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"regexp"
	"time"

	"github.com/Kshitiz1403/parda/detect"
	"github.com/hoophq/alcatraz"
	"github.com/hoophq/alcatraz/entities"
)

// tool finds Aadhaar numbers, PANs and card numbers. It returns spans of value.
type tool struct {
	name string
	find func(key, value string) []Span
}

func parda(key, value string) (out []Span) {
	for _, m := range detect.FindAttr(key, value) {
		if m.Confidence >= detect.Medium { // the default policy
			out = append(out, Span{string(m.Kind), m.Start, m.End})
		}
	}
	return out
}

// The other tools take plain text, so they get the key as part of it.
func withKey(find func(text string) []Span) func(key, value string) []Span {
	return func(key, value string) (out []Span) {
		shift := len(key) + 2
		for _, s := range find(key + ": " + value) {
			if s.Start >= shift {
				out = append(out, Span{s.Kind, s.Start - shift, s.End - shift})
			}
		}
		return out
	}
}

func newAlcatraz() func(string) []Span {
	engine := alcatraz.NewEngine()
	options := alcatraz.Options{Entities: []string{entities.INAadhaar, entities.INPAN, entities.CreditCard}}
	kinds := map[string]string{entities.INAadhaar: "aadhaar", entities.INPAN: "pan", entities.CreditCard: "card"}
	return func(text string) (out []Span) {
		for _, r := range engine.Analyze(text, options) {
			out = append(out, Span{kinds[r.EntityType], r.Start, r.End})
		}
		return out
	}
}

// patterns is what a list of blocked values without validation can do, as in
// the redaction processor of the OpenTelemetry Collector.
func patterns(text string) (out []Span) {
	for kind, re := range blocked {
		for _, m := range re.FindAllStringIndex(text, -1) {
			out = append(out, Span{kind, m[0], m[1]})
		}
	}
	return out
}

var blocked = map[string]*regexp.Regexp{
	"aadhaar": regexp.MustCompile(`\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b`),
	"pan":     regexp.MustCompile(`\b[A-Z]{5}\d{4}[A-Z]\b`),
	"card":    regexp.MustCompile(`\b(?:4\d{3}|5[1-5]\d{2}|6\d{3}|3[47]\d{2}|8[12]\d{2})[ -]?\d{4}[ -]?\d{4}[ -]?\d{3,4}\b`),
}

type score struct{ planted, found, clean, flagged int }

func main() {
	write := flag.String("write", "", "write the corpus to this file and stop")
	presidio := flag.String("presidio", "", "output of presidio.py for the same corpus")
	flag.Parse()

	records := corpus(1, 1000)
	if *write != "" {
		if err := writeLines(*write, records); err != nil {
			log.Fatal(err)
		}
		return
	}

	tools := []tool{
		{"Parda", parda},
		{"alcatraz", withKey(newAlcatraz())},
		{"patterns only", withKey(patterns)},
	}
	results := make([]map[string]*score, 0, 4)
	speeds := []string{}
	for _, t := range tools {
		found := make([][]Span, len(records))
		passes := 0
		begin := time.Now()
		for time.Since(begin) < 2*time.Second { // one pass is too short to time
			for i, r := range records {
				found[i] = t.find(r.Key, r.Value)
			}
			passes++
		}
		speeds = append(speeds, perRecord(time.Since(begin), passes*len(records)))
		results = append(results, grade(records, found))
	}
	if *presidio != "" {
		found, seconds, err := readPresidio(*presidio)
		if err != nil || len(found) != len(records) {
			log.Fatalf("%s: %d records, %v", *presidio, len(found), err)
		}
		tools = append(tools, tool{name: "Presidio"})
		speeds = append(speeds, perRecord(time.Duration(seconds*float64(time.Second)), len(records)))
		results = append(results, grade(records, found))
	}

	header, line := "| |", "| --- |"
	for _, t := range tools {
		header += " " + t.name + " |"
		line += " ---: |"
	}
	table := func(title string, cell func(*score) string) {
		fmt.Printf("\n%s\n\n%s\n%s\n", title, header, line)
		seen := map[string]bool{}
		for _, t := range templates {
			if seen[t[0]] || cell(results[0][t[0]]) == "" {
				continue
			}
			seen[t[0]] = true
			fmt.Printf("| %s |", t[0])
			for _, r := range results {
				fmt.Printf(" %s |", cell(r[t[0]]))
			}
			fmt.Println()
		}
	}
	percent := func(n, of int) string {
		if of == 0 {
			return ""
		}
		return fmt.Sprintf("%.1f%%", 100*float64(n)/float64(of))
	}
	table("Sensitive values found (higher is better)", func(s *score) string { return percent(s.found, s.planted) })
	table("Harmless records flagged (lower is better)", func(s *score) string { return percent(s.flagged, s.clean) })
	fmt.Printf("\nTime per record, one core\n\n%s\n%s\n| |", header, line)
	for _, s := range speeds {
		fmt.Printf(" %s |", s)
	}
	fmt.Println()
}

// grade counts a planted value as found when one span of any kind covers it,
// since it would be redacted either way.
func grade(records []Record, found [][]Span) map[string]*score {
	out := map[string]*score{}
	for i, r := range records {
		s := out[r.Source]
		if s == nil {
			s = &score{}
			out[r.Source] = s
		}
		for _, want := range r.Values {
			s.planted++
			for _, got := range found[i] {
				if got.Start <= want.Start && got.End >= want.End {
					s.found++
					break
				}
			}
		}
		if len(r.Values) == 0 {
			s.clean++
			if len(found[i]) > 0 {
				s.flagged++
			}
		}
	}
	return out
}

func perRecord(d time.Duration, n int) string {
	return fmt.Sprintf("%.2f µs", float64(d.Nanoseconds())/float64(n)/1000)
}

func writeLines(path string, records []Record) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	for _, r := range records {
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return f.Close()
}

func readPresidio(path string) (found [][]Span, seconds float64, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	var out struct {
		Seconds float64  `json:"seconds"`
		Found   [][]Span `json:"found"`
	}
	err = json.Unmarshal(raw, &out)
	return out.Found, out.Seconds, err
}
