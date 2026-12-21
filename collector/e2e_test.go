// Package collector tests a built Collector from the outside: telemetry goes in
// over OTLP, and nothing sensitive may reach the file that comes out.
package collector

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The sensitive parts of testdata/logs.json and testdata/traces.json.
var sensitive = []string{
	"3123 4567 8909", "3123%204567%208909", "312345678909", "399876543211", "400123456787", // Aadhaar
	"ABCPD1234Z",                                 // PAN
	"4111 1111 1111 1111", "5555 5555 5555 4444", // cards
	"9f8e7d6c5b4a3f2e", "5up3rs3cret", "eyJ", // bearer token, cookie, JWT
	"482113", "771204", "hunter2", // OTP as an attribute, OTP and password in a JSON body
}

// What engineers need to debug with, which has to survive.
var harmless = []string{
	"KYC failed for aadhaar", "ORD-83920174", "634512345673", "https://api.example.in/kyc",
	"5b8efff798038103d269b633813fc60c", "exception.message", "declined",
}

func TestEndToEnd(t *testing.T) {
	binary := os.Getenv("PARDA_COLLECTOR")
	if binary == "" {
		t.Skip("set PARDA_COLLECTOR to the path of a built Collector to run this test")
	}
	otlp, metrics := freeAddress(t), freeAddress(t)
	output := filepath.Join(t.TempDir(), "out.jsonl")
	_, metricsPort, _ := net.SplitHostPort(metrics)

	var log bytes.Buffer
	cmd := exec.Command(binary, "--config", "config.yaml")
	cmd.Env = append(os.Environ(), "OTLP_ENDPOINT="+otlp, "METRICS_PORT="+metricsPort, "OUTPUT="+output)
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			cmd.Process.Kill()
			cmd.Wait() // log is safe to read after this
		}
	}
	defer stop()

	post(t, "http://"+otlp+"/v1/logs", "testdata/logs.json")
	post(t, "http://"+otlp+"/v1/traces", "testdata/traces.json")

	var out string
	waitFor(t, "the output file", func() bool {
		b, _ := os.ReadFile(output)
		out = string(b)
		return strings.Contains(out, "resourceLogs") && strings.Contains(out, "resourceSpans")
	})
	var counts string
	waitFor(t, "the metrics", func() bool {
		res, err := http.Get("http://" + metrics + "/metrics")
		if err != nil {
			return false
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		counts = string(b)
		return strings.Contains(counts, "parda_findings")
	})
	stop()

	for name, text := range map[string]string{"output file": out, "Collector log": log.String(), "metrics": counts} {
		for _, s := range sensitive {
			if strings.Contains(text, s) {
				t.Errorf("the %s contains %q", name, s)
			}
		}
	}
	for _, s := range harmless {
		if !strings.Contains(out, s) {
			t.Errorf("the output lost %q", s)
		}
	}
	for _, line := range strings.Split(counts, "\n") {
		if strings.Contains(line, "parda_findings") && !strings.HasPrefix(line, "#") {
			t.Log(line)
		}
	}
	for _, want := range []string{`kind="aadhaar"`, `kind="card"`, `service="kyc-api"`, `service="payments-api"`} {
		if !strings.Contains(counts, want) {
			t.Errorf("the metrics lack %s", want)
		}
	}
}

func post(t *testing.T, url, path string) {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, url, func() bool { // the Collector may still be starting
		res, err := http.Post(url, "application/json", bytes.NewReader(body))
		if err != nil {
			return false
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(res.Body)
			t.Fatalf("%s: %s: %s", url, res.Status, b)
		}
		return true
	})
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for range 150 {
		if done() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("gave up waiting for %s", what)
}

func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return fmt.Sprintf("localhost:%d", l.Addr().(*net.TCPAddr).Port)
}
