package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/arema1989/hadit/audit"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hadit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	minScore := fs.Int("min-score", 3, "minimum passing score (0-6)")
	timeout := fs.Duration("timeout", 5*time.Second, "per-request timeout")
	if err := fs.Parse(normalizeArgs(args)); err != nil {
		return 2
	}
	if *minScore < 0 || *minScore > audit.MaxScore {
		fmt.Fprintln(stderr, fmt.Sprintf("min-score must be between 0 and %d", audit.MaxScore))
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: hadit urls.txt --min-score 3")
		return 2
	}
	urls, err := readURLs(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, "read urls:", err)
		return 2
	}
	if len(urls) == 0 {
		fmt.Fprintln(stderr, "no urls found")
		return 2
	}

	client := &http.Client{Timeout: *timeout}
	reports := make([]audit.Report, 0, len(urls))
	failed := false
	for _, raw := range urls {
		report := audit.Check(context.Background(), client, raw)
		reports = append(reports, report)
		if report.Score < *minScore {
			failed = true
		}
	}

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(reports); err != nil {
		fmt.Fprintln(stderr, "encode report:", err)
		return 2
	}
	if failed {
		return 1
	}
	return 0
}

func normalizeArgs(args []string) []string {
	flags := make([]string, 0, len(args))
	positional := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positional = append(positional, arg)
			continue
		}
		flags = append(flags, arg)
		if strings.Contains(arg, "=") {
			continue
		}
		switch arg {
		case "--min-score", "-min-score", "--timeout", "-timeout":
			if i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		}
	}
	return append(flags, positional...)
}

func readURLs(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var urls []string
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		urls = append(urls, line)
	}
	return urls, scanner.Err()
}
