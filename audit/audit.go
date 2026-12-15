package audit

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const MaxScore = 6

type Rule struct {
	Header string
	Advice string
}

var rules = []Rule{
	{Header: "Content-Security-Policy", Advice: "restrict script and style sources"},
	{Header: "Strict-Transport-Security", Advice: "add max-age and includeSubDomains"},
	{Header: "X-Content-Type-Options", Advice: "set to nosniff"},
	{Header: "X-Frame-Options", Advice: "set to DENY or SAMEORIGIN"},
	{Header: "Referrer-Policy", Advice: "use strict-origin-when-cross-origin or no-referrer"},
	{Header: "Permissions-Policy", Advice: "disable unused browser features"},
}

type Finding struct {
	Header  string `json:"header"`
	Present bool   `json:"present"`
	Value   string `json:"value,omitempty"`
	Score   int    `json:"score"`
	Advice  string `json:"advice"`
}

type Report struct {
	URL      string    `json:"url"`
	Score    int       `json:"score"`
	MaxScore int       `json:"max_score"`
	Grade    string    `json:"grade"`
	Findings []Finding `json:"findings"`
	Error    string    `json:"error,omitempty"`
}

func Check(ctx context.Context, client *http.Client, rawURL string) Report {
	report := Report{
		URL:      rawURL,
		MaxScore: MaxScore,
		Grade:    "F",
		Findings: make([]Finding, 0, len(rules)),
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		report.Error = "invalid url"
		return report
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		report.Error = "unsupported scheme"
		return report
	}
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		report.Error = err.Error()
		return report
	}
	req.Header.Set("User-Agent", "hadit/0.1")
	resp, err := client.Do(req)
	if err != nil {
		report.Error = err.Error()
		return report
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	score := 0
	for _, rule := range rules {
		value := strings.TrimSpace(resp.Header.Get(rule.Header))
		present := value != ""
		points := 0
		if present {
			points = 1
			score++
		}
		report.Findings = append(report.Findings, Finding{
			Header:  rule.Header,
			Present: present,
			Value:   value,
			Score:   points,
			Advice:  rule.Advice,
		})
	}
	report.Score = score
	report.Grade = Grade(score)
	return report
}

func Grade(score int) string {
	switch {
	case score >= 5:
		return "A"
	case score == 4:
		return "B"
	case score == 3:
		return "C"
	case score == 2:
		return "D"
	case score == 1:
		return "E"
	default:
		return "F"
	}
}
