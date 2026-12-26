package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/zhaizhoux/tofuvet/internal/analyzer"
)

// WriteTable renders a human-readable CLI report.
func WriteTable(w io.Writer, res analyzer.Result) error {
	if res.FilesScanned == 0 {
		_, err := fmt.Fprintln(w, "No OpenTofu/Terraform files (.tf, .tofu, .tfvars) found.")
		return err
	}
	if len(res.Findings) == 0 {
		_, err := fmt.Fprintf(w, "PASS: scanned %d HCL file(s), 0 issues found.\n", res.FilesScanned)
		return err
	}

	for _, f := range res.Findings {
		sev := strings.ToUpper(string(f.Severity))
		if _, err := fmt.Fprintf(w, "%-8s %-5s %s:%d  %s\n", sev, f.RuleID, f.File, f.Line, f.Message); err != nil {
			return err
		}
		if f.Fix != "" {
			if _, err := fmt.Fprintf(w, "         fix: %s\n", f.Fix); err != nil {
				return err
			}
		}
	}

	sum := res.Summarize()
	_, err := fmt.Fprintf(w, "\nSummary: %d file(s) scanned, %d issue(s) (critical=%d high=%d medium=%d low=%d)\n",
		res.FilesScanned, sum.Total, sum.Critical, sum.High, sum.Medium, sum.Low)
	return err
}

// JSONReport is the structured JSON output envelope.
type JSONReport struct {
	FilesScanned int                `json:"files_scanned"`
	Summary      analyzer.Summary   `json:"summary"`
	Findings     []analyzer.Finding `json:"findings"`
}

// WriteJSON renders results as indented JSON.
func WriteJSON(w io.Writer, res analyzer.Result) error {
	findings := res.Findings
	if findings == nil {
		findings = []analyzer.Finding{}
	}
	env := JSONReport{
		FilesScanned: res.FilesScanned,
		Summary:      res.Summarize(),
		Findings:     findings,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(env)
}

// WriteSARIF renders results as SARIF 2.1.0 for GitHub Code Scanning.
func WriteSARIF(w io.Writer, res analyzer.Result, version string) error {
	type sarifMessage struct {
		Text string `json:"text"`
	}
	type sarifRuleProps struct {
		Category string   `json:"category,omitempty"`
		Tags     []string `json:"tags,omitempty"`
	}
	type sarifRule struct {
		ID               string         `json:"id"`
		Name             string         `json:"name"`
		ShortDescription sarifMessage   `json:"shortDescription"`
		FullDescription  sarifMessage   `json:"fullDescription"`
		Help             sarifMessage   `json:"help"`
		Properties       sarifRuleProps `json:"properties,omitempty"`
	}
	type sarifRegion struct {
		StartLine int `json:"startLine"`
	}
	type sarifArtifactLocation struct {
		URI string `json:"uri"`
	}
	type sarifPhysicalLocation struct {
		ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
		Region           sarifRegion           `json:"region"`
	}
	type sarifLocation struct {
		PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID    string          `json:"ruleId"`
		Level     string          `json:"level"`
		Message   sarifMessage    `json:"message"`
		Locations []sarifLocation `json:"locations"`
	}
	type sarifDriver struct {
		Name           string      `json:"name"`
		Version        string      `json:"version"`
		InformationURI string      `json:"informationUri"`
		Rules          []sarifRule `json:"rules"`
	}
	type sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	type sarifRun struct {
		Tool    sarifTool     `json:"tool"`
		Results []sarifResult `json:"results"`
	}
	type sarifLog struct {
		Version string     `json:"version"`
		Schema  string     `json:"$schema"`
		Runs    []sarifRun `json:"runs"`
	}

	rules := make([]sarifRule, 0, len(analyzer.Rules))
	for _, r := range analyzer.Rules {
		tags := []string{"security", "opentofu", "terraform", "iac", r.Category}
		if r.CWE != "" {
			tags = append(tags, r.CWE)
		}
		rules = append(rules, sarifRule{
			ID:               r.ID,
			Name:             r.Name,
			ShortDescription: sarifMessage{Text: r.Title},
			FullDescription:  sarifMessage{Text: r.Description},
			Help:             sarifMessage{Text: r.Fix},
			Properties: sarifRuleProps{
				Category: r.Category,
				Tags:     tags,
			},
		})
	}

	results := make([]sarifResult, 0, len(res.Findings))
	for _, f := range res.Findings {
		level := "warning"
		switch f.Severity {
		case analyzer.SeverityCritical, analyzer.SeverityHigh:
			level = "error"
		case analyzer.SeverityLow:
			level = "note"
		}
		line := f.Line
		if line < 1 {
			line = 1
		}
		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   level,
			Message: sarifMessage{Text: f.Message},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: f.File},
						Region:           sarifRegion{StartLine: line},
					},
				},
			},
		})
	}

	doc := sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "tofuvet",
						Version:        version,
						InformationURI: "https://github.com/zhaizhoux/tofuvet",
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
