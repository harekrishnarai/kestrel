// Package report provides different output formats for audit results
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	sarif "github.com/owenrumney/go-sarif/v3/pkg/report/v210/sarif"

	"github.com/harekrishnarai/kestrel/internal/audit"
	"github.com/harekrishnarai/kestrel/internal/cbom"
	"github.com/harekrishnarai/kestrel/internal/compliance"
)

// Generator handles report generation in different formats
type Generator struct {
	output io.Writer
}

// Config contains configuration for report generation
type Config struct {
	Format         string // "table", "json", "sarif", "html", "cbom"
	OutputFile     string
	IncludeDetails bool
	HTMLConfig     HTMLConfig
}

// NewGenerator creates a new report generator
func NewGenerator(output io.Writer) *Generator {
	if output == nil {
		output = os.Stdout
	}

	return &Generator{
		output: output,
	}
}

// GenerateReport generates a report in the specified format
func (g *Generator) GenerateReport(result *audit.Result, format string, outputFile string, includeDetails bool, htmlConfig HTMLConfig) error {
	// Convert to common format
	summary := g.convertToReportSummary(result)
	findings := g.convertToReportFindings(result)
	violations := g.convertToComplianceViolations(result)

	if format == "json" {
		findings = dedupeReportFindings(findings)
	}

	var content string
	var err error

	switch format {
	case "json":
		content, err = g.generateJSON(summary, findings, violations)
	case "sarif":
		content, err = g.generateSARIF(summary, findings, violations)
	case "html":
		htmlReporter := NewHTMLReporter(htmlConfig)
		content, err = htmlReporter.GenerateHTML(summary, findings, violations)
	case "cbom":
		content, err = g.generateCBOM(result)
	case "pdf":
		return g.generatePDF(summary, findings, violations, outputFile, htmlConfig.PDFConfig)
	default:
		return g.GenerateTable(result)
	}

	if err != nil {
		return fmt.Errorf("failed to generate %s report: %w", format, err)
	}

	// Write to file or stdout
	if outputFile != "" {
		// Ensure directory exists
		dir := filepath.Dir(outputFile)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("failed to create output directory: %w", err)
		}

		file, err := os.Create(outputFile)
		if err != nil {
			return fmt.Errorf("failed to create output file: %w", err)
		}
		defer file.Close()

		if _, err := file.WriteString(content); err != nil {
			return fmt.Errorf("failed to write to output file: %w", err)
		}

		fmt.Fprintf(g.output, "Report saved to: %s\n", outputFile)
	} else {
		fmt.Fprint(g.output, content)
	}

	return nil
}

// GenerateTable generates a human-readable table report
func (g *Generator) GenerateTable(result *audit.Result) error {
	w := tabwriter.NewWriter(g.output, 0, 8, 1, '\t', 0)
	defer w.Flush()

	// Header
	fmt.Fprintf(w, "Kestrel Report - %s\n", result.Timestamp.Format(time.RFC3339))
	fmt.Fprintf(w, "=================================\n\n")

	// Summary
	fmt.Fprintf(w, "SUMMARY\n")
	fmt.Fprintf(w, "-------\n")
	fmt.Fprintf(w, "Files Scanned:\t%d\n", result.Summary.FilesScanned)
	fmt.Fprintf(w, "Total Findings:\t%d\n", result.Summary.TotalFindings)
	fmt.Fprintf(w, "Total Violations:\t%d\n", result.Summary.TotalViolations)
	fmt.Fprintf(w, "Critical:\t%d\n", result.Summary.CriticalViolations)
	fmt.Fprintf(w, "High:\t%d\n", result.Summary.HighViolations)
	fmt.Fprintf(w, "Medium:\t%d\n", result.Summary.MediumViolations)
	fmt.Fprintf(w, "Low:\t%d\n", result.Summary.LowViolations)
	fmt.Fprintf(w, "Duration:\t%v\n\n", result.Duration)

	// Violations by framework
	for _, compResult := range result.ComplianceResults {
		if len(compResult.Violations) == 0 {
			continue
		}

		fmt.Fprintf(w, "%s VIOLATIONS\n", strings.ToUpper(compResult.Framework))
		fmt.Fprintf(w, "%s\n", strings.Repeat("-", len(compResult.Framework)+12))
		fmt.Fprintf(w, "Algorithm\tSeverity\tStatus\tFile\tLine\tMessage\n")
		fmt.Fprintf(w, "---------\t--------\t------\t----\t----\t-------\n")

		// Sort violations by severity and algorithm
		violations := make([]compliance.Violation, len(compResult.Violations))
		copy(violations, compResult.Violations)
		sort.Slice(violations, func(i, j int) bool {
			// Sort by severity first (critical > high > medium > low > info)
			severityOrder := map[string]int{
				"critical": 0,
				"high":     1,
				"medium":   2,
				"low":      3,
				"info":     4,
			}

			if violations[i].Severity != violations[j].Severity {
				return severityOrder[strings.ToLower(violations[i].Severity)] <
					severityOrder[strings.ToLower(violations[j].Severity)]
			}

			return violations[i].Algorithm < violations[j].Algorithm
		})

		for _, violation := range violations {
			filename := filepath.Base(violation.Finding.FilePath)
			message := violation.Message
			if len(message) > 80 {
				message = message[:77] + "..."
			}

			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\n",
				violation.Algorithm,
				strings.ToUpper(violation.Severity),
				strings.ToUpper(violation.Status),
				filename,
				violation.Finding.Line,
				message)
		}
		fmt.Fprintf(w, "\n")
	}

	// Recommendations
	fmt.Fprintf(w, "RECOMMENDATIONS\n")
	fmt.Fprintf(w, "---------------\n")

	// Generate recommendations based on violations
	recommendations := g.generateRecommendations(result)
	for _, rec := range recommendations {
		fmt.Fprintf(w, "• %s\n", rec)
	}

	return nil
}

// generateRecommendations generates security recommendations based on findings
func (g *Generator) generateRecommendations(result *audit.Result) []string {
	var recommendations []string

	// Count algorithm types
	algorithmCount := make(map[string]int)
	for _, compResult := range result.ComplianceResults {
		for _, violation := range compResult.Violations {
			algorithmCount[violation.Algorithm]++
		}
	}

	// Generate specific recommendations
	if algorithmCount["MD5"] > 0 || algorithmCount["SHA1"] > 0 {
		recommendations = append(recommendations, "Replace MD5 hash function with SHA-256 or SHA-3")
	}

	if algorithmCount["SHA1"] > 0 {
		recommendations = append(recommendations, "Migrate from SHA-1 to SHA-256 or higher for digital signatures")
	}

	if algorithmCount["DES"] > 0 || algorithmCount["3DES"] > 0 {
		recommendations = append(recommendations, "Replace DES/3DES encryption with AES-128 or higher")
	}

	if algorithmCount["RC4"] > 0 {
		recommendations = append(recommendations, "Replace RC4 stream cipher with AES in appropriate mode")
	}

	if algorithmCount["AES-ECB"] > 0 {
		recommendations = append(recommendations, "Replace AES-ECB mode with AES-GCM or AES-CBC with proper IV")
	}

	// Add general recommendations
	if result.Summary.CriticalViolations > 0 || result.Summary.HighViolations > 0 {
		recommendations = append(recommendations, "Address critical and high severity violations immediately")
	}

	return recommendations
}

// convertToReportSummary converts audit result to report summary format
func (g *Generator) convertToReportSummary(result *audit.Result) ReportSummary {
	return ReportSummary{
		FilesScanned:    result.Summary.FilesScanned,
		TotalFindings:   result.Summary.TotalFindings,
		TotalViolations: result.Summary.TotalViolations,
		Critical:        result.Summary.CriticalViolations,
		High:            result.Summary.HighViolations,
		Medium:          result.Summary.MediumViolations,
		Low:             result.Summary.LowViolations,
		Duration:        result.Duration.String(),
		Timestamp:       result.Timestamp,
	}
}

// convertToReportFindings converts audit findings to report format
func (g *Generator) convertToReportFindings(result *audit.Result) []ReportFinding {
	var findings []ReportFinding

	for _, scanResult := range result.ScanResults {
		for _, finding := range scanResult.Findings {
			findings = append(findings, ReportFinding{
				Algorithm:     finding.Algorithm,
				AlgorithmType: finding.AlgorithmType,
				FilePath:      finding.FilePath,
				Line:          finding.Line,
				Column:        finding.Column,
				CodeSnippet:   finding.CodeSnippet,
				Scanner:       finding.Scanner,
				Confidence:    finding.Confidence,
				Timestamp:     finding.Timestamp,
				Metadata:      finding.Metadata,
			})
		}
	}

	return findings
}

// convertToComplianceViolations converts compliance results to report format
func (g *Generator) convertToComplianceViolations(result *audit.Result) []ComplianceViolation {
	var violations []ComplianceViolation

	for _, compResult := range result.ComplianceResults {
		for _, violation := range compResult.Violations {
			violations = append(violations, ComplianceViolation{
				Algorithm: violation.Algorithm,
				Severity:  violation.Severity,
				Status:    violation.Status,
				Framework: compResult.Framework,
				FilePath:  violation.Finding.FilePath,
				Line:      violation.Finding.Line,
				Message:   violation.Message,
			})
		}
	}

	return violations
}

// generateJSON generates a JSON report
func (g *Generator) generateJSON(summary ReportSummary, findings []ReportFinding, violations []ComplianceViolation) (string, error) {
	report := map[string]interface{}{
		"summary":    summary,
		"findings":   findings,
		"violations": violations,
		"generator":  "Kestrel v1.0",
	}

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", err
	}

	return string(data), nil
}

// generateCBOM generates a CycloneDX 1.6 CBOM report.
func (g *Generator) generateCBOM(result *audit.Result) (string, error) {
	doc := cbom.FromAuditResult(result, "1.0.0")
	var buf bytes.Buffer
	if err := cbom.EncodeDocument(&buf, doc); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// generateSARIF generates a SARIF 2.1.0 report for GitHub Advanced Security
func (g *Generator) generateSARIF(summary ReportSummary, findings []ReportFinding, violations []ComplianceViolation) (string, error) {
	report := sarif.NewReport()
	run := sarif.NewRunWithInformationURI("Kestrel", "https://github.com/harekrishnarai/kestrel")
	if run.Tool != nil && run.Tool.Driver != nil {
		version := "1.0.0"
		run.Tool.Driver.SemanticVersion = &version
		run.Tool.Driver.ShortDescription = sarif.NewMultiformatMessageString().WithText("Cryptographic Algorithm Compliance Scanner")
		run.Tool.Driver.FullDescription = sarif.NewMultiformatMessageString().WithText("Kestrel scans source code for cryptographic algorithm usage and compliance violations")
	}

	for _, violation := range violations {
		ruleID := g.buildRuleID(violation)
		normalizedSeverity := normalizeSeverity(violation.Severity)
		level := g.mapSeverityToLevel(normalizedSeverity)

		rule := run.AddRule(ruleID)
		rule.ShortDescription = sarif.NewMultiformatMessageString().WithText(fmt.Sprintf("%s algorithm detected", violation.Algorithm))
		rule.FullDescription = sarif.NewMultiformatMessageString().WithText(fmt.Sprintf("Usage of %s algorithm which is %s", violation.Algorithm, strings.ToLower(violation.Status)))
		helpURI := "https://github.com/harekrishnarai/kestrel"
		rule.HelpURI = &helpURI
		rule.DefaultConfiguration = sarif.NewReportingConfiguration().WithLevel(level)
		rule.Properties = sarif.NewPropertyBag().
			Add("security-severity", g.mapSeverityToScore(normalizedSeverity)).
			WithTags([]string{"security", "cryptography"})

		result := run.CreateResultForRule(ruleID)
		result.WithLevel(level).
			WithMessage(sarif.NewMessage().WithText(violation.Message)).
			WithProperties(sarif.NewPropertyBag().
				Add("security-severity", g.mapSeverityToScore(normalizedSeverity)).
				Add("algorithm", violation.Algorithm).
				Add("framework", violation.Framework).
				Add("status", violation.Status))

		if violation.FilePath != "" {
			artifactLocation := sarif.NewArtifactLocation().WithURI(violation.FilePath)
			region := sarif.NewSimpleRegion(violation.Line, violation.Line)
			physical := sarif.NewPhysicalLocation().WithArtifactLocation(artifactLocation).WithRegion(region)
			location := sarif.NewLocationWithPhysicalLocation(physical)
			result.AddLocation(location)
		}
	}

	report.AddRun(run)

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", err
	}

	return string(data), nil
}

// mapSeverityToScore maps severity to SARIF security score
func (g *Generator) mapSeverityToScore(severity string) string {
	switch strings.ToUpper(severity) {
	case "CRITICAL":
		return "9.0"
	case "HIGH":
		return "8.0"
	case "MEDIUM":
		return "5.0"
	case "LOW":
		return "3.0"
	default:
		return "1.0"
	}
}

func (g *Generator) mapSeverityToLevel(severity string) string {
	switch strings.ToUpper(severity) {
	case "CRITICAL", "HIGH":
		return "error"
	case "MEDIUM":
		return "warning"
	case "LOW":
		return "note"
	default:
		return "note"
	}
}

func (g *Generator) buildRuleID(violation ComplianceViolation) string {
	return fmt.Sprintf("kestrel.%s.%s.%s",
		normalizeToken(violation.Framework),
		normalizeToken(violation.Algorithm),
		normalizeToken(violation.Status),
	)
}

func normalizeToken(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.ReplaceAll(value, " ", "_")
	value = strings.ReplaceAll(value, "/", "_")
	return value
}

func normalizeSeverity(severity string) string {
	if severity == "" {
		return "info"
	}
	return strings.ToUpper(strings.TrimSpace(severity))
}

// Common report types used across formats
type ReportSummary struct {
	FilesScanned    int       `json:"files_scanned"`
	TotalFindings   int       `json:"total_findings"`
	TotalViolations int       `json:"total_violations"`
	Critical        int       `json:"critical"`
	High            int       `json:"high"`
	Medium          int       `json:"medium"`
	Low             int       `json:"low"`
	Duration        string    `json:"duration"`
	Timestamp       time.Time `json:"timestamp"`
}

type ReportFinding struct {
	Algorithm     string                 `json:"algorithm"`
	AlgorithmType string                 `json:"algorithm_type"`
	FilePath      string                 `json:"file_path"`
	Line          int                    `json:"line"`
	Column        int                    `json:"column"`
	CodeSnippet   string                 `json:"code_snippet"`
	Scanner       string                 `json:"scanner"`
	Confidence    float64                `json:"confidence"`
	Timestamp     time.Time              `json:"timestamp"`
	Metadata      map[string]interface{} `json:"metadata"`
}

type ComplianceViolation struct {
	Algorithm string `json:"algorithm"`
	Severity  string `json:"severity"`
	Status    string `json:"status"`
	Framework string `json:"framework"`
	FilePath  string `json:"file_path"`
	Line      int    `json:"line"`
	Message   string `json:"message"`
}

func dedupeReportFindings(findings []ReportFinding) []ReportFinding {
	if len(findings) == 0 {
		return findings
	}

	deduped := make([]ReportFinding, 0, len(findings))
	seen := make(map[string]struct{}, len(findings))
	for _, finding := range findings {
		key := fmt.Sprintf("%s|%s|%d|%d|%s",
			strings.ToUpper(finding.Algorithm),
			finding.FilePath,
			finding.Line,
			finding.Column,
			strings.ToLower(finding.AlgorithmType),
		)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		deduped = append(deduped, finding)
	}
	return deduped
}

// generatePDF creates a PDF report
func (g *Generator) generatePDF(summary ReportSummary, findings []ReportFinding, violations []ComplianceViolation, outputFile string, pdfConfig PDFConfig) error {
	if outputFile == "" {
		return fmt.Errorf("output file is required for PDF format")
	}

	// Ensure directory exists
	dir := filepath.Dir(outputFile)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	// Use default config if not provided
	if pdfConfig.Title == "" {
		pdfConfig = DefaultPDFConfig()
	}

	// Create PDF reporter
	pdfReporter := NewPDFReporter(pdfConfig)

	// Generate PDF with detailed findings
	if err := pdfReporter.GeneratePDF(&summary, findings, violations, outputFile); err != nil {
		return fmt.Errorf("failed to generate PDF: %w", err)
	}

	fmt.Fprintf(g.output, "PDF report saved to: %s\n", outputFile)
	return nil
}
