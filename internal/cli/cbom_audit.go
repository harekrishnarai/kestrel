package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	sbomvalidator "github.com/shiftleftcyber/sbom-validator"
	"github.com/spf13/cobra"

	"github.com/harekrishnarai/kestrel/internal/audit"
	"github.com/harekrishnarai/kestrel/internal/cbom"
	"github.com/harekrishnarai/kestrel/internal/compliance"
	"github.com/harekrishnarai/kestrel/internal/report"
	"github.com/harekrishnarai/kestrel/internal/scanner"
)

var cbomAuditCmd = &cobra.Command{
	Use:   "cbom-audit",
	Short: "Audit a CycloneDX CBOM against compliance frameworks",
	Long:  "Load a CycloneDX CBOM file and evaluate it against selected compliance frameworks.",
	RunE:  runCBOMAudit,
}

type cbomAuditConfig struct {
	Input          string
	Frameworks     []string
	OutputJSON     bool
	OutputSARIF    bool
	OutputHTML     bool
	OutputPDF      bool
	OutputCBOM     bool
	SchemaValidate bool
	OutputFile     string
	Verbose        bool
	Debug          bool
	HTMLCharts     bool
	HTMLTheme      string
	HTMLMetadata   bool
	PDFConfig      report.PDFConfig
}

func init() {
	cbomAuditCmd.Flags().StringP("input", "i", "", "Path to CycloneDX CBOM JSON file")
	cbomAuditCmd.Flags().StringSliceP("frameworks", "f", []string{"fips_140_3"}, "Compliance frameworks to check against")
	cbomAuditCmd.Flags().Bool("json", false, "Output results in JSON format")
	cbomAuditCmd.Flags().Bool("sarif", false, "Output results in SARIF format")
	cbomAuditCmd.Flags().Bool("html", false, "Output results in HTML format")
	cbomAuditCmd.Flags().Bool("pdf", false, "Output results in PDF format")
	cbomAuditCmd.Flags().Bool("cbom", false, "Output results in CycloneDX CBOM format")
	cbomAuditCmd.Flags().Bool("schema-validate", true, "Validate CBOM against official schema")
	cbomAuditCmd.Flags().StringP("output", "o", "", "Output file (stdout if not specified)")

	cbomAuditCmd.Flags().Bool("html-charts", true, "Include charts in HTML report")
	cbomAuditCmd.Flags().String("html-theme", "light", "HTML report theme (light, dark)")
	cbomAuditCmd.Flags().Bool("html-metadata", true, "Include metadata in HTML report")

	cbomAuditCmd.Flags().String("pdf-title", "Security Compliance Report", "PDF report title")
	cbomAuditCmd.Flags().String("pdf-description", "Cryptographic Security Assessment", "PDF report description")
	cbomAuditCmd.Flags().String("pdf-company", "Security Team", "Company/organization name for PDF")
	cbomAuditCmd.Flags().String("pdf-theme", "professional", "PDF report theme (professional, corporate)")
	cbomAuditCmd.Flags().String("pdf-orientation", "P", "PDF orientation (P=Portrait, L=Landscape)")
	cbomAuditCmd.Flags().String("pdf-page-size", "A4", "PDF page size (A4, Letter, Legal)")
}

func runCBOMAudit(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()

	config, err := parseCBOMAuditConfig(cmd)
	if err != nil {
		return fmt.Errorf("failed to parse configuration: %w", err)
	}

	if err := validateCBOMAuditConfig(config); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}

	data, err := os.ReadFile(config.Input)
	if err != nil {
		return fmt.Errorf("failed to read CBOM: %w", err)
	}

	if config.SchemaValidate {
		isValid, errors, err := sbomvalidator.ValidateSBOMData(data)
		if err != nil {
			return fmt.Errorf("schema validation failed: %w", err)
		}
		if !isValid {
			return fmt.Errorf("schema validation failed: %s", formatSchemaErrors(errors))
		}
	}

	doc, err := cbom.DecodeDocument(data)
	if err != nil {
		return fmt.Errorf("failed to parse CBOM: %w", err)
	}

	findings := cbom.ExtractFindings(doc)

	engine, err := compliance.NewEngine(compliance.Config{
		RulesPath: "rules",
		Verbose:   config.Verbose,
		Debug:     config.Debug,
	})
	if err != nil {
		return fmt.Errorf("failed to create compliance engine: %w", err)
	}

	complianceResults, err := engine.CheckCompliance(ctx, findings, config.Frameworks)
	if err != nil {
		return fmt.Errorf("compliance check failed: %w", err)
	}

	result := buildCBOMAuditResult(findings, complianceResults)
	htmlConfig := report.HTMLConfig{
		Title:          "Kestrel CBOM Report",
		IncludeCharts:  config.HTMLCharts,
		IncludeDetails: true,
		Theme:          config.HTMLTheme,
		ShowMetadata:   config.HTMLMetadata,
		GroupByFile:    false,
		PDFConfig:      config.PDFConfig,
	}

	generator := report.NewGenerator(os.Stdout)
	format := determineFormat(config.OutputJSON, config.OutputSARIF, config.OutputHTML, config.OutputPDF, config.OutputCBOM)
	return generator.GenerateReport(result, format, config.OutputFile, true, htmlConfig)
}

func parseCBOMAuditConfig(cmd *cobra.Command) (*cbomAuditConfig, error) {
	input, _ := cmd.Flags().GetString("input")
	frameworks, _ := cmd.Flags().GetStringSlice("frameworks")
	outputJSON, _ := cmd.Flags().GetBool("json")
	outputSARIF, _ := cmd.Flags().GetBool("sarif")
	outputHTML, _ := cmd.Flags().GetBool("html")
	outputPDF, _ := cmd.Flags().GetBool("pdf")
	outputCBOM, _ := cmd.Flags().GetBool("cbom")
	schemaValidate, _ := cmd.Flags().GetBool("schema-validate")
	outputFile, _ := cmd.Flags().GetString("output")
	verbose, _ := cmd.Flags().GetBool("verbose")
	debug, _ := cmd.Flags().GetBool("debug")

	htmlCharts, _ := cmd.Flags().GetBool("html-charts")
	htmlTheme, _ := cmd.Flags().GetString("html-theme")
	htmlMetadata, _ := cmd.Flags().GetBool("html-metadata")

	pdfTitle, _ := cmd.Flags().GetString("pdf-title")
	pdfDescription, _ := cmd.Flags().GetString("pdf-description")
	pdfCompany, _ := cmd.Flags().GetString("pdf-company")
	pdfTheme, _ := cmd.Flags().GetString("pdf-theme")
	pdfOrientation, _ := cmd.Flags().GetString("pdf-orientation")
	pdfPageSize, _ := cmd.Flags().GetString("pdf-page-size")

	pdfConfig := report.PDFConfig{
		Title:       pdfTitle,
		Description: pdfDescription,
		Company:     pdfCompany,
		Theme:       pdfTheme,
		Orientation: pdfOrientation,
		PageSize:    pdfPageSize,
	}

	return &cbomAuditConfig{
		Input:          input,
		Frameworks:     frameworks,
		OutputJSON:     outputJSON,
		OutputSARIF:    outputSARIF,
		OutputHTML:     outputHTML,
		OutputPDF:      outputPDF,
		OutputCBOM:     outputCBOM,
		SchemaValidate: schemaValidate,
		OutputFile:     outputFile,
		Verbose:        verbose,
		Debug:          debug,
		HTMLCharts:     htmlCharts,
		HTMLTheme:      htmlTheme,
		HTMLMetadata:   htmlMetadata,
		PDFConfig:      pdfConfig,
	}, nil
}

func validateCBOMAuditConfig(config *cbomAuditConfig) error {
	if strings.TrimSpace(config.Input) == "" {
		return fmt.Errorf("input is required")
	}

	cleanPath := filepath.Clean(config.Input)
	if strings.Contains(cleanPath, "..") {
		return fmt.Errorf("path traversal detected in input: %s", config.Input)
	}
	config.Input = cleanPath

	if err := validateFrameworks(config.Frameworks); err != nil {
		return err
	}

	if countOutputFormats(config.OutputJSON, config.OutputSARIF, config.OutputHTML, config.OutputPDF, config.OutputCBOM) > 1 {
		return fmt.Errorf("only one output format can be specified")
	}

	return nil
}

func buildCBOMAuditResult(findings []scanner.Finding, complianceResults []compliance.ComplianceResult) *audit.Result {
	scanStats := scanner.ScanStats{
		FilesScanned:  countFiles(findings),
		FindingsCount: len(findings),
		ErrorsCount:   0,
	}

	scanResult := scanner.ScanResult{
		Scanner:  "cbom",
		Findings: findings,
		Stats:    scanStats,
	}

	result := &audit.Result{
		ScanResults:       []scanner.ScanResult{scanResult},
		ComplianceResults: complianceResults,
		Timestamp:         time.Now(),
	}

	result.Summary = calculateAuditSummary(result)
	return result
}

func calculateAuditSummary(result *audit.Result) audit.AuditSummary {
	summary := audit.AuditSummary{}

	for _, scanResult := range result.ScanResults {
		summary.TotalFindings += len(scanResult.Findings)
		summary.FilesScanned += scanResult.Stats.FilesScanned
		summary.ErrorsCount += scanResult.Stats.ErrorsCount
	}

	for _, compResult := range result.ComplianceResults {
		summary.TotalViolations += compResult.Summary.Total
		summary.CriticalViolations += compResult.Summary.Critical
		summary.HighViolations += compResult.Summary.High
		summary.MediumViolations += compResult.Summary.Medium
		summary.LowViolations += compResult.Summary.Low
	}

	return summary
}

func countFiles(findings []scanner.Finding) int {
	seen := make(map[string]struct{})
	for _, finding := range findings {
		if finding.FilePath == "" {
			continue
		}
		seen[finding.FilePath] = struct{}{}
	}
	return len(seen)
}

func formatSchemaErrors(errors []string) string {
	if len(errors) == 0 {
		return "unknown schema validation error"
	}

	maxErrors := 5
	if len(errors) < maxErrors {
		maxErrors = len(errors)
	}

	return strings.Join(errors[:maxErrors], "; ")
}
