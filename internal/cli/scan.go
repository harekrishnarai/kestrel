package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/harekrishnarai/kestrel/internal/audit"
	"github.com/harekrishnarai/kestrel/internal/report"
	"github.com/spf13/cobra"
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Scan code for cryptographic algorithm usage and compliance violations",
	Long: `Scan source code and dependencies for cryptographic algorithm usage 
and report compliance violations against selected frameworks.`,
	RunE: runScan,
}

type scanConfig struct {
	Path          string
	Frameworks    []string
	OutputJSON    bool
	OutputSARIF   bool
	OutputHTML    bool
	OutputPDF     bool
	OutputCBOM    bool
	OutputFile    string
	Verbose       bool
	Debug         bool
	NoSemgrep     bool
	SemgrepOnly   bool
	SemgrepConfig string
	HTMLCharts    bool
	HTMLTheme     string
	HTMLMetadata  bool
	PDFConfig     report.PDFConfig
}

func init() {
	scanCmd.Flags().StringP("path", "p", ".", "Path to scan (directory or file)")
	scanCmd.Flags().StringSliceP("frameworks", "f", []string{"fips_140_3"}, "Compliance frameworks to check against")
	scanCmd.Flags().Bool("json", false, "Output results in JSON format")
	scanCmd.Flags().Bool("sarif", false, "Output results in SARIF format")
	scanCmd.Flags().Bool("html", false, "Output results in HTML format")
	scanCmd.Flags().Bool("pdf", false, "Output results in PDF format")
	scanCmd.Flags().Bool("cbom", false, "Output results in CycloneDX CBOM format")
	scanCmd.Flags().Bool("no-semgrep", false, "Disable Semgrep scanning")
	scanCmd.Flags().Bool("semgrep-only", false, "Run only Semgrep scanning")
	scanCmd.Flags().String("semgrep-config", "", "Semgrep config path or registry pack (e.g., rules/semgrep/crypto.yml or p/crypto@<version>)")
	scanCmd.Flags().StringP("output", "o", "", "Output file (stdout if not specified)")

	// HTML-specific options
	scanCmd.Flags().Bool("html-charts", true, "Include charts in HTML report")
	scanCmd.Flags().String("html-theme", "light", "HTML report theme (light, dark)")
	scanCmd.Flags().Bool("html-metadata", true, "Include metadata in HTML report")

	// PDF-specific options
	scanCmd.Flags().String("pdf-title", "Security Compliance Report", "PDF report title")
	scanCmd.Flags().String("pdf-description", "Cryptographic Security Assessment", "PDF report description")
	scanCmd.Flags().String("pdf-company", "Security Team", "Company/organization name for PDF")
	scanCmd.Flags().String("pdf-theme", "professional", "PDF report theme (professional, corporate)")
	scanCmd.Flags().String("pdf-orientation", "P", "PDF orientation (P=Portrait, L=Landscape)")
	scanCmd.Flags().String("pdf-page-size", "A4", "PDF page size (A4, Letter, Legal)")
}

func runScan(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()

	// Parse configuration
	config, err := parseScanConfig(cmd)
	if err != nil {
		return fmt.Errorf("failed to parse configuration: %w", err)
	}

	// Validate inputs
	if err := validateScanConfig(config); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}

	// Create auditor
	auditor, err := audit.NewAuditor(audit.Config{
		Frameworks:     config.Frameworks,
		Verbose:        config.Verbose,
		Debug:          config.Debug,
		SemgrepConfig:  config.SemgrepConfig,
		SemgrepEnabled: !config.NoSemgrep,
		SemgrepOnly:    config.SemgrepOnly,
	})
	if err != nil {
		return fmt.Errorf("failed to create auditor: %w", err)
	}

	// Run audit
	results, err := auditor.Scan(ctx, config.Path)
	if err != nil {
		return fmt.Errorf("scan failed: %w", err)
	}

	// Generate report
	if err := generateReport(config, results); err != nil {
		return fmt.Errorf("failed to generate report: %w", err)
	}

	return nil
}

func parseScanConfig(cmd *cobra.Command) (*scanConfig, error) {
	path, _ := cmd.Flags().GetString("path")
	frameworks, _ := cmd.Flags().GetStringSlice("frameworks")
	outputJSON, _ := cmd.Flags().GetBool("json")
	outputSARIF, _ := cmd.Flags().GetBool("sarif")
	outputHTML, _ := cmd.Flags().GetBool("html")
	outputPDF, _ := cmd.Flags().GetBool("pdf")
	outputCBOM, _ := cmd.Flags().GetBool("cbom")
	outputFile, _ := cmd.Flags().GetString("output")
	verbose, _ := cmd.Flags().GetBool("verbose")
	debug, _ := cmd.Flags().GetBool("debug")
	noSemgrep, _ := cmd.Flags().GetBool("no-semgrep")
	semgrepOnly, _ := cmd.Flags().GetBool("semgrep-only")
	semgrepConfig, _ := cmd.Flags().GetString("semgrep-config")

	// HTML-specific options
	htmlCharts, _ := cmd.Flags().GetBool("html-charts")
	htmlTheme, _ := cmd.Flags().GetString("html-theme")
	htmlMetadata, _ := cmd.Flags().GetBool("html-metadata")

	// PDF-specific options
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

	return &scanConfig{
		Path:          path,
		Frameworks:    frameworks,
		OutputJSON:    outputJSON,
		OutputSARIF:   outputSARIF,
		OutputHTML:    outputHTML,
		OutputPDF:     outputPDF,
		OutputCBOM:    outputCBOM,
		OutputFile:    outputFile,
		Verbose:       verbose,
		Debug:         debug,
		NoSemgrep:     noSemgrep,
		SemgrepOnly:   semgrepOnly,
		SemgrepConfig: semgrepConfig,
		HTMLCharts:    htmlCharts,
		HTMLTheme:     htmlTheme,
		HTMLMetadata:  htmlMetadata,
		PDFConfig:     pdfConfig,
	}, nil
}

func validateScanConfig(config *scanConfig) error {
	// Validate and clean path
	cleanPath := filepath.Clean(config.Path)
	if strings.Contains(cleanPath, "..") {
		return fmt.Errorf("path traversal detected in path: %s", config.Path)
	}
	config.Path = cleanPath

	if config.NoSemgrep && config.SemgrepOnly {
		return fmt.Errorf("cannot use --no-semgrep with --semgrep-only")
	}

	if err := validateFrameworks(config.Frameworks); err != nil {
		return err
	}

	// Validate output format count
	if countOutputFormats(config.OutputJSON, config.OutputSARIF, config.OutputHTML, config.OutputPDF, config.OutputCBOM) > 1 {
		return fmt.Errorf("only one output format can be specified")
	}

	return nil
}

func generateReport(config *scanConfig, results *audit.Result) error {
	// Create report generator
	generator := report.NewGenerator(os.Stdout)

	// Determine format
	format := determineFormat(config.OutputJSON, config.OutputSARIF, config.OutputHTML, config.OutputPDF, config.OutputCBOM)

	// Configure HTML options
	htmlConfig := report.HTMLConfig{
		Title:          "Kestrel Security Report",
		IncludeCharts:  config.HTMLCharts,
		IncludeDetails: true,
		Theme:          config.HTMLTheme,
		ShowMetadata:   config.HTMLMetadata,
		GroupByFile:    false,
		PDFConfig:      config.PDFConfig,
	}

	// Generate report using new API
	return generator.GenerateReport(results, format, config.OutputFile, true, htmlConfig)
}
