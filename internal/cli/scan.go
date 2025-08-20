package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/harekrishnarai/crypto-algo-auditor/internal/audit"
	"github.com/harekrishnarai/crypto-algo-auditor/internal/report"
)

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Scan code for cryptographic algorithm usage and compliance violations",
	Long: `Scan source code and dependencies for cryptographic algorithm usage 
and report compliance violations against selected frameworks.`,
	RunE: runScan,
}

type scanConfig struct {
	Path         string
	Frameworks   []string
	OutputJSON   bool
	OutputSARIF  bool
	OutputHTML   bool
	OutputFile   string
	Verbose      bool
	Debug        bool
	HTMLCharts   bool
	HTMLTheme    string
	HTMLMetadata bool
}

func init() {
	scanCmd.Flags().StringP("path", "p", ".", "Path to scan (directory or file)")
	scanCmd.Flags().StringSliceP("frameworks", "f", []string{"fips_140_3"}, "Compliance frameworks to check against")
	scanCmd.Flags().Bool("json", false, "Output results in JSON format")
	scanCmd.Flags().Bool("sarif", false, "Output results in SARIF format")
	scanCmd.Flags().Bool("html", false, "Output results in HTML format")
	scanCmd.Flags().StringP("output", "o", "", "Output file (stdout if not specified)")
	
	// HTML-specific options
	scanCmd.Flags().Bool("html-charts", true, "Include charts in HTML report")
	scanCmd.Flags().String("html-theme", "light", "HTML report theme (light, dark)")
	scanCmd.Flags().Bool("html-metadata", true, "Include metadata in HTML report")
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
		Frameworks: config.Frameworks,
		Verbose:    config.Verbose,
		Debug:      config.Debug,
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
	outputFile, _ := cmd.Flags().GetString("output")
	verbose, _ := cmd.Flags().GetBool("verbose")
	debug, _ := cmd.Flags().GetBool("debug")
	
	// HTML-specific options
	htmlCharts, _ := cmd.Flags().GetBool("html-charts")
	htmlTheme, _ := cmd.Flags().GetString("html-theme")
	htmlMetadata, _ := cmd.Flags().GetBool("html-metadata")
	
	return &scanConfig{
		Path:         path,
		Frameworks:   frameworks,
		OutputJSON:   outputJSON,
		OutputSARIF:  outputSARIF,
		OutputHTML:   outputHTML,
		OutputFile:   outputFile,
		Verbose:      verbose,
		Debug:        debug,
		HTMLCharts:   htmlCharts,
		HTMLTheme:    htmlTheme,
		HTMLMetadata: htmlMetadata,
	}, nil
}

func validateScanConfig(config *scanConfig) error {
	// Validate and clean path
	cleanPath := filepath.Clean(config.Path)
	if strings.Contains(cleanPath, "..") {
		return fmt.Errorf("path traversal detected in path: %s", config.Path)
	}
	config.Path = cleanPath
	
	// Validate frameworks
	validFrameworks := map[string]bool{
		"fips_140_3": true,
		"pci_dss_4":  true,
		"nist":       true,
	}
	
	for _, framework := range config.Frameworks {
		if !validFrameworks[framework] {
			return fmt.Errorf("unsupported framework: %s", framework)
		}
	}
	
	// Validate output format count
	formatCount := 0
	if config.OutputJSON {
		formatCount++
	}
	if config.OutputSARIF {
		formatCount++
	}
	if config.OutputHTML {
		formatCount++
	}
	
	if formatCount > 1 {
		return fmt.Errorf("only one output format can be specified")
	}
	
	return nil
}

func generateReport(config *scanConfig, results *audit.Result) error {
	// Create report generator
	generator := report.NewGenerator(os.Stdout)
	
	// Determine format
	format := "table"
	if config.OutputJSON {
		format = "json"
	} else if config.OutputSARIF {
		format = "sarif"
	} else if config.OutputHTML {
		format = "html"
	}
	
	// Configure HTML options
	htmlConfig := report.HTMLConfig{
		Title:          "AlgoAudit Security Report",
		IncludeCharts:  config.HTMLCharts,
		IncludeDetails: true,
		Theme:          config.HTMLTheme,
		ShowMetadata:   config.HTMLMetadata,
		GroupByFile:    false,
	}
	
	// Generate report using new API
	return generator.GenerateReport(results, format, config.OutputFile, true, htmlConfig)
}
