package cli

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/harekrishnarai/crypto-algo-auditor/internal/scanner"
)

var rootCmd = &cobra.Command{
	Use:   "algoaudit",
	Short: "AlgoAudit - Cryptographic Algorithm Compliance Auditor",
	Long: `AlgoAudit is a CLI tool that audits source code and dependencies 
for cryptographic algorithm usage and reports compliance violations 
against frameworks like FIPS 140-3 and PCI DSS.`,
	Version: "1.0.0",
}

// Execute runs the root command with context
func Execute(ctx context.Context) error {
	return rootCmd.ExecuteContext(ctx)
}

func init() {
	// Add global flags
	rootCmd.PersistentFlags().BoolP("verbose", "v", false, "Enable verbose output")
	rootCmd.PersistentFlags().Bool("debug", false, "Enable debug mode")
	
	// Add subcommands
	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(checkCmd)
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print the version number of AlgoAudit",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("AlgoAudit v1.0.0")
	},
}

var checkCmd = &cobra.Command{
	Use:   "check",
	Short: "Check tool dependencies and installation status",
	Long:  `Check the availability and versions of required external tools like Semgrep, osv-scanner, and syft.`,
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("AlgoAudit Dependency Check")
		fmt.Println("==========================")
		
		// Check Semgrep
		semgrepScanner := scanner.NewSemgrepScanner(&scanner.SemgrepConfig{})
		if semgrepScanner.IsInstalled() {
			if version, err := semgrepScanner.CheckVersion(); err == nil {
				fmt.Printf("✓ Semgrep: installed (version %s)\n", version)
			} else {
				fmt.Printf("⚠ Semgrep: installed but version check failed (%v)\n", err)
			}
		} else {
			fmt.Println("✗ Semgrep: not installed or not in PATH")
			fmt.Println("  Install with: pip install semgrep")
			fmt.Println("  Or visit: https://semgrep.dev/docs/getting-started/")
		}
		
		// Check osv-scanner (future)
		fmt.Println("○ osv-scanner: integration pending")
		
		// Check syft (future)
		fmt.Println("○ syft: integration pending")
		
		fmt.Println("\nLegend: ✓ Available, ✗ Missing, ⚠ Issues, ○ Not implemented")
	},
}
