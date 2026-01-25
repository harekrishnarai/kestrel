package cli

import (
	"context"
	"fmt"

	"github.com/harekrishnarai/kestrel/internal"
	"github.com/harekrishnarai/kestrel/internal/scanner"
	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "kestrel",
	Short: "Kestrel - Cryptographic Algorithm Compliance Auditor",
	Long: `Kestrel is a CLI tool that audits source code and dependencies 
for cryptographic algorithm usage and reports compliance violations 
against frameworks like FIPS 140-3 and PCI DSS.`,
	Version: internal.Version,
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
	rootCmd.AddCommand(cbomAuditCmd)
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print the version number of Kestrel",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("Kestrel v%s\n", internal.Version)
	},
}

var checkCmd = &cobra.Command{
	Use:   "check",
	Short: "Check tool dependencies and installation status",
	Long:  `Check the availability and versions of required external tools like Semgrep, osv-scanner, and syft.`,
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("Kestrel Dependency Check")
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
