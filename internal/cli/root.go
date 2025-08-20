package cli

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"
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
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print the version number of AlgoAudit",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("AlgoAudit v1.0.0")
	},
}
