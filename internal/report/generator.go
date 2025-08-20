// Package report provides different output formats for audit results
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/harekrishnarai/crypto-algo-auditor/internal/audit"
	"github.com/harekrishnarai/crypto-algo-auditor/internal/compliance"
)

// Generator handles report generation in different formats
type Generator struct {
	output io.Writer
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

// GenerateTable generates a human-readable table report
func (g *Generator) GenerateTable(result *audit.Result) error {
	w := tabwriter.NewWriter(g.output, 0, 8, 1, '\t', 0)
	defer w.Flush()
	
	// Header
	fmt.Fprintf(w, "AlgoAudit Report - %s\n", result.Timestamp.Format(time.RFC3339))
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
			
			sev1, ok1 := severityOrder[strings.ToLower(violations[i].Severity)]
			sev2, ok2 := severityOrder[strings.ToLower(violations[j].Severity)]
			
			if !ok1 {
				sev1 = 5
			}
			if !ok2 {
				sev2 = 5
			}
			
			if sev1 != sev2 {
				return sev1 < sev2
			}
			
			// Then by algorithm name
			return violations[i].Algorithm < violations[j].Algorithm
		})
		
		for _, violation := range violations {
			// Truncate file path for display
			filePath := violation.Finding.FilePath
			if len(filePath) > 40 {
				filePath = "..." + filePath[len(filePath)-37:]
			}
			
			// Truncate message for display
			message := violation.Message
			if len(message) > 60 {
				message = message[:57] + "..."
			}
			
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\n",
				violation.Algorithm,
				strings.ToUpper(violation.Severity),
				strings.ToUpper(violation.Status),
				filePath,
				violation.Finding.Line,
				message,
			)
		}
		fmt.Fprintf(w, "\n")
	}
	
	// Recommendations
	if result.Summary.TotalViolations > 0 {
		fmt.Fprintf(w, "RECOMMENDATIONS\n")
		fmt.Fprintf(w, "---------------\n")
		
		recommendations := g.generateRecommendations(result)
		for _, rec := range recommendations {
			fmt.Fprintf(w, "• %s\n", rec)
		}
	}
	
	return nil
}

// GenerateJSON generates a JSON report
func (g *Generator) GenerateJSON(result *audit.Result) error {
	encoder := json.NewEncoder(g.output)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}

// GenerateSARIF generates a SARIF format report for GitHub Advanced Security
func (g *Generator) GenerateSARIF(result *audit.Result) error {
	sarif := g.buildSARIFReport(result)
	encoder := json.NewEncoder(g.output)
	encoder.SetIndent("", "  ")
	return encoder.Encode(sarif)
}

// GenerateHTML generates an HTML report
func (g *Generator) GenerateHTML(result *audit.Result) error {
	// TODO: Implement HTML report generation
	fmt.Fprintf(g.output, "<html><body><h1>AlgoAudit Report</h1><p>HTML reports not yet implemented</p></body></html>")
	return nil
}

// generateRecommendations creates actionable recommendations based on violations
func (g *Generator) generateRecommendations(result *audit.Result) []string {
	var recommendations []string
	
	// Track common violation patterns
	algorithmCounts := make(map[string]int)
	severityCounts := make(map[string]int)
	
	for _, compResult := range result.ComplianceResults {
		for _, violation := range compResult.Violations {
			algorithmCounts[violation.Algorithm]++
			severityCounts[violation.Severity]++
		}
	}
	
	// Generate recommendations based on patterns
	if algorithmCounts["MD5"] > 0 {
		recommendations = append(recommendations, "Replace MD5 hash function with SHA-256 or SHA-3")
	}
	
	if algorithmCounts["SHA1"] > 0 {
		recommendations = append(recommendations, "Migrate from SHA-1 to SHA-256 or higher for digital signatures")
	}
	
	if algorithmCounts["DES"] > 0 || algorithmCounts["3DES"] > 0 {
		recommendations = append(recommendations, "Replace DES/3DES encryption with AES-128 or higher")
	}
	
	if algorithmCounts["RC4"] > 0 {
		recommendations = append(recommendations, "Replace RC4 stream cipher with AES in appropriate mode")
	}
	
	if severityCounts["critical"] > 0 || severityCounts["high"] > 0 {
		recommendations = append(recommendations, "Address critical and high severity violations immediately")
	}
	
	if len(recommendations) == 0 {
		recommendations = append(recommendations, "No specific recommendations - review medium and low priority items")
	}
	
	return recommendations
}

// SARIF structures for GitHub integration
type SARIFReport struct {
	Schema  string       `json:"$schema"`
	Version string       `json:"version"`
	Runs    []SARIFRun   `json:"runs"`
}

type SARIFRun struct {
	Tool       SARIFTool      `json:"tool"`
	Results    []SARIFResult  `json:"results"`
}

type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

type SARIFDriver struct {
	Name            string      `json:"name"`
	Version         string      `json:"version"`
	InformationURI  string      `json:"informationUri"`
	Rules           []SARIFRule `json:"rules"`
}

type SARIFRule struct {
	ID               string              `json:"id"`
	Name             string              `json:"name"`
	ShortDescription SARIFMessage        `json:"shortDescription"`
	FullDescription  SARIFMessage        `json:"fullDescription"`
	DefaultConfiguration SARIFConfiguration `json:"defaultConfiguration"`
	Properties       SARIFProperties     `json:"properties"`
}

type SARIFResult struct {
	RuleID    string           `json:"ruleId"`
	Message   SARIFMessage     `json:"message"`
	Level     string           `json:"level"`
	Locations []SARIFLocation  `json:"locations"`
}

type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           SARIFRegion           `json:"region"`
}

type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

type SARIFRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
}

type SARIFMessage struct {
	Text string `json:"text"`
}

type SARIFConfiguration struct {
	Level string `json:"level"`
}

type SARIFProperties struct {
	Tags []string `json:"tags"`
}

// buildSARIFReport builds a SARIF-compliant report
func (g *Generator) buildSARIFReport(result *audit.Result) SARIFReport {
	var rules []SARIFRule
	var results []SARIFResult
	
	ruleMap := make(map[string]bool)
	
	for _, compResult := range result.ComplianceResults {
		for _, violation := range compResult.Violations {
			ruleID := fmt.Sprintf("algo-audit/%s", strings.ToLower(violation.Algorithm))
			
			// Add rule if not seen before
			if !ruleMap[ruleID] {
				rule := SARIFRule{
					ID:   ruleID,
					Name: fmt.Sprintf("Deprecated or forbidden algorithm: %s", violation.Algorithm),
					ShortDescription: SARIFMessage{
						Text: fmt.Sprintf("Usage of %s algorithm", violation.Algorithm),
					},
					FullDescription: SARIFMessage{
						Text: violation.Message,
					},
					DefaultConfiguration: SARIFConfiguration{
						Level: g.mapSeverityToSARIF(violation.Severity),
					},
					Properties: SARIFProperties{
						Tags: []string{"security", "cryptography", violation.Framework},
					},
				}
				rules = append(rules, rule)
				ruleMap[ruleID] = true
			}
			
			// Add result
			sarifResult := SARIFResult{
				RuleID: ruleID,
				Message: SARIFMessage{
					Text: violation.Message,
				},
				Level: g.mapSeverityToSARIF(violation.Severity),
				Locations: []SARIFLocation{
					{
						PhysicalLocation: SARIFPhysicalLocation{
							ArtifactLocation: SARIFArtifactLocation{
								URI: violation.Finding.FilePath,
							},
							Region: SARIFRegion{
								StartLine:   violation.Finding.Line,
								StartColumn: violation.Finding.Column,
							},
						},
					},
				},
			}
			results = append(results, sarifResult)
		}
	}
	
	return SARIFReport{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []SARIFRun{
			{
				Tool: SARIFTool{
					Driver: SARIFDriver{
						Name:           "AlgoAudit",
						Version:        "1.0.0",
						InformationURI: "https://github.com/harekrishnarai/crypto-algo-auditor",
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}
}

// mapSeverityToSARIF maps internal severity levels to SARIF levels
func (g *Generator) mapSeverityToSARIF(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return "error"
	case "high":
		return "error"
	case "medium":
		return "warning"
	case "low":
		return "note"
	case "info":
		return "note"
	default:
		return "warning"
	}
}
