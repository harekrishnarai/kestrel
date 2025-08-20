// Package audit orchestrates the scanning and compliance checking process
package audit

import (
	"context"
	"fmt"
	"time"

	"github.com/harekrishnarai/crypto-algo-auditor/internal/scanner"
	"github.com/harekrishnarai/crypto-algo-auditor/internal/compliance"
)

// Auditor coordinates the scanning and compliance checking process
type Auditor struct {
	scanners     []scanner.Scanner
	complianceEngine *compliance.Engine
	config       Config
}

// Config configures the auditor
type Config struct {
	Frameworks []string
	Verbose    bool
	Debug      bool
	RulesPath  string
}

// Result contains the complete audit results
type Result struct {
	ScanResults        []scanner.ScanResult       `json:"scan_results"`
	ComplianceResults  []compliance.ComplianceResult `json:"compliance_results"`
	Summary            AuditSummary               `json:"summary"`
	Duration           time.Duration              `json:"duration"`
	Timestamp          time.Time                  `json:"timestamp"`
}

// AuditSummary provides an overall summary of the audit
type AuditSummary struct {
	TotalFindings      int `json:"total_findings"`
	TotalViolations    int `json:"total_violations"`
	CriticalViolations int `json:"critical_violations"`
	HighViolations     int `json:"high_violations"`
	MediumViolations   int `json:"medium_violations"`
	LowViolations      int `json:"low_violations"`
	FilesScanned       int `json:"files_scanned"`
	ErrorsCount        int `json:"errors_count"`
}

// NewAuditor creates a new auditor with the specified configuration
func NewAuditor(config Config) (*Auditor, error) {
	// Set defaults
	if len(config.Frameworks) == 0 {
		config.Frameworks = []string{"fips_140_3"}
	}
	
	if config.RulesPath == "" {
		config.RulesPath = "rules"
	}
	
	// Create compliance engine
	complianceEngine, err := compliance.NewEngine(compliance.Config{
		RulesPath: config.RulesPath,
		Verbose:   config.Verbose,
		Debug:     config.Debug,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create compliance engine: %w", err)
	}
	
	// Initialize scanners
	scanners := make([]scanner.Scanner, 0)
	
	// Add Go AST scanner
	goASTScanner := scanner.NewGoASTScanner(&scanner.GoASTConfig{
		IncludeTests:  false,
		ExcludeVendor: true,
	})
	scanners = append(scanners, goASTScanner)
	
	// Add Semgrep scanner for multi-language support
	semgrepScanner := scanner.NewSemgrepScanner(&scanner.SemgrepConfig{
		Timeout:   time.Minute * 5,
		MaxMemory: "2GB",
	})
	scanners = append(scanners, semgrepScanner)
	
	// TODO: Add dependency scanner in next iteration
	
	auditor := &Auditor{
		scanners:         scanners,
		complianceEngine: complianceEngine,
		config:           config,
	}
	
	return auditor, nil
}

// Scan performs a complete audit of the target path
func (a *Auditor) Scan(ctx context.Context, target string) (*Result, error) {
	startTime := time.Now()
	
	if a.config.Verbose {
		fmt.Printf("Starting audit of: %s\n", target)
	}
	
	result := &Result{
		ScanResults:       make([]scanner.ScanResult, 0),
		ComplianceResults: make([]compliance.ComplianceResult, 0),
		Timestamp:         startTime,
	}
	
	// Step 1: Run scanners
	allFindings := make([]scanner.Finding, 0)
	
	for _, sc := range a.scanners {
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		default:
		}
		
		if !sc.SupportsPath(target) {
			if a.config.Debug {
				fmt.Printf("Scanner %s does not support target: %s\n", sc.Name(), target)
			}
			continue
		}
		
		if a.config.Verbose {
			fmt.Printf("Running scanner: %s\n", sc.Name())
		}
		
		scanResult, err := sc.Scan(ctx, target)
		if err != nil {
			return nil, fmt.Errorf("scanner %s failed: %w", sc.Name(), err)
		}
		
		result.ScanResults = append(result.ScanResults, *scanResult)
		allFindings = append(allFindings, scanResult.Findings...)
		
		if a.config.Verbose {
			fmt.Printf("Scanner %s found %d findings\n", sc.Name(), len(scanResult.Findings))
		}
	}
	
	// Step 2: Check compliance
	if len(allFindings) > 0 {
		if a.config.Verbose {
			fmt.Printf("Checking compliance against %d frameworks\n", len(a.config.Frameworks))
		}
		
		complianceResults, err := a.complianceEngine.CheckCompliance(ctx, allFindings, a.config.Frameworks)
		if err != nil {
			return nil, fmt.Errorf("compliance check failed: %w", err)
		}
		
		result.ComplianceResults = complianceResults
	}
	
	// Step 3: Calculate summary
	result.Summary = a.calculateSummary(result)
	result.Duration = time.Since(startTime)
	
	if a.config.Verbose {
		fmt.Printf("Audit completed in %v\n", result.Duration)
		fmt.Printf("Found %d findings, %d violations\n", result.Summary.TotalFindings, result.Summary.TotalViolations)
	}
	
	return result, nil
}

// calculateSummary calculates the audit summary
func (a *Auditor) calculateSummary(result *Result) AuditSummary {
	summary := AuditSummary{}
	
	// Count findings and files scanned
	for _, scanResult := range result.ScanResults {
		summary.TotalFindings += len(scanResult.Findings)
		summary.FilesScanned += scanResult.Stats.FilesScanned
		summary.ErrorsCount += scanResult.Stats.ErrorsCount
	}
	
	// Count violations by severity
	for _, compResult := range result.ComplianceResults {
		summary.TotalViolations += compResult.Summary.Total
		summary.CriticalViolations += compResult.Summary.Critical
		summary.HighViolations += compResult.Summary.High
		summary.MediumViolations += compResult.Summary.Medium
		summary.LowViolations += compResult.Summary.Low
	}
	
	return summary
}
