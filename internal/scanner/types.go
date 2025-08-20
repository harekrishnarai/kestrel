// Package scanner provides interfaces and implementations for scanning code
// for cryptographic algorithm usage.
package scanner

import (
	"context"
	"time"
)

// Finding represents a discovered cryptographic algorithm usage
type Finding struct {
	// Algorithm information
	Algorithm    string `json:"algorithm"`
	AlgorithmType string `json:"algorithm_type"` // hash, cipher, signature, etc.
	
	// Location information
	FilePath     string `json:"file_path"`
	Line         int    `json:"line"`
	Column       int    `json:"column"`
	CodeSnippet  string `json:"code_snippet"`
	
	// Context information
	Function     string `json:"function,omitempty"`
	Package      string `json:"package,omitempty"`
	
	// Scanner metadata
	Scanner      string    `json:"scanner"`
	Confidence   float64   `json:"confidence"` // 0.0 to 1.0
	Timestamp    time.Time `json:"timestamp"`
	
	// Additional metadata
	Metadata     map[string]interface{} `json:"metadata,omitempty"`
}

// ScanResult contains the results from a scanner
type ScanResult struct {
	Scanner   string     `json:"scanner"`
	Findings  []Finding  `json:"findings"`
	Errors    []error    `json:"errors,omitempty"`
	Stats     ScanStats  `json:"stats"`
	Duration  time.Duration `json:"duration"`
}

// ScanStats provides statistics about the scan
type ScanStats struct {
	FilesScanned    int `json:"files_scanned"`
	FindingsCount   int `json:"findings_count"`
	ErrorsCount     int `json:"errors_count"`
}

// Scanner interface defines the contract for all scanners
type Scanner interface {
	// Name returns the scanner identifier
	Name() string
	
	// Scan performs the actual scanning operation
	Scan(ctx context.Context, target string) (*ScanResult, error)
	
	// SupportsPath checks if the scanner can handle the given path
	SupportsPath(path string) bool
	
	// Configure allows runtime configuration of the scanner
	Configure(config map[string]interface{}) error
}

// Config holds scanner configuration
type Config struct {
	// Common configuration
	Verbose bool `json:"verbose"`
	Debug   bool `json:"debug"`
	
	// Scanner-specific configuration
	GoAST      *GoASTConfig      `json:"go_ast,omitempty"`
	Dependency *DependencyConfig `json:"dependency,omitempty"`
	Semgrep    *SemgrepConfig    `json:"semgrep,omitempty"`
}

// GoASTConfig configures the Go AST scanner
type GoASTConfig struct {
	IncludeTests    bool     `json:"include_tests"`
	ExcludeVendor   bool     `json:"exclude_vendor"`
	CustomPackages  []string `json:"custom_packages"`
}

// DependencyConfig configures dependency scanners
type DependencyConfig struct {
	UseOSV   bool `json:"use_osv"`
	UseSyft  bool `json:"use_syft"`
	Timeout  time.Duration `json:"timeout"`
}

// SemgrepConfig configures Semgrep scanner
type SemgrepConfig struct {
	RulesPath string        `json:"rules_path"`
	Timeout   time.Duration `json:"timeout"`
	MaxMemory string        `json:"max_memory"`
}
