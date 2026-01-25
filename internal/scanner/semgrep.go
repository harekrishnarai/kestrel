package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// SemgrepScanner integrates with Semgrep for multi-language scanning
type SemgrepScanner struct {
	config *SemgrepConfig
}

// NewSemgrepScanner creates a new Semgrep scanner
func NewSemgrepScanner(config *SemgrepConfig) *SemgrepScanner {
	if config == nil {
		config = &SemgrepConfig{
			Timeout:   time.Minute * 5,
			MaxMemory: "2GB",
		}
	}
	if config.RulesPath == "" {
		config.RulesPath = defaultSemgrepConfig()
	}

	return &SemgrepScanner{
		config: config,
	}
}

// IsInstalled checks if Semgrep is installed and accessible
func (s *SemgrepScanner) IsInstalled() bool {
	_, err := exec.LookPath("semgrep")
	return err == nil
}

// CheckVersion returns the Semgrep version if installed
func (s *SemgrepScanner) CheckVersion() (string, error) {
	if !s.IsInstalled() {
		return "", fmt.Errorf("semgrep is not installed or not found in PATH")
	}

	cmd := exec.Command("semgrep", "--version")
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to get semgrep version: %w", err)
	}

	return strings.TrimSpace(string(output)), nil
}

// Name returns the scanner identifier
func (s *SemgrepScanner) Name() string {
	return "semgrep"
}

// SupportsPath checks if Semgrep can handle various file types
func (s *SemgrepScanner) SupportsPath(path string) bool {
	// Check if it's a directory first
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		return true // Semgrep can scan directories
	}

	// Check for supported file extensions
	supportedExtensions := map[string]bool{
		".py":    true, // Python
		".js":    true, // JavaScript
		".ts":    true, // TypeScript
		".jsx":   true, // React JSX
		".tsx":   true, // React TSX
		".java":  true, // Java
		".c":     true, // C
		".cpp":   true, // C++
		".cc":    true, // C++
		".cxx":   true, // C++
		".cs":    true, // C#
		".rb":    true, // Ruby
		".php":   true, // PHP
		".go":    true, // Go (though we have native support)
		".rs":    true, // Rust
		".kt":    true, // Kotlin
		".scala": true, // Scala
		".swift": true, // Swift
		".m":     true, // Objective-C
		".mm":    true, // Objective-C++
		".yaml":  true, // YAML
		".yml":   true, // YAML
		".json":  true, // JSON
		".xml":   true, // XML
		".html":  true, // HTML
		".htm":   true, // HTML
	}

	// Extract file extension
	for ext := range supportedExtensions {
		if strings.HasSuffix(strings.ToLower(path), ext) {
			return true
		}
	}

	return false
}

// Configure allows runtime configuration
func (s *SemgrepScanner) Configure(config map[string]interface{}) error {
	// TODO: Implement dynamic configuration
	return nil
}

// Scan performs Semgrep-based scanning
func (s *SemgrepScanner) Scan(ctx context.Context, target string) (*ScanResult, error) {
	startTime := time.Now()

	// Check if Semgrep is installed
	if !s.IsInstalled() {
		return nil, fmt.Errorf("semgrep is not installed or not found in PATH. Please install Semgrep:\n" +
			"  pip install semgrep\n" +
			"  or visit: https://semgrep.dev/docs/getting-started/")
	}

	// Check version compatibility
	version, err := s.CheckVersion()
	if err != nil {
		return nil, fmt.Errorf("failed to check Semgrep version: %v", err)
	}
	log.Printf("Using Semgrep version: %s", version)

	// Validate target path
	cleanTarget := filepath.Clean(target)
	if strings.Contains(cleanTarget, "..") {
		return nil, fmt.Errorf("path traversal detected: %s", target)
	}

	result := &ScanResult{
		Scanner:  s.Name(),
		Findings: make([]Finding, 0),
		Errors:   make([]error, 0),
		Stats: ScanStats{
			FilesScanned:  0,
			FindingsCount: 0,
			ErrorsCount:   0,
		},
	}
	result.Stats.FilesScanned = s.countSupportedFiles(cleanTarget)

	// Check if Semgrep is available
	if !s.isSemgrepAvailable() {
		// Fall back to mock behavior if Semgrep not installed
		return s.mockScan(ctx, target, startTime)
	}

	// Run Semgrep with crypto rules
	semgrepResult, err := s.executeSemgrep(ctx, cleanTarget)
	if err != nil {
		result.Errors = append(result.Errors, fmt.Errorf("semgrep execution failed: %w", err))
		result.Stats.ErrorsCount++
	} else {
		// Parse Semgrep results and convert to internal format
		findings, err := s.parseSemgrepOutput(semgrepResult)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Errorf("failed to parse semgrep output: %w", err))
			result.Stats.ErrorsCount++
		} else {
			result.Findings = findings
			result.Stats.FindingsCount = len(findings)
		}
	}

	result.Duration = time.Since(startTime)
	return result, nil
}

// isSemgrepAvailable checks if Semgrep is installed and available
func (s *SemgrepScanner) isSemgrepAvailable() bool {
	_, err := exec.LookPath("semgrep")
	return err == nil
}

func (s *SemgrepScanner) countSupportedFiles(target string) int {
	info, err := os.Stat(target)
	if err != nil {
		return 0
	}

	if !info.IsDir() {
		if s.SupportsPath(target) {
			return 1
		}
		return 0
	}

	count := 0
	_ = filepath.WalkDir(target, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if s.SupportsPath(path) {
			count++
		}
		return nil
	})

	return count
}

// executeSemgrep runs Semgrep with crypto-specific rules
func (s *SemgrepScanner) executeSemgrep(ctx context.Context, target string) (*SemgrepOutput, error) {
	// Create timeout context
	timeoutCtx, cancel := context.WithTimeout(ctx, s.config.Timeout)
	defer cancel()

	// Prepare Semgrep command with crypto-focused rules
	args := []string{
		"--json",
		"--severity=INFO",
		"--severity=WARNING",
		"--severity=ERROR",
	}

	configs := parseSemgrepConfigs(s.config.RulesPath)
	for _, config := range configs {
		args = append(args, fmt.Sprintf("--config=%s", config))
	}
	args = append(args, target)

	// Add memory limit if specified
	if s.config.MaxMemory != "" {
		// Convert memory limit to MB format for Semgrep (expects integer)
		memLimit := strings.Replace(strings.ToUpper(s.config.MaxMemory), "GB", "000", 1)
		memLimit = strings.Replace(memLimit, "MB", "", 1)
		args = append([]string{"--max-memory", memLimit}, args...)
	}

	// Debug: Print command being executed
	// fmt.Printf("Debug: Executing semgrep command: semgrep %s\n", strings.Join(args, " "))

	// Execute Semgrep
	cmd := exec.CommandContext(timeoutCtx, "semgrep", args...)
	// Convert timeout to seconds for Semgrep
	timeoutSeconds := int(s.config.Timeout.Seconds())
	cmd.Env = append(os.Environ(), fmt.Sprintf("SEMGREP_TIMEOUT=%d", timeoutSeconds))

	// Capture both stdout and stderr
	output, err := cmd.CombinedOutput()
	if err != nil {
		// Check if it's a timeout or other error
		if timeoutCtx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("semgrep execution timeout after %v", s.config.Timeout)
		}
		// Semgrep may return non-zero exit code even with valid results
		// So we try to parse the output anyway
		// fmt.Printf("Debug: Semgrep command error: %v, output length: %d\n", err, len(output))
		if len(output) == 0 {
			return nil, fmt.Errorf("semgrep command failed with no output: %w", err)
		}
	}

	// fmt.Printf("Debug: Semgrep output length: %d bytes\n", len(output))
	// if len(output) > 0 {
	//	maxChars := 500
	//	if len(output) < maxChars {
	//		maxChars = len(output)
	//	}
	//	fmt.Printf("Debug: First %d chars of output: %s\n", maxChars, string(output[:maxChars]))
	// }

	// Extract JSON from the output (Semgrep includes human-readable text too)
	jsonOutput := s.extractJSONFromOutput(output)
	if len(jsonOutput) == 0 {
		return nil, fmt.Errorf("no JSON output found in semgrep response")
	}

	// Parse JSON output
	var semgrepOutput SemgrepOutput
	if err := json.Unmarshal(jsonOutput, &semgrepOutput); err != nil {
		return nil, fmt.Errorf("failed to parse semgrep JSON output: %w", err)
	}

	return &semgrepOutput, nil
}

// extractJSONFromOutput extracts the JSON portion from Semgrep's combined output
func (s *SemgrepScanner) extractJSONFromOutput(output []byte) []byte {
	outputStr := string(output)

	// Look for JSON starting with {"version"
	jsonStart := strings.Index(outputStr, "{\"version\"")
	if jsonStart == -1 {
		// Fallback: look for any JSON object
		jsonStart = strings.Index(outputStr, "{")
		if jsonStart == -1 {
			return nil
		}
	}

	// Find the end of the JSON by counting braces
	braceCount := 0
	jsonEnd := jsonStart
	for i := jsonStart; i < len(outputStr); i++ {
		if outputStr[i] == '{' {
			braceCount++
		} else if outputStr[i] == '}' {
			braceCount--
			if braceCount == 0 {
				jsonEnd = i + 1
				break
			}
		}
	}

	if jsonEnd <= jsonStart {
		return nil
	}

	return []byte(outputStr[jsonStart:jsonEnd])
}

// parseSemgrepOutput converts Semgrep results to internal Finding format
func (s *SemgrepScanner) parseSemgrepOutput(output *SemgrepOutput) ([]Finding, error) {
	var findings []Finding

	for _, result := range output.Results {
		// Extract algorithm information from the rule
		algorithm, algorithmType := s.extractAlgorithmInfo(result)

		if algorithm == "" || algorithm == "Unknown" {
			continue // Skip if we can't determine the algorithm
		}

		metadata := map[string]interface{}{
			"rule_id":     result.CheckID,
			"message":     result.Extra.Message,
			"severity":    result.Extra.Severity,
			"fingerprint": result.Extra.Fingerprint,
		}
		if mode := extractModeFromAlgorithm(algorithm); mode != "" {
			metadata["mode"] = mode
		}

		// Create Finding
		finding := Finding{
			Algorithm:     algorithm,
			AlgorithmType: algorithmType,
			FilePath:      result.Path,
			Line:          result.Start.Line,
			Column:        result.Start.Column,
			CodeSnippet:   strings.TrimSpace(result.Extra.Lines),
			Scanner:       s.Name(),
			Confidence:    s.mapSeverityToConfidence(result.Extra.Severity),
			Timestamp:     time.Now(),
			Metadata:      metadata,
		}

		findings = append(findings, finding)
	}

	return findings, nil
}

// extractAlgorithmInfo extracts algorithm name and type from Semgrep rule
func (s *SemgrepScanner) extractAlgorithmInfo(result SemgrepResult) (string, string) {
	orderedPatterns := []struct {
		pattern string
		info    AlgorithmInfo
	}{
		// Hash algorithms
		{"sha3-512", AlgorithmInfo{"SHA3-512", "hash"}},
		{"sha3-384", AlgorithmInfo{"SHA3-384", "hash"}},
		{"sha3-256", AlgorithmInfo{"SHA3-256", "hash"}},
		{"sha-512", AlgorithmInfo{"SHA-512", "hash"}},
		{"sha512", AlgorithmInfo{"SHA-512", "hash"}},
		{"sha-384", AlgorithmInfo{"SHA-384", "hash"}},
		{"sha384", AlgorithmInfo{"SHA-384", "hash"}},
		{"sha-256", AlgorithmInfo{"SHA-256", "hash"}},
		{"sha256", AlgorithmInfo{"SHA-256", "hash"}},
		{"sha-1", AlgorithmInfo{"SHA1", "hash"}},
		{"sha1", AlgorithmInfo{"SHA1", "hash"}},
		{"md5", AlgorithmInfo{"MD5", "hash"}},
		{"use-of-md5", AlgorithmInfo{"MD5", "hash"}},
		{"use-of-sha1", AlgorithmInfo{"SHA1", "hash"}},
		{"insecure-hash-algorithm-md5", AlgorithmInfo{"MD5", "hash"}},
		{"insecure-hash-algorithm-sha1", AlgorithmInfo{"SHA1", "hash"}},

		// Symmetric ciphers
		{"3des", AlgorithmInfo{"3DES", "cipher"}},
		{"desede", AlgorithmInfo{"3DES", "cipher"}},
		{"desede-is-deprecated", AlgorithmInfo{"3DES", "cipher"}},
		{"des-is-deprecated", AlgorithmInfo{"DES", "cipher"}},
		{"use-of-des", AlgorithmInfo{"DES", "cipher"}},
		{"insecure-cipher-algorithm-des", AlgorithmInfo{"DES", "cipher"}},
		{"des", AlgorithmInfo{"DES", "cipher"}},
		{"rc4", AlgorithmInfo{"RC4", "cipher"}},
		{"use-of-rc4", AlgorithmInfo{"RC4", "cipher"}},

		// AES modes and issues
		{"aes-ecb", AlgorithmInfo{"AES-ECB", "cipher"}},
		{"ecb-cipher", AlgorithmInfo{"AES-ECB", "cipher"}},
		{"use-of-aes-ecb", AlgorithmInfo{"AES-ECB", "cipher"}},
		{"ecb", AlgorithmInfo{"AES-ECB", "cipher"}},
		{"aes", AlgorithmInfo{"AES", "cipher"}},

		// Protocols
		{"tls-1.0", AlgorithmInfo{"TLS-1.0", "protocol"}},
		{"tls1.0", AlgorithmInfo{"TLS-1.0", "protocol"}},
		{"tls-1.1", AlgorithmInfo{"TLS-1.1", "protocol"}},
		{"tls1.1", AlgorithmInfo{"TLS-1.1", "protocol"}},
		{"tls-1.2", AlgorithmInfo{"TLS-1.2", "protocol"}},
		{"tls1.2", AlgorithmInfo{"TLS-1.2", "protocol"}},
		{"tls-1.3", AlgorithmInfo{"TLS-1.3", "protocol"}},
		{"tls1.3", AlgorithmInfo{"TLS-1.3", "protocol"}},
		{"ssl", AlgorithmInfo{"SSL", "protocol"}},

		// Asymmetric algorithms
		{"ecdsa", AlgorithmInfo{"ECDSA", "signature"}},
		{"dsa", AlgorithmInfo{"DSA", "signature"}},
		{"rsa", AlgorithmInfo{"RSA", "signature"}},

		// Node.js specific patterns
		{"create-de-cipher-no-iv", AlgorithmInfo{"createCipher", "cipher"}},
		{"hardcoded-hmac-key", AlgorithmInfo{"HMAC", "mac"}},

		// Generic patterns
		{"weak-crypto", AlgorithmInfo{"Weak Crypto", "unknown"}},
		{"deprecated-crypto", AlgorithmInfo{"Deprecated Crypto", "unknown"}},
		{"insecure-hash", AlgorithmInfo{"Insecure Hash", "hash"}},
		{"weak-hash", AlgorithmInfo{"Weak Hash", "hash"}},
	}

	// Check rule ID for algorithm patterns
	ruleID := strings.ToLower(result.CheckID)

	for _, item := range orderedPatterns {
		if strings.Contains(ruleID, item.pattern) {
			return item.info.Algorithm, item.info.Type
		}
	}

	// Try to extract from message
	message := strings.ToLower(result.Extra.Message)

	for _, item := range orderedPatterns {
		if strings.Contains(message, item.pattern) {
			return item.info.Algorithm, item.info.Type
		}
	}

	// Default to unknown if we can't determine
	return "Unknown", "unknown"
}

func defaultSemgrepConfig() string {
	candidates := []string{
		filepath.Join("rules", "semgrep", "crypto.yml"),
		filepath.Join("rules", "semgrep", "crypto.yaml"),
	}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}

	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		for _, candidate := range candidates {
			relCandidate := filepath.Join(exeDir, candidate)
			if _, err := os.Stat(relCandidate); err == nil {
				return relCandidate
			}
		}
	}

	return "p/crypto"
}

func parseSemgrepConfigs(value string) []string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return []string{defaultSemgrepConfig()}
	}
	parts := strings.Split(trimmed, ",")
	configs := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		configs = append(configs, part)
	}
	if len(configs) == 0 {
		return []string{defaultSemgrepConfig()}
	}
	return configs
}

// mapSeverityToConfidence maps Semgrep severity to confidence level
func (s *SemgrepScanner) mapSeverityToConfidence(severity string) float64 {
	switch strings.ToUpper(severity) {
	case "ERROR":
		return 0.95
	case "WARNING":
		return 0.80
	case "INFO":
		return 0.60
	default:
		return 0.50
	}
}

func extractModeFromAlgorithm(algorithm string) string {
	upper := strings.ToUpper(algorithm)
	for _, mode := range []string{"ECB", "CBC", "CFB", "OFB", "CTR", "GCM", "CCM", "XTS"} {
		if strings.Contains(upper, "-"+mode) {
			return mode
		}
	}
	return ""
}

// mockScan provides fallback behavior when Semgrep is not available
func (s *SemgrepScanner) mockScan(ctx context.Context, target string, startTime time.Time) (*ScanResult, error) {
	result := &ScanResult{
		Scanner:  s.Name(),
		Findings: make([]Finding, 0),
		Errors:   make([]error, 0),
		Stats: ScanStats{
			FilesScanned:  0,
			FindingsCount: 0,
			ErrorsCount:   0,
		},
		Duration: time.Since(startTime),
	}

	// Add a warning about Semgrep not being available
	result.Errors = append(result.Errors, fmt.Errorf("semgrep not installed - multi-language scanning disabled"))
	result.Stats.ErrorsCount++

	return result, nil
}

// AlgorithmInfo holds algorithm name and type information
type AlgorithmInfo struct {
	Algorithm string
	Type      string
}

// SemgrepOutput represents the JSON output from Semgrep
type SemgrepOutput struct {
	Results []SemgrepResult `json:"results"`
	Errors  []SemgrepError  `json:"errors"`
}

// SemgrepResult represents a single finding from Semgrep
type SemgrepResult struct {
	CheckID string       `json:"check_id"`
	Path    string       `json:"path"`
	Start   SemgrepPos   `json:"start"`
	End     SemgrepPos   `json:"end"`
	Extra   SemgrepExtra `json:"extra"`
}

// SemgrepPos represents a position in the source code
type SemgrepPos struct {
	Line   int `json:"line"`
	Column int `json:"col"`
}

// SemgrepExtra contains additional information about the finding
type SemgrepExtra struct {
	Message     string `json:"message"`
	Severity    string `json:"severity"`
	Lines       string `json:"lines"`
	Fingerprint string `json:"fingerprint"`
}

// TODO: Phase 2 Implementation - COMPLETED! ✅
//
// Real Semgrep integration implemented with:
// 1. Semgrep command execution with timeout and memory limits
// 2. JSON output parsing for crypto-specific rules
// 3. Algorithm detection from rule IDs and messages
// 4. Confidence mapping based on severity levels
// 5. Graceful fallback when Semgrep is not installed
//
// Usage:
// - Uses Kestrel curated Semgrep rules by default (or registry config when overridden)
// - Supports Python, JavaScript, Java, C/C++, and more
// - Maps Semgrep findings to internal Finding format
// - Handles timeouts and resource limits securely

// SemgrepError represents an error from Semgrep
type SemgrepError struct {
	Type    string `json:"type"`
	Level   string `json:"level"`
	Message string `json:"message"`
	Path    string `json:"path,omitempty"`
}
