// Package compliance provides the compliance engine for checking algorithm usage
// against various frameworks and standards.
package compliance

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/harekrishnarai/kestrel/internal/scanner"
	"gopkg.in/yaml.v3"
)

// Violation represents a compliance violation
type Violation struct {
	// Algorithm information
	Algorithm     string `json:"algorithm"`
	AlgorithmType string `json:"algorithm_type"`

	// Violation details
	Framework   string `json:"framework"`
	Rule        string `json:"rule"`
	Severity    string `json:"severity"`
	Status      string `json:"status"` // deprecated, forbidden, restricted
	Message     string `json:"message"`
	Remediation string `json:"remediation,omitempty"`

	// Source information
	Finding scanner.Finding `json:"finding"`

	// References
	References []string `json:"references,omitempty"`

	// Metadata
	Timestamp time.Time `json:"timestamp"`
}

// ComplianceResult contains all violations found
type ComplianceResult struct {
	Framework  string        `json:"framework"`
	Violations []Violation   `json:"violations"`
	Summary    Summary       `json:"summary"`
	Duration   time.Duration `json:"duration"`
}

// Summary provides a summary of violations by severity
type Summary struct {
	Total    int `json:"total"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

// Engine is the main compliance checking engine
type Engine struct {
	frameworks map[string]*Framework
	rulesPath  string
	verbose    bool
	debug      bool
}

// Config configures the compliance engine
type Config struct {
	RulesPath string
	Verbose   bool
	Debug     bool
}

// NewEngine creates a new compliance engine
func NewEngine(config Config) (*Engine, error) {
	if config.RulesPath == "" {
		config.RulesPath = "rules"
	}

	engine := &Engine{
		frameworks: make(map[string]*Framework),
		rulesPath:  config.RulesPath,
		verbose:    config.Verbose,
		debug:      config.Debug,
	}

	// Load frameworks
	if err := engine.loadFrameworks(); err != nil {
		return nil, fmt.Errorf("failed to load frameworks: %w", err)
	}

	return engine, nil
}

// CheckCompliance checks findings against specified frameworks
func (e *Engine) CheckCompliance(ctx context.Context, findings []scanner.Finding, frameworks []string) ([]ComplianceResult, error) {
	var results []ComplianceResult

	for _, frameworkName := range frameworks {
		select {
		case <-ctx.Done():
			return results, ctx.Err()
		default:
		}

		result, err := e.checkFramework(ctx, findings, frameworkName)
		if err != nil {
			return nil, fmt.Errorf("failed to check framework %s: %w", frameworkName, err)
		}

		results = append(results, *result)
	}

	return results, nil
}

// checkFramework checks findings against a specific framework
func (e *Engine) checkFramework(ctx context.Context, findings []scanner.Finding, frameworkName string) (*ComplianceResult, error) {
	startTime := time.Now()

	framework, exists := e.frameworks[frameworkName]
	if !exists {
		return nil, fmt.Errorf("framework not found: %s", frameworkName)
	}

	result := &ComplianceResult{
		Framework:  frameworkName,
		Violations: make([]Violation, 0),
		Summary:    Summary{},
	}

	// Check each finding against framework rules
	for _, finding := range findings {
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		default:
		}

		violations := e.checkFindingAgainstFramework(finding, framework)
		result.Violations = append(result.Violations, violations...)
	}

	// Calculate summary
	result.Summary = e.calculateSummary(result.Violations)
	result.Duration = time.Since(startTime)

	return result, nil
}

// checkFindingAgainstFramework checks a single finding against framework rules
func (e *Engine) checkFindingAgainstFramework(finding scanner.Finding, framework *Framework) []Violation {
	var violations []Violation

	// Normalize algorithm name for comparison
	normalizedAlgorithm := normalizeAlgorithmName(finding.Algorithm)

	// Check against algorithm rules
	for _, rule := range framework.Algorithms {
		if normalizeAlgorithmName(rule.Name) != normalizedAlgorithm {
			continue
		}

		if rule.Status == "deprecated" || rule.Status == "forbidden" || rule.Status == "restricted" {
			violations = append(violations, Violation{
				Algorithm:     finding.Algorithm,
				AlgorithmType: finding.AlgorithmType,
				Framework:     framework.Name,
				Rule:          rule.Name,
				Severity:      rule.Severity,
				Status:        rule.Status,
				Message:       e.generateViolationMessage(rule),
				Remediation:   rule.Remediation,
				Finding:       finding,
				References:    rule.References,
				Timestamp:     time.Now(),
			})
			continue
		}

		if violation, ok := e.checkRuleConstraints(finding, rule, framework.Name); ok {
			violations = append(violations, violation)
		}
	}

	return violations
}

// generateViolationMessage creates a descriptive violation message
func (e *Engine) generateViolationMessage(rule AlgorithmRule) string {
	switch rule.Status {
	case "deprecated":
		return fmt.Sprintf("Algorithm %s is deprecated and should not be used", rule.Name)
	case "forbidden":
		return fmt.Sprintf("Algorithm %s is forbidden and must not be used", rule.Name)
	case "restricted":
		return fmt.Sprintf("Algorithm %s has usage restrictions", rule.Name)
	default:
		return fmt.Sprintf("Algorithm %s violates compliance rules", rule.Name)
	}
}

func (e *Engine) checkRuleConstraints(finding scanner.Finding, rule AlgorithmRule, frameworkName string) (Violation, bool) {
	keySize, hasKeySize := getIntMetadata(finding.Metadata, "key_size")
	if hasKeySize {
		if rule.MinKeySize > 0 && keySize < rule.MinKeySize {
			return e.constraintViolation(finding, rule, frameworkName,
				fmt.Sprintf("Algorithm %s key size %d is below minimum %d", rule.Name, keySize, rule.MinKeySize)), true
		}
		if rule.MaxKeySize > 0 && keySize > rule.MaxKeySize {
			return e.constraintViolation(finding, rule, frameworkName,
				fmt.Sprintf("Algorithm %s key size %d exceeds maximum %d", rule.Name, keySize, rule.MaxKeySize)), true
		}
		if len(rule.KeySizes) > 0 && !containsInt(rule.KeySizes, keySize) {
			return e.constraintViolation(finding, rule, frameworkName,
				fmt.Sprintf("Algorithm %s key size %d is not an approved size", rule.Name, keySize)), true
		}
	}

	if len(rule.Modes) > 0 {
		mode := extractMode(finding, rule)
		if mode != "" && !containsString(rule.Modes, mode) {
			return e.constraintViolation(finding, rule, frameworkName,
				fmt.Sprintf("Algorithm %s used with disallowed mode %s", rule.Name, mode)), true
		}
	}

	return Violation{}, false
}

func (e *Engine) constraintViolation(finding scanner.Finding, rule AlgorithmRule, frameworkName, message string) Violation {
	severity := rule.Severity
	if severity == "" {
		severity = "high"
	}

	remediation := rule.Remediation
	if remediation == "" {
		remediation = fmt.Sprintf("Update %s usage to meet compliance constraints", rule.Name)
	}

	return Violation{
		Algorithm:     finding.Algorithm,
		AlgorithmType: finding.AlgorithmType,
		Framework:     frameworkName,
		Rule:          rule.Name,
		Severity:      severity,
		Status:        "restricted",
		Message:       message,
		Remediation:   remediation,
		Finding:       finding,
		References:    rule.References,
		Timestamp:     time.Now(),
	}
}

func normalizeAlgorithmName(value string) string {
	if value == "" {
		return ""
	}
	upper := strings.ToUpper(strings.TrimSpace(value))
	compact := make([]rune, 0, len(upper))
	for _, r := range upper {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			compact = append(compact, r)
		}
	}

	aliasMap := map[string]string{
		"SHA1":    "SHA1",
		"SHA224":  "SHA-224",
		"SHA256":  "SHA-256",
		"SHA384":  "SHA-384",
		"SHA512":  "SHA-512",
		"SHA3224": "SHA3-224",
		"SHA3256": "SHA3-256",
		"SHA3384": "SHA3-384",
		"SHA3512": "SHA3-512",
		"TLS10":   "TLS-1.0",
		"TLS11":   "TLS-1.1",
		"TLS12":   "TLS-1.2",
		"TLS13":   "TLS-1.3",
		"SSL":     "SSL",
		"DESEDE":  "3DES",
		"3DES":    "3DES",
		"MD5":     "MD5",
		"AES":     "AES",
		"AESECB":  "AES-ECB",
		"RC4":     "RC4",
		"RSA":     "RSA",
		"DSA":     "DSA",
		"ECDSA":   "ECDSA",
		"ECDH":    "ECDH",
		"DH":      "DH",
		"PBKDF2":  "PBKDF2",
	}

	if canonical, ok := aliasMap[string(compact)]; ok {
		return canonical
	}

	return upper
}

func extractMode(finding scanner.Finding, rule AlgorithmRule) string {
	if mode, ok := getStringMetadata(finding.Metadata, "mode"); ok {
		return strings.ToUpper(mode)
	}

	alg := strings.ToUpper(finding.Algorithm)
	for _, candidate := range []string{"ECB", "CBC", "CFB", "OFB", "CTR", "GCM", "CCM", "XTS"} {
		if strings.Contains(alg, "-"+candidate) || strings.HasSuffix(alg, candidate) {
			return candidate
		}
	}

	return ""
}

func getIntMetadata(metadata map[string]interface{}, key string) (int, bool) {
	if metadata == nil {
		return 0, false
	}
	value, ok := metadata[key]
	if !ok {
		return 0, false
	}
	switch v := value.(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	case string:
		if parsed, err := strconv.Atoi(v); err == nil {
			return parsed, true
		}
	}
	return 0, false
}

func getStringMetadata(metadata map[string]interface{}, key string) (string, bool) {
	if metadata == nil {
		return "", false
	}
	value, ok := metadata[key]
	if !ok {
		return "", false
	}
	switch v := value.(type) {
	case string:
		return v, true
	}
	return "", false
}

func containsInt(values []int, target int) bool {
	for _, v := range values {
		if v == target {
			return true
		}
	}
	return false
}

func containsString(values []string, target string) bool {
	for _, v := range values {
		if strings.EqualFold(v, target) {
			return true
		}
	}
	return false
}

// calculateSummary calculates violation summary by severity
func (e *Engine) calculateSummary(violations []Violation) Summary {
	summary := Summary{}

	for _, violation := range violations {
		summary.Total++

		switch strings.ToLower(violation.Severity) {
		case "critical":
			summary.Critical++
		case "high":
			summary.High++
		case "medium":
			summary.Medium++
		case "low":
			summary.Low++
		case "info":
			summary.Info++
		}
	}

	return summary
}

// loadFrameworks loads all framework definitions from YAML files
func (e *Engine) loadFrameworks() error {
	// Validate rules path
	cleanPath := filepath.Clean(e.rulesPath)
	if strings.Contains(cleanPath, "..") {
		return fmt.Errorf("path traversal detected in rules path: %s", e.rulesPath)
	}

	// Check if rules directory exists
	if _, err := os.Stat(cleanPath); os.IsNotExist(err) {
		if e.verbose {
			fmt.Printf("Rules directory does not exist: %s\n", cleanPath)
		}
		return nil // Not an error, just no rules to load
	}

	// Find YAML files in rules directory
	yamlFiles, err := filepath.Glob(filepath.Join(cleanPath, "*.yaml"))
	if err != nil {
		return fmt.Errorf("failed to find YAML files: %w", err)
	}

	yamlFiles2, err := filepath.Glob(filepath.Join(cleanPath, "*.yml"))
	if err != nil {
		return fmt.Errorf("failed to find YML files: %w", err)
	}

	yamlFiles = append(yamlFiles, yamlFiles2...)

	// Load each framework file
	for _, file := range yamlFiles {
		if err := e.loadFrameworkFile(file); err != nil {
			return fmt.Errorf("failed to load framework file %s: %w", file, err)
		}
	}

	if e.verbose {
		fmt.Printf("Loaded %d frameworks\n", len(e.frameworks))
	}

	return nil
}

// loadFrameworkFile loads a single framework from a YAML file
func (e *Engine) loadFrameworkFile(filePath string) error {
	// Read file with size limit to prevent DoS
	data, err := e.readFileWithSizeLimit(filePath, 10*1024*1024) // 10MB limit
	if err != nil {
		return fmt.Errorf("failed to read file: %w", err)
	}

	// Parse YAML
	var framework Framework
	if err := yaml.Unmarshal(data, &framework); err != nil {
		return fmt.Errorf("failed to parse YAML: %w", err)
	}

	// Validate framework
	if err := e.validateFramework(&framework); err != nil {
		return fmt.Errorf("invalid framework: %w", err)
	}

	// Store framework
	e.frameworks[framework.Name] = &framework

	if e.debug {
		fmt.Printf("Loaded framework: %s with %d algorithm rules\n", framework.Name, len(framework.Algorithms))
	}

	return nil
}

// readFileWithSizeLimit reads a file with a size limit
func (e *Engine) readFileWithSizeLimit(filePath string, maxSize int64) ([]byte, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	// Check file size
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}

	if info.Size() > maxSize {
		return nil, fmt.Errorf("file too large: %d bytes (max: %d)", info.Size(), maxSize)
	}

	// Read file content
	data := make([]byte, info.Size())
	_, err = file.Read(data)
	if err != nil {
		return nil, err
	}

	return data, nil
}

// validateFramework validates a framework definition
func (e *Engine) validateFramework(framework *Framework) error {
	if framework.Name == "" {
		return fmt.Errorf("framework name is required")
	}

	if framework.Version == "" {
		return fmt.Errorf("framework version is required")
	}

	// Validate algorithms
	for i, alg := range framework.Algorithms {
		if alg.Name == "" {
			return fmt.Errorf("algorithm name is required for algorithm %d", i)
		}

		if alg.Type == "" {
			return fmt.Errorf("algorithm type is required for algorithm %s", alg.Name)
		}

		// Validate status
		validStatuses := map[string]bool{
			"allowed":    true,
			"deprecated": true,
			"forbidden":  true,
			"restricted": true,
		}

		if !validStatuses[alg.Status] {
			return fmt.Errorf("invalid status '%s' for algorithm %s", alg.Status, alg.Name)
		}

		// Validate severity
		validSeverities := map[string]bool{
			"critical": true,
			"high":     true,
			"medium":   true,
			"low":      true,
			"info":     true,
		}

		if alg.Severity != "" && !validSeverities[alg.Severity] {
			return fmt.Errorf("invalid severity '%s' for algorithm %s", alg.Severity, alg.Name)
		}
	}

	return nil
}
