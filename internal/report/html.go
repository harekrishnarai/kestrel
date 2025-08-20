package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// HTMLReporter generates HTML reports with charts and visualizations
type HTMLReporter struct {
	config HTMLConfig
}

// HTMLConfig contains configuration for HTML report generation
type HTMLConfig struct {
	Title           string
	IncludeCharts   bool
	IncludeDetails  bool
	Theme           string // "light" or "dark"
	CustomCSS       string
	ShowMetadata    bool
	GroupByFile     bool
	PDFConfig       PDFConfig
}

// NewHTMLReporter creates a new HTML reporter
func NewHTMLReporter(config HTMLConfig) *HTMLReporter {
	if config.Title == "" {
		config.Title = "AlgoAudit Security Report"
	}
	if config.Theme == "" {
		config.Theme = "light"
	}
	return &HTMLReporter{config: config}
}

// GenerateHTML creates a comprehensive HTML report with charts
func (h *HTMLReporter) GenerateHTML(summary ReportSummary, findings []ReportFinding, violations []ComplianceViolation) (string, error) {
	// Prepare data for template
	data := HTMLReportData{
		Title:       h.config.Title,
		Timestamp:   time.Now().Format("2006-01-02 15:04:05 MST"),
		Summary:     summary,
		Findings:    findings,
		Violations:  violations,
		Config:      h.config,
		Charts:      h.generateChartData(summary, findings, violations),
		Statistics:  h.generateStatistics(summary, findings, violations),
	}

	// Execute template
	tmpl, err := template.New("html_report").Funcs(h.templateFuncs()).Parse(htmlTemplate)
	if err != nil {
		return "", fmt.Errorf("failed to parse HTML template: %w", err)
	}

	var result strings.Builder
	if err := tmpl.Execute(&result, data); err != nil {
		return "", fmt.Errorf("failed to execute HTML template: %w", err)
	}

	return result.String(), nil
}

// HTMLReportData contains all data needed for HTML template
type HTMLReportData struct {
	Title       string
	Timestamp   string
	Summary     ReportSummary
	Findings    []ReportFinding
	Violations  []ComplianceViolation
	Config      HTMLConfig
	Charts      ChartData
	Statistics  ReportStatistics
}

// ChartData contains data for various charts and visualizations
type ChartData struct {
	SeverityChart     ChartConfig
	AlgorithmChart    ChartConfig
	FileChart         ChartConfig
	ComplianceChart   ChartConfig
	TrendChart        ChartConfig
}

// ChartConfig represents configuration for a single chart
type ChartConfig struct {
	Type   string                 `json:"type"`
	Labels []string               `json:"labels"`
	Data   []int                  `json:"data"`
	Colors []string               `json:"colors"`
	Title  string                 `json:"title"`
	Extra  map[string]interface{} `json:"extra,omitempty"`
}

// ReportStatistics contains detailed statistics for the report
type ReportStatistics struct {
	TotalFiles          int
	FilesWithViolations int
	ViolationRate       float64
	MostCommonAlgorithm string
	MostViolatedFile    string
	AverageViolationsPerFile float64
	ComplianceScore     int
	RiskLevel          string
	TopRisks           []RiskItem
}

// RiskItem represents a high-risk finding
type RiskItem struct {
	Algorithm string
	Count     int
	Severity  string
	Risk      string
}

// generateChartData creates chart configurations for visualizations
func (h *HTMLReporter) generateChartData(summary ReportSummary, findings []ReportFinding, violations []ComplianceViolation) ChartData {
	return ChartData{
		SeverityChart:     h.generateSeverityChart(summary),
		AlgorithmChart:    h.generateAlgorithmChart(findings),
		FileChart:         h.generateFileChart(findings),
		ComplianceChart:   h.generateComplianceChart(violations),
		TrendChart:        h.generateTrendChart(findings),
	}
}

// generateSeverityChart creates a pie chart for violation severities
func (h *HTMLReporter) generateSeverityChart(summary ReportSummary) ChartConfig {
	return ChartConfig{
		Type:   "doughnut",
		Labels: []string{"Critical", "High", "Medium", "Low"},
		Data:   []int{summary.Critical, summary.High, summary.Medium, summary.Low},
		Colors: []string{"#dc3545", "#fd7e14", "#ffc107", "#28a745"},
		Title:  "Violations by Severity",
	}
}

// generateAlgorithmChart creates a bar chart for algorithm distribution
func (h *HTMLReporter) generateAlgorithmChart(findings []ReportFinding) ChartConfig {
	algorithmCount := make(map[string]int)
	for _, finding := range findings {
		algorithmCount[finding.Algorithm]++
	}

	// Sort by count and take top 10
	type algorithmPair struct {
		name  string
		count int
	}
	var pairs []algorithmPair
	for name, count := range algorithmCount {
		pairs = append(pairs, algorithmPair{name, count})
	}
	sort.Slice(pairs, func(i, j int) bool {
		return pairs[i].count > pairs[j].count
	})

	labels := make([]string, 0, 10)
	data := make([]int, 0, 10)
	for i, pair := range pairs {
		if i >= 10 {
			break
		}
		labels = append(labels, pair.name)
		data = append(data, pair.count)
	}

	return ChartConfig{
		Type:   "bar",
		Labels: labels,
		Data:   data,
		Colors: []string{"#007bff"},
		Title:  "Most Common Algorithms",
	}
}

// generateFileChart creates a chart showing violations per file
func (h *HTMLReporter) generateFileChart(findings []ReportFinding) ChartConfig {
	fileCount := make(map[string]int)
	for _, finding := range findings {
		fileName := filepath.Base(finding.FilePath)
		fileCount[fileName]++
	}

	// Sort by count and take top 10
	type filePair struct {
		name  string
		count int
	}
	var pairs []filePair
	for name, count := range fileCount {
		pairs = append(pairs, filePair{name, count})
	}
	sort.Slice(pairs, func(i, j int) bool {
		return pairs[i].count > pairs[j].count
	})

	labels := make([]string, 0, 10)
	data := make([]int, 0, 10)
	for i, pair := range pairs {
		if i >= 10 {
			break
		}
		labels = append(labels, pair.name)
		data = append(data, pair.count)
	}

	return ChartConfig{
		Type:   "horizontalBar",
		Labels: labels,
		Data:   data,
		Colors: []string{"#17a2b8"},
		Title:  "Violations by File",
	}
}

// generateComplianceChart creates a compliance status chart
func (h *HTMLReporter) generateComplianceChart(violations []ComplianceViolation) ChartConfig {
	frameworkCount := make(map[string]int)
	for _, violation := range violations {
		frameworkCount[violation.Framework]++
	}

	labels := make([]string, 0, len(frameworkCount))
	data := make([]int, 0, len(frameworkCount))
	for framework, count := range frameworkCount {
		labels = append(labels, framework)
		data = append(data, count)
	}

	return ChartConfig{
		Type:   "radar",
		Labels: labels,
		Data:   data,
		Colors: []string{"#6f42c1"},
		Title:  "Compliance Framework Violations",
	}
}

// generateTrendChart creates a timeline chart (placeholder for now)
func (h *HTMLReporter) generateTrendChart(findings []ReportFinding) ChartConfig {
	return ChartConfig{
		Type:   "line",
		Labels: []string{"Week 1", "Week 2", "Week 3", "Week 4"},
		Data:   []int{len(findings), len(findings), len(findings), len(findings)},
		Colors: []string{"#e83e8c"},
		Title:  "Violation Trends",
	}
}

// generateStatistics calculates detailed statistics
func (h *HTMLReporter) generateStatistics(summary ReportSummary, findings []ReportFinding, violations []ComplianceViolation) ReportStatistics {
	fileSet := make(map[string]bool)
	fileViolations := make(map[string]int)
	algorithmCount := make(map[string]int)

	for _, finding := range findings {
		fileSet[finding.FilePath] = true
		fileViolations[finding.FilePath]++
		algorithmCount[finding.Algorithm]++
	}

	totalFiles := len(fileSet)
	filesWithViolations := len(fileViolations)
	violationRate := 0.0
	if totalFiles > 0 {
		violationRate = float64(filesWithViolations) / float64(totalFiles) * 100
	}

	// Find most common algorithm
	mostCommonAlgorithm := ""
	maxCount := 0
	for algo, count := range algorithmCount {
		if count > maxCount {
			maxCount = count
			mostCommonAlgorithm = algo
		}
	}

	// Find most violated file
	mostViolatedFile := ""
	maxViolations := 0
	for file, count := range fileViolations {
		if count > maxViolations {
			maxViolations = count
			mostViolatedFile = filepath.Base(file)
		}
	}

	avgViolations := 0.0
	if filesWithViolations > 0 {
		avgViolations = float64(summary.TotalFindings) / float64(filesWithViolations)
	}

	// Calculate compliance score (0-100)
	complianceScore := 100
	if summary.TotalFindings > 0 {
		penalty := summary.Critical*20 + summary.High*10 + summary.Medium*5 + summary.Low*1
		complianceScore = max(0, 100-penalty)
	}

	// Determine risk level
	riskLevel := "Low"
	if summary.Critical > 0 {
		riskLevel = "Critical"
	} else if summary.High > 5 {
		riskLevel = "High"
	} else if summary.High > 0 || summary.Medium > 10 {
		riskLevel = "Medium"
	}

	// Generate top risks
	topRisks := h.generateTopRisks(algorithmCount, violations)

	return ReportStatistics{
		TotalFiles:               totalFiles,
		FilesWithViolations:      filesWithViolations,
		ViolationRate:           violationRate,
		MostCommonAlgorithm:     mostCommonAlgorithm,
		MostViolatedFile:        mostViolatedFile,
		AverageViolationsPerFile: avgViolations,
		ComplianceScore:         complianceScore,
		RiskLevel:              riskLevel,
		TopRisks:               topRisks,
	}
}

// generateTopRisks identifies the highest risk items
func (h *HTMLReporter) generateTopRisks(algorithmCount map[string]int, violations []ComplianceViolation) []RiskItem {
	riskMap := make(map[string]RiskItem)
	
	for _, violation := range violations {
		if item, exists := riskMap[violation.Algorithm]; exists {
			item.Count++
			riskMap[violation.Algorithm] = item
		} else {
			risk := "Medium"
			if violation.Severity == "CRITICAL" {
				risk = "Critical"
			} else if violation.Severity == "HIGH" {
				risk = "High"
			}
			
			riskMap[violation.Algorithm] = RiskItem{
				Algorithm: violation.Algorithm,
				Count:     1,
				Severity:  violation.Severity,
				Risk:      risk,
			}
		}
	}

	var risks []RiskItem
	for _, item := range riskMap {
		risks = append(risks, item)
	}

	// Sort by risk level and count
	sort.Slice(risks, func(i, j int) bool {
		if risks[i].Risk != risks[j].Risk {
			return risks[i].Risk == "Critical" || (risks[i].Risk == "High" && risks[j].Risk != "Critical")
		}
		return risks[i].Count > risks[j].Count
	})

	// Return top 5 risks
	if len(risks) > 5 {
		risks = risks[:5]
	}

	return risks
}

// templateFuncs returns custom template functions
func (h *HTMLReporter) templateFuncs() template.FuncMap {
	return template.FuncMap{
		"json": func(v interface{}) string {
			b, _ := json.Marshal(v)
			return string(b)
		},
		"add": func(a, b int) int {
			return a + b
		},
		"multiply": func(a float64, b float64) float64 {
			return a * b
		},
		"percentage": func(part, total int) float64 {
			if total == 0 {
				return 0
			}
			return float64(part) / float64(total) * 100
		},
		"basename": func(path string) string {
			return filepath.Base(path)
		},
		"truncate": func(s string, length int) string {
			if len(s) <= length {
				return s
			}
			return s[:length] + "..."
		},
		"lower": func(s string) string {
			return strings.ToLower(s)
		},
	}
}

// max returns the maximum of two integers
func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
