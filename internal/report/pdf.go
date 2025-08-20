package report

import (
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"codeberg.org/go-pdf/fpdf"
)

// PDFReporter handles PDF report generation with professional typography

type PDFReporter struct {
	pdf    *fpdf.Fpdf
	config PDFConfig
	colors map[string][3]int
	fonts  FontConfig
}

type FontConfig struct {
	PrimaryFamily   string // headings/UI, e.g., "Helvetica"
	SecondaryFamily string // body, e.g., "Arial"
	MonospaceFamily string // code/logs, e.g., "Courier"

	TitleSize      float64
	HeadingSize    float64
	SubheadingSize float64
	BodySize       float64
	SmallSize      float64
	MonospaceSize  float64
}

// Colors
func (pr *PDFReporter) DefineColors() {
	pr.colors = map[string][3]int{
		"primary":   {41, 98, 255},
		"secondary": {108, 117, 125},
		"success":   {40, 167, 69},
		"warning":   {255, 193, 7},
		"danger":    {220, 53, 69},
		"critical":  {139, 0, 0},
		"info":      {23, 162, 184},
		"light":     {248, 249, 250},
		"dark":      {52, 58, 64},
	}
}

type PDFConfig struct {
	Title       string
	Description string
	Company     string
	Logo        string
	Theme       string
	PageSize    string // A4, Letter, Legal
	Orientation string // P or L
}

func DefaultPDFConfig() PDFConfig {
	return PDFConfig{
		Title:       "Security Compliance Report",
		Description: "Cryptographic Security Assessment",
		Company:     "Security Team",
		Theme:       "professional",
		PageSize:    "A4",
		Orientation: "P",
	}
}

func NewPDFReporter(config PDFConfig) *PDFReporter {
	pdf := fpdf.New(config.Orientation, "mm", config.PageSize, "")

	reporter := &PDFReporter{
		pdf:    pdf,
		config: config,
	}
	reporter.initializeFonts()
	reporter.DefineColors()

	// Margins & pagebreaks
	pdf.SetMargins(20, 30, 20)
	pdf.SetAutoPageBreak(true, 25)

	// Header/Footer
	pdf.SetHeaderFunc(func() { reporter.addHeader() })
	pdf.SetFooterFunc(func() { reporter.addFooter() })

	return reporter
}

// ---------- Font helpers ----------

func (r *PDFReporter) initializeFonts() {
	r.fonts = FontConfig{
		PrimaryFamily:   "Helvetica",
		SecondaryFamily: "Arial",
		MonospaceFamily: "Courier",

		TitleSize:      24,
		HeadingSize:    16,
		SubheadingSize: 14,
		BodySize:       11,
		SmallSize:      9,
		MonospaceSize:  9,
	}
}

func (r *PDFReporter) setTitleFont() { r.pdf.SetFont(r.fonts.PrimaryFamily, "B", r.fonts.TitleSize) }
func (r *PDFReporter) setHeadingFont() {
	r.pdf.SetFont(r.fonts.PrimaryFamily, "B", r.fonts.HeadingSize)
}
func (r *PDFReporter) setSubheadingFont() {
	r.pdf.SetFont(r.fonts.SecondaryFamily, "B", r.fonts.SubheadingSize)
}
func (r *PDFReporter) setBodyFont() { r.pdf.SetFont(r.fonts.SecondaryFamily, "", r.fonts.BodySize) }
func (r *PDFReporter) setBodyBoldFont() {
	r.pdf.SetFont(r.fonts.SecondaryFamily, "B", r.fonts.BodySize)
}
func (r *PDFReporter) setSmallFont() { r.pdf.SetFont(r.fonts.SecondaryFamily, "", r.fonts.SmallSize) }
func (r *PDFReporter) setMonospaceFont() {
	r.pdf.SetFont(r.fonts.MonospaceFamily, "", r.fonts.MonospaceSize)
}
func (r *PDFReporter) setMonospaceBoldFont() {
	r.pdf.SetFont(r.fonts.MonospaceFamily, "B", r.fonts.MonospaceSize)
}

// ---------- Layout helpers (the key alignment fixes) ----------

func (r *PDFReporter) pageWH() (w, h float64) { return r.pdf.GetPageSize() }
func (r *PDFReporter) margins() (lm, tm, rm, bm float64) {
	lm, tm, rm, bm = r.pdf.GetMargins()
	return
}
func (r *PDFReporter) innerWidth() float64 {
	w, _ := r.pageWH()
	lm, _, rm, _ := r.margins()
	return w - lm - rm
}
func (r *PDFReporter) left() float64 {
	lm, _, _, _ := r.margins()
	return lm
}

// Center a single-line cell across inner width
func (r *PDFReporter) centerCell(h float64, text string, style string) {
	r.pdf.SetX(r.left())
	r.pdf.CellFormat(r.innerWidth(), h, text, "", 1, "C", false, 0, "")
}

// Draw a horizontal line spanning the inner width at current Y
func (r *PDFReporter) hline() {
	y := r.pdf.GetY()
	r.pdf.Line(r.left(), y, r.left()+r.innerWidth(), y)
}

// MultiCell that preserves left margin
func (r *PDFReporter) multiCell(w, h float64, text string) {
	r.pdf.SetX(r.left())
	r.pdf.MultiCell(w, h, text, "", "L", false)
}

// Compute height needed for MultiCell at given width
func (r *PDFReporter) textHeight(w, lineH float64, text string) float64 {
	lines := r.pdf.SplitLines([]byte(text), w)
	return float64(len(lines)) * lineH
}

// Safe page break if the next block of height won't fit
func (r *PDFReporter) ensureSpace(need float64) {
	_, h := r.pageWH()
	_, _, _, bm := r.margins()
	if r.pdf.GetY()+need > h-bm {
		r.pdf.AddPage()
	}
}

// ---------- Header / Footer ----------

func (r *PDFReporter) addHeader() {
	l := r.left()
	w := r.innerWidth()

	r.setHeadingFont()
	r.pdf.SetTextColor(70, 130, 180)
	r.pdf.SetY(10)
	r.pdf.SetX(l)
	r.pdf.CellFormat(w, 8, r.config.Title, "", 1, "L", false, 0, "")

	if r.config.Company != "" {
		r.setBodyFont()
		r.pdf.SetTextColor(100, 100, 100)
		r.pdf.SetX(l)
		r.pdf.CellFormat(w, 6, fmt.Sprintf("Generated for: %s", r.config.Company), "", 1, "L", false, 0, "")
	}

	r.pdf.SetDrawColor(70, 130, 180)
	r.hline()
	r.pdf.Ln(5)
	r.pdf.SetTextColor(0, 0, 0)
}

func (r *PDFReporter) addFooter() {
	_, pageH := r.pageWH()
	_, _, _, bm := r.margins()
	l := r.left()
	w := r.innerWidth()

	r.pdf.SetY(pageH - bm + 5 - 15) // ~15mm tall footer zone
	r.pdf.SetDrawColor(70, 130, 180)
	r.hline()

	r.setSmallFont()
	r.pdf.SetTextColor(100, 100, 100)
	r.pdf.SetX(l)
	r.pdf.CellFormat(w, 10,
		fmt.Sprintf("AlgoAudit Security Report — Page %d — Generated on %s",
			r.pdf.PageNo(), time.Now().Format("2006-01-02 15:04:05")),
		"", 0, "C", false, 0, "")
	r.pdf.SetTextColor(0, 0, 0)
}

// ---------- Report orchestration ----------

func (pr *PDFReporter) GeneratePDF(summary *ReportSummary, findings []ReportFinding, violations []ComplianceViolation, outputPath string) error {
	pr.pdf.AddPage()

	pr.addTitlePage(summary)
	pr.addExecutiveSummary(summary)
	pr.addDetailedFindings(summary, findings, violations)
	pr.addComplianceSummary(summary, violations)
	pr.addRecommendations(summary)

	return pr.pdf.OutputFileAndClose(outputPath)
}

// ---------- Sections ----------

func (pr *PDFReporter) addTitlePage(summary *ReportSummary) {
	// Title (centered)
	pr.setTitleFont()
	pr.pdf.SetTextColor(70, 130, 180)
	pr.centerCell(16, pr.config.Title, "B")
	pr.pdf.Ln(6)

	// Subtitle (centered)
	if pr.config.Description != "" {
		pr.setSubheadingFont()
		pr.pdf.SetTextColor(100, 100, 100)
		pr.centerCell(10, pr.config.Description, "")
		pr.pdf.Ln(6)
	}
	pr.pdf.SetTextColor(0, 0, 0)
	pr.pdf.Ln(4)

	// Info box
	l := pr.left()
	w := pr.innerWidth()
	pr.setSubheadingFont()
	pr.pdf.SetX(l)
	pr.pdf.CellFormat(w, 8, "Report Information", "", 1, "L", false, 0, "")
	pr.pdf.Ln(2)

	info := []struct{ label, value string }{
		{"Generated:", time.Now().Format("January 2, 2006 at 15:04 MST")},
		{"Organization:", pr.config.Company},
		{"Total Findings:", strconv.Itoa(summary.TotalFindings)},
		{"Files Scanned:", strconv.Itoa(summary.FilesScanned)},
		{"Compliance Score:", fmt.Sprintf("%.1f%%", pr.calculateComplianceScore(summary))},
	}
	labelW := 40.0

	for _, it := range info {
		pr.pdf.SetX(l)
		pr.setBodyBoldFont()
		pr.pdf.CellFormat(labelW, 7, it.label, "", 0, "L", false, 0, "")
		pr.setBodyFont()
		pr.pdf.CellFormat(w-labelW, 7, it.value, "", 1, "L", false, 0, "")
	}

	pr.pdf.Ln(6)
	pr.addSummaryTable(summary)
}

func (pr *PDFReporter) addSummaryTable(summary *ReportSummary) {
	l := pr.left()
	w := pr.innerWidth()

	pr.setSubheadingFont()
	pr.pdf.SetX(l)
	pr.pdf.CellFormat(w, 9, "Security Assessment Summary", "", 1, "L", false, 0, "")
	pr.pdf.Ln(2)

	// Column widths as percentages of inner width
	cwSeverity := 0.28 * w
	cwCount := 0.16 * w
	cwPct := 0.20 * w
	cwPri := w - cwSeverity - cwCount - cwPct

	pr.setBodyBoldFont()
	pr.pdf.SetFillColor(70, 130, 180)
	pr.pdf.SetTextColor(255, 255, 255)
	pr.pdf.SetX(l)
	pr.pdf.CellFormat(cwSeverity, 8, "Severity", "1", 0, "C", true, 0, "")
	pr.pdf.CellFormat(cwCount, 8, "Count", "1", 0, "C", true, 0, "")
	pr.pdf.CellFormat(cwPct, 8, "Percentage", "1", 0, "C", true, 0, "")
	pr.pdf.CellFormat(cwPri, 8, "Priority Level", "1", 1, "C", true, 0, "")
	pr.pdf.SetTextColor(0, 0, 0)

	rows := []struct {
		name     string
		count    int
		priority string
	}{
		{"Critical", summary.Critical, "Immediate Action Required"},
		{"High", summary.High, "High Priority - Address Soon"},
		{"Medium", summary.Medium, "Medium Priority - Plan Fix"},
		{"Low", summary.Low, "Low Priority - Review Later"},
	}

	pr.setBodyFont()
	for i, r := range rows {
		pr.pdf.SetX(l)
		if i%2 == 0 {
			pr.pdf.SetFillColor(248, 249, 250)
		} else {
			pr.pdf.SetFillColor(255, 255, 255)
		}

		var pct float64
		if summary.TotalFindings > 0 {
			pct = float64(r.count) / float64(summary.TotalFindings) * 100
		}

		// Severity
		pr.pdf.CellFormat(cwSeverity, 7, r.name, "1", 0, "L", true, 0, "")

		// Count (colored)
		switch r.name {
		case "Critical":
			pr.pdf.SetTextColor(139, 0, 0)
		case "High":
			pr.pdf.SetTextColor(220, 53, 69)
		case "Medium":
			pr.pdf.SetTextColor(255, 193, 7)
		case "Low":
			pr.pdf.SetTextColor(40, 167, 69)
		}
		pr.pdf.CellFormat(cwCount, 7, strconv.Itoa(r.count), "1", 0, "C", true, 0, "")
		pr.pdf.SetTextColor(0, 0, 0)

		pr.pdf.CellFormat(cwPct, 7, fmt.Sprintf("%.1f%%", pct), "1", 0, "C", true, 0, "")
		pr.pdf.CellFormat(cwPri, 7, r.priority, "1", 1, "L", true, 0, "")
	}

	// Total
	pr.pdf.SetX(l)
	pr.setBodyBoldFont()
	pr.pdf.SetFillColor(70, 130, 180)
	pr.pdf.SetTextColor(255, 255, 255)
	pr.pdf.CellFormat(cwSeverity, 7, "TOTAL", "1", 0, "C", true, 0, "")
	pr.pdf.CellFormat(cwCount, 7, strconv.Itoa(summary.TotalFindings), "1", 0, "C", true, 0, "")
	pr.pdf.CellFormat(cwPct, 7, "100.0%", "1", 0, "C", true, 0, "")
	pr.pdf.CellFormat(cwPri, 7, "Overall Assessment", "1", 1, "C", true, 0, "")
	pr.pdf.SetTextColor(0, 0, 0)
	pr.pdf.Ln(2)
}

func (pr *PDFReporter) addExecutiveSummary(summary *ReportSummary) {
	pr.pdf.AddPage()

	pr.pdf.SetFont("Arial", "B", 18)
	pr.pdf.SetTextColor(41, 98, 255)
	pr.centerCell(12, "Executive Summary", "B")
	pr.pdf.SetTextColor(0, 0, 0)
	pr.pdf.Ln(2)

	pr.addMetricsDashboard(summary)

	pr.pdf.Ln(6)
	riskLevel := pr.calculateOverallRisk(summary)
	pr.addRiskAssessmentBox(riskLevel, summary)

	pr.pdf.Ln(4)
	pr.pdf.SetFont("Arial", "B", 14)
	pr.pdf.SetX(pr.left())
	pr.pdf.CellFormat(pr.innerWidth(), 8, "Key Findings", "", 1, "L", false, 0, "")
	pr.pdf.SetFont("Arial", "", 11)
	pr.multiCell(pr.innerWidth(), 6, fmt.Sprintf(
		"This assessment analyzed %d files and identified %d cryptographic findings requiring attention.",
		summary.FilesScanned, summary.TotalFindings,
	))

	if summary.Critical > 0 {
		pr.pdf.Ln(2)
		pr.addCriticalIssuesAlert(summary.Critical)
	}

	pr.pdf.Ln(2)
	pr.addComplianceAssessment(summary)
	pr.pdf.Ln(2)
	pr.addNextStepsSection(summary)
}

func (pr *PDFReporter) addMetricsDashboard(summary *ReportSummary) {
	l := pr.left()
	w := pr.innerWidth()

	boxH := 40.0
	y := pr.pdf.GetY()
	pr.pdf.SetFillColor(248, 249, 250)
	pr.pdf.SetDrawColor(200, 200, 200)
	pr.pdf.Rect(l, y, w, boxH, "DF")

	pr.pdf.SetXY(l+5, y+5)
	pr.pdf.SetFont("Arial", "B", 12)
	pr.pdf.Cell(0, 8, "Security Metrics Dashboard")

	// Four evenly spaced columns
	colW := w / 4
	startY := y + 16

	type metric struct {
		value   string
		label   string
		r, g, b int
	}
	compliance := pr.calculateComplianceScore(summary)
	compColor := [3]int{220, 53, 69}
	if compliance >= 75 {
		compColor = [3]int{255, 193, 7}
	}
	if compliance >= 90 {
		compColor = [3]int{40, 167, 69}
	}

	metrics := []metric{
		{fmt.Sprintf("%d", summary.FilesScanned), "Files Scanned", 41, 98, 255},
		{fmt.Sprintf("%d", summary.TotalFindings), "Total Findings", 255, 193, 7},
		{fmt.Sprintf("%d", summary.Critical), "Critical Issues", 220, 53, 69},
		{fmt.Sprintf("%.0f%%", compliance), "Compliance", compColor[0], compColor[1], compColor[2]},
	}

	for i, m := range metrics {
		x := l + float64(i)*colW + 5
		pr.pdf.SetXY(x, startY)
		pr.pdf.SetFont("Arial", "B", 16)
		pr.pdf.SetTextColor(m.r, m.g, m.b)
		pr.pdf.Cell(colW-10, 8, m.value)
		pr.pdf.SetFont("Arial", "", 9)
		pr.pdf.SetTextColor(100, 100, 100)
		pr.pdf.SetXY(x, startY+8)
		pr.pdf.Cell(colW-10, 6, m.label)
	}
	pr.pdf.SetTextColor(0, 0, 0)
	pr.pdf.SetY(y + boxH + 2)
}

func (pr *PDFReporter) addRiskAssessmentBox(riskLevel string, summary *ReportSummary) {
	l := pr.left()
	w := pr.innerWidth()

	var riskColor, bg [3]int
	switch strings.ToLower(riskLevel) {
	case "critical":
		riskColor, bg = [3]int{139, 0, 0}, [3]int{255, 240, 240}
	case "high":
		riskColor, bg = [3]int{220, 53, 69}, [3]int{255, 245, 245}
	case "medium":
		riskColor, bg = [3]int{255, 193, 7}, [3]int{255, 252, 230}
	case "low":
		riskColor, bg = [3]int{40, 167, 69}, [3]int{240, 255, 240}
	default:
		riskColor, bg = [3]int{108, 117, 125}, [3]int{248, 249, 250}
	}

	y := pr.pdf.GetY()
	pr.pdf.SetFillColor(bg[0], bg[1], bg[2])
	pr.pdf.SetDrawColor(riskColor[0], riskColor[1], riskColor[2])
	pr.pdf.Rect(l, y, w, 25, "DF")

	pr.pdf.SetXY(l+10, y+6)
	pr.pdf.SetFont("Arial", "B", 14)
	pr.pdf.SetTextColor(riskColor[0], riskColor[1], riskColor[2])
	pr.pdf.Cell(w-20, 8, fmt.Sprintf("Overall Risk Level: %s", strings.ToUpper(riskLevel)))
	pr.pdf.SetTextColor(0, 0, 0)

	desc := pr.getRiskExplanation(riskLevel, summary)
	pr.pdf.SetXY(l+10, y+14)
	pr.pdf.SetFont("Arial", "", 10)
	pr.pdf.MultiCell(w-20, 5, desc, "", "L", false)
	pr.pdf.Ln(2)
}

func (pr *PDFReporter) addCriticalIssuesAlert(criticalCount int) {
	l := pr.left()
	w := pr.innerWidth()
	y := pr.pdf.GetY()

	pr.pdf.SetFillColor(255, 240, 240)
	pr.pdf.SetDrawColor(220, 53, 69)
	pr.pdf.Rect(l, y, w, 18, "DF")

	pr.pdf.SetXY(l+8, y+5)
	pr.pdf.SetFont("Arial", "B", 12)
	pr.pdf.SetTextColor(139, 0, 0)
	pr.pdf.Cell(w-16, 8, fmt.Sprintf("URGENT: %d Critical Security Issues Detected", criticalCount))
	pr.pdf.SetTextColor(0, 0, 0)

	pr.pdf.SetXY(l+8, y+12)
	pr.pdf.SetFont("Arial", "", 10)
	pr.pdf.Cell(w-16, 6, "These vulnerabilities require immediate remediation.")
	pr.pdf.SetY(y + 18)
}

func (pr *PDFReporter) addComplianceAssessment(summary *ReportSummary) {
	l := pr.left()
	w := pr.innerWidth()

	pr.pdf.SetFont("Arial", "B", 14)
	pr.pdf.SetX(l)
	pr.pdf.CellFormat(w, 8, "Compliance Assessment", "", 1, "L", false, 0, "")
	pr.pdf.Ln(1)

	score := pr.calculateComplianceScore(summary)
	status := "NON-COMPLIANT"
	color := [3]int{220, 53, 69}
	switch {
	case score >= 90:
		status, color = "COMPLIANT", [3]int{40, 167, 69}
	case score >= 75:
		status, color = "MOSTLY COMPLIANT", [3]int{255, 193, 7}
	case score >= 50:
		status, color = "PARTIALLY COMPLIANT", [3]int{255, 193, 7}
	}

	pr.pdf.SetFont("Arial", "B", 12)
	pr.pdf.SetTextColor(color[0], color[1], color[2])
	pr.pdf.SetX(l)
	pr.pdf.CellFormat(w, 7, status, "", 1, "L", false, 0, "")
	pr.pdf.SetTextColor(0, 0, 0)

	pr.pdf.SetFont("Arial", "", 11)
	pr.multiCell(w, 6, fmt.Sprintf(
		"Current compliance score: %.1f%%. Assessed against industry cryptographic criteria.",
		score,
	))
}

func (pr *PDFReporter) addNextStepsSection(summary *ReportSummary) {
	l := pr.left()
	w := pr.innerWidth()

	pr.pdf.SetFont("Arial", "B", 14)
	pr.pdf.SetX(l)
	pr.pdf.CellFormat(w, 8, "Recommended Next Steps", "", 1, "L", false, 0, "")
	pr.pdf.Ln(1)

	steps := []string{
		"Review and remediate all critical security findings immediately.",
		"Replace deprecated algorithms and enforce proper key management.",
		"Schedule regular security assessments.",
		"Update cryptographic libraries to latest secure versions.",
		"Adopt security code reviews and CI/CD scanning.",
	}
	pr.pdf.SetFont("Arial", "", 11)
	for i, s := range steps {
		pr.pdf.SetX(l)
		pr.pdf.CellFormat(w, 6, fmt.Sprintf("%d. %s", i+1, s), "", 1, "L", false, 0, "")
	}
}

func (pr *PDFReporter) addDetailedFindings(summary *ReportSummary, findings []ReportFinding, violations []ComplianceViolation) {
	pr.pdf.AddPage()

	l := pr.left()
	w := pr.innerWidth()

	pr.pdf.SetFont("Arial", "B", 16)
	pr.pdf.SetX(l)
	pr.pdf.CellFormat(w, 10, "Detailed Findings", "", 1, "L", false, 0, "")
	pr.pdf.Ln(2)

	if len(violations) == 0 {
		pr.pdf.SetFont("Arial", "", 11)
		pr.pdf.SetX(l)
		pr.pdf.CellFormat(w, 7, "No compliance violations detected.", "", 1, "L", false, 0, "")
		return
	}

	bySev := map[string][]ComplianceViolation{}
	for _, v := range violations {
		bySev[strings.ToLower(v.Severity)] = append(bySev[strings.ToLower(v.Severity)], v)
	}
	order := []string{"critical", "high", "medium", "low"}

	for _, sev := range order {
		list := bySev[sev]
		if len(list) == 0 {
			continue
		}
		sort.Slice(list, func(i, j int) bool { return list[i].Algorithm < list[j].Algorithm })

		pr.pdf.SetFont("Arial", "B", 14)
		pr.pdf.SetX(l)
		pr.pdf.CellFormat(w, 8, fmt.Sprintf("%s Severity Issues (%d)",
			strings.ToUpper(sev[:1])+sev[1:], len(list)), "", 1, "L", false, 0, "")
		pr.pdf.Ln(1)

		for i, v := range list {
			pr.addViolationDetail(v, i+1)
		}
		pr.pdf.Ln(2)
	}
}

func (pr *PDFReporter) addViolationDetail(v ComplianceViolation, index int) {
	l := pr.left()
	w := pr.innerWidth()

	// Calculate required height more accurately
	titleH := 8.0
	fieldH := 6.0
	padding := 8.0

	// Count required fields and calculate base height
	baseFields := 4 // Title, File, Risk, Framework/Status
	if v.Line > 0 {
		baseFields++
	}
	if v.Framework != "" {
		baseFields++
	}
	if v.Status != "" {
		baseFields++
	}

	baseH := titleH + float64(baseFields)*fieldH + padding*2

	// Calculate message height if present
	var msgH float64
	if v.Message != "" {
		msgW := w - 20 // Content width with padding
		parts := strings.Split(v.Message, "Recommendation:")

		// Description height
		msgH += pr.textHeight(msgW, 5, parts[0]) + 12 // header + spacing

		// Recommendation height if present
		if len(parts) > 1 {
			msgH += 8 + pr.textHeight(msgW, 5, strings.TrimSpace(parts[1])) + 4
		}
		msgH += 8 // Additional padding for message section
	}

	totalH := baseH + msgH

	// Ensure we have space for the violation box
	pr.ensureSpace(totalH + 8)

	y := pr.pdf.GetY()

	// Draw main container box
	pr.pdf.SetDrawColor(200, 200, 200)
	pr.pdf.SetFillColor(248, 249, 250)
	pr.pdf.Rect(l, y, w, totalH, "DF")

	currentY := y + padding

	// Title section
	pr.pdf.SetXY(l+padding, currentY)
	pr.setSubheadingFont()
	pr.setSeverityColor(v.Severity)
	pr.pdf.Cell(w-2*padding, titleH, fmt.Sprintf("Finding #%d: %s Algorithm Detected", index, v.Algorithm))
	pr.pdf.SetTextColor(0, 0, 0)
	currentY += titleH + 2

	// File path section with proper wrapping
	pr.pdf.SetXY(l+padding, currentY)
	pr.setBodyBoldFont()
	pr.pdf.Cell(30, fieldH, "File Path:")

	// Handle long file paths by wrapping if necessary
	filePath := v.FilePath
	fileName := filepath.Base(filePath)
	dirPath := strings.TrimSuffix(filePath, fileName)

	fileX := l + padding + 32
	fileW := w - padding*2 - 32

	pr.pdf.SetXY(fileX, currentY)
	pr.setMonospaceFont()

	// Check if full path fits in one line
	fullPathW := pr.pdf.GetStringWidth(filePath)
	if fullPathW <= fileW {
		pr.pdf.Cell(fileW, fieldH, filePath)
	} else {
		// Split into directory and filename for better display
		pr.pdf.Cell(fileW-40, fieldH, dirPath)
		pr.setMonospaceBoldFont()
		pr.pdf.SetXY(fileX+fileW-40, currentY)
		pr.pdf.Cell(40, fieldH, fileName)
	}
	currentY += fieldH + 1

	// Line number
	if v.Line > 0 {
		pr.pdf.SetXY(l+padding, currentY)
		pr.setBodyBoldFont()
		pr.pdf.Cell(30, fieldH, "Line:")
		pr.setBodyFont()
		pr.pdf.SetXY(l+padding+32, currentY)
		pr.pdf.Cell(fileW, fieldH, strconv.Itoa(v.Line))
		currentY += fieldH + 1
	}

	// Risk level
	pr.pdf.SetXY(l+padding, currentY)
	pr.setBodyBoldFont()
	pr.pdf.Cell(30, fieldH, "Risk Level:")
	pr.pdf.SetXY(l+padding+32, currentY)
	pr.setSeverityColor(v.Severity)
	pr.setBodyBoldFont()
	pr.pdf.Cell(fileW, fieldH, strings.ToUpper(v.Severity))
	pr.pdf.SetTextColor(0, 0, 0)
	currentY += fieldH + 1

	// Framework
	if v.Framework != "" {
		pr.pdf.SetXY(l+padding, currentY)
		pr.setBodyBoldFont()
		pr.pdf.Cell(30, fieldH, "Framework:")
		pr.setBodyFont()
		pr.pdf.SetXY(l+padding+32, currentY)
		pr.pdf.Cell(fileW, fieldH, v.Framework)
		currentY += fieldH + 1
	}

	// Status
	if v.Status != "" {
		pr.pdf.SetXY(l+padding, currentY)
		pr.setBodyBoldFont()
		pr.pdf.Cell(30, fieldH, "Status:")
		pr.setBodyFont()
		pr.pdf.SetXY(l+padding+32, currentY)
		cap := strings.ToUpper(v.Status[:1]) + strings.ToLower(v.Status[1:])
		pr.pdf.Cell(fileW, fieldH, cap)
		currentY += fieldH + 1
	}

	// Description and remediation section
	if v.Message != "" {
		currentY += 4 // Extra space before description

		pr.pdf.SetXY(l+padding, currentY)
		pr.setBodyBoldFont()
		pr.pdf.Cell(w-2*padding, fieldH, "Description & Remediation:")
		currentY += fieldH + 2

		// Create inner box for description
		descY := currentY
		descH := msgH - 12 // Subtract header height
		pr.pdf.SetFillColor(255, 248, 220)
		pr.pdf.Rect(l+padding+2, descY, w-2*padding-4, descH, "F")

		currentY += 3 // Small padding inside description box

		parts := strings.Split(v.Message, "Recommendation:")

		// Description text
		pr.pdf.SetXY(l+padding+6, currentY)
		pr.setSmallFont()
		descW := w - 2*padding - 12
		pr.pdf.MultiCell(descW, 5, parts[0], "", "L", false)
		currentY = pr.pdf.GetY()

		// Recommendation section
		if len(parts) > 1 {
			currentY += 2
			pr.pdf.SetXY(l+padding+6, currentY)
			pr.setBodyBoldFont()
			pr.pdf.Cell(descW, 5, "Recommended Fix:")
			currentY += 6

			pr.pdf.SetXY(l+padding+6, currentY)
			pr.setSmallFont()
			pr.pdf.MultiCell(descW, 5, strings.TrimSpace(parts[1]), "", "L", false)
		}
	}

	// Set Y position to bottom of the box plus spacing
	pr.pdf.SetY(y + totalH + 6)
}

func (pr *PDFReporter) setSeverityColor(severity string) {
	switch strings.ToLower(severity) {
	case "critical":
		pr.pdf.SetTextColor(139, 0, 0)
	case "high":
		pr.pdf.SetTextColor(220, 53, 69)
	case "medium":
		pr.pdf.SetTextColor(255, 193, 7)
	case "low":
		pr.pdf.SetTextColor(108, 117, 125)
	default:
		pr.pdf.SetTextColor(0, 0, 0)
	}
}

func (pr *PDFReporter) addComplianceSummary(summary *ReportSummary, violations []ComplianceViolation) {
	pr.pdf.AddPage()
	l := pr.left()
	w := pr.innerWidth()

	pr.pdf.SetFont("Arial", "B", 16)
	pr.pdf.SetX(l)
	pr.pdf.CellFormat(w, 10, "Compliance Assessment", "", 1, "L", false, 0, "")
	pr.pdf.Ln(2)

	score := pr.calculateComplianceScore(summary)
	pr.pdf.SetFont("Arial", "B", 14)
	pr.pdf.SetX(l)
	pr.pdf.CellFormat(w, 8, fmt.Sprintf("Overall Compliance Score: %.1f%%", score), "", 1, "L", false, 0, "")
	pr.pdf.Ln(2)

	pr.pdf.SetFont("Arial", "B", 12)
	pr.pdf.SetX(l)
	pr.pdf.CellFormat(w, 7, "Security Assessment Summary", "", 1, "L", false, 0, "")
	pr.pdf.SetFont("Arial", "", 10)

	items := []string{
		fmt.Sprintf("Total files scanned: %d", summary.FilesScanned),
		fmt.Sprintf("Total findings: %d", summary.TotalFindings),
		fmt.Sprintf("Scan duration: %s", summary.Duration),
		fmt.Sprintf("Scan timestamp: %s", summary.Timestamp.Format("2006-01-02 15:04:05")),
	}
	for _, it := range items {
		pr.pdf.SetX(l)
		pr.pdf.Cell(5, 6, "*")
		pr.pdf.Cell(w-5, 6, it)
		pr.pdf.Ln(6)
	}

	pr.pdf.Ln(2)
	pr.pdf.SetFont("Arial", "B", 12)
	pr.pdf.SetX(l)
	pr.pdf.CellFormat(w, 7, "Security Issues Breakdown", "", 1, "L", false, 0, "")
	pr.pdf.SetFont("Arial", "", 10)
	for _, it := range []string{
		fmt.Sprintf("Critical: %d issues", summary.Critical),
		fmt.Sprintf("High: %d issues", summary.High),
		fmt.Sprintf("Medium: %d issues", summary.Medium),
		fmt.Sprintf("Low: %d issues", summary.Low),
	} {
		pr.pdf.SetX(l)
		pr.pdf.Cell(5, 6, "*")
		pr.pdf.Cell(w-5, 6, it)
		pr.pdf.Ln(6)
	}

	if len(violations) > 0 {
		pr.pdf.Ln(2)
		pr.pdf.SetFont("Arial", "B", 12)
		pr.pdf.SetX(l)
		pr.pdf.CellFormat(w, 7, "Framework Violations", "", 1, "L", false, 0, "")
		pr.pdf.SetFont("Arial", "", 10)

		counts := map[string]int{}
		for _, v := range violations {
			counts[v.Framework]++
		}
		for fw, c := range counts {
			pr.pdf.SetX(l)
			pr.pdf.Cell(5, 6, "*")
			pr.pdf.Cell(w-5, 6, fmt.Sprintf("%s: %d violations", fw, c))
			pr.pdf.Ln(6)
		}
	}
}

type Recommendation struct {
	Title       string
	Description string
	Priority    string
}

func (pr *PDFReporter) addRecommendations(summary *ReportSummary) {
	pr.pdf.AddPage()
	l := pr.left()
	w := pr.innerWidth()

	recs := pr.generateRecommendations(summary)

	pr.pdf.SetFont("Arial", "B", 16)
	pr.pdf.SetX(l)
	pr.pdf.CellFormat(w, 10, "Recommendations", "", 1, "L", false, 0, "")
	pr.pdf.Ln(2)

	for i, rec := range recs {
		pr.pdf.SetFont("Arial", "B", 11)
		pr.pdf.SetX(l)
		pr.pdf.CellFormat(w, 7, fmt.Sprintf("%d. %s", i+1, rec.Title), "", 1, "L", false, 0, "")
		pr.pdf.SetFont("Arial", "", 10)
		pr.multiCell(w, 6, rec.Description)
		if rec.Priority != "" {
			pr.pdf.SetFont("Arial", "I", 10)
			pr.pdf.SetX(l)
			pr.pdf.CellFormat(w, 6, "Priority: "+rec.Priority, "", 1, "L", false, 0, "")
		}
		pr.pdf.Ln(1)
	}
}

func (pr *PDFReporter) generateRecommendations(summary *ReportSummary) []Recommendation {
	var rs []Recommendation

	if summary.Critical > 0 {
		rs = append(rs, Recommendation{
			Title:       "Address Critical Security Vulnerabilities",
			Description: "Immediately remediate all critical findings to prevent potential data exposure and compliance failures.",
			Priority:    "IMMEDIATE",
		})
	}
	score := pr.calculateComplianceScore(summary)
	if score < 90 {
		rs = append(rs, Recommendation{
			Title:       "Improve Cryptographic Compliance",
			Description: "Replace deprecated algorithms, strengthen key management, and align with current standards.",
			Priority:    "HIGH",
		})
	}
	if summary.High > 10 {
		rs = append(rs, Recommendation{
			Title:       "Institutionalize Security Code Reviews",
			Description: "Adopt formal security code reviews and integrate automated scans into CI/CD.",
			Priority:    "HIGH",
		})
	}

	rs = append(rs,
		Recommendation{
			Title:       "Regular Security Assessments",
			Description: "Schedule periodic assessments to keep pace with code changes and emerging threats.",
			Priority:    "MEDIUM",
		},
		Recommendation{
			Title:       "Developer Security Training",
			Description: "Train developers on cryptographic best practices and common pitfalls.",
			Priority:    "MEDIUM",
		},
		Recommendation{
			Title:       "Maintain Security Documentation",
			Description: "Keep policies and standards current and accessible to all teams.",
			Priority:    "LOW",
		},
	)

	return rs
}

// ---------- Scoring ----------

func (pr *PDFReporter) calculateComplianceScore(summary *ReportSummary) float64 {
	if summary.TotalFindings == 0 {
		return 100.0
	}
	weighted := float64(summary.Critical*4 + summary.High*3 + summary.Medium*2 + summary.Low*1)
	max := float64(summary.TotalFindings * 4)
	if max == 0 {
		return 100.0
	}
	score := (1.0 - (weighted / max)) * 100.0
	if score < 0 {
		score = 0
	}
	return score
}

func (pr *PDFReporter) calculateOverallRisk(summary *ReportSummary) string {
	if summary.Critical > 0 {
		return "CRITICAL"
	}
	if summary.High > 5 {
		return "HIGH"
	}
	if summary.Medium > 10 {
		return "MEDIUM"
	}
	return "LOW"
}

// getRiskExplanation provides contextual explanation for risk levels
func (pr *PDFReporter) getRiskExplanation(riskLevel string, summary *ReportSummary) string {
	switch strings.ToLower(riskLevel) {
	case "critical":
		return "Immediate action required. Critical vulnerabilities detected that could lead to data breaches."
	case "high":
		return "High-priority security issues that should be addressed within the next sprint cycle."
	case "medium":
		return "Moderate security concerns that should be addressed in upcoming development cycles."
	case "low":
		return "Minor security improvements recommended for enhanced security posture."
	default:
		return "Security assessment completed with standard security recommendations."
	}
}
