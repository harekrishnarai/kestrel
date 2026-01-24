// Package cbom provides helpers to map audit results to CycloneDX CBOM.
package cbom

import (
	"bytes"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	cyclonedx "github.com/CycloneDX/cyclonedx-go"
	"github.com/harekrishnarai/kestrel/internal/audit"
	"github.com/harekrishnarai/kestrel/internal/compliance"
	"github.com/harekrishnarai/kestrel/internal/scanner"
)

// FromAuditResult builds a CBOM document from a full audit result.
func FromAuditResult(result *audit.Result, toolVersion string) *cyclonedx.BOM {
	findings := flattenFindings(result)
	violations := flattenViolations(result)
	return FromFindings(findings, violations, toolVersion, result.Timestamp)
}

// FromFindings builds a CBOM document from findings and optional violations.
func FromFindings(findings []scanner.Finding, violations []compliance.Violation, toolVersion string, ts time.Time) *cyclonedx.BOM {
	findings = dedupeFindings(findings)

	bom := cyclonedx.NewBOM()
	bom.Metadata = &cyclonedx.Metadata{
		Timestamp: ts.UTC().Format(time.RFC3339),
		Tools: &cyclonedx.ToolsChoice{
			Components: &[]cyclonedx.Component{
				{
					Type:    cyclonedx.ComponentTypeApplication,
					Name:    "Kestrel",
					Version: toolVersion,
				},
			},
		},
	}

	violationMap := buildViolationMap(violations)
	components := make([]cyclonedx.Component, 0, len(findings))
	for _, finding := range findings {
		props := buildProperties(finding, violationMap[violationKey(finding)])
		component := cyclonedx.Component{
			Type:   cyclonedx.ComponentTypeCryptographicAsset,
			Name:   finding.Algorithm,
			BOMRef: buildBomRef(finding),
			CryptoProperties: &cyclonedx.CryptoProperties{
				AssetType: cyclonedx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cyclonedx.CryptoAlgorithmProperties{
					Primitive: mapPrimitive(finding),
				},
			},
			Properties: &props,
		}
		components = append(components, component)
	}

	bom.Components = &components
	return bom
}

// EncodeDocument writes the BOM to the provided writer in JSON format.
func EncodeDocument(w io.Writer, bom *cyclonedx.BOM) error {
	encoder := cyclonedx.NewBOMEncoder(w, cyclonedx.BOMFileFormatJSON)
	return encoder.EncodeVersion(bom, cyclonedx.SpecVersion1_6)
}

// DecodeDocument parses a JSON CBOM document.
func DecodeDocument(data []byte) (*cyclonedx.BOM, error) {
	decoder := cyclonedx.NewBOMDecoder(bytes.NewReader(data), cyclonedx.BOMFileFormatJSON)
	bom := cyclonedx.NewBOM()
	if err := decoder.Decode(bom); err != nil {
		return nil, err
	}
	return bom, nil
}

// ExtractFindings converts a CBOM document into findings for compliance auditing.
func ExtractFindings(bom *cyclonedx.BOM) []scanner.Finding {
	if bom == nil || bom.Components == nil {
		return nil
	}

	findings := make([]scanner.Finding, 0, len(*bom.Components))
	for _, component := range *bom.Components {
		if component.CryptoProperties == nil || component.CryptoProperties.AssetType != cyclonedx.CryptoAssetTypeAlgorithm {
			continue
		}

		algoName := component.Name
		if algoName == "" {
			continue
		}

		properties := component.Properties
		finding := scanner.Finding{
			Algorithm:     algoName,
			AlgorithmType: propertyValue(properties, "kestrel.algorithm_type"),
			FilePath:      propertyValue(properties, "kestrel.file_path"),
			Line:          parseInt(propertyValue(properties, "kestrel.line")),
			Column:        parseInt(propertyValue(properties, "kestrel.column")),
			Scanner:       "cbom",
			Confidence:    parseFloat(propertyValue(properties, "kestrel.confidence")),
			Timestamp:     time.Now(),
		}

		findings = append(findings, finding)
	}

	return dedupeFindings(findings)
}

func buildProperties(finding scanner.Finding, violations []compliance.Violation) []cyclonedx.Property {
	props := []cyclonedx.Property{
		{Name: "kestrel.algorithm_type", Value: finding.AlgorithmType},
		{Name: "kestrel.file_path", Value: finding.FilePath},
		{Name: "kestrel.line", Value: strconv.Itoa(finding.Line)},
		{Name: "kestrel.column", Value: strconv.Itoa(finding.Column)},
		{Name: "kestrel.scanner", Value: finding.Scanner},
		{Name: "kestrel.confidence", Value: fmt.Sprintf("%.2f", finding.Confidence)},
	}

	for _, violation := range violations {
		value := fmt.Sprintf("framework=%s,status=%s,severity=%s", violation.Framework, violation.Status, violation.Severity)
		props = append(props, cyclonedx.Property{Name: "kestrel.violation", Value: value})
	}

	sort.Slice(props, func(i, j int) bool {
		if props[i].Name == props[j].Name {
			return props[i].Value < props[j].Value
		}
		return props[i].Name < props[j].Name
	})

	return props
}

func buildBomRef(finding scanner.Finding) string {
	base := fmt.Sprintf("kestrel:algorithm:%s", normalizeAlgorithm(finding.Algorithm))
	if finding.FilePath == "" {
		return base
	}
	return fmt.Sprintf("%s:%s:%d", base, strings.ReplaceAll(finding.FilePath, ":", "_"), finding.Line)
}

func normalizeAlgorithm(algorithm string) string {
	return strings.ToLower(strings.TrimSpace(algorithm))
}

func mapPrimitive(finding scanner.Finding) cyclonedx.CryptoPrimitive {
	switch strings.ToLower(finding.AlgorithmType) {
	case "hash":
		return cyclonedx.CryptoPrimitiveHash
	case "signature":
		return cyclonedx.CryptoPrimitiveSignature
	case "mac":
		return cyclonedx.CryptoPrimitiveMAC
	case "kdf":
		return cyclonedx.CryptoPrimitiveKDF
	case "key-agree":
		return cyclonedx.CryptoPrimitiveKeyAgree
	case "cipher":
		if strings.Contains(strings.ToUpper(finding.Algorithm), "RC4") ||
			strings.Contains(strings.ToUpper(finding.Algorithm), "CHACHA") {
			return cyclonedx.CryptoPrimitiveStreamCipher
		}
		return cyclonedx.CryptoPrimitiveBlockCipher
	default:
		return cyclonedx.CryptoPrimitiveUnknown
	}
}

func flattenFindings(result *audit.Result) []scanner.Finding {
	findings := make([]scanner.Finding, 0)
	for _, scanResult := range result.ScanResults {
		findings = append(findings, scanResult.Findings...)
	}
	return findings
}

func flattenViolations(result *audit.Result) []compliance.Violation {
	var violations []compliance.Violation
	for _, compResult := range result.ComplianceResults {
		violations = append(violations, compResult.Violations...)
	}
	return violations
}

func buildViolationMap(violations []compliance.Violation) map[string][]compliance.Violation {
	mapped := make(map[string][]compliance.Violation)
	for _, violation := range violations {
		key := violationKey(violation.Finding)
		mapped[key] = append(mapped[key], violation)
	}
	return mapped
}

func violationKey(finding scanner.Finding) string {
	return fmt.Sprintf("%s|%s|%d", strings.ToUpper(finding.Algorithm), finding.FilePath, finding.Line)
}

func propertyValue(properties *[]cyclonedx.Property, name string) string {
	if properties == nil {
		return ""
	}
	for _, prop := range *properties {
		if prop.Name == name {
			return prop.Value
		}
	}
	return ""
}

func parseInt(value string) int {
	if value == "" {
		return 0
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0
	}
	return parsed
}

func parseFloat(value string) float64 {
	if value == "" {
		return 0
	}
	parsed, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return 0
	}
	return parsed
}

func dedupeFindings(findings []scanner.Finding) []scanner.Finding {
	if len(findings) == 0 {
		return findings
	}

	deduped := make([]scanner.Finding, 0, len(findings))
	seen := make(map[string]struct{}, len(findings))
	for _, finding := range findings {
		key := fmt.Sprintf("%s|%s|%d|%d|%s",
			strings.ToUpper(finding.Algorithm),
			finding.FilePath,
			finding.Line,
			finding.Column,
			strings.ToLower(finding.AlgorithmType),
		)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		deduped = append(deduped, finding)
	}
	return deduped
}
