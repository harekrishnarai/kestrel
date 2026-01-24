package cli

import "fmt"

func validateFrameworks(frameworks []string) error {
	validFrameworks := map[string]bool{
		"fips_140_3": true,
		"pci_dss_4":  true,
		"nist":       true,
	}

	for _, framework := range frameworks {
		if !validFrameworks[framework] {
			return fmt.Errorf("unsupported framework: %s", framework)
		}
	}
	return nil
}

func countOutputFormats(jsonOut, sarifOut, htmlOut, pdfOut, cbomOut bool) int {
	count := 0
	if jsonOut {
		count++
	}
	if sarifOut {
		count++
	}
	if htmlOut {
		count++
	}
	if pdfOut {
		count++
	}
	if cbomOut {
		count++
	}
	return count
}

func determineFormat(jsonOut, sarifOut, htmlOut, pdfOut, cbomOut bool) string {
	if jsonOut {
		return "json"
	}
	if sarifOut {
		return "sarif"
	}
	if htmlOut {
		return "html"
	}
	if pdfOut {
		return "pdf"
	}
	if cbomOut {
		return "cbom"
	}
	return "table"
}
