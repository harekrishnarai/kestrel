package cbom

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	cyclonedx "github.com/CycloneDX/cyclonedx-go"
	"github.com/harekrishnarai/kestrel/internal/compliance"
	"github.com/harekrishnarai/kestrel/internal/scanner"
)

func TestCBOMRoundTrip(t *testing.T) {
	findings := []scanner.Finding{
		{
			Algorithm:     "MD5",
			AlgorithmType: "hash",
			FilePath:      "example.go",
			Line:          10,
			Column:        2,
			Scanner:       "go-ast",
			Confidence:    0.95,
		},
		{
			Algorithm:     "AES",
			AlgorithmType: "cipher",
			FilePath:      "example.go",
			Line:          20,
			Column:        2,
			Scanner:       "go-ast",
			Confidence:    0.95,
		},
	}

	doc := FromFindings(findings, nil, "1.0.0", time.Now())
	var buf bytes.Buffer
	if err := EncodeDocument(&buf, doc); err != nil {
		t.Fatalf("encode failed: %v", err)
	}

	decoded, err := DecodeDocument(buf.Bytes())
	if err != nil {
		t.Fatalf("decode failed: %v", err)
	}

	extracted := ExtractFindings(decoded)
	if len(extracted) != len(findings) {
		t.Fatalf("expected %d findings, got %d", len(findings), len(extracted))
	}
}

func TestCBOMCompliance(t *testing.T) {
	doc := cyclonedx.NewBOM()
	components := []cyclonedx.Component{
		{
			Type:   cyclonedx.ComponentTypeCryptographicAsset,
			Name:   "MD5",
			BOMRef: "test:md5",
			CryptoProperties: &cyclonedx.CryptoProperties{
				AssetType: cyclonedx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cyclonedx.CryptoAlgorithmProperties{
					Primitive: cyclonedx.CryptoPrimitiveHash,
				},
			},
		},
	}
	doc.Components = &components

	findings := ExtractFindings(doc)
	rulesPath, err := filepath.Abs(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatalf("failed to resolve rules path: %v", err)
	}

	engine, err := compliance.NewEngine(compliance.Config{
		RulesPath: rulesPath,
	})
	if err != nil {
		t.Fatalf("engine init failed: %v", err)
	}

	results, err := engine.CheckCompliance(context.Background(), findings, []string{"fips_140_3"})
	if err != nil {
		t.Fatalf("compliance check failed: %v", err)
	}
	if len(results) == 0 || results[0].Summary.Total == 0 {
		t.Fatalf("expected at least one violation")
	}
}
