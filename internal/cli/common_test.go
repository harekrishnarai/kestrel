package cli

import "testing"

func TestCountOutputFormats(t *testing.T) {
	if count := countOutputFormats(false, false, false, false, false); count != 0 {
		t.Fatalf("expected 0 formats, got %d", count)
	}
	if count := countOutputFormats(true, false, false, false, false); count != 1 {
		t.Fatalf("expected 1 format, got %d", count)
	}
	if count := countOutputFormats(true, true, false, false, false); count != 2 {
		t.Fatalf("expected 2 formats, got %d", count)
	}
}

func TestDetermineFormat(t *testing.T) {
	if format := determineFormat(false, false, false, false, false); format != "table" {
		t.Fatalf("expected table, got %s", format)
	}
	if format := determineFormat(true, false, false, false, false); format != "json" {
		t.Fatalf("expected json, got %s", format)
	}
	if format := determineFormat(false, true, false, false, false); format != "sarif" {
		t.Fatalf("expected sarif, got %s", format)
	}
	if format := determineFormat(false, false, true, false, false); format != "html" {
		t.Fatalf("expected html, got %s", format)
	}
	if format := determineFormat(false, false, false, true, false); format != "pdf" {
		t.Fatalf("expected pdf, got %s", format)
	}
	if format := determineFormat(false, false, false, false, true); format != "cbom" {
		t.Fatalf("expected cbom, got %s", format)
	}
}
