package scanner

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// GoASTScanner scans Go source code using AST parsing
type GoASTScanner struct {
	config  *GoASTConfig
	fileSet *token.FileSet
	
	// Cryptographic patterns to detect
	cryptoPatterns map[string]CryptoPattern
}

// CryptoPattern defines a pattern for detecting crypto usage
type CryptoPattern struct {
	Package     string   `json:"package"`
	Functions   []string `json:"functions"`
	Types       []string `json:"types"`
	Algorithm   string   `json:"algorithm"`
	AlgType     string   `json:"algorithm_type"`
	Confidence  float64  `json:"confidence"`
}

// NewGoASTScanner creates a new Go AST scanner
func NewGoASTScanner(config *GoASTConfig) *GoASTScanner {
	if config == nil {
		config = &GoASTConfig{
			IncludeTests:  false,
			ExcludeVendor: true,
		}
	}
	
	scanner := &GoASTScanner{
		config:  config,
		fileSet: token.NewFileSet(),
		cryptoPatterns: make(map[string]CryptoPattern),
	}
	
	scanner.initializeCryptoPatterns()
	return scanner
}

// Name returns the scanner identifier
func (g *GoASTScanner) Name() string {
	return "go-ast"
}

// SupportsPath checks if the scanner can handle Go files
func (g *GoASTScanner) SupportsPath(path string) bool {
	// Check if it's a Go file
	if strings.HasSuffix(path, ".go") {
		// Exclude test files if configured
		if !g.config.IncludeTests && strings.HasSuffix(path, "_test.go") {
			return false
		}
		
		// Exclude vendor if configured
		if g.config.ExcludeVendor && strings.Contains(path, "vendor/") {
			return false
		}
		
		return true
	}
	
	// Check if it's a directory that might contain Go files
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		return true
	}
	
	return false
}

// Configure allows runtime configuration
func (g *GoASTScanner) Configure(config map[string]interface{}) error {
	// TODO: Implement dynamic configuration
	return nil
}

// Scan performs Go AST scanning
func (g *GoASTScanner) Scan(ctx context.Context, target string) (*ScanResult, error) {
	startTime := time.Now()
	
	result := &ScanResult{
		Scanner:  g.Name(),
		Findings: make([]Finding, 0),
		Errors:   make([]error, 0),
		Stats:    ScanStats{},
	}
	
	// Validate target path
	cleanTarget := filepath.Clean(target)
	if strings.Contains(cleanTarget, "..") {
		return nil, fmt.Errorf("path traversal detected: %s", target)
	}
	
	// Check if target exists
	info, err := os.Stat(cleanTarget)
	if err != nil {
		return nil, fmt.Errorf("target path does not exist: %s", cleanTarget)
	}
	
	var filesToScan []string
	
	if info.IsDir() {
		filesToScan, err = g.findGoFiles(cleanTarget)
		if err != nil {
			return nil, fmt.Errorf("failed to find Go files: %w", err)
		}
	} else if g.SupportsPath(cleanTarget) {
		filesToScan = []string{cleanTarget}
	} else {
		return result, nil // No supported files
	}
	
	// Scan each file
	for _, filePath := range filesToScan {
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		default:
		}
		
		findings, err := g.scanFile(filePath)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Errorf("error scanning %s: %w", filePath, err))
			result.Stats.ErrorsCount++
			continue
		}
		
		result.Findings = append(result.Findings, findings...)
		result.Stats.FilesScanned++
	}
	
	result.Stats.FindingsCount = len(result.Findings)
	result.Duration = time.Since(startTime)
	
	return result, nil
}

// findGoFiles recursively finds Go files in a directory
func (g *GoASTScanner) findGoFiles(dir string) ([]string, error) {
	var files []string
	
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		
		if g.SupportsPath(path) && !info.IsDir() {
			files = append(files, path)
		}
		
		return nil
	})
	
	return files, err
}

// scanFile scans a single Go file for crypto usage
func (g *GoASTScanner) scanFile(filePath string) ([]Finding, error) {
	var findings []Finding
	
	// Parse the file
	node, err := parser.ParseFile(g.fileSet, filePath, nil, parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("failed to parse file: %w", err)
	}
	
	// Create visitor to find crypto usage
	visitor := &cryptoVisitor{
		scanner:  g,
		filePath: filePath,
		fileSet:  g.fileSet,
		findings: &findings,
	}
	
	// Walk the AST
	ast.Walk(visitor, node)
	
	return findings, nil
}

// cryptoVisitor implements ast.Visitor to find crypto usage
type cryptoVisitor struct {
	scanner  *GoASTScanner
	filePath string
	fileSet  *token.FileSet
	findings *[]Finding
}

// Visit visits each AST node
func (v *cryptoVisitor) Visit(node ast.Node) ast.Visitor {
	switch n := node.(type) {
	case *ast.ImportSpec:
		v.checkImport(n)
	case *ast.CallExpr:
		v.checkCall(n)
	case *ast.SelectorExpr:
		v.checkSelector(n)
	}
	
	return v
}

// checkImport checks import statements for crypto packages
func (v *cryptoVisitor) checkImport(imp *ast.ImportSpec) {
	if imp.Path == nil {
		return
	}
	
	// Remove quotes from import path
	importPath := strings.Trim(imp.Path.Value, `"`)
	
	// Check against known crypto packages
	for _, pattern := range v.scanner.cryptoPatterns {
		if pattern.Package == importPath {
			pos := v.fileSet.Position(imp.Pos())
			
			finding := Finding{
				Algorithm:     pattern.Algorithm,
				AlgorithmType: pattern.AlgType,
				FilePath:      v.filePath,
				Line:          pos.Line,
				Column:        pos.Column,
				CodeSnippet:   fmt.Sprintf("import %s", imp.Path.Value),
				Package:       importPath,
				Scanner:       v.scanner.Name(),
				Confidence:    pattern.Confidence,
				Timestamp:     time.Now(),
			}
			
			*v.findings = append(*v.findings, finding)
		}
	}
}

// checkCall checks function calls for crypto usage
func (v *cryptoVisitor) checkCall(call *ast.CallExpr) {
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		if pkg, ok := sel.X.(*ast.Ident); ok {
			funcName := sel.Sel.Name
			packageName := pkg.Name
			
			// Check against known crypto patterns
			for _, pattern := range v.scanner.cryptoPatterns {
				if strings.HasSuffix(pattern.Package, packageName) {
					for _, fn := range pattern.Functions {
						if fn == funcName {
							pos := v.fileSet.Position(call.Pos())
							
							finding := Finding{
								Algorithm:     pattern.Algorithm,
								AlgorithmType: pattern.AlgType,
								FilePath:      v.filePath,
								Line:          pos.Line,
								Column:        pos.Column,
								CodeSnippet:   fmt.Sprintf("%s.%s()", packageName, funcName),
								Function:      funcName,
								Package:       packageName,
								Scanner:       v.scanner.Name(),
								Confidence:    pattern.Confidence,
								Timestamp:     time.Now(),
							}
							
							*v.findings = append(*v.findings, finding)
						}
					}
				}
			}
		}
	}
}

// checkSelector checks selector expressions for crypto types
func (v *cryptoVisitor) checkSelector(sel *ast.SelectorExpr) {
	if pkg, ok := sel.X.(*ast.Ident); ok {
		typeName := sel.Sel.Name
		packageName := pkg.Name
		
		// Check against known crypto patterns
		for _, pattern := range v.scanner.cryptoPatterns {
			if strings.HasSuffix(pattern.Package, packageName) {
				for _, typ := range pattern.Types {
					if typ == typeName {
						pos := v.fileSet.Position(sel.Pos())
						
						finding := Finding{
							Algorithm:     pattern.Algorithm,
							AlgorithmType: pattern.AlgType,
							FilePath:      v.filePath,
							Line:          pos.Line,
							Column:        pos.Column,
							CodeSnippet:   fmt.Sprintf("%s.%s", packageName, typeName),
							Package:       packageName,
							Scanner:       v.scanner.Name(),
							Confidence:    pattern.Confidence,
							Timestamp:     time.Now(),
						}
						
						*v.findings = append(*v.findings, finding)
					}
				}
			}
		}
	}
}

// initializeCryptoPatterns sets up known cryptographic patterns
func (g *GoASTScanner) initializeCryptoPatterns() {
	g.cryptoPatterns = map[string]CryptoPattern{
		"crypto/md5": {
			Package:    "crypto/md5",
			Functions:  []string{"New", "Sum"},
			Types:      []string{},
			Algorithm:  "MD5",
			AlgType:    "hash",
			Confidence: 0.95,
		},
		"crypto/sha1": {
			Package:    "crypto/sha1",
			Functions:  []string{"New", "Sum"},
			Types:      []string{},
			Algorithm:  "SHA1",
			AlgType:    "hash",
			Confidence: 0.95,
		},
		"crypto/des": {
			Package:    "crypto/des",
			Functions:  []string{"NewCipher", "NewTripleDESCipher"},
			Types:      []string{},
			Algorithm:  "DES",
			AlgType:    "cipher",
			Confidence: 0.95,
		},
		"crypto/rc4": {
			Package:    "crypto/rc4",
			Functions:  []string{"NewCipher"},
			Types:      []string{"Cipher"},
			Algorithm:  "RC4",
			AlgType:    "cipher",
			Confidence: 0.95,
		},
		"crypto/aes": {
			Package:    "crypto/aes",
			Functions:  []string{"NewCipher"},
			Types:      []string{},
			Algorithm:  "AES",
			AlgType:    "cipher",
			Confidence: 0.90,
		},
	}
}
