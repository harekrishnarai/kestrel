package scanner

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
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
	Package    string   `json:"package"`
	Functions  []string `json:"functions"`
	Types      []string `json:"types"`
	Algorithm  string   `json:"algorithm"`
	AlgType    string   `json:"algorithm_type"`
	Confidence float64  `json:"confidence"`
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
		config:         config,
		fileSet:        token.NewFileSet(),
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
	scanner    *GoASTScanner
	filePath   string
	fileSet    *token.FileSet
	findings   *[]Finding
	cipherVars map[string]cipherInfo
	keyVars    map[string]int
}

// Visit visits each AST node
func (v *cryptoVisitor) Visit(node ast.Node) ast.Visitor {
	switch n := node.(type) {
	case *ast.CallExpr:
		v.checkCall(n)
	case *ast.SelectorExpr:
		v.checkSelector(n)
	case *ast.AssignStmt:
		v.captureCipherAssignment(n)
		v.captureKeyAssignment(n)
	case *ast.ValueSpec:
		v.captureCipherValueSpec(n)
		v.captureKeyValueSpec(n)
	}

	return v
}

// checkCall checks function calls for crypto usage
func (v *cryptoVisitor) checkCall(call *ast.CallExpr) {
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		if pkg, ok := sel.X.(*ast.Ident); ok {
			funcName := sel.Sel.Name
			packageName := pkg.Name

			if mode, ok := cipherModeForFunc(funcName); ok && packageName == "cipher" {
				v.recordCipherModeFinding(call, funcName, mode)
				return
			}

			// Check against known crypto patterns
			for _, pattern := range v.scanner.cryptoPatterns {
				if strings.HasSuffix(pattern.Package, packageName) {
					for _, fn := range pattern.Functions {
						if fn == funcName {
							pos := v.fileSet.Position(call.Pos())
							metadata := make(map[string]interface{})
							if keySize, ok := v.extractKeySize(packageName, funcName, call); ok {
								metadata["key_size"] = keySize
							}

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
								Metadata:      metadata,
							}
							if len(metadata) == 0 {
								finding.Metadata = nil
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
		"crypto/rsa": {
			Package:    "crypto/rsa",
			Functions:  []string{"GenerateKey"},
			Types:      []string{},
			Algorithm:  "RSA",
			AlgType:    "signature",
			Confidence: 0.90,
		},
	}
}

func (v *cryptoVisitor) extractKeySize(packageName, funcName string, call *ast.CallExpr) (int, bool) {
	if packageName == "aes" && funcName == "NewCipher" {
		if len(call.Args) < 1 {
			return 0, false
		}
		if sizeBytes, ok := v.extractKeyByteLength(call.Args[0]); ok {
			return sizeBytes * 8, true
		}
	}

	if packageName == "rsa" && funcName == "GenerateKey" {
		if len(call.Args) < 2 {
			return 0, false
		}
		if lit, ok := call.Args[1].(*ast.BasicLit); ok && lit.Kind == token.INT {
			value, err := strconv.Atoi(lit.Value)
			if err == nil {
				return value, true
			}
		}
	}

	return 0, false
}

type cipherInfo struct {
	algorithm string
	keySize   int
}

func (v *cryptoVisitor) captureKeyAssignment(assign *ast.AssignStmt) {
	if len(assign.Rhs) == 0 || len(assign.Lhs) == 0 {
		return
	}

	for rhsIndex, rhs := range assign.Rhs {
		keySizeBytes, ok := v.extractKeyByteLength(rhs)
		if !ok {
			continue
		}

		lhsIndex := rhsIndex
		if len(assign.Rhs) == 1 && len(assign.Lhs) > 1 {
			lhsIndex = 0
		}
		if lhsIndex >= len(assign.Lhs) {
			continue
		}

		if ident, ok := assign.Lhs[lhsIndex].(*ast.Ident); ok {
			v.ensureKeyVarMap()
			v.keyVars[ident.Name] = keySizeBytes
		}
	}
}

func (v *cryptoVisitor) captureKeyValueSpec(spec *ast.ValueSpec) {
	if len(spec.Values) == 0 || len(spec.Names) == 0 {
		return
	}

	for valueIndex, value := range spec.Values {
		keySizeBytes, ok := v.extractKeyByteLength(value)
		if !ok {
			continue
		}

		nameIndex := valueIndex
		if len(spec.Values) == 1 && len(spec.Names) > 1 {
			nameIndex = 0
		}
		if nameIndex >= len(spec.Names) {
			continue
		}

		v.ensureKeyVarMap()
		v.keyVars[spec.Names[nameIndex].Name] = keySizeBytes
	}
}

func (v *cryptoVisitor) captureCipherAssignment(assign *ast.AssignStmt) {
	if len(assign.Rhs) == 0 || len(assign.Lhs) == 0 {
		return
	}

	for rhsIndex, rhs := range assign.Rhs {
		call, ok := rhs.(*ast.CallExpr)
		if !ok {
			continue
		}
		info, ok := v.extractAESCipherInfo(call)
		if !ok {
			continue
		}

		lhsIndex := rhsIndex
		if len(assign.Rhs) == 1 && len(assign.Lhs) > 1 {
			lhsIndex = 0
		}
		if lhsIndex >= len(assign.Lhs) {
			continue
		}

		if ident, ok := assign.Lhs[lhsIndex].(*ast.Ident); ok {
			v.ensureCipherVarMap()
			v.cipherVars[ident.Name] = info
		}
	}
}

func (v *cryptoVisitor) captureCipherValueSpec(spec *ast.ValueSpec) {
	if len(spec.Values) == 0 || len(spec.Names) == 0 {
		return
	}

	for valueIndex, value := range spec.Values {
		call, ok := value.(*ast.CallExpr)
		if !ok {
			continue
		}
		info, ok := v.extractAESCipherInfo(call)
		if !ok {
			continue
		}

		nameIndex := valueIndex
		if len(spec.Values) == 1 && len(spec.Names) > 1 {
			nameIndex = 0
		}
		if nameIndex >= len(spec.Names) {
			continue
		}

		v.ensureCipherVarMap()
		v.cipherVars[spec.Names[nameIndex].Name] = info
	}
}

func (v *cryptoVisitor) recordCipherModeFinding(call *ast.CallExpr, funcName, mode string) {
	if len(call.Args) == 0 {
		return
	}
	pos := v.fileSet.Position(call.Pos())
	metadata := map[string]interface{}{
		"mode": strings.ToUpper(mode),
	}

	algorithm := "BlockCipher"
	algorithmType := "cipher"
	confidence := 0.7

	if info, ok := v.lookupCipherInfo(call.Args[0]); ok {
		algorithm = info.algorithm
		if info.keySize > 0 {
			metadata["key_size"] = info.keySize
		}
		confidence = 0.85
	}

	finding := Finding{
		Algorithm:     algorithm,
		AlgorithmType: algorithmType,
		FilePath:      v.filePath,
		Line:          pos.Line,
		Column:        pos.Column,
		CodeSnippet:   "cipher." + funcName + "()",
		Function:      funcName,
		Package:       "cipher",
		Scanner:       v.scanner.Name(),
		Confidence:    confidence,
		Timestamp:     time.Now(),
		Metadata:      metadata,
	}

	*v.findings = append(*v.findings, finding)
}

func (v *cryptoVisitor) lookupCipherInfo(expr ast.Expr) (cipherInfo, bool) {
	switch value := expr.(type) {
	case *ast.Ident:
		if v.cipherVars != nil {
			if info, ok := v.cipherVars[value.Name]; ok {
				return info, true
			}
		}
	case *ast.CallExpr:
		if info, ok := v.extractAESCipherInfo(value); ok {
			return info, true
		}
	}

	return cipherInfo{}, false
}

func (v *cryptoVisitor) ensureCipherVarMap() {
	if v.cipherVars == nil {
		v.cipherVars = make(map[string]cipherInfo)
	}
}

func (v *cryptoVisitor) ensureKeyVarMap() {
	if v.keyVars == nil {
		v.keyVars = make(map[string]int)
	}
}

func (v *cryptoVisitor) extractKeyByteLength(expr ast.Expr) (int, bool) {
	switch value := expr.(type) {
	case *ast.Ident:
		if v.keyVars != nil {
			if size, ok := v.keyVars[value.Name]; ok {
				return size, true
			}
		}
	case *ast.CallExpr:
		if size, ok := extractByteLength(value); ok {
			return size, true
		}
	default:
		if size, ok := extractByteLength(expr); ok {
			return size, true
		}
	}

	return 0, false
}

func (v *cryptoVisitor) extractAESCipherInfo(call *ast.CallExpr) (cipherInfo, bool) {
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "aes" && sel.Sel.Name == "NewCipher" {
			keySize, _ := v.extractKeySize("aes", "NewCipher", call)
			return cipherInfo{algorithm: "AES", keySize: keySize}, true
		}
	}
	return cipherInfo{}, false
}

func cipherModeForFunc(funcName string) (string, bool) {
	switch funcName {
	case "NewGCM", "NewGCMWithNonceSize", "NewGCMWithTagSize", "NewGCMWithNonceAndTagSize":
		return "GCM", true
	case "NewCBCEncrypter", "NewCBCDecrypter":
		return "CBC", true
	case "NewCTR":
		return "CTR", true
	case "NewCFBEncrypter", "NewCFBDecrypter":
		return "CFB", true
	case "NewOFB":
		return "OFB", true
	default:
		return "", false
	}
}

func extractByteLength(expr ast.Expr) (int, bool) {
	switch value := expr.(type) {
	case *ast.BasicLit:
		if value.Kind == token.STRING {
			unquoted, err := strconv.Unquote(value.Value)
			if err != nil {
				return 0, false
			}
			return len([]byte(unquoted)), true
		}
	case *ast.CompositeLit:
		if isByteSliceType(value.Type) {
			return len(value.Elts), true
		}
		if length, ok := byteArrayLength(value.Type); ok {
			return length, true
		}
	case *ast.CallExpr:
		switch fun := value.Fun.(type) {
		case *ast.ArrayType:
			if isByteIdent(fun.Elt) && len(value.Args) == 1 {
				if lit, ok := value.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					unquoted, err := strconv.Unquote(lit.Value)
					if err != nil {
						return 0, false
					}
					return len([]byte(unquoted)), true
				}
			}
		case *ast.Ident:
			if fun.Name == "make" && len(value.Args) >= 2 {
				if arrayType, ok := value.Args[0].(*ast.ArrayType); ok && isByteIdent(arrayType.Elt) {
					if lit, ok := value.Args[1].(*ast.BasicLit); ok && lit.Kind == token.INT {
						if parsed, err := strconv.Atoi(lit.Value); err == nil {
							return parsed, true
						}
					}
				}
			}
		}
	}

	return 0, false
}

func isByteSliceType(expr ast.Expr) bool {
	arrayType, ok := expr.(*ast.ArrayType)
	if !ok {
		return false
	}
	return arrayType.Len == nil && isByteIdent(arrayType.Elt)
}

func isByteIdent(expr ast.Expr) bool {
	ident, ok := expr.(*ast.Ident)
	if !ok {
		return false
	}
	return ident.Name == "byte" || ident.Name == "uint8"
}

func byteArrayLength(expr ast.Expr) (int, bool) {
	arrayType, ok := expr.(*ast.ArrayType)
	if !ok {
		return 0, false
	}
	if arrayType.Len == nil || !isByteIdent(arrayType.Elt) {
		return 0, false
	}
	if lit, ok := arrayType.Len.(*ast.BasicLit); ok && lit.Kind == token.INT {
		if parsed, err := strconv.Atoi(lit.Value); err == nil {
			return parsed, true
		}
	}
	return 0, false
}
