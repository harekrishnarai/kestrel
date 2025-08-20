# AlgoAudit - Cryptographic Algorithm Compliance Auditor

AlgoAudit is a CLI tool that audits source code and dependencies for cryptographic algorithm usage and reports compliance violations against frameworks like FIPS 140-3 and PCI DSS.

## Features

- **Multi-language support**: Go AST scanner with planned support for Python, JavaScript, Java, and more
- **Compliance frameworks**: Built-in support for FIPS 140-3 and PCI DSS 4.0
- **Multiple output formats**: CLI tables, JSON, SARIF (for GitHub Advanced Security), and HTML
- **Extensible architecture**: Plugin-based scanner system
- **Security-focused**: Built with security best practices and input validation
- **Fast and efficient**: Optimized for large codebases

## Installation

### From Source

```bash
git clone https://github.com/harekrishnarai/crypto-algo-auditor.git
cd crypto-algo-auditor
go build -o bin/algoaudit ./cmd/algoaudit
```

### Using Go Install

```bash
go install github.com/harekrishnarai/crypto-algo-auditor/cmd/algoaudit@latest
```

## Quick Start

### Basic Usage

```bash
# Scan current directory
algoaudit scan

# Scan specific file or directory
algoaudit scan --path /path/to/code

# Scan with verbose output
algoaudit scan --path examples/ --verbose

# Check against multiple frameworks
algoaudit scan --frameworks fips_140_3,pci_dss_4
```

### Output Formats

```bash
# JSON output
algoaudit scan --json --output results.json

# SARIF output (for GitHub Advanced Security)
algoaudit scan --sarif --output results.sarif

# HTML report
algoaudit scan --html --output report.html
```

## Example Output

```
AlgoAudit Report - 2025-08-20T03:28:37Z
=================================

SUMMARY
-------
Files Scanned:          1
Total Findings:         10
Total Violations:       8
Critical:               4
High:                   4
Medium:                 0
Low:                    0
Duration:               293.187µs

FIPS_140_3 VIOLATIONS
----------------------
Algorithm       Severity        Status          File                            Line    Message
---------       --------        ------          ----                            ----    -------
DES             CRITICAL        FORBIDDEN       examples/crypto_example.go      7       Algorithm DES is forbidden and must not be used
RC4             CRITICAL        FORBIDDEN       examples/crypto_example.go      8       Algorithm RC4 is forbidden and must not be used
MD5             HIGH            FORBIDDEN       examples/crypto_example.go      4       Algorithm MD5 is forbidden and must not be used
SHA1            HIGH            DEPRECATED      examples/crypto_example.go      5       Algorithm SHA1 is deprecated and should not be used

RECOMMENDATIONS
---------------
• Replace MD5 hash function with SHA-256 or SHA-3
• Migrate from SHA-1 to SHA-256 or higher for digital signatures
• Replace DES/3DES encryption with AES-128 or higher
• Replace RC4 stream cipher with AES in appropriate mode
• Address critical and high severity violations immediately
```

## Supported Frameworks

### FIPS 140-3
- **Status**: ✅ Implemented
- **Algorithms**: MD5, SHA-1, SHA-2, SHA-3, DES, 3DES, AES, RSA, ECDSA, and more
- **Categories**: Forbidden, Deprecated, Allowed

### PCI DSS 4.0
- **Status**: ✅ Implemented  
- **Focus**: Payment card data protection
- **Stricter requirements**: More algorithms marked as forbidden

### Future Frameworks
- NIST SP 800-131A
- Common Criteria
- Custom framework definitions

## Supported Languages

### Current Support
- **Go**: ✅ Full AST-based scanning
  - Import detection
  - Function call analysis
  - Type usage detection

### Planned Support
- **Python**: 🚧 Semgrep integration
- **JavaScript/TypeScript**: 🚧 Semgrep integration
- **Java**: 🚧 Semgrep integration
- **C/C++**: 🚧 Semgrep integration

## Architecture

```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   CLI Layer     │───▶│  Audit Engine    │───▶│ Report Generator│
└─────────────────┘    └──────────────────┘    └─────────────────┘
                                │
                       ┌────────┴────────┐
                       │                 │
                ┌──────▼──────┐   ┌──────▼──────┐
                │  Scanners   │   │ Compliance  │
                │             │   │   Engine    │
                │ • Go AST    │   │             │
                │ • Semgrep   │   │ • FIPS      │
                │ • Deps      │   │ • PCI DSS   │
                └─────────────┘   └─────────────┘
```

## Configuration

### Framework Rules

Rules are defined in YAML files in the `rules/` directory:

```yaml
name: "fips_140_3"
version: "2019"
description: "FIPS 140-3 compliance rules"

algorithms:
  - name: "MD5"
    type: "hash"
    status: "forbidden"
    severity: "high"
    remediation: "Replace with SHA-256 or SHA-3"
```

### Scanner Configuration

```go
// Go AST Scanner
goConfig := &scanner.GoASTConfig{
    IncludeTests:  false,
    ExcludeVendor: true,
}

// Dependency Scanner  
depConfig := &scanner.DependencyConfig{
    UseOSV:  true,
    UseSyft: false,
    Timeout: time.Minute * 3,
}
```

## CI/CD Integration

### GitHub Actions

```yaml
name: Crypto Compliance Audit
on: [push, pull_request]

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
    - uses: actions/checkout@v3
    - uses: actions/setup-go@v3
      with:
        go-version: '1.21'
    
    - name: Install AlgoAudit
      run: go install github.com/harekrishnarai/crypto-algo-auditor/cmd/algoaudit@latest
    
    - name: Run Crypto Audit
      run: algoaudit scan --sarif --output results.sarif
    
    - name: Upload SARIF
      uses: github/codeql-action/upload-sarif@v2
      with:
        sarif_file: results.sarif
```

### GitLab CI

```yaml
crypto_audit:
  stage: security
  script:
    - go install github.com/harekrishnarai/crypto-algo-auditor/cmd/algoaudit@latest
    - algoaudit scan --json --output crypto-audit.json
  artifacts:
    reports:
      security: crypto-audit.json
```

## Development

### Building from Source

```bash
git clone https://github.com/harekrishnarai/crypto-algo-auditor.git
cd crypto-algo-auditor
go mod download
go build -o bin/algoaudit ./cmd/algoaudit
```

### Running Tests

```bash
go test ./...
```

### Adding New Scanners

Implement the `Scanner` interface:

```go
type Scanner interface {
    Name() string
    Scan(ctx context.Context, target string) (*ScanResult, error)
    SupportsPath(path string) bool
    Configure(config map[string]interface{}) error
}
```

### Adding New Frameworks

Create a YAML file in the `rules/` directory following the existing format.

## Security Considerations

- **Input validation**: All file paths are validated against path traversal attacks
- **Memory limits**: File size limits prevent DoS attacks
- **Sandboxed execution**: External tools run with timeouts and resource limits
- **Secure defaults**: Conservative security settings by default

## Contributing

1. Fork the repository
2. Create a feature branch
3. Implement your changes with tests
4. Ensure all tests pass
5. Submit a pull request

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Acknowledgments

- NIST for FIPS 140-3 standards
- PCI Security Standards Council for PCI DSS
- Go team for excellent AST tools
- Semgrep team for multi-language analysis

## Roadmap

### Phase 1 (Current)
- ✅ Go AST scanner
- ✅ FIPS 140-3 compliance
- ✅ PCI DSS 4.0 compliance
- ✅ CLI interface
- ✅ Multiple output formats

### Phase 2 (Next)
- 🚧 Semgrep integration
- 🚧 Dependency scanning (OSV, Syft)
- 🚧 Python language support
- 🚧 JavaScript/TypeScript support

### Phase 3 (Future)
- 📋 Web dashboard
- 📋 REST API
- 📋 Database integration
- 📋 Custom rule editor
- 📋 Historical tracking