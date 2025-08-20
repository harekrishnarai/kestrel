Generate Go code for a scalable and secure CLI tool called "AlgoAudit" 
that audits source code and dependencies across multiple languages 
for cryptographic algorithm usage and reports compliance violations.

🎯 Requirements:
1. Written in Go, modular, secure by design, and extensible.
   - Follow secure coding practices: input validation, safe file handling, 
     no unsafe reflection, no untrusted shell execution.
   - Handle errors explicitly.
   - Use context for cancellable operations.
   - Avoid sensitive data exposure in logs/reports.

2. Supported Languages:
   - Go (native AST parsing via go/parser, go/ast).
   - Other languages via integration with existing secure scanners:
     - Semgrep (multi-language AST matching).
     - Python: bandit (optional).
     - Java: spotbugs (optional).
   - Define a Scanner interface so new language backends can be plugged in easily.

3. Dependency Scanning:
   - Integrate with osv-scanner or syft to detect vulnerable crypto libraries.
   - Dependency scanner should map libraries to algorithm usage where possible.

4. Core Components:
   - Scanner interface: multiple implementations (GoASTScanner, SemgrepScanner, DependencyScanner).
   - Algorithm Mapper: normalize findings (e.g., MD5, SHA1, AES-ECB).
   - Compliance Engine: maps algorithms to violations across frameworks (FIPS 140-3, PCI DSS, NIST SP 800-131A).
   - Reporting Layer: supports CLI (table), JSON, SARIF (GitHub), and HTML export.

5. Rules:
   - Store algorithms and compliance mappings in YAML files (rules/fips_140_3.yaml, rules/pci_dss_4.yaml).
   - Example algorithm rule:
     algorithms:
       - name: "MD5"
         type: "hash"
         status: "deprecated"
         references: ["NIST SP 800-131A", "PCI DSS 4.0"]
         severity: "high"

6. Compliance Engine:
   - Load frameworks and rules securely from YAML.
   - Validate YAML schema before use.
   - For each finding, check against selected frameworks.
   - Output list of violations with severity + remediation tips.

7. CLI:
   - Use Cobra CLI framework.
   - Commands:
     - `algoaudit scan --path ./project --frameworks fips_140_3,pci_dss_4`
     - Flags for output formats: --json, --sarif, --html
   - Input validation: ensure --path exists and is safe.
   - Support scanning multiple languages in the same project.

8. Reporting:
   - Human-friendly table on stdout.
   - JSON output for pipelines.
   - SARIF format for GitHub Advanced Security.
   - HTML report with summary and recommendations.
   - Ensure reports do not expose sensitive paths.

📌 Architecture
- cmd/algoaudit/main.go (entrypoint, cobra CLI)
- internal/scanner/ (Scanner interface, GoASTScanner, SemgrepScanner, DependencyScanner)
- internal/mapper/ (Algorithm Mapper)
- internal/compliance/ (Compliance Engine, YAML rule loader + validation)
- internal/report/ (CLI, JSON, SARIF, HTML)
- rules/ (YAML rulesets for algorithms + frameworks)

🚀 Phase 1 (MVP):
- Implement GoASTScanner (Go-only).
- Simple compliance engine with YAML rules.
- CLI with table + JSON reporting.
- Mock SemgrepScanner + DependencyScanner.

🚀 Phase 2:
- Add Semgrep integration for multi-language support.
- Add osv-scanner / syft for dependency scanning.
- Add HTML + SARIF reports.

🔐 Secure Coding Practices:
- Always validate and sanitize input paths with filepath.Clean().
- Validate YAML schema to prevent malformed configs.
- Do not shell-execute untrusted input (wrap scanners safely).
- Use proper concurrency control (avoid data races).
- Sanitize output for JSON/HTML to prevent injection.

Generate scaffold code with placeholders where external tool integration (semgrep, osv, syft) will go.
Ensure the design supports multi-language scanning, compliance frameworks, and is secure and extensible.