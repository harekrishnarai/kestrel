package report

// htmlTemplate contains the HTML template for generating reports
const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{.Title}}</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css" rel="stylesheet">
    <style>
        :root {
            --primary-color: #007bff;
            --danger-color: #dc3545;
            --warning-color: #ffc107;
            --success-color: #28a745;
            --info-color: #17a2b8;
            --dark-color: #343a40;
            --light-color: #f8f9fa;
        }

        {{if eq .Config.Theme "dark"}}
        body {
            background-color: #121212;
            color: #ffffff;
        }
        .card {
            background-color: #1e1e1e;
            border-color: #333;
        }
        .table-dark {
            --bs-table-bg: #1e1e1e;
        }
        {{end}}

        .header-section {
            background: linear-gradient(135deg, var(--primary-color), var(--info-color));
            color: white;
            padding: 2rem 0;
            margin-bottom: 2rem;
        }

        .stat-card {
            border-left: 4px solid var(--primary-color);
            transition: transform 0.2s;
        }

        .stat-card:hover {
            transform: translateY(-2px);
        }

        .stat-card.critical {
            border-left-color: var(--danger-color);
        }

        .stat-card.high {
            border-left-color: #fd7e14;
        }

        .stat-card.medium {
            border-left-color: var(--warning-color);
        }

        .stat-card.low {
            border-left-color: var(--success-color);
        }

        .compliance-score {
            font-size: 3rem;
            font-weight: bold;
        }

        .compliance-score.critical {
            color: var(--danger-color);
        }

        .compliance-score.high {
            color: #fd7e14;
        }

        .compliance-score.medium {
            color: var(--warning-color);
        }

        .compliance-score.good {
            color: var(--success-color);
        }

        .risk-badge {
            font-size: 0.8rem;
            padding: 0.25rem 0.5rem;
        }

        .chart-container {
            position: relative;
            height: 400px;
            margin: 1rem 0;
        }

        .chart-container.small {
            height: 300px;
        }

        .severity-critical {
            color: var(--danger-color);
            font-weight: bold;
        }

        .severity-high {
            color: #fd7e14;
            font-weight: bold;
        }

        .severity-medium {
            color: #e67e22;
        }

        .severity-low {
            color: var(--success-color);
        }

        .finding-row:hover {
            background-color: rgba(0, 123, 255, 0.05);
        }

        .algorithm-badge {
            background-color: #e9ecef;
            color: #495057;
            padding: 0.25rem 0.5rem;
            border-radius: 0.25rem;
            font-family: 'Courier New', monospace;
            font-size: 0.875rem;
        }

        .file-path {
            font-family: 'Courier New', monospace;
            font-size: 0.875rem;
            color: #6c757d;
        }

        .recommendations {
            background-color: #f8f9fa;
            border-left: 4px solid var(--info-color);
            padding: 1rem;
            margin: 1rem 0;
        }

        {{if .Config.CustomCSS}}
        {{.Config.CustomCSS}}
        {{end}}
    </style>
</head>
<body>
    <!-- Header Section -->
    <div class="header-section">
        <div class="container">
            <div class="row align-items-center">
                <div class="col-md-8">
                    <h1 class="mb-0">
                        <i class="fas fa-shield-alt me-3"></i>
                        {{.Title}}
                    </h1>
                    <p class="mb-0 mt-2">Cryptographic Algorithm Compliance Report</p>
                </div>
                <div class="col-md-4 text-end">
                    <div class="compliance-score {{if lt .Statistics.ComplianceScore 50}}critical{{else if lt .Statistics.ComplianceScore 70}}high{{else if lt .Statistics.ComplianceScore 85}}medium{{else}}good{{end}}">
                        {{.Statistics.ComplianceScore}}%
                    </div>
                    <small>Compliance Score</small>
                </div>
            </div>
        </div>
    </div>

    <div class="container">
        <!-- Summary Statistics -->
        <div class="row mb-4">
            <div class="col-md-3">
                <div class="card stat-card critical">
                    <div class="card-body text-center">
                        <i class="fas fa-exclamation-triangle fa-2x text-danger mb-2"></i>
                        <h3 class="card-title">{{.Summary.Critical}}</h3>
                        <p class="card-text">Critical</p>
                    </div>
                </div>
            </div>
            <div class="col-md-3">
                <div class="card stat-card high">
                    <div class="card-body text-center">
                        <i class="fas fa-exclamation-circle fa-2x text-warning mb-2"></i>
                        <h3 class="card-title">{{.Summary.High}}</h3>
                        <p class="card-text">High</p>
                    </div>
                </div>
            </div>
            <div class="col-md-3">
                <div class="card stat-card medium">
                    <div class="card-body text-center">
                        <i class="fas fa-info-circle fa-2x text-info mb-2"></i>
                        <h3 class="card-title">{{.Summary.Medium}}</h3>
                        <p class="card-text">Medium</p>
                    </div>
                </div>
            </div>
            <div class="col-md-3">
                <div class="card stat-card low">
                    <div class="card-body text-center">
                        <i class="fas fa-check-circle fa-2x text-success mb-2"></i>
                        <h3 class="card-title">{{.Summary.Low}}</h3>
                        <p class="card-text">Low</p>
                    </div>
                </div>
            </div>
        </div>

        <!-- Additional Statistics -->
        <div class="row mb-4">
            <div class="col-md-8">
                <div class="card">
                    <div class="card-header">
                        <h5 class="mb-0"><i class="fas fa-chart-bar me-2"></i>Scan Statistics</h5>
                    </div>
                    <div class="card-body">
                        <div class="row">
                            <div class="col-md-6">
                                <p><strong>Total Files Scanned:</strong> {{.Statistics.TotalFiles}}</p>
                                <p><strong>Files with Violations:</strong> {{.Statistics.FilesWithViolations}}</p>
                                <p><strong>Violation Rate:</strong> {{printf "%.1f" .Statistics.ViolationRate}}%</p>
                            </div>
                            <div class="col-md-6">
                                <p><strong>Most Common Algorithm:</strong> <span class="algorithm-badge">{{.Statistics.MostCommonAlgorithm}}</span></p>
                                <p><strong>Most Violated File:</strong> <span class="file-path">{{.Statistics.MostViolatedFile}}</span></p>
                                <p><strong>Risk Level:</strong> 
                                    <span class="badge risk-badge {{if eq .Statistics.RiskLevel "Critical"}}bg-danger{{else if eq .Statistics.RiskLevel "High"}}bg-warning{{else if eq .Statistics.RiskLevel "Medium"}}bg-info{{else}}bg-success{{end}}">
                                        {{.Statistics.RiskLevel}}
                                    </span>
                                </p>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
            <div class="col-md-4">
                <div class="card">
                    <div class="card-header">
                        <h5 class="mb-0"><i class="fas fa-clock me-2"></i>Scan Details</h5>
                    </div>
                    <div class="card-body">
                        <p><strong>Generated:</strong><br>{{.Timestamp}}</p>
                        <p><strong>Duration:</strong><br>{{.Summary.Duration}}</p>
                        <p><strong>Total Findings:</strong><br>{{.Summary.TotalFindings}}</p>
                    </div>
                </div>
            </div>
        </div>

        {{if .Config.IncludeCharts}}
        <!-- Charts Section -->
        <div class="row mb-4">
            <div class="col-md-6">
                <div class="card">
                    <div class="card-header">
                        <h5 class="mb-0">{{.Charts.SeverityChart.Title}}</h5>
                    </div>
                    <div class="card-body">
                        <div class="chart-container small">
                            <canvas id="severityChart"></canvas>
                        </div>
                    </div>
                </div>
            </div>
            <div class="col-md-6">
                <div class="card">
                    <div class="card-header">
                        <h5 class="mb-0">{{.Charts.AlgorithmChart.Title}}</h5>
                    </div>
                    <div class="card-body">
                        <div class="chart-container small">
                            <canvas id="algorithmChart"></canvas>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <div class="row mb-4">
            <div class="col-md-6">
                <div class="card">
                    <div class="card-header">
                        <h5 class="mb-0">{{.Charts.FileChart.Title}}</h5>
                    </div>
                    <div class="card-body">
                        <div class="chart-container small">
                            <canvas id="fileChart"></canvas>
                        </div>
                    </div>
                </div>
            </div>
            <div class="col-md-6">
                <div class="card">
                    <div class="card-header">
                        <h5 class="mb-0">{{.Charts.ComplianceChart.Title}}</h5>
                    </div>
                    <div class="card-body">
                        <div class="chart-container small">
                            <canvas id="complianceChart"></canvas>
                        </div>
                    </div>
                </div>
            </div>
        </div>
        {{end}}

        <!-- Top Risks Section -->
        {{if .Statistics.TopRisks}}
        <div class="row mb-4">
            <div class="col-12">
                <div class="card">
                    <div class="card-header">
                        <h5 class="mb-0"><i class="fas fa-exclamation-triangle me-2"></i>Top Security Risks</h5>
                    </div>
                    <div class="card-body">
                        <div class="row">
                            {{range .Statistics.TopRisks}}
                            <div class="col-md-4 mb-3">
                                <div class="card border-{{if eq .Risk "Critical"}}danger{{else if eq .Risk "High"}}warning{{else}}info{{end}}">
                                    <div class="card-body">
                                        <h6 class="card-title">{{.Algorithm}}</h6>
                                        <p class="card-text">
                                            <span class="badge bg-{{if eq .Risk "Critical"}}danger{{else if eq .Risk "High"}}warning{{else}}info{{end}}">{{.Risk}}</span>
                                            <br><small class="text-muted">{{.Count}} occurrences</small>
                                        </p>
                                    </div>
                                </div>
                            </div>
                            {{end}}
                        </div>
                    </div>
                </div>
            </div>
        </div>
        {{end}}

        {{if .Config.IncludeDetails}}
        <!-- Detailed Findings -->
        <div class="row mb-4">
            <div class="col-12">
                <div class="card">
                    <div class="card-header">
                        <h5 class="mb-0"><i class="fas fa-list me-2"></i>Detailed Findings</h5>
                    </div>
                    <div class="card-body">
                        <div class="table-responsive">
                            <table class="table table-hover {{if eq .Config.Theme "dark"}}table-dark{{end}}">
                                <thead>
                                    <tr>
                                        <th>Algorithm</th>
                                        <th>Type</th>
                                        <th>File</th>
                                        <th>Line</th>
                                        <th>Scanner</th>
                                        <th>Confidence</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {{range .Findings}}
                                    <tr class="finding-row">
                                        <td><span class="algorithm-badge">{{.Algorithm}}</span></td>
                                        <td>{{.AlgorithmType}}</td>
                                        <td><span class="file-path">{{basename .FilePath}}</span></td>
                                        <td>{{.Line}}</td>
                                        <td>{{.Scanner}}</td>
                                        <td>
                                            <div class="progress" style="height: 20px;">
                                                <div class="progress-bar" role="progressbar" 
                                                     style="width: {{printf "%.0f" (multiply .Confidence 100)}}%"
                                                     aria-valuenow="{{printf "%.0f" (multiply .Confidence 100)}}" 
                                                     aria-valuemin="0" aria-valuemax="100">
                                                    {{printf "%.0f" (multiply .Confidence 100)}}%
                                                </div>
                                            </div>
                                        </td>
                                    </tr>
                                    {{end}}
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <!-- Compliance Violations -->
        <div class="row mb-4">
            <div class="col-12">
                <div class="card">
                    <div class="card-header">
                        <h5 class="mb-0"><i class="fas fa-gavel me-2"></i>Compliance Violations</h5>
                    </div>
                    <div class="card-body">
                        <div class="table-responsive">
                            <table class="table table-hover {{if eq .Config.Theme "dark"}}table-dark{{end}}">
                                <thead>
                                    <tr>
                                        <th>Algorithm</th>
                                        <th>Severity</th>
                                        <th>Framework</th>
                                        <th>Status</th>
                                        <th>File</th>
                                        <th>Line</th>
                                        <th>Message</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {{range .Violations}}
                                    <tr>
                                        <td><span class="algorithm-badge">{{.Algorithm}}</span></td>
                                        <td><span class="severity-{{lower .Severity}}">{{.Severity}}</span></td>
                                        <td>{{.Framework}}</td>
                                        <td>
                                            <span class="badge {{if eq .Status "FORBIDDEN"}}bg-danger{{else if eq .Status "DEPRECATED"}}bg-warning{{else}}bg-info{{end}}">
                                                {{.Status}}
                                            </span>
                                        </td>
                                        <td><span class="file-path">{{basename .FilePath}}</span></td>
                                        <td>{{.Line}}</td>
                                        <td>{{truncate .Message 100}}</td>
                                    </tr>
                                    {{end}}
                                </tbody>
                            </table>
                        </div>
                    </div>
                </div>
            </div>
        </div>
        {{end}}

        <!-- Recommendations -->
        <div class="row mb-4">
            <div class="col-12">
                <div class="card">
                    <div class="card-header">
                        <h5 class="mb-0"><i class="fas fa-lightbulb me-2"></i>Security Recommendations</h5>
                    </div>
                    <div class="card-body">
                        <div class="recommendations">
                            <h6>Immediate Actions Required:</h6>
                            <ul>
                                {{if gt .Summary.Critical 0}}
                                <li><strong>Critical Priority:</strong> Address {{.Summary.Critical}} critical violations immediately. These represent severe security risks.</li>
                                {{end}}
                                {{if gt .Summary.High 0}}
                                <li><strong>High Priority:</strong> Resolve {{.Summary.High}} high-severity findings within the next sprint.</li>
                                {{end}}
                                <li><strong>Replace deprecated algorithms:</strong> Migrate from MD5/SHA1 to SHA-256 or SHA-3 for hashing.</li>
                                <li><strong>Update encryption:</strong> Replace DES/3DES with AES-256 in GCM or CBC mode.</li>
                                <li><strong>Eliminate weak ciphers:</strong> Remove RC4 and other deprecated stream ciphers.</li>
                            </ul>
                            
                            <h6>Best Practices:</h6>
                            <ul>
                                <li>Implement automated security scanning in your CI/CD pipeline</li>
                                <li>Use cryptographic libraries that default to secure algorithms</li>
                                <li>Regularly update dependencies to get security patches</li>
                                <li>Follow OWASP cryptographic guidelines</li>
                                <li>Consider using higher-level cryptographic frameworks</li>
                            </ul>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <!-- Footer -->
        <div class="row">
            <div class="col-12">
                <div class="text-center text-muted">
                    <small>
                        Generated by AlgoAudit v1.0 | 
                        <i class="fas fa-shield-alt"></i> Cryptographic Compliance Scanner |
                        Report generated on {{.Timestamp}}
                    </small>
                </div>
            </div>
        </div>
    </div>

    {{if .Config.IncludeCharts}}
    <!-- Chart.js Scripts -->
    <script>
        // Chart.js configuration
        Chart.defaults.plugins.legend.position = 'bottom';
        Chart.defaults.plugins.legend.labels.usePointStyle = true;

        // Severity Chart
        const severityCtx = document.getElementById('severityChart').getContext('2d');
        new Chart(severityCtx, {
            type: '{{.Charts.SeverityChart.Type}}',
            data: {
                labels: {{.Charts.SeverityChart.Labels | json}},
                datasets: [{
                    data: {{.Charts.SeverityChart.Data | json}},
                    backgroundColor: {{.Charts.SeverityChart.Colors | json}},
                    borderWidth: 2,
                    borderColor: '#fff'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    title: {
                        display: false
                    }
                }
            }
        });

        // Algorithm Chart
        const algorithmCtx = document.getElementById('algorithmChart').getContext('2d');
        new Chart(algorithmCtx, {
            type: '{{.Charts.AlgorithmChart.Type}}',
            data: {
                labels: {{.Charts.AlgorithmChart.Labels | json}},
                datasets: [{
                    label: 'Occurrences',
                    data: {{.Charts.AlgorithmChart.Data | json}},
                    backgroundColor: 'rgba(0, 123, 255, 0.8)',
                    borderColor: 'rgba(0, 123, 255, 1)',
                    borderWidth: 1
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    y: {
                        beginAtZero: true
                    }
                },
                plugins: {
                    legend: {
                        display: false
                    }
                }
            }
        });

        // File Chart
        const fileCtx = document.getElementById('fileChart').getContext('2d');
        new Chart(fileCtx, {
            type: '{{.Charts.FileChart.Type}}',
            data: {
                labels: {{.Charts.FileChart.Labels | json}},
                datasets: [{
                    label: 'Violations',
                    data: {{.Charts.FileChart.Data | json}},
                    backgroundColor: 'rgba(23, 162, 184, 0.8)',
                    borderColor: 'rgba(23, 162, 184, 1)',
                    borderWidth: 1
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                indexAxis: 'y',
                scales: {
                    x: {
                        beginAtZero: true
                    }
                },
                plugins: {
                    legend: {
                        display: false
                    }
                }
            }
        });

        // Compliance Chart
        const complianceCtx = document.getElementById('complianceChart').getContext('2d');
        new Chart(complianceCtx, {
            type: '{{.Charts.ComplianceChart.Type}}',
            data: {
                labels: {{.Charts.ComplianceChart.Labels | json}},
                datasets: [{
                    label: 'Violations',
                    data: {{.Charts.ComplianceChart.Data | json}},
                    backgroundColor: 'rgba(111, 66, 193, 0.2)',
                    borderColor: 'rgba(111, 66, 193, 1)',
                    borderWidth: 2,
                    pointBackgroundColor: 'rgba(111, 66, 193, 1)'
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    r: {
                        beginAtZero: true
                    }
                }
            }
        });
    </script>
    {{end}}

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>`
