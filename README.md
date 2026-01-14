# Insider Risk Detection & Security Automation Pipeline

An automated security detection pipeline that analyzes CI/CD telemetry to identify anomalous behavior, insecure dependencies, and data exposure risks. The pipeline validates alerts with risk scoring and generates structured investigation reports with automated Jira ticketing.

## Features

- **CI/CD Telemetry Analysis**: Analyzes git commits, CI/CD runs, deployments, and API calls to detect anomalous patterns
- **Security Scanning**: Integrates with Semgrep for static code analysis and Trivy for dependency vulnerability scanning
- **Risk Scoring**: Validates and scores security findings based on severity, exploitability, impact, and context
- **Report Generation**: Generates structured investigation reports in JSON, Markdown, and HTML formats
- **Jira Integration**: Automatically creates Jira tickets for high-risk findings
- **GitHub Actions**: Ready-to-use GitHub Actions workflow for CI/CD integration

## Requirements

- Python 3.9+
- Semgrep (install with `pip install semgrep`)
- Trivy (download from [Trivy releases](https://github.com/aquasecurity/trivy/releases) or install via package manager)

## Installation

1. Clone the repository:
```bash
git clone <repository-url>
cd "CI:CD Project"
```

2. Install Python dependencies:
```bash
pip install -r requirements.txt
pip install semgrep
```

3. Install Trivy:
   - **macOS**: `brew install trivy`
   - **Linux**: See [Trivy installation docs](https://aquasecurity.github.io/trivy/latest/getting-started/installation/)
   - **Windows**: Download binary from [releases page](https://github.com/aquasecurity/trivy/releases)

4. Create configuration file:
```bash
python main.py --init-config config.json
```

5. Edit `config.json` with your settings (API keys, Jira credentials, etc.)

## Configuration

The configuration file (`config.json`) contains settings for all components:

### Telemetry Analysis
- `anomaly_threshold`: Threshold for anomaly detection (0.0-1.0)
- `lookback_days`: Number of days to analyze for telemetry

### Semgrep
- `enabled`: Enable/disable Semgrep scanning
- `rules`: Path to custom rules (optional, uses default rules if not specified)
- `output_format`: Output format (json, text)

### Trivy
- `enabled`: Enable/disable Trivy scanning
- `scan_type`: Type of scan (fs for filesystem)
- `severity`: Minimum severity to report (CRITICAL, HIGH, MEDIUM, LOW)

### Risk Scoring
- `threshold`: Minimum risk score to consider high-risk (0.0-10.0)
- `weights`: Weights for different risk factors (severity, exploitability, impact, context)

### Reporting
- `output_dir`: Directory to save reports
- `formats`: List of output formats (json, markdown, html)

### Jira Integration
- `enabled`: Enable/disable Jira integration
- `server_url`: Jira server URL (e.g., https://yourcompany.atlassian.net)
- `email`: Jira user email
- `api_token`: Jira API token (leave blank and set as environment variable for security)
- `project_key`: Jira project key
- `issue_type`: Issue type (default: Bug)
- `assignee`: Default assignee (optional)

**Note**: For Jira API token, you can:
1. Leave it blank in the config file and set it as an environment variable
2. Generate an API token from: https://id.atlassian.com/manage-profile/security/api-tokens

## Usage

### Basic Usage

Run the pipeline on a repository:
```bash
python main.py --repo-path /path/to/repository --config config.json
```

### Command Line Options

```bash
python main.py --help
```

Options:
- `--repo-path`: Path to the repository to analyze (required)
- `--config`: Path to configuration file (default: config.json)
- `--init-config`: Create a default configuration file
- `--output`: Output directory for reports (overrides config)

### GitHub Actions

The pipeline includes a GitHub Actions workflow (`.github/workflows/security-pipeline.yml`) that:
- Runs security scans on every push and pull request
- Runs scheduled scans (daily by default)
- Uploads reports as artifacts
- Fails the build if high-risk findings are detected

To use in your repository:
1. Copy `.github/workflows/security-pipeline.yml` to your repository
2. Customize the workflow as needed
3. Ensure required tools (Semgrep, Trivy) are installed in the workflow

## Pipeline Workflow

1. **Telemetry Collection**: Collects CI/CD telemetry data (commits, CI runs, deployments, API calls)
2. **Telemetry Analysis**: Analyzes telemetry for anomalous patterns and security risks
3. **Security Scanning**:
   - Semgrep: Static code analysis for security vulnerabilities
   - Trivy: Dependency vulnerability scanning
4. **Risk Scoring**: Scores and validates all findings based on multiple risk factors
5. **Report Generation**: Generates structured investigation reports
6. **Jira Ticketing**: Creates Jira tickets for high-risk findings (if enabled)

## Report Formats

The pipeline generates reports in multiple formats:

- **JSON**: Structured data for programmatic access
- **Markdown**: Human-readable report
- **HTML**: Formatted HTML report (if enabled)

Reports are saved in the configured output directory (default: `./reports`).

## Security Considerations

- **API Keys**: Never commit API keys or tokens to version control. Use environment variables or secrets management.
- **Configuration**: Keep `config.json` out of version control (it's in `.gitignore`). Use `config.json.example` as a template.
- **Jira Credentials**: Store Jira API tokens securely, preferably as environment variables or GitHub Secrets.

## Project Structure

```
.
├── .github/
│   └── workflows/
│       └── security-pipeline.yml    # GitHub Actions workflow
├── src/
│   ├── __init__.py
│   ├── pipeline.py                  # Main pipeline orchestrator
│   ├── telemetry_analyzer.py        # CI/CD telemetry analysis
│   ├── security_scanners.py         # Semgrep and Trivy integrations
│   ├── risk_scorer.py               # Risk scoring engine
│   ├── report_generator.py          # Report generation
│   └── jira_integration.py          # Jira integration
├── main.py                          # Entry point
├── requirements.txt                 # Python dependencies
├── config.json.example              # Example configuration
├── .gitignore
└── README.md
```

## Detection Capabilities

### Telemetry Anomalies
- Unusual commit patterns (off-hours, large changes)
- Suspicious CI/CD runs (excessive runs, unusual durations)
- Unauthorized deployments (off-hours production deployments)
- High-frequency API calls
- Sensitive file access patterns

### Security Vulnerabilities
- Static code analysis findings (Semgrep)
- Dependency vulnerabilities (Trivy)
- Known CVEs in dependencies
- Insecure coding patterns

### Data Exposure Risks
- Potential secret exposure in code
- Sensitive file changes
- Configuration file issues
- Credential leaks

## Risk Scoring

Findings are scored based on:
- **Severity**: Critical, High, Medium, Low
- **Exploitability**: How easily the vulnerability can be exploited
- **Impact**: Potential impact if exploited
- **Context**: Environmental factors (production, sensitive paths, etc.)

High-risk findings (score ≥ threshold, default 7.0) trigger:
- Jira ticket creation (if enabled)
- Inclusion in executive summary
- Priority remediation recommendations

## Troubleshooting

### Semgrep not found
```bash
pip install semgrep
```

### Trivy not found
Install Trivy according to your platform:
- macOS: `brew install trivy`
- Linux: See Trivy documentation
- Windows: Download from releases

### Jira connection issues
- Verify server URL format: `https://yourcompany.atlassian.net`
- Check API token is valid
- Ensure email and API token are correct
- Test connection manually with curl or Jira API

### Permission errors
- Ensure repository path is accessible
- Check file permissions for output directory
- Verify tool execution permissions (Semgrep, Trivy)

## Contributing

Contributions are welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

## License

[Specify your license here]

## Support

For issues and questions:
- Open an issue on GitHub
- Check the documentation
- Review the logs in `pipeline.log`

