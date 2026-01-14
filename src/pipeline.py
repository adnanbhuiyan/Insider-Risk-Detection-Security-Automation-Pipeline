"""
Main pipeline orchestrator for security detection and risk analysis.
Coordinates telemetry collection, security scanning, risk scoring, and reporting.
"""

import json
import logging
from datetime import datetime
from typing import Dict, List, Optional

from src.security_scanners import SemgrepScanner, TrivyScanner
from src.telemetry_analyzer import TelemetryAnalyzer
from src.risk_scorer import RiskScorer
from src.report_generator import ReportGenerator
from src.jira_integration import JiraIntegration

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class SecurityPipeline:
    """
    Main pipeline class that orchestrates the security detection workflow.
    
    Workflow:
    1. Collect and analyze CI/CD telemetry
    2. Run security scans (Semgrep, Trivy)
    3. Score and validate alerts
    4. Generate investigation reports
    5. Create Jira tickets for high-risk findings
    """
    
    def __init__(self, config: Dict):
        """
        Initialize the security pipeline with configuration.
        
        Args:
            config: Configuration dictionary containing API keys, endpoints, etc.
        """
        self.config = config
        self.telemetry_analyzer = TelemetryAnalyzer(config.get('telemetry', {}))
        self.semgrep_scanner = SemgrepScanner(config.get('semgrep', {}))
        self.trivy_scanner = TrivyScanner(config.get('trivy', {}))
        self.risk_scorer = RiskScorer(config.get('risk_scoring', {}))
        self.report_generator = ReportGenerator(config.get('reporting', {}))
        
        # Initialize Jira integration if configured
        jira_config = config.get('jira', {})
        if jira_config.get('enabled', False):
            self.jira = JiraIntegration(jira_config)
        else:
            self.jira = None
            logger.warning("Jira integration is disabled")
    
    def run(self, repo_path: str, ci_cd_data: Optional[Dict] = None) -> Dict:
        """
        Execute the complete security detection pipeline.
        
        Args:
            repo_path: Path to the repository to analyze
            ci_cd_data: Optional CI/CD telemetry data (if not provided, will be collected)
            
        Returns:
            Dictionary containing all findings, scores, and reports
        """
        logger.info(f"Starting security pipeline for repository: {repo_path}")
        pipeline_results = {
            'timestamp': datetime.utcnow().isoformat(),
            'repo_path': repo_path,
            'telemetry_analysis': None,
            'security_scans': {},
            'risk_scores': {},
            'reports': {},
            'jira_tickets': []
        }
        
        try:
            # Step 1: Collect and analyze CI/CD telemetry
            logger.info("Step 1: Analyzing CI/CD telemetry...")
            if ci_cd_data is None:
                ci_cd_data = self._collect_ci_cd_telemetry(repo_path)
            
            telemetry_analysis = self.telemetry_analyzer.analyze(ci_cd_data)
            pipeline_results['telemetry_analysis'] = telemetry_analysis
            logger.info(f"Telemetry analysis completed. Found {len(telemetry_analysis.get('anomalies', []))} anomalies")
            
            # Step 2: Run security scans
            logger.info("Step 2: Running security scans...")
            
            # Run Semgrep scan
            semgrep_results = self.semgrep_scanner.scan(repo_path)
            pipeline_results['security_scans']['semgrep'] = semgrep_results
            
            # Run Trivy scan
            trivy_results = self.trivy_scanner.scan(repo_path)
            pipeline_results['security_scans']['trivy'] = trivy_results
            
            logger.info("Security scans completed")
            
            # Step 3: Aggregate and score risks
            logger.info("Step 3: Scoring and validating risks...")
            all_findings = self._aggregate_findings(
                telemetry_analysis,
                semgrep_results,
                trivy_results
            )
            
            risk_scores = self.risk_scorer.score_findings(all_findings)
            pipeline_results['risk_scores'] = risk_scores
            
            # Filter high-risk findings (score >= threshold)
            risk_threshold = self.config.get('risk_scoring', {}).get('threshold', 7.0)
            high_risk_findings = [
                finding for finding in risk_scores.get('findings', [])
                if finding.get('risk_score', 0) >= risk_threshold
            ]
            logger.info(f"Found {len(high_risk_findings)} high-risk findings (threshold: {risk_threshold})")
            
            # Step 4: Generate investigation reports
            logger.info("Step 4: Generating investigation reports...")
            report = self.report_generator.generate(
                pipeline_results,
                high_risk_findings
            )
            pipeline_results['reports'] = report
            
            # Step 5: Create Jira tickets for high-risk findings
            if self.jira and high_risk_findings:
                logger.info("Step 5: Creating Jira tickets...")
                tickets = self._create_jira_tickets(high_risk_findings, report)
                pipeline_results['jira_tickets'] = tickets
                logger.info(f"Created {len(tickets)} Jira tickets")
            
            logger.info("Security pipeline completed successfully")
            
        except Exception as e:
            logger.error(f"Pipeline execution failed: {str(e)}", exc_info=True)
            pipeline_results['error'] = str(e)
            raise
        
        return pipeline_results
    
    def _collect_ci_cd_telemetry(self, repo_path: str) -> Dict:
        """
        Collect CI/CD telemetry data from the repository.
        
        In a real implementation, this would collect data from:
        - GitHub Actions logs
        - Git commit history
        - Deployment logs
        - API access logs
        - etc.
        
        Args:
            repo_path: Path to the repository
            
        Returns:
            Dictionary containing CI/CD telemetry data
        """
        # Placeholder: In a real implementation, this would collect actual telemetry
        # For now, return a sample structure
        return {
            'git_commits': [],
            'ci_runs': [],
            'deployments': [],
            'api_calls': [],
            'file_changes': []
        }
    
    def _aggregate_findings(
        self,
        telemetry_analysis: Dict,
        semgrep_results: Dict,
        trivy_results: Dict
    ) -> List[Dict]:
        """
        Aggregate findings from all sources into a unified list.
        
        Args:
            telemetry_analysis: Results from telemetry analysis
            semgrep_results: Results from Semgrep scan
            trivy_results: Results from Trivy scan
            
        Returns:
            List of aggregated findings
        """
        findings = []
        
        # Add telemetry anomalies
        for anomaly in telemetry_analysis.get('anomalies', []):
            findings.append({
                'source': 'telemetry',
                'type': anomaly.get('type', 'unknown'),
                'severity': anomaly.get('severity', 'medium'),
                'description': anomaly.get('description', ''),
                'metadata': anomaly.get('metadata', {})
            })
        
        # Add Semgrep findings
        for finding in semgrep_results.get('findings', []):
            findings.append({
                'source': 'semgrep',
                'type': finding.get('rule_id', 'unknown'),
                'severity': finding.get('severity', 'medium'),
                'description': finding.get('message', ''),
                'file': finding.get('path', ''),
                'line': finding.get('line', 0),
                'metadata': finding
            })
        
        # Add Trivy findings
        for vulnerability in trivy_results.get('vulnerabilities', []):
            findings.append({
                'source': 'trivy',
                'type': vulnerability.get('vulnerability_id', 'unknown'),
                'severity': vulnerability.get('severity', 'medium'),
                'description': vulnerability.get('description', ''),
                'package': vulnerability.get('package_name', ''),
                'version': vulnerability.get('installed_version', ''),
                'metadata': vulnerability
            })
        
        return findings
    
    def _create_jira_tickets(
        self,
        high_risk_findings: List[Dict],
        report: Dict
    ) -> List[Dict]:
        """
        Create Jira tickets for high-risk findings.
        
        Args:
            high_risk_findings: List of high-risk findings
            report: Generated investigation report
            
        Returns:
            List of created Jira ticket information
        """
        tickets = []
        
        for finding in high_risk_findings:
            try:
                ticket = self.jira.create_ticket(
                    title=f"Security Risk: {finding.get('type', 'Unknown')}",
                    description=self._format_jira_description(finding, report),
                    severity=finding.get('risk_score', 0),
                    labels=['security', 'automated', 'pipeline']
                )
                tickets.append(ticket)
            except Exception as e:
                logger.error(f"Failed to create Jira ticket for finding: {str(e)}")
        
        return tickets
    
    def _format_jira_description(self, finding: Dict, report: Dict) -> str:
        """
        Format finding information for Jira ticket description.
        
        Uses plain text format that works with Jira API v2 and v3.
        For API v3, the Jira integration will convert this to ADF format.
        
        Args:
            finding: Finding dictionary
            report: Report dictionary
            
        Returns:
            Formatted description string (plain text)
        """
        description_lines = [
            "SECURITY FINDING DETAILS",
            "=" * 50,
            f"Source: {finding.get('source', 'unknown')}",
            f"Type: {finding.get('type', 'unknown')}",
            f"Risk Score: {finding.get('risk_score', 0)}/10",
            f"Severity: {finding.get('severity', 'medium')}",
            "",
            "Description:",
            finding.get('description', 'No description available'),
            ""
        ]
        
        # Add file location if available
        if finding.get('file'):
            description_lines.append(f"File: {finding.get('file')}:{finding.get('line', 'N/A')}")
            description_lines.append("")
        
        # Add package info if available
        if finding.get('package'):
            description_lines.append(f"Package: {finding.get('package')} ({finding.get('version', 'N/A')})")
            description_lines.append("")
        
        # Add metadata summary
        metadata = finding.get('metadata', {})
        if metadata:
            description_lines.append("Metadata:")
            description_lines.append(json.dumps(metadata, indent=2))
            description_lines.append("")
        
        description_lines.append("RECOMMENDATION:")
        description_lines.append("Please review this finding and take appropriate remediation action.")
        
        return "\n".join(description_lines)


if __name__ == "__main__":
    # Example usage
    config = {
        'telemetry': {},
        'semgrep': {'enabled': True},
        'trivy': {'enabled': True},
        'risk_scoring': {'threshold': 7.0},
        'reporting': {},
        'jira': {'enabled': False}
    }
    
    pipeline = SecurityPipeline(config)
    # pipeline.run('/path/to/repo')

