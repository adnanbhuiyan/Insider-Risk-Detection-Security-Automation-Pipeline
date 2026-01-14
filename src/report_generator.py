"""
Report Generation Module
Generates structured investigation reports from security analysis results.
"""

import json
import logging
from datetime import datetime
from typing import Dict, List

logger = logging.getLogger(__name__)


class ReportGenerator:
    """
    Generates structured investigation reports in multiple formats:
    - JSON (structured data)
    - Markdown (human-readable)
    - HTML (formatted report)
    """
    
    def __init__(self, config: Dict):
        """
        Initialize the report generator.
        
        Args:
            config: Configuration dictionary
                - output_dir: Directory to save reports
                - formats: List of output formats (json, markdown, html)
        """
        self.config = config
        self.output_dir = config.get('output_dir', './reports')
        self.formats = config.get('formats', ['json', 'markdown'])
    
    def generate(self, pipeline_results: Dict, high_risk_findings: List[Dict]) -> Dict:
        """
        Generate investigation reports from pipeline results.
        
        Args:
            pipeline_results: Complete pipeline results dictionary
            high_risk_findings: List of high-risk findings
        
        Returns:
            Dictionary containing generated reports and file paths
        """
        logger.info("Generating investigation reports...")
        
        timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
        report_id = f"security_report_{timestamp}"
        
        reports = {}
        
        # Generate JSON report
        if 'json' in self.formats:
            json_report = self._generate_json_report(pipeline_results, high_risk_findings)
            reports['json'] = {
                'content': json_report,
                'format': 'json'
            }
        
        # Generate Markdown report
        if 'markdown' in self.formats:
            markdown_report = self._generate_markdown_report(pipeline_results, high_risk_findings)
            reports['markdown'] = {
                'content': markdown_report,
                'format': 'markdown'
            }
        
        # Generate HTML report
        if 'html' in self.formats:
            html_report = self._generate_html_report(pipeline_results, high_risk_findings)
            reports['html'] = {
                'content': html_report,
                'format': 'html'
            }
        
        logger.info(f"Generated {len(reports)} report(s)")
        
        return {
            'report_id': report_id,
            'timestamp': datetime.utcnow().isoformat(),
            'reports': reports,
            'summary': {
                'total_findings': len(pipeline_results.get('risk_scores', {}).get('findings', [])),
                'high_risk_findings': len(high_risk_findings),
                'total_vulnerabilities': len(pipeline_results.get('security_scans', {}).get('trivy', {}).get('vulnerabilities', [])),
                'total_code_issues': len(pipeline_results.get('security_scans', {}).get('semgrep', {}).get('findings', []))
            }
        }
    
    def _generate_json_report(self, pipeline_results: Dict, high_risk_findings: List[Dict]) -> str:
        """
        Generate JSON format report.
        
        Args:
            pipeline_results: Pipeline results
            high_risk_findings: High-risk findings
        
        Returns:
            JSON string
        """
        report = {
            'report_metadata': {
                'generated_at': datetime.utcnow().isoformat(),
                'pipeline_version': '1.0.0'
            },
            'executive_summary': {
                'total_findings': len(pipeline_results.get('risk_scores', {}).get('findings', [])),
                'high_risk_count': len(high_risk_findings),
                'critical_issues': len([f for f in high_risk_findings if f.get('severity') == 'critical']),
                'overall_risk_score': pipeline_results.get('telemetry_analysis', {}).get('risk_score', 0)
            },
            'telemetry_analysis': pipeline_results.get('telemetry_analysis', {}),
            'security_scans': {
                'semgrep': {
                    'total_findings': pipeline_results.get('security_scans', {}).get('semgrep', {}).get('total_findings', 0),
                    'success': pipeline_results.get('security_scans', {}).get('semgrep', {}).get('success', False)
                },
                'trivy': {
                    'total_vulnerabilities': pipeline_results.get('security_scans', {}).get('trivy', {}).get('total_vulnerabilities', 0),
                    'success': pipeline_results.get('security_scans', {}).get('trivy', {}).get('success', False)
                }
            },
            'risk_analysis': pipeline_results.get('risk_scores', {}),
            'high_risk_findings': high_risk_findings,
            'recommendations': self._generate_recommendations(high_risk_findings)
        }
        
        return json.dumps(report, indent=2)
    
    def _generate_markdown_report(self, pipeline_results: Dict, high_risk_findings: List[Dict]) -> str:
        """
        Generate Markdown format report.
        
        Args:
            pipeline_results: Pipeline results
            high_risk_findings: High-risk findings
        
        Returns:
            Markdown string
        """
        lines = []
        
        # Header
        lines.append("# Security Investigation Report")
        lines.append(f"**Generated:** {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}")
        lines.append("")
        
        # Executive Summary
        lines.append("## Executive Summary")
        lines.append("")
        
        risk_scores = pipeline_results.get('risk_scores', {})
        total_findings = risk_scores.get('total_findings', 0)
        high_risk_count = risk_scores.get('high_risk_count', 0)
        
        lines.append(f"- **Total Findings:** {total_findings}")
        lines.append(f"- **High-Risk Findings:** {high_risk_count}")
        lines.append(f"- **Average Risk Score:** {risk_scores.get('average_risk_score', 0)}/10")
        lines.append("")
        
        # Telemetry Analysis Summary
        telemetry = pipeline_results.get('telemetry_analysis', {})
        if telemetry:
            lines.append("## CI/CD Telemetry Analysis")
            lines.append("")
            lines.append(f"- **Total Anomalies:** {telemetry.get('total_anomalies', 0)}")
            lines.append(f"- **Risk Score:** {telemetry.get('risk_score', 0)}/10")
            
            summary = telemetry.get('summary', {})
            if summary:
                lines.append("")
                lines.append("### Anomaly Breakdown")
                lines.append(f"- Commit Anomalies: {summary.get('commit_anomalies', 0)}")
                lines.append(f"- CI/CD Anomalies: {summary.get('ci_anomalies', 0)}")
                lines.append(f"- Deployment Anomalies: {summary.get('deployment_anomalies', 0)}")
                lines.append(f"- API Anomalies: {summary.get('api_anomalies', 0)}")
                lines.append(f"- File Change Anomalies: {summary.get('file_anomalies', 0)}")
            lines.append("")
        
        # Security Scan Results
        lines.append("## Security Scan Results")
        lines.append("")
        
        semgrep = pipeline_results.get('security_scans', {}).get('semgrep', {})
        lines.append(f"### Semgrep (Static Analysis)")
        lines.append(f"- **Findings:** {semgrep.get('total_findings', 0)}")
        lines.append(f"- **Status:** {'✓ Success' if semgrep.get('success') else '✗ Failed'}")
        lines.append("")
        
        trivy = pipeline_results.get('security_scans', {}).get('trivy', {})
        lines.append(f"### Trivy (Dependency Scanning)")
        lines.append(f"- **Vulnerabilities:** {trivy.get('total_vulnerabilities', 0)}")
        lines.append(f"- **Status:** {'✓ Success' if trivy.get('success') else '✗ Failed'}")
        lines.append("")
        
        # High-Risk Findings
        lines.append("## High-Risk Findings")
        lines.append("")
        
        if high_risk_findings:
            for i, finding in enumerate(high_risk_findings, 1):
                lines.append(f"### Finding #{i}: {finding.get('type', 'Unknown')}")
                lines.append("")
                lines.append(f"- **Source:** {finding.get('source', 'unknown')}")
                lines.append(f"- **Severity:** {finding.get('severity', 'unknown')}")
                lines.append(f"- **Risk Score:** {finding.get('risk_score', 0)}/10")
                lines.append(f"- **Risk Level:** {finding.get('risk_level', 'unknown')}")
                lines.append("")
                lines.append(f"**Description:** {finding.get('description', 'No description')}")
                lines.append("")
                
                # Add file location if available
                if finding.get('file'):
                    lines.append(f"**Location:** {finding.get('file')}:{finding.get('line', 'N/A')}")
                    lines.append("")
                
                # Add package info for vulnerabilities
                if finding.get('package'):
                    lines.append(f"**Package:** {finding.get('package')} ({finding.get('version', 'N/A')})")
                    lines.append("")
        else:
            lines.append("No high-risk findings detected.")
            lines.append("")
        
        # Recommendations
        lines.append("## Recommendations")
        lines.append("")
        recommendations = self._generate_recommendations(high_risk_findings)
        for rec in recommendations:
            lines.append(f"- {rec}")
        lines.append("")
        
        # Footer
        lines.append("---")
        lines.append(f"*Report generated by Security Automation Pipeline*")
        
        return "\n".join(lines)
    
    def _generate_html_report(self, pipeline_results: Dict, high_risk_findings: List[Dict]) -> str:
        """
        Generate HTML format report.
        
        Args:
            pipeline_results: Pipeline results
            high_risk_findings: High-risk findings
        
        Returns:
            HTML string
        """
        # Convert markdown to HTML (simplified version)
        markdown = self._generate_markdown_report(pipeline_results, high_risk_findings)
        
        # Simple markdown to HTML conversion
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>Security Investigation Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; line-height: 1.6; }}
        h1 {{ color: #2c3e50; border-bottom: 3px solid #3498db; padding-bottom: 10px; }}
        h2 {{ color: #34495e; margin-top: 30px; }}
        h3 {{ color: #7f8c8d; }}
        code {{ background-color: #f4f4f4; padding: 2px 6px; border-radius: 3px; }}
        pre {{ background-color: #f4f4f4; padding: 15px; border-radius: 5px; overflow-x: auto; }}
        ul, ol {{ margin-left: 20px; }}
        .high-risk {{ background-color: #fee; border-left: 4px solid #e74c3c; padding: 10px; margin: 10px 0; }}
        .medium-risk {{ background-color: #fff9e6; border-left: 4px solid #f39c12; padding: 10px; margin: 10px 0; }}
    </style>
</head>
<body>
    <pre>{markdown.replace('<', '&lt;').replace('>', '&gt;')}</pre>
</body>
</html>"""
        
        return html
    
    def _generate_recommendations(self, high_risk_findings: List[Dict]) -> List[str]:
        """
        Generate recommendations based on findings.
        
        Args:
            high_risk_findings: List of high-risk findings
        
        Returns:
            List of recommendation strings
        """
        recommendations = []
        
        if not high_risk_findings:
            recommendations.append("No high-risk findings. Continue monitoring and maintain security best practices.")
            return recommendations
        
        # Check for different types of findings
        sources = set(f.get('source') for f in high_risk_findings)
        
        if 'trivy' in sources:
            recommendations.append("Update vulnerable dependencies to their patched versions.")
            recommendations.append("Regularly run dependency scans and keep dependencies up to date.")
        
        if 'semgrep' in sources:
            recommendations.append("Review and fix code security issues identified by static analysis.")
            recommendations.append("Implement secure coding practices and code review processes.")
        
        if 'telemetry' in sources:
            recommendations.append("Investigate anomalous CI/CD patterns and verify legitimate activity.")
            recommendations.append("Review access controls and implement additional monitoring.")
        
        # Generic recommendations
        recommendations.append("Implement a security review process for high-risk findings.")
        recommendations.append("Document and track remediation efforts for all high-risk findings.")
        recommendations.append("Schedule regular security assessments and audits.")
        
        return recommendations

