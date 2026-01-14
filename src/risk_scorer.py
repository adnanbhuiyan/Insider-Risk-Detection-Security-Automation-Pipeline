"""
Risk Scoring and Validation Module
Scores security findings based on severity, context, and risk factors.
"""

import logging
from typing import Dict, List

logger = logging.getLogger(__name__)


class RiskScorer:
    """
    Scores security findings based on multiple risk factors:
    - Severity level
    - Exploitability
    - Impact
    - Context (environment, data sensitivity, etc.)
    - Historical patterns
    """
    
    def __init__(self, config: Dict):
        """
        Initialize the risk scorer.
        
        Args:
            config: Configuration dictionary
                - threshold: Minimum risk score to consider high-risk (default: 7.0)
                - weights: Custom weights for different risk factors
        """
        self.config = config
        self.threshold = config.get('threshold', 7.0)
        
        # Default weights for risk factors
        self.weights = config.get('weights', {
            'severity': 0.4,
            'exploitability': 0.3,
            'impact': 0.2,
            'context': 0.1
        })
    
    def score_findings(self, findings: List[Dict]) -> Dict:
        """
        Score all findings and add risk scores to each finding.
        
        Args:
            findings: List of security findings
        
        Returns:
            Dictionary containing scored findings and summary statistics
        """
        logger.info(f"Scoring {len(findings)} findings...")
        
        scored_findings = []
        
        for finding in findings:
            risk_score = self._calculate_risk_score(finding)
            finding['risk_score'] = risk_score
            finding['risk_level'] = self._categorize_risk(risk_score)
            scored_findings.append(finding)
        
        # Sort by risk score (highest first)
        scored_findings.sort(key=lambda x: x.get('risk_score', 0), reverse=True)
        
        # Calculate summary statistics
        high_risk_count = sum(1 for f in scored_findings if f.get('risk_score', 0) >= self.threshold)
        avg_score = sum(f.get('risk_score', 0) for f in scored_findings) / len(scored_findings) if scored_findings else 0
        
        return {
            'findings': scored_findings,
            'total_findings': len(scored_findings),
            'high_risk_count': high_risk_count,
            'average_risk_score': round(avg_score, 2),
            'threshold': self.threshold,
            'summary_by_source': self._summarize_by_source(scored_findings),
            'summary_by_severity': self._summarize_by_severity(scored_findings)
        }
    
    def _calculate_risk_score(self, finding: Dict) -> float:
        """
        Calculate risk score for a single finding.
        
        Risk score is calculated as weighted sum of:
        - Severity score (0-10)
        - Exploitability score (0-10)
        - Impact score (0-10)
        - Context score (0-10)
        
        Args:
            finding: Finding dictionary
        
        Returns:
            Risk score (0.0 to 10.0)
        """
        # Calculate component scores
        severity_score = self._score_severity(finding)
        exploitability_score = self._score_exploitability(finding)
        impact_score = self._score_impact(finding)
        context_score = self._score_context(finding)
        
        # Calculate weighted risk score
        risk_score = (
            severity_score * self.weights.get('severity', 0.4) +
            exploitability_score * self.weights.get('exploitability', 0.3) +
            impact_score * self.weights.get('impact', 0.2) +
            context_score * self.weights.get('context', 0.1)
        )
        
        # Normalize to 0-10 range
        risk_score = min(max(risk_score, 0.0), 10.0)
        
        return round(risk_score, 2)
    
    def _score_severity(self, finding: Dict) -> float:
        """
        Score based on severity level.
        
        Args:
            finding: Finding dictionary
        
        Returns:
            Severity score (0.0 to 10.0)
        """
        severity_map = {
            'critical': 10.0,
            'high': 7.5,
            'medium': 5.0,
            'low': 2.5,
            'info': 1.0
        }
        
        severity = finding.get('severity', 'medium').lower()
        return severity_map.get(severity, 5.0)
    
    def _score_exploitability(self, finding: Dict) -> float:
        """
        Score based on how easily the vulnerability can be exploited.
        
        Args:
            finding: Finding dictionary
        
        Returns:
            Exploitability score (0.0 to 10.0)
        """
        source = finding.get('source', '')
        exploitability_score = 5.0  # Default medium
        
        # Telemetry anomalies are harder to exploit directly
        if source == 'telemetry':
            exploitability_score = 4.0
        
        # Known vulnerabilities (Trivy) are often well-documented and exploitable
        elif source == 'trivy':
            severity = finding.get('severity', 'medium')
            if severity == 'critical':
                exploitability_score = 9.0
            elif severity == 'high':
                exploitability_score = 7.5
            else:
                exploitability_score = 5.0
        
        # Code vulnerabilities (Semgrep) vary based on context
        elif source == 'semgrep':
            rule_id = finding.get('type', '').lower()
            # Some patterns are more exploitable than others
            if any(pattern in rule_id for pattern in ['sqli', 'xss', 'rce', 'command-injection']):
                exploitability_score = 9.0
            elif any(pattern in rule_id for pattern in ['auth', 'crypto', 'secret']):
                exploitability_score = 7.0
            else:
                exploitability_score = 5.0
        
        return exploitability_score
    
    def _score_impact(self, finding: Dict) -> float:
        """
        Score based on potential impact if exploited.
        
        Args:
            finding: Finding dictionary
        
        Returns:
            Impact score (0.0 to 10.0)
        """
        source = finding.get('source', '')
        impact_score = 5.0  # Default medium
        
        # Check for sensitive data exposure
        metadata = finding.get('metadata', {})
        
        # Critical impact indicators
        if any(indicator in str(finding).lower() for indicator in [
            'secret', 'credential', 'password', 'key', 'token',
            'production', 'admin', 'sensitive'
        ]):
            impact_score = 9.0
        
        # High impact for dependency vulnerabilities in production code
        elif source == 'trivy':
            if metadata.get('installed_version'):
                impact_score = 7.5
        
        # Medium-high impact for code vulnerabilities
        elif source == 'semgrep':
            impact_score = 7.0
        
        # Telemetry anomalies have variable impact
        elif source == 'telemetry':
            finding_type = finding.get('type', '')
            if 'sensitive' in finding_type or 'critical' in finding_type:
                impact_score = 8.0
            else:
                impact_score = 5.0
        
        return impact_score
    
    def _score_context(self, finding: Dict) -> float:
        """
        Score based on contextual factors (environment, timing, etc.).
        
        Args:
            finding: Finding dictionary
        
        Returns:
            Context score (0.0 to 10.0)
        """
        context_score = 5.0  # Default medium
        
        metadata = finding.get('metadata', {})
        
        # Increase score for production-related findings
        if any(indicator in str(metadata).lower() for indicator in [
            'production', 'prod', 'live', 'public'
        ]):
            context_score = 8.0
        
        # Increase score for findings in critical paths
        file_path = finding.get('file', '')
        if file_path:
            critical_paths = ['auth', 'security', 'payment', 'user', 'api']
            if any(path in file_path.lower() for path in critical_paths):
                context_score = 7.5
        
        return context_score
    
    def _categorize_risk(self, risk_score: float) -> str:
        """
        Categorize risk level based on score.
        
        Args:
            risk_score: Calculated risk score
        
        Returns:
            Risk level category
        """
        if risk_score >= 8.0:
            return 'critical'
        elif risk_score >= 6.0:
            return 'high'
        elif risk_score >= 4.0:
            return 'medium'
        else:
            return 'low'
    
    def _summarize_by_source(self, findings: List[Dict]) -> Dict:
        """
        Summarize findings by source.
        
        Args:
            findings: List of scored findings
        
        Returns:
            Summary dictionary grouped by source
        """
        summary = {}
        
        for finding in findings:
            source = finding.get('source', 'unknown')
            if source not in summary:
                summary[source] = {
                    'count': 0,
                    'avg_score': 0.0,
                    'high_risk_count': 0
                }
            
            summary[source]['count'] += 1
            summary[source]['avg_score'] += finding.get('risk_score', 0)
            
            if finding.get('risk_score', 0) >= self.threshold:
                summary[source]['high_risk_count'] += 1
        
        # Calculate averages
        for source in summary:
            count = summary[source]['count']
            if count > 0:
                summary[source]['avg_score'] = round(
                    summary[source]['avg_score'] / count, 2
                )
        
        return summary
    
    def _summarize_by_severity(self, findings: List[Dict]) -> Dict:
        """
        Summarize findings by severity level.
        
        Args:
            findings: List of scored findings
        
        Returns:
            Summary dictionary grouped by severity
        """
        summary = {}
        
        for finding in findings:
            severity = finding.get('severity', 'unknown')
            if severity not in summary:
                summary[severity] = {
                    'count': 0,
                    'avg_score': 0.0
                }
            
            summary[severity]['count'] += 1
            summary[severity]['avg_score'] += finding.get('risk_score', 0)
        
        # Calculate averages
        for severity in summary:
            count = summary[severity]['count']
            if count > 0:
                summary[severity]['avg_score'] = round(
                    summary[severity]['avg_score'] / count, 2
                )
        
        return summary

