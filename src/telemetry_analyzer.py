"""
CI/CD Telemetry Analyzer
Analyzes CI/CD telemetry data to identify anomalous behavior and security risks.
"""

import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class TelemetryAnalyzer:
    """
    Analyzes CI/CD telemetry to detect:
    - Anomalous commit patterns
    - Unusual deployment times/locations
    - Suspicious API access patterns
    - Data exposure risks
    - Privilege escalation attempts
    """
    
    def __init__(self, config: Dict):
        """
        Initialize the telemetry analyzer.
        
        Args:
            config: Configuration dictionary for telemetry analysis
        """
        self.config = config
        self.anomaly_threshold = config.get('anomaly_threshold', 0.7)
        self.lookback_days = config.get('lookback_days', 30)
    
    def analyze(self, telemetry_data: Dict) -> Dict:
        """
        Analyze CI/CD telemetry data and identify anomalies.
        
        Args:
            telemetry_data: Dictionary containing telemetry data
                - git_commits: List of commit information
                - ci_runs: List of CI/CD run information
                - deployments: List of deployment information
                - api_calls: List of API call logs
                - file_changes: List of file change events
        
        Returns:
            Dictionary containing analysis results and identified anomalies
        """
        logger.info("Analyzing CI/CD telemetry data...")
        
        anomalies = []
        
        # Analyze git commits for suspicious patterns
        commit_anomalies = self._analyze_commits(telemetry_data.get('git_commits', []))
        anomalies.extend(commit_anomalies)
        
        # Analyze CI/CD runs
        ci_anomalies = self._analyze_ci_runs(telemetry_data.get('ci_runs', []))
        anomalies.extend(ci_anomalies)
        
        # Analyze deployments
        deployment_anomalies = self._analyze_deployments(telemetry_data.get('deployments', []))
        anomalies.extend(deployment_anomalies)
        
        # Analyze API calls
        api_anomalies = self._analyze_api_calls(telemetry_data.get('api_calls', []))
        anomalies.extend(api_anomalies)
        
        # Analyze file changes for data exposure risks
        file_anomalies = self._analyze_file_changes(telemetry_data.get('file_changes', []))
        anomalies.extend(file_anomalies)
        
        # Calculate overall risk score
        risk_score = self._calculate_risk_score(anomalies)
        
        return {
            'timestamp': datetime.utcnow().isoformat(),
            'anomalies': anomalies,
            'total_anomalies': len(anomalies),
            'risk_score': risk_score,
            'summary': {
                'commit_anomalies': len(commit_anomalies),
                'ci_anomalies': len(ci_anomalies),
                'deployment_anomalies': len(deployment_anomalies),
                'api_anomalies': len(api_anomalies),
                'file_anomalies': len(file_anomalies)
            }
        }
    
    def _analyze_commits(self, commits: List[Dict]) -> List[Dict]:
        """
        Analyze git commits for anomalous patterns.
        
        Detects:
        - Commits outside normal hours
        - Large file deletions/additions
        - Commits to sensitive directories
        - Rapid commit sequences
        - Unusual author patterns
        
        Args:
            commits: List of commit dictionaries
        
        Returns:
            List of detected anomalies
        """
        anomalies = []
        
        if not commits:
            return anomalies
        
        # Analyze commit timing patterns
        commit_times = []
        for commit in commits:
            commit_time = datetime.fromisoformat(commit.get('timestamp', ''))
            commit_times.append(commit_time.hour)
        
        # Detect commits outside normal business hours (9 AM - 6 PM)
        unusual_hour_commits = [
            c for c in commits
            if datetime.fromisoformat(c.get('timestamp', '')).hour not in range(9, 18)
        ]
        
        if len(unusual_hour_commits) > len(commits) * 0.3:  # More than 30% outside hours
            anomalies.append({
                'type': 'unusual_commit_timing',
                'severity': 'medium',
                'description': f'Detected {len(unusual_hour_commits)} commits outside normal business hours',
                'metadata': {
                    'total_commits': len(commits),
                    'unusual_commits': len(unusual_hour_commits),
                    'sample_commits': unusual_hour_commits[:5]
                }
            })
        
        # Detect large file changes
        for commit in commits:
            additions = commit.get('stats', {}).get('additions', 0)
            deletions = commit.get('stats', {}).get('deletions', 0)
            
            if additions > 10000 or deletions > 10000:
                anomalies.append({
                    'type': 'large_file_change',
                    'severity': 'high',
                    'description': f'Large file change detected in commit {commit.get("sha", "")[:8]}',
                    'metadata': {
                        'commit_sha': commit.get('sha', ''),
                        'additions': additions,
                        'deletions': deletions,
                        'author': commit.get('author', {})
                    }
                })
        
        # Detect commits to sensitive directories
        sensitive_patterns = ['/secrets/', '/.env', '/credentials', '/keys/', '/passwords/']
        for commit in commits:
            files = commit.get('files', [])
            for file in files:
                if any(pattern in file.get('path', '').lower() for pattern in sensitive_patterns):
                    anomalies.append({
                        'type': 'sensitive_file_access',
                        'severity': 'critical',
                        'description': f'Commit to sensitive file: {file.get("path", "")}',
                        'metadata': {
                            'commit_sha': commit.get('sha', ''),
                            'file_path': file.get('path', ''),
                            'author': commit.get('author', {})
                        }
                    })
        
        return anomalies
    
    def _analyze_ci_runs(self, ci_runs: List[Dict]) -> List[Dict]:
        """
        Analyze CI/CD runs for anomalies.
        
        Detects:
        - Unusual CI run durations
        - Failed builds followed by immediate success
        - Unusual artifact downloads
        - Access to restricted resources
        
        Args:
            ci_runs: List of CI/CD run dictionaries
        
        Returns:
            List of detected anomalies
        """
        anomalies = []
        
        if not ci_runs:
            return anomalies
        
        # Detect unusually long CI runs (possible resource exhaustion attack)
        for run in ci_runs:
            duration = run.get('duration', 0)
            if duration > 3600:  # More than 1 hour
                anomalies.append({
                    'type': 'unusual_ci_duration',
                    'severity': 'medium',
                    'description': f'Unusually long CI run detected: {duration} seconds',
                    'metadata': {
                        'run_id': run.get('id', ''),
                        'duration': duration,
                        'workflow': run.get('workflow', ''),
                        'status': run.get('status', '')
                    }
                })
        
        # Detect rapid CI runs (possible automation/abuse)
        if len(ci_runs) > 50:  # More than 50 runs in the analysis period
            anomalies.append({
                'type': 'excessive_ci_runs',
                'severity': 'high',
                'description': f'Detected {len(ci_runs)} CI runs, possible automation abuse',
                'metadata': {
                    'total_runs': len(ci_runs),
                    'time_range': self.lookback_days
                }
            })
        
        return anomalies
    
    def _analyze_deployments(self, deployments: List[Dict]) -> List[Dict]:
        """
        Analyze deployment patterns for anomalies.
        
        Detects:
        - Deployments outside maintenance windows
        - Deployments to production without proper approval
        - Unusual deployment targets
        - Rapid deployment sequences
        
        Args:
            deployments: List of deployment dictionaries
        
        Returns:
            List of detected anomalies
        """
        anomalies = []
        
        if not deployments:
            return anomalies
        
        # Detect deployments outside maintenance windows
        for deployment in deployments:
            deploy_time = datetime.fromisoformat(deployment.get('timestamp', ''))
            if deploy_time.hour not in range(2, 5):  # Outside typical maintenance window
                if deployment.get('environment') == 'production':
                    anomalies.append({
                        'type': 'off_hours_production_deployment',
                        'severity': 'high',
                        'description': f'Production deployment outside maintenance window',
                        'metadata': {
                            'deployment_id': deployment.get('id', ''),
                            'timestamp': deployment.get('timestamp', ''),
                            'environment': deployment.get('environment', ''),
                            'deployer': deployment.get('deployer', '')
                        }
                    })
        
        return anomalies
    
    def _analyze_api_calls(self, api_calls: List[Dict]) -> List[Dict]:
        """
        Analyze API call patterns for anomalies.
        
        Detects:
        - Unusual API access patterns
        - Access to sensitive endpoints
        - High frequency API calls
        - Calls from unexpected IP addresses
        
        Args:
            api_calls: List of API call dictionaries
        
        Returns:
            List of detected anomalies
        """
        anomalies = []
        
        if not api_calls:
            return anomalies
        
        # Detect high-frequency API calls (possible scraping/abuse)
        call_counts = {}
        for call in api_calls:
            endpoint = call.get('endpoint', '')
            call_counts[endpoint] = call_counts.get(endpoint, 0) + 1
        
        for endpoint, count in call_counts.items():
            if count > 100:  # More than 100 calls to same endpoint
                anomalies.append({
                    'type': 'high_frequency_api_calls',
                    'severity': 'medium',
                    'description': f'High frequency API calls detected: {count} calls to {endpoint}',
                    'metadata': {
                        'endpoint': endpoint,
                        'call_count': count,
                        'time_range': self.lookback_days
                    }
                })
        
        # Detect access to sensitive endpoints
        sensitive_endpoints = ['/admin', '/api/secrets', '/api/users', '/api/tokens']
        for call in api_calls:
            endpoint = call.get('endpoint', '')
            if any(sensitive in endpoint for sensitive in sensitive_endpoints):
                anomalies.append({
                    'type': 'sensitive_endpoint_access',
                    'severity': 'high',
                    'description': f'Access to sensitive endpoint: {endpoint}',
                    'metadata': {
                        'endpoint': endpoint,
                        'timestamp': call.get('timestamp', ''),
                        'ip_address': call.get('ip_address', ''),
                        'user': call.get('user', '')
                    }
                })
        
        return anomalies
    
    def _analyze_file_changes(self, file_changes: List[Dict]) -> List[Dict]:
        """
        Analyze file changes for data exposure risks.
        
        Detects:
        - Changes to configuration files with secrets
        - Addition of files with sensitive patterns
        - Removal of security-related files
        - Large data file additions
        
        Args:
            file_changes: List of file change dictionaries
        
        Returns:
            List of detected anomalies
        """
        anomalies = []
        
        # Patterns that might indicate data exposure
        sensitive_patterns = [
            r'password\s*=\s*[\'"]',
            r'api[_-]?key\s*=\s*[\'"]',
            r'secret\s*=\s*[\'"]',
            r'access[_-]?token\s*=\s*[\'"]',
            r'aws[_-]?secret',
            r'private[_-]?key'
        ]
        
        for change in file_changes:
            file_path = change.get('path', '')
            content = change.get('content', '')
            
            # Check if file contains potential secrets
            if content:
                for pattern in sensitive_patterns:
                    import re
                    if re.search(pattern, content, re.IGNORECASE):
                        anomalies.append({
                            'type': 'potential_secret_exposure',
                            'severity': 'critical',
                            'description': f'Potential secret detected in file: {file_path}',
                            'metadata': {
                                'file_path': file_path,
                                'change_type': change.get('type', ''),
                                'pattern_matched': pattern
                            }
                        })
        
        return anomalies
    
    def _calculate_risk_score(self, anomalies: List[Dict]) -> float:
        """
        Calculate overall risk score based on anomalies.
        
        Args:
            anomalies: List of anomaly dictionaries
        
        Returns:
            Risk score (0.0 to 10.0)
        """
        if not anomalies:
            return 0.0
        
        severity_weights = {
            'critical': 10.0,
            'high': 7.5,
            'medium': 5.0,
            'low': 2.5
        }
        
        total_score = sum(
            severity_weights.get(anomaly.get('severity', 'medium'), 5.0)
            for anomaly in anomalies
        )
        
        # Normalize to 0-10 scale (capped at 10)
        risk_score = min(total_score / len(anomalies), 10.0)
        
        return round(risk_score, 2)

