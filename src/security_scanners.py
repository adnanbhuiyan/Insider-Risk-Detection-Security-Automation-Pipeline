"""
Security Scanner Integrations
Integrates with Semgrep and Trivy for static analysis and dependency scanning.
"""

import json
import logging
import subprocess
import os
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class SemgrepScanner:
    """
    Semgrep integration for static code analysis.
    
    Detects:
    - Security vulnerabilities
    - Code quality issues
    - Misconfigurations
    - Insecure coding patterns
    """
    
    def __init__(self, config: Dict):
        """
        Initialize Semgrep scanner.
        
        Args:
            config: Configuration dictionary
                - enabled: Whether Semgrep is enabled
                - rules: Path to custom rules (optional)
                - output_format: Output format (json, text)
        """
        self.config = config
        self.enabled = config.get('enabled', True)
        self.rules = config.get('rules', None)
        self.output_format = config.get('output_format', 'json')
        
        # Check if semgrep is installed
        if self.enabled:
            self._check_semgrep_installation()
    
    def _check_semgrep_installation(self) -> None:
        """
        Check if Semgrep is installed and available.
        """
        try:
            result = subprocess.run(
                ['semgrep', '--version'],
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode != 0:
                logger.warning("Semgrep is not properly installed or not in PATH")
        except FileNotFoundError:
            logger.warning("Semgrep not found. Install with: pip install semgrep")
        except Exception as e:
            logger.warning(f"Error checking Semgrep installation: {str(e)}")
    
    def scan(self, repo_path: str) -> Dict:
        """
        Run Semgrep scan on the repository.
        
        Args:
            repo_path: Path to the repository to scan
        
        Returns:
            Dictionary containing scan results
        """
        if not self.enabled:
            logger.info("Semgrep scanning is disabled")
            return {'enabled': False, 'findings': []}
        
        logger.info(f"Running Semgrep scan on {repo_path}...")
        
        try:
            # Build semgrep command
            cmd = ['semgrep', '--json', '--quiet']
            
            # Add custom rules if specified
            if self.rules:
                cmd.extend(['--config', self.rules])
            else:
                # Use default security rules
                cmd.extend(['--config', 'auto'])
            
            # Add target path
            cmd.append(repo_path)
            
            # Run semgrep
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=600,  # 10 minute timeout
                cwd=repo_path if os.path.isdir(repo_path) else os.path.dirname(repo_path)
            )
            
            if result.returncode not in [0, 1]:  # 0 = success, 1 = findings found
                logger.error(f"Semgrep scan failed: {result.stderr}")
                return {
                    'enabled': True,
                    'success': False,
                    'error': result.stderr,
                    'findings': []
                }
            
            # Parse JSON output
            try:
                output = json.loads(result.stdout)
                findings = self._parse_semgrep_output(output)
                
                logger.info(f"Semgrep scan completed. Found {len(findings)} findings")
                
                return {
                    'enabled': True,
                    'success': True,
                    'findings': findings,
                    'total_findings': len(findings),
                    'errors': output.get('errors', [])
                }
            except json.JSONDecodeError:
                logger.error("Failed to parse Semgrep JSON output")
                return {
                    'enabled': True,
                    'success': False,
                    'error': 'Failed to parse output',
                    'findings': []
                }
        
        except subprocess.TimeoutExpired:
            logger.error("Semgrep scan timed out")
            return {
                'enabled': True,
                'success': False,
                'error': 'Scan timed out',
                'findings': []
            }
        except Exception as e:
            logger.error(f"Semgrep scan failed: {str(e)}", exc_info=True)
            return {
                'enabled': True,
                'success': False,
                'error': str(e),
                'findings': []
            }
    
    def _parse_semgrep_output(self, output: Dict) -> List[Dict]:
        """
        Parse Semgrep JSON output into standardized findings format.
        
        Args:
            output: Semgrep JSON output
        
        Returns:
            List of parsed findings
        """
        findings = []
        
        for result in output.get('results', []):
            # Map Semgrep severity to standard severity
            severity_map = {
                'ERROR': 'critical',
                'WARNING': 'high',
                'INFO': 'medium'
            }
            
            semgrep_severity = result.get('extra', {}).get('severity', 'INFO')
            severity = severity_map.get(semgrep_severity, 'medium')
            
            finding = {
                'rule_id': result.get('check_id', ''),
                'message': result.get('message', ''),
                'severity': severity,
                'path': result.get('path', ''),
                'line': result.get('start', {}).get('line', 0),
                'column': result.get('start', {}).get('col', 0),
                'end_line': result.get('end', {}).get('line', 0),
                'end_column': result.get('end', {}).get('col', 0),
                'metadata': result.get('extra', {})
            }
            
            findings.append(finding)
        
        return findings


class TrivyScanner:
    """
    Trivy integration for dependency vulnerability scanning.
    
    Detects:
    - Known vulnerabilities in dependencies
    - Outdated packages
    - License issues
    - Configuration issues
    """
    
    def __init__(self, config: Dict):
        """
        Initialize Trivy scanner.
        
        Args:
            config: Configuration dictionary
                - enabled: Whether Trivy is enabled
                - scan_type: Type of scan (fs, repo, image)
                - severity: Minimum severity to report (CRITICAL, HIGH, MEDIUM, LOW)
        """
        self.config = config
        self.enabled = config.get('enabled', True)
        self.scan_type = config.get('scan_type', 'fs')  # filesystem scan
        self.severity = config.get('severity', 'MEDIUM')
        
        # Check if trivy is installed
        if self.enabled:
            self._check_trivy_installation()
    
    def _check_trivy_installation(self) -> None:
        """
        Check if Trivy is installed and available.
        """
        try:
            result = subprocess.run(
                ['trivy', '--version'],
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode != 0:
                logger.warning("Trivy is not properly installed or not in PATH")
        except FileNotFoundError:
            logger.warning("Trivy not found. Install from: https://github.com/aquasecurity/trivy")
        except Exception as e:
            logger.warning(f"Error checking Trivy installation: {str(e)}")
    
    def scan(self, repo_path: str) -> Dict:
        """
        Run Trivy scan on the repository.
        
        Args:
            repo_path: Path to the repository to scan
        
        Returns:
            Dictionary containing scan results
        """
        if not self.enabled:
            logger.info("Trivy scanning is disabled")
            return {'enabled': False, 'vulnerabilities': []}
        
        logger.info(f"Running Trivy scan on {repo_path}...")
        
        try:
            # Build trivy command
            cmd = [
                'trivy',
                self.scan_type,  # filesystem scan
                '--format', 'json',
                '--severity', self.severity,
                '--quiet',
                repo_path
            ]
            
            # Run trivy
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=600,  # 10 minute timeout
                cwd=repo_path if os.path.isdir(repo_path) else os.path.dirname(repo_path)
            )
            
            # Trivy returns non-zero exit code when vulnerabilities are found
            # This is expected behavior, so we parse output regardless
            if result.returncode not in [0, 1]:
                logger.error(f"Trivy scan failed: {result.stderr}")
                return {
                    'enabled': True,
                    'success': False,
                    'error': result.stderr,
                    'vulnerabilities': []
                }
            
            # Parse JSON output
            try:
                output = json.loads(result.stdout)
                vulnerabilities = self._parse_trivy_output(output)
                
                logger.info(f"Trivy scan completed. Found {len(vulnerabilities)} vulnerabilities")
                
                return {
                    'enabled': True,
                    'success': True,
                    'vulnerabilities': vulnerabilities,
                    'total_vulnerabilities': len(vulnerabilities),
                    'raw_output': output
                }
            except json.JSONDecodeError:
                logger.error("Failed to parse Trivy JSON output")
                return {
                    'enabled': True,
                    'success': False,
                    'error': 'Failed to parse output',
                    'vulnerabilities': []
                }
        
        except subprocess.TimeoutExpired:
            logger.error("Trivy scan timed out")
            return {
                'enabled': True,
                'success': False,
                'error': 'Scan timed out',
                'vulnerabilities': []
            }
        except Exception as e:
            logger.error(f"Trivy scan failed: {str(e)}", exc_info=True)
            return {
                'enabled': True,
                'success': False,
                'error': str(e),
                'vulnerabilities': []
            }
    
    def _parse_trivy_output(self, output: Dict) -> List[Dict]:
        """
        Parse Trivy JSON output into standardized vulnerabilities format.
        
        Args:
            output: Trivy JSON output
        
        Returns:
            List of parsed vulnerabilities
        """
        vulnerabilities = []
        
        # Trivy output structure varies by scan type
        # For filesystem scans, results are in Results array
        results = output.get('Results', [])
        
        for result in results:
            target = result.get('Target', '')
            vulns = result.get('Vulnerabilities', [])
            
            for vuln in vulns:
                # Map Trivy severity to standard severity
                severity_map = {
                    'CRITICAL': 'critical',
                    'HIGH': 'high',
                    'MEDIUM': 'medium',
                    'LOW': 'low'
                }
                
                trivy_severity = vuln.get('Severity', 'UNKNOWN')
                severity = severity_map.get(trivy_severity, 'medium')
                
                vulnerability = {
                    'vulnerability_id': vuln.get('VulnerabilityID', ''),
                    'package_name': vuln.get('PkgName', ''),
                    'installed_version': vuln.get('InstalledVersion', ''),
                    'fixed_version': vuln.get('FixedVersion', ''),
                    'severity': severity,
                    'title': vuln.get('Title', ''),
                    'description': vuln.get('Description', ''),
                    'references': vuln.get('References', []),
                    'target': target,
                    'metadata': vuln
                }
                
                vulnerabilities.append(vulnerability)
        
        return vulnerabilities

