"""
Jira Integration Module
Creates and manages Jira tickets for security findings.
"""

import logging
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


class JiraIntegration:
    """
    Integration with Jira for automated ticket creation.
    
    Creates tickets for high-risk security findings with:
    - Detailed descriptions
    - Risk scores
    - Investigation reports
    - Recommended actions
    """
    
    def __init__(self, config: Dict):
        """
        Initialize Jira integration.
        
        Args:
            config: Configuration dictionary
                - enabled: Whether Jira integration is enabled
                - server_url: Jira server URL (e.g., https://yourcompany.atlassian.net)
                - email: Jira user email
                - api_token: Jira API token (leave blank for user input)
                - project_key: Jira project key
                - issue_type: Issue type (default: Bug)
                - assignee: Default assignee (optional)
        """
        self.config = config
        self.enabled = config.get('enabled', False)
        self.server_url = config.get('server_url', '').rstrip('/')
        self.email = config.get('email', '')
        self.api_token = config.get('api_token', '')  # User should provide this
        self.project_key = config.get('project_key', '')
        self.issue_type = config.get('issue_type', 'Bug')
        self.assignee = config.get('assignee', None)
        
        if self.enabled:
            self._validate_config()
            # Initialize Jira client (using requests library)
            self._init_client()
    
    def _validate_config(self) -> None:
        """
        Validate Jira configuration.
        """
        required_fields = ['server_url', 'email', 'api_token', 'project_key']
        missing = [field for field in required_fields if not self.config.get(field)]
        
        if missing:
            logger.warning(f"Jira configuration incomplete. Missing: {', '.join(missing)}")
            logger.warning("Jira integration will be disabled")
            self.enabled = False
    
    def _init_client(self) -> None:
        """
        Initialize Jira API client.
        
        In a real implementation, this would use the Jira REST API.
        For this template, we'll use requests library.
        """
        if not self.enabled:
            return
        
        try:
            # Import requests (user needs to install it)
            import requests
            self.requests = requests
            
            # Test connection
            auth = (self.email, self.api_token)
            test_url = f"{self.server_url}/rest/api/3/myself"
            
            response = self.requests.get(test_url, auth=auth, timeout=10)
            if response.status_code == 200:
                logger.info("Successfully connected to Jira")
            else:
                logger.warning(f"Jira connection test failed: {response.status_code}")
                self.enabled = False
        except ImportError:
            logger.warning("requests library not installed. Install with: pip install requests")
            self.enabled = False
        except Exception as e:
            logger.warning(f"Failed to initialize Jira client: {str(e)}")
            self.enabled = False
    
    def create_ticket(
        self,
        title: str,
        description: str,
        severity: float = 0.0,
        labels: Optional[List[str]] = None,
        priority: Optional[str] = None
    ) -> Dict:
        """
        Create a Jira ticket for a security finding.
        
        Args:
            title: Ticket title
            description: Ticket description (supports Jira markup)
            severity: Risk score (0-10)
            labels: List of labels to add
            priority: Priority level (Highest, High, Medium, Low, Lowest)
        
        Returns:
            Dictionary containing ticket information
        """
        if not self.enabled:
            logger.warning("Jira integration is disabled")
            return {'success': False, 'error': 'Jira integration disabled'}
        
        # Map severity score to Jira priority
        if priority is None:
            priority = self._map_severity_to_priority(severity)
        
        # Prepare ticket data
        # Using Jira REST API v3 format with ADF (Atlassian Document Format)
        # For API v2 compatibility, use plain text in 'description' field instead
        ticket_data = {
            'fields': {
                'project': {'key': self.project_key},
                'summary': title,
                # API v3 format (Atlassian Document Format)
                'description': {
                    'type': 'doc',
                    'version': 1,
                    'content': [
                        {
                            'type': 'paragraph',
                            'content': [
                                {
                                    'type': 'text',
                                    'text': description
                                }
                            ]
                        }
                    ]
                },
                'issuetype': {'name': self.issue_type},
                'priority': {'name': priority},
            }
        }
        
        # Alternative: Use API v2 format (uncomment if API v3 doesn't work)
        # ticket_data['fields']['description'] = description
        
        # Add labels if provided
        if labels:
            ticket_data['fields']['labels'] = labels
        
        # Add assignee if configured
        if self.assignee:
            ticket_data['fields']['assignee'] = {'accountId': self.assignee}
        
        try:
            # Create ticket via Jira REST API
            url = f"{self.server_url}/rest/api/3/issue"
            auth = (self.email, self.api_token)
            headers = {'Content-Type': 'application/json'}
            
            response = self.requests.post(
                url,
                json=ticket_data,
                auth=auth,
                headers=headers,
                timeout=30
            )
            
            if response.status_code == 201:
                ticket_info = response.json()
                ticket_key = ticket_info.get('key', '')
                ticket_url = f"{self.server_url}/browse/{ticket_key}"
                
                logger.info(f"Created Jira ticket: {ticket_key}")
                
                return {
                    'success': True,
                    'ticket_key': ticket_key,
                    'ticket_url': ticket_url,
                    'ticket_id': ticket_info.get('id', '')
                }
            else:
                error_msg = f"Failed to create Jira ticket: {response.status_code} - {response.text}"
                logger.error(error_msg)
                return {
                    'success': False,
                    'error': error_msg,
                    'status_code': response.status_code
                }
        
        except Exception as e:
            error_msg = f"Exception while creating Jira ticket: {str(e)}"
            logger.error(error_msg, exc_info=True)
            return {
                'success': False,
                'error': error_msg
            }
    
    def _map_severity_to_priority(self, severity: float) -> str:
        """
        Map risk score to Jira priority level.
        
        Args:
            severity: Risk score (0-10)
        
        Returns:
            Jira priority name
        """
        if severity >= 9.0:
            return 'Highest'
        elif severity >= 7.0:
            return 'High'
        elif severity >= 5.0:
            return 'Medium'
        elif severity >= 3.0:
            return 'Low'
        else:
            return 'Lowest'
    
    def create_bulk_tickets(self, findings: List[Dict]) -> List[Dict]:
        """
        Create multiple Jira tickets for a list of findings.
        
        Args:
            findings: List of finding dictionaries
        
        Returns:
            List of ticket creation results
        """
        results = []
        
        for finding in findings:
            title = f"Security Risk: {finding.get('type', 'Unknown')}"
            description = self._format_finding_description(finding)
            severity = finding.get('risk_score', 0)
            labels = ['security', 'automated', 'pipeline']
            
            result = self.create_ticket(title, description, severity, labels)
            results.append(result)
        
        return results
    
    def _format_finding_description(self, finding: Dict) -> str:
        """
        Format finding information as plain text description.
        
        Args:
            finding: Finding dictionary
        
        Returns:
            Formatted description string
        """
        lines = [
            f"Source: {finding.get('source', 'unknown')}",
            f"Type: {finding.get('type', 'unknown')}",
            f"Severity: {finding.get('severity', 'unknown')}",
            f"Risk Score: {finding.get('risk_score', 0)}/10",
            "",
            f"Description: {finding.get('description', 'No description available')}",
            ""
        ]
        
        if finding.get('file'):
            lines.append(f"File: {finding.get('file')}:{finding.get('line', 'N/A')}")
            lines.append("")
        
        if finding.get('package'):
            lines.append(f"Package: {finding.get('package')} ({finding.get('version', 'N/A')})")
            lines.append("")
        
        lines.append("Please review this finding and take appropriate remediation action.")
        
        return "\n".join(lines)
    
    def update_ticket(self, ticket_key: str, updates: Dict) -> Dict:
        """
        Update an existing Jira ticket.
        
        Args:
            ticket_key: Jira ticket key (e.g., PROJ-123)
            updates: Dictionary of fields to update
        
        Returns:
            Dictionary containing update result
        """
        if not self.enabled:
            return {'success': False, 'error': 'Jira integration disabled'}
        
        try:
            url = f"{self.server_url}/rest/api/3/issue/{ticket_key}"
            auth = (self.email, self.api_token)
            headers = {'Content-Type': 'application/json'}
            
            update_data = {'fields': updates}
            
            response = self.requests.put(
                url,
                json=update_data,
                auth=auth,
                headers=headers,
                timeout=30
            )
            
            if response.status_code == 204:
                return {'success': True, 'ticket_key': ticket_key}
            else:
                return {
                    'success': False,
                    'error': f"Update failed: {response.status_code}",
                    'status_code': response.status_code
                }
        
        except Exception as e:
            return {'success': False, 'error': str(e)}

