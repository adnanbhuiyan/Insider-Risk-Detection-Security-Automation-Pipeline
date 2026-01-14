"""
Main entry point for the Insider Risk Detection & Security Automation Pipeline.

This script orchestrates the security detection pipeline, including:
- CI/CD telemetry analysis
- Security scanning (Semgrep, Trivy)
- Risk scoring and validation
- Report generation
- Jira ticket creation
"""

import argparse
import json
import logging
import os
import sys
from pathlib import Path

from src.pipeline import SecurityPipeline

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler('pipeline.log')
    ]
)
logger = logging.getLogger(__name__)


def load_config(config_path: str) -> dict:
    """
    Load configuration from JSON file.
    
    Args:
        config_path: Path to configuration file
        
    Returns:
        Configuration dictionary
    """
    try:
        with open(config_path, 'r') as f:
            config = json.load(f)
        logger.info(f"Loaded configuration from {config_path}")
        return config
    except FileNotFoundError:
        logger.error(f"Configuration file not found: {config_path}")
        sys.exit(1)
    except json.JSONDecodeError as e:
        logger.error(f"Invalid JSON in configuration file: {e}")
        sys.exit(1)


def create_default_config(config_path: str) -> None:
    """
    Create a default configuration file template.
    
    Args:
        config_path: Path where to create the configuration file
    """
    default_config = {
        "telemetry": {
            "anomaly_threshold": 0.7,
            "lookback_days": 30
        },
        "semgrep": {
            "enabled": True,
            "rules": None,
            "output_format": "json"
        },
        "trivy": {
            "enabled": True,
            "scan_type": "fs",
            "severity": "MEDIUM"
        },
        "risk_scoring": {
            "threshold": 7.0,
            "weights": {
                "severity": 0.4,
                "exploitability": 0.3,
                "impact": 0.2,
                "context": 0.1
            }
        },
        "reporting": {
            "output_dir": "./reports",
            "formats": ["json", "markdown"]
        },
        "jira": {
            "enabled": False,
            "server_url": "",
            "email": "",
            "api_token": "",
            "project_key": "",
            "issue_type": "Bug",
            "assignee": None
        }
    }
    
    with open(config_path, 'w') as f:
        json.dump(default_config, f, indent=2)
    
    logger.info(f"Created default configuration file: {config_path}")


def main():
    """
    Main entry point for the security pipeline.
    """
    parser = argparse.ArgumentParser(
        description='Insider Risk Detection & Security Automation Pipeline',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run pipeline on a repository
  python main.py --repo-path /path/to/repo --config config.json
  
  # Generate default configuration file
  python main.py --init-config config.json
        """
    )
    
    parser.add_argument(
        '--repo-path',
        type=str,
        help='Path to the repository to analyze'
    )
    
    parser.add_argument(
        '--config',
        type=str,
        default='config.json',
        help='Path to configuration file (default: config.json)'
    )
    
    parser.add_argument(
        '--init-config',
        type=str,
        help='Create a default configuration file at the specified path'
    )
    
    parser.add_argument(
        '--output',
        type=str,
        help='Output directory for reports (overrides config)'
    )
    
    args = parser.parse_args()
    
    # Handle config initialization
    if args.init_config:
        create_default_config(args.init_config)
        logger.info("Configuration file created. Please edit it with your settings.")
        return 0
    
    # Validate repository path
    if not args.repo_path:
        logger.error("Repository path is required. Use --repo-path to specify it.")
        parser.print_help()
        return 1
    
    repo_path = Path(args.repo_path)
    if not repo_path.exists():
        logger.error(f"Repository path does not exist: {repo_path}")
        return 1
    
    # Load configuration
    if not os.path.exists(args.config):
        logger.warning(f"Configuration file not found: {args.config}")
        logger.info("Creating default configuration file...")
        create_default_config(args.config)
        logger.warning("Please edit the configuration file before running the pipeline.")
        return 1
    
    config = load_config(args.config)
    
    # Override output directory if specified
    if args.output:
        config['reporting']['output_dir'] = args.output
    
    # Create output directory if it doesn't exist
    output_dir = config.get('reporting', {}).get('output_dir', './reports')
    os.makedirs(output_dir, exist_ok=True)
    
    try:
        # Initialize and run pipeline
        logger.info("Initializing security pipeline...")
        pipeline = SecurityPipeline(config)
        
        logger.info(f"Running security pipeline on repository: {repo_path}")
        results = pipeline.run(str(repo_path))
        
        # Save results to file
        results_file = os.path.join(output_dir, 'pipeline_results.json')
        with open(results_file, 'w') as f:
            json.dump(results, f, indent=2)
        
        logger.info(f"Pipeline execution completed. Results saved to: {results_file}")
        
        # Print summary
        print("\n" + "="*80)
        print("PIPELINE EXECUTION SUMMARY")
        print("="*80)
        
        risk_scores = results.get('risk_scores', {})
        print(f"\nTotal Findings: {risk_scores.get('total_findings', 0)}")
        print(f"High-Risk Findings: {risk_scores.get('high_risk_count', 0)}")
        print(f"Average Risk Score: {risk_scores.get('average_risk_score', 0)}/10")
        
        jira_tickets = results.get('jira_tickets', [])
        if jira_tickets:
            successful_tickets = sum(1 for t in jira_tickets if t.get('success', False))
            print(f"\nJira Tickets Created: {successful_tickets}/{len(jira_tickets)}")
        
        print("\n" + "="*80)
        
        return 0
        
    except KeyboardInterrupt:
        logger.warning("Pipeline execution interrupted by user")
        return 1
    except Exception as e:
        logger.error(f"Pipeline execution failed: {str(e)}", exc_info=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())

