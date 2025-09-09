"""
Notification service for email alerts and notifications.
"""

import asyncio
import logging
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Dict, List, Optional

import aiosmtplib
from jinja2 import Environment, FileSystemLoader, Template
from sqlalchemy.orm import Session

from scanner.config import get_settings
from scanner.models import ScanExecution, ScanResult

logger = logging.getLogger(__name__)
settings = get_settings()


class NotificationService:
    """Service for sending notifications and alerts."""

    def __init__(self, config: Dict[str, Any]):
        """
        Initialize notification service.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config
        self.smtp_server = config.get("smtp_server", "")
        self.smtp_port = config.get("smtp_port", 587)
        self.smtp_username = config.get("smtp_username", "")
        self.smtp_password = config.get("smtp_password", "")
        self.notification_recipients = config.get("notification_recipients", [])
        self.max_retries = config.get("notification_max_retries", 3)
        self.retry_delay = config.get("notification_retry_delay", 60)
        
        # Initialize Jinja2 environment for email templates
        self.jinja_env = Environment(
            loader=FileSystemLoader("scanner/templates"),
            autoescape=True
        )
        
        # Vulnerability severity thresholds
        self.alert_thresholds = {
            "critical": config.get("alert_threshold_critical", True),
            "high": config.get("alert_threshold_high", True),
            "medium": config.get("alert_threshold_medium", False),
            "low": config.get("alert_threshold_low", False),
            "info": config.get("alert_threshold_info", False),
        }

    async def send_scan_completion_notification(
        self,
        execution: ScanExecution,
        results: List[ScanResult],
        recipients: Optional[List[str]] = None,
    ) -> bool:
        """
        Send notification when scan completes.
        
        Args:
            execution: Scan execution object
            results: List of scan results
            recipients: Optional list of recipients (uses default if None)
            
        Returns:
            True if notification sent successfully
        """
        if not self._is_configured():
            logger.warning("SMTP not configured, skipping notification")
            return False

        try:
            # Analyze results for vulnerabilities
            vulnerability_summary = self._analyze_vulnerabilities(results)
            
            # Check if notification should be sent based on thresholds
            if not self._should_send_alert(vulnerability_summary):
                logger.info("No vulnerabilities meet alert thresholds, skipping notification")
                return True

            # Prepare email content
            subject = f"Scan Completed: {execution.job.name}"
            if execution.status == "failed":
                subject = f"Scan Failed: {execution.job.name}"
            elif vulnerability_summary["critical_count"] > 0:
                subject = f"CRITICAL VULNERABILITIES FOUND: {execution.job.name}"
            elif vulnerability_summary["high_count"] > 0:
                subject = f"High Severity Vulnerabilities Found: {execution.job.name}"

            # Generate email body
            email_body = await self._generate_scan_completion_email(
                execution, results, vulnerability_summary
            )

            # Send email
            success = await self._send_email(
                subject=subject,
                body=email_body,
                recipients=recipients or self.notification_recipients,
                is_html=True,
            )

            if success:
                logger.info(f"Scan completion notification sent for execution {execution.id}")
            else:
                logger.error(f"Failed to send scan completion notification for execution {execution.id}")

            return success

        except Exception as e:
            logger.error(f"Error sending scan completion notification: {e}")
            return False

    async def send_vulnerability_alert(
        self,
        vulnerabilities: List[Dict[str, Any]],
        target: str,
        recipients: Optional[List[str]] = None,
    ) -> bool:
        """
        Send alert for critical vulnerabilities.
        
        Args:
            vulnerabilities: List of vulnerability data
            target: Target where vulnerabilities were found
            recipients: Optional list of recipients
            
        Returns:
            True if alert sent successfully
        """
        if not self._is_configured():
            logger.warning("SMTP not configured, skipping vulnerability alert")
            return False

        try:
            # Filter for high-severity vulnerabilities
            critical_vulns = [v for v in vulnerabilities if v.get("severity") == "critical"]
            high_vulns = [v for v in vulnerabilities if v.get("severity") == "high"]

            if not critical_vulns and not high_vulns:
                return True  # No high-severity vulnerabilities

            subject = f"SECURITY ALERT: Vulnerabilities Found on {target}"
            if critical_vulns:
                subject = f"CRITICAL SECURITY ALERT: {len(critical_vulns)} Critical Vulnerabilities on {target}"

            # Generate email body
            email_body = await self._generate_vulnerability_alert_email(
                vulnerabilities, target
            )

            # Send email
            success = await self._send_email(
                subject=subject,
                body=email_body,
                recipients=recipients or self.notification_recipients,
                is_html=True,
            )

            if success:
                logger.info(f"Vulnerability alert sent for target {target}")
            else:
                logger.error(f"Failed to send vulnerability alert for target {target}")

            return success

        except Exception as e:
            logger.error(f"Error sending vulnerability alert: {e}")
            return False

    async def send_scan_failure_notification(
        self,
        execution: ScanExecution,
        error_message: str,
        recipients: Optional[List[str]] = None,
    ) -> bool:
        """
        Send notification when scan fails.
        
        Args:
            execution: Failed scan execution
            error_message: Error message
            recipients: Optional list of recipients
            
        Returns:
            True if notification sent successfully
        """
        if not self._is_configured():
            logger.warning("SMTP not configured, skipping failure notification")
            return False

        try:
            subject = f"Scan Failed: {execution.job.name}"
            
            # Generate email body
            email_body = await self._generate_scan_failure_email(execution, error_message)

            # Send email
            success = await self._send_email(
                subject=subject,
                body=email_body,
                recipients=recipients or self.notification_recipients,
                is_html=True,
            )

            if success:
                logger.info(f"Scan failure notification sent for execution {execution.id}")
            else:
                logger.error(f"Failed to send scan failure notification for execution {execution.id}")

            return success

        except Exception as e:
            logger.error(f"Error sending scan failure notification: {e}")
            return False

    async def send_system_alert(
        self,
        alert_type: str,
        message: str,
        details: Optional[Dict[str, Any]] = None,
        recipients: Optional[List[str]] = None,
    ) -> bool:
        """
        Send system-level alert.
        
        Args:
            alert_type: Type of alert (error, warning, info)
            message: Alert message
            details: Optional additional details
            recipients: Optional list of recipients
            
        Returns:
            True if alert sent successfully
        """
        if not self._is_configured():
            logger.warning("SMTP not configured, skipping system alert")
            return False

        try:
            subject = f"System Alert: {alert_type.upper()} - {message}"
            
            # Generate email body
            email_body = await self._generate_system_alert_email(
                alert_type, message, details or {}
            )

            # Send email
            success = await self._send_email(
                subject=subject,
                body=email_body,
                recipients=recipients or self.notification_recipients,
                is_html=True,
            )

            if success:
                logger.info(f"System alert sent: {alert_type} - {message}")
            else:
                logger.error(f"Failed to send system alert: {alert_type} - {message}")

            return success

        except Exception as e:
            logger.error(f"Error sending system alert: {e}")
            return False

    async def _send_email(
        self,
        subject: str,
        body: str,
        recipients: List[str],
        is_html: bool = False,
    ) -> bool:
        """
        Send email with retry logic.
        
        Args:
            subject: Email subject
            body: Email body
            recipients: List of recipient email addresses
            is_html: Whether body is HTML
            
        Returns:
            True if email sent successfully
        """
        if not recipients:
            logger.warning("No recipients specified for email")
            return False

        for attempt in range(self.max_retries):
            try:
                # Create message
                message = MIMEMultipart("alternative")
                message["Subject"] = subject
                message["From"] = self.smtp_username
                message["To"] = ", ".join(recipients)

                # Add body
                if is_html:
                    html_part = MIMEText(body, "html")
                    message.attach(html_part)
                else:
                    text_part = MIMEText(body, "plain")
                    message.attach(text_part)

                # Send email
                await aiosmtplib.send(
                    message,
                    hostname=self.smtp_server,
                    port=self.smtp_port,
                    username=self.smtp_username,
                    password=self.smtp_password,
                    use_tls=True,
                )

                logger.info(f"Email sent successfully to {len(recipients)} recipients")
                return True

            except Exception as e:
                logger.error(f"Email send attempt {attempt + 1} failed: {e}")
                if attempt < self.max_retries - 1:
                    await asyncio.sleep(self.retry_delay)
                else:
                    logger.error(f"Failed to send email after {self.max_retries} attempts")

        return False

    def _is_configured(self) -> bool:
        """Check if SMTP is properly configured."""
        return bool(
            self.smtp_server and
            self.smtp_username and
            self.smtp_password and
            self.notification_recipients
        )

    def _analyze_vulnerabilities(self, results: List[ScanResult]) -> Dict[str, Any]:
        """
        Analyze scan results for vulnerabilities.
        
        Args:
            results: List of scan results
            
        Returns:
            Vulnerability summary dictionary
        """
        summary = {
            "total_results": len(results),
            "critical_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0,
            "info_count": 0,
            "vulnerabilities": [],
        }

        for result in results:
            # Count by severity
            severity = result.severity or "info"
            if severity == "critical":
                summary["critical_count"] += 1
            elif severity == "high":
                summary["high_count"] += 1
            elif severity == "medium":
                summary["medium_count"] += 1
            elif severity == "low":
                summary["low_count"] += 1
            else:
                summary["info_count"] += 1

            # Extract vulnerability findings
            findings = result.findings_list
            for finding in findings:
                if finding.get("type") in ["vulnerability", "open_port", "service_info"]:
                    vuln_data = {
                        "target": result.target,
                        "tool": result.tool,
                        "severity": severity,
                        "type": finding.get("type"),
                        "description": finding.get("description", ""),
                        "details": finding,
                    }
                    summary["vulnerabilities"].append(vuln_data)

        return summary

    def _should_send_alert(self, vulnerability_summary: Dict[str, Any]) -> bool:
        """
        Check if alert should be sent based on thresholds.
        
        Args:
            vulnerability_summary: Vulnerability analysis summary
            
        Returns:
            True if alert should be sent
        """
        return (
            (self.alert_thresholds.get("critical", True) and vulnerability_summary["critical_count"] > 0) or
            (self.alert_thresholds.get("high", True) and vulnerability_summary["high_count"] > 0) or
            (self.alert_thresholds.get("medium", False) and vulnerability_summary["medium_count"] > 0) or
            (self.alert_thresholds.get("low", False) and vulnerability_summary["low_count"] > 0) or
            (self.alert_thresholds.get("info", False) and vulnerability_summary["info_count"] > 0)
        )

    async def _generate_scan_completion_email(
        self,
        execution: ScanExecution,
        results: List[ScanResult],
        vulnerability_summary: Dict[str, Any],
    ) -> str:
        """Generate HTML email for scan completion."""
        template_str = """
        <html>
        <head>
            <style>
                body { font-family: Arial, sans-serif; margin: 20px; }
                .header { background-color: #f8f9fa; padding: 20px; border-radius: 5px; }
                .summary { margin: 20px 0; }
                .vulnerability { margin: 10px 0; padding: 10px; border-left: 4px solid #dc3545; }
                .critical { border-left-color: #dc3545; background-color: #f8d7da; }
                .high { border-left-color: #fd7e14; background-color: #fff3cd; }
                .medium { border-left-color: #ffc107; background-color: #fff3cd; }
                .low { border-left-color: #28a745; background-color: #d4edda; }
                .info { border-left-color: #17a2b8; background-color: #d1ecf1; }
            </style>
        </head>
        <body>
            <div class="header">
                <h2>Scan Completion Report</h2>
                <p><strong>Job:</strong> {{ execution.job.name }}</p>
                <p><strong>Status:</strong> {{ execution.status }}</p>
                <p><strong>Started:</strong> {{ execution.started_at.strftime('%Y-%m-%d %H:%M:%S') if execution.started_at else 'N/A' }}</p>
                <p><strong>Completed:</strong> {{ execution.completed_at.strftime('%Y-%m-%d %H:%M:%S') if execution.completed_at else 'N/A' }}</p>
                <p><strong>Duration:</strong> {{ "%.2f"|format(execution.duration) if execution.duration else 'N/A' }} seconds</p>
            </div>
            
            <div class="summary">
                <h3>Vulnerability Summary</h3>
                <ul>
                    <li><strong>Critical:</strong> {{ vulnerability_summary.critical_count }}</li>
                    <li><strong>High:</strong> {{ vulnerability_summary.high_count }}</li>
                    <li><strong>Medium:</strong> {{ vulnerability_summary.medium_count }}</li>
                    <li><strong>Low:</strong> {{ vulnerability_summary.low_count }}</li>
                    <li><strong>Info:</strong> {{ vulnerability_summary.info_count }}</li>
                </ul>
                <p><strong>Total Results:</strong> {{ vulnerability_summary.total_results }}</p>
            </div>
            
            {% if vulnerability_summary.vulnerabilities %}
            <div class="vulnerabilities">
                <h3>Key Findings</h3>
                {% for vuln in vulnerability_summary.vulnerabilities[:10] %}
                <div class="vulnerability {{ vuln.severity }}">
                    <strong>{{ vuln.target }}</strong> - {{ vuln.description }}<br>
                    <small>Tool: {{ vuln.tool }} | Severity: {{ vuln.severity }}</small>
                </div>
                {% endfor %}
                {% if vulnerability_summary.vulnerabilities|length > 10 %}
                <p><em>... and {{ vulnerability_summary.vulnerabilities|length - 10 }} more findings</em></p>
                {% endif %}
            </div>
            {% endif %}
            
            <p><small>Generated at {{ datetime.now().strftime('%Y-%m-%d %H:%M:%S') }}</small></p>
        </body>
        </html>
        """
        
        template = Template(template_str)
        return template.render(
            execution=execution,
            vulnerability_summary=vulnerability_summary,
            datetime=datetime,
        )

    async def _generate_vulnerability_alert_email(
        self,
        vulnerabilities: List[Dict[str, Any]],
        target: str,
    ) -> str:
        """Generate HTML email for vulnerability alert."""
        template_str = """
        <html>
        <head>
            <style>
                body { font-family: Arial, sans-serif; margin: 20px; }
                .alert { background-color: #f8d7da; color: #721c24; padding: 20px; border-radius: 5px; margin-bottom: 20px; }
                .vulnerability { margin: 10px 0; padding: 10px; border-left: 4px solid #dc3545; }
                .critical { border-left-color: #dc3545; background-color: #f8d7da; }
                .high { border-left-color: #fd7e14; background-color: #fff3cd; }
            </style>
        </head>
        <body>
            <div class="alert">
                <h2>🚨 SECURITY ALERT</h2>
                <p>Critical or high-severity vulnerabilities have been detected on target: <strong>{{ target }}</strong></p>
                <p>Immediate attention required!</p>
            </div>
            
            <h3>Vulnerability Details</h3>
            {% for vuln in vulnerabilities %}
            {% if vuln.severity in ['critical', 'high'] %}
            <div class="vulnerability {{ vuln.severity }}">
                <h4>{{ vuln.description }}</h4>
                <p><strong>Severity:</strong> {{ vuln.severity.upper() }}</p>
                <p><strong>Type:</strong> {{ vuln.type }}</p>
                <p><strong>Tool:</strong> {{ vuln.tool }}</p>
                {% if vuln.details.get('cve') %}
                <p><strong>CVE:</strong> {{ vuln.details.cve }}</p>
                {% endif %}
                {% if vuln.details.get('port') %}
                <p><strong>Port:</strong> {{ vuln.details.port }}</p>
                {% endif %}
            </div>
            {% endif %}
            {% endfor %}
            
            <p><strong>Recommendation:</strong> Please investigate and remediate these vulnerabilities immediately.</p>
            <p><small>Generated at {{ datetime.now().strftime('%Y-%m-%d %H:%M:%S') }}</small></p>
        </body>
        </html>
        """
        
        template = Template(template_str)
        return template.render(
            vulnerabilities=vulnerabilities,
            target=target,
            datetime=datetime,
        )

    async def _generate_scan_failure_email(
        self,
        execution: ScanExecution,
        error_message: str,
    ) -> str:
        """Generate HTML email for scan failure."""
        template_str = """
        <html>
        <head>
            <style>
                body { font-family: Arial, sans-serif; margin: 20px; }
                .error { background-color: #f8d7da; color: #721c24; padding: 20px; border-radius: 5px; }
                .details { margin: 20px 0; }
            </style>
        </head>
        <body>
            <div class="error">
                <h2>❌ Scan Failed</h2>
                <p>The scan job "{{ execution.job.name }}" has failed to complete.</p>
            </div>
            
            <div class="details">
                <h3>Failure Details</h3>
                <p><strong>Job:</strong> {{ execution.job.name }}</p>
                <p><strong>Started:</strong> {{ execution.started_at.strftime('%Y-%m-%d %H:%M:%S') if execution.started_at else 'N/A' }}</p>
                <p><strong>Failed:</strong> {{ execution.completed_at.strftime('%Y-%m-%d %H:%M:%S') if execution.completed_at else 'N/A' }}</p>
                <p><strong>Error:</strong> {{ error_message }}</p>
            </div>
            
            <p><strong>Action Required:</strong> Please check the scan configuration and system logs.</p>
            <p><small>Generated at {{ datetime.now().strftime('%Y-%m-%d %H:%M:%S') }}</small></p>
        </body>
        </html>
        """
        
        template = Template(template_str)
        return template.render(
            execution=execution,
            error_message=error_message,
            datetime=datetime,
        )

    async def _generate_system_alert_email(
        self,
        alert_type: str,
        message: str,
        details: Dict[str, Any],
    ) -> str:
        """Generate HTML email for system alert."""
        template_str = """
        <html>
        <head>
            <style>
                body { font-family: Arial, sans-serif; margin: 20px; }
                .alert { padding: 20px; border-radius: 5px; margin-bottom: 20px; }
                .error { background-color: #f8d7da; color: #721c24; }
                .warning { background-color: #fff3cd; color: #856404; }
                .info { background-color: #d1ecf1; color: #0c5460; }
            </style>
        </head>
        <body>
            <div class="alert {{ alert_type }}">
                <h2>System Alert: {{ alert_type.upper() }}</h2>
                <p>{{ message }}</p>
            </div>
            
            {% if details %}
            <div class="details">
                <h3>Additional Details</h3>
                {% for key, value in details.items() %}
                <p><strong>{{ key }}:</strong> {{ value }}</p>
                {% endfor %}
            </div>
            {% endif %}
            
            <p><small>Generated at {{ datetime.now().strftime('%Y-%m-%d %H:%M:%S') }}</small></p>
        </body>
        </html>
        """
        
        template = Template(template_str)
        return template.render(
            alert_type=alert_type,
            message=message,
            details=details,
            datetime=datetime,
        )