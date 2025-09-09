"""
Report generation service for scan results.
"""

import csv
import io
import json
import logging
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

import pandas as pd
from sqlalchemy import and_, func
from sqlalchemy.orm import Session

from scanner.models import ScanExecution, ScanJob, ScanResult

logger = logging.getLogger(__name__)


class ReportGenerator:
    """Service for generating reports from scan data."""

    def __init__(self):
        """Initialize report generator."""
        pass

    def generate_summary_report(
        self,
        db: Session,
        user_id: Optional[int] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """
        Generate summary report with key metrics.
        
        Args:
            db: Database session
            user_id: Optional user ID filter (for non-admin users)
            start_date: Optional start date filter
            end_date: Optional end date filter
            
        Returns:
            Summary report dictionary
        """
        # Build base query
        query = db.query(ScanExecution)
        
        # Apply user filter if specified
        if user_id:
            query = query.join(ScanJob).filter(ScanJob.created_by == user_id)
        
        # Apply date filters
        if start_date:
            query = query.filter(ScanExecution.started_at >= start_date)
        if end_date:
            query = query.filter(ScanExecution.started_at <= end_date)
        
        # Get execution statistics
        total_executions = query.count()
        completed_executions = query.filter(ScanExecution.status == "completed").count()
        failed_executions = query.filter(ScanExecution.status == "failed").count()
        running_executions = query.filter(ScanExecution.status == "running").count()
        
        # Calculate success rate
        success_rate = (completed_executions / total_executions * 100) if total_executions > 0 else 0
        
        # Get results statistics
        results_query = db.query(ScanResult).join(ScanExecution)
        if user_id:
            results_query = results_query.join(ScanJob).filter(ScanJob.created_by == user_id)
        if start_date:
            results_query = results_query.filter(ScanExecution.started_at >= start_date)
        if end_date:
            results_query = results_query.filter(ScanExecution.started_at <= end_date)
        
        total_results = results_query.count()
        
        # Get severity distribution
        severity_stats = (
            results_query
            .with_entities(ScanResult.severity, func.count(ScanResult.id))
            .group_by(ScanResult.severity)
            .all()
        )
        
        severity_distribution = {severity: count for severity, count in severity_stats}
        
        # Get tool usage statistics
        tool_stats = (
            results_query
            .with_entities(ScanResult.tool, func.count(ScanResult.id))
            .group_by(ScanResult.tool)
            .all()
        )
        
        tool_usage = {tool: count for tool, count in tool_stats}
        
        # Get recent activity (last 7 days)
        recent_date = datetime.utcnow() - timedelta(days=7)
        recent_executions = (
            query.filter(ScanExecution.started_at >= recent_date).count()
        )
        
        return {
            "summary": {
                "total_executions": total_executions,
                "completed_executions": completed_executions,
                "failed_executions": failed_executions,
                "running_executions": running_executions,
                "success_rate": round(success_rate, 2),
                "total_results": total_results,
                "recent_executions": recent_executions,
            },
            "severity_distribution": severity_distribution,
            "tool_usage": tool_usage,
            "generated_at": datetime.utcnow().isoformat(),
            "filters": {
                "user_id": user_id,
                "start_date": start_date.isoformat() if start_date else None,
                "end_date": end_date.isoformat() if end_date else None,
            }
        }

    def generate_vulnerability_report(
        self,
        db: Session,
        user_id: Optional[int] = None,
        severity_filter: Optional[List[str]] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """
        Generate vulnerability-focused report.
        
        Args:
            db: Database session
            user_id: Optional user ID filter
            severity_filter: Optional severity levels to include
            start_date: Optional start date filter
            end_date: Optional end date filter
            
        Returns:
            Vulnerability report dictionary
        """
        # Build query for results with vulnerabilities
        query = db.query(ScanResult).join(ScanExecution)
        
        # Apply user filter
        if user_id:
            query = query.join(ScanJob).filter(ScanJob.created_by == user_id)
        
        # Apply date filters
        if start_date:
            query = query.filter(ScanExecution.started_at >= start_date)
        if end_date:
            query = query.filter(ScanExecution.started_at <= end_date)
        
        # Apply severity filter
        if severity_filter:
            query = query.filter(ScanResult.severity.in_(severity_filter))
        
        # Get vulnerability results
        vulnerability_results = query.all()
        
        # Process vulnerabilities
        vulnerabilities = []
        target_summary = {}
        
        for result in vulnerability_results:
            # Parse findings
            findings = result.findings_list
            
            for finding in findings:
                if finding.get("type") in ["vulnerability", "open_port", "service_info"]:
                    vuln_data = {
                        "target": result.target,
                        "tool": result.tool,
                        "timestamp": result.timestamp.isoformat(),
                        "severity": result.severity,
                        "finding_type": finding.get("type"),
                        "description": finding.get("description", ""),
                        "details": finding,
                    }
                    vulnerabilities.append(vuln_data)
                    
                    # Update target summary
                    if result.target not in target_summary:
                        target_summary[result.target] = {
                            "total_findings": 0,
                            "severity_counts": {},
                        }
                    
                    target_summary[result.target]["total_findings"] += 1
                    severity = result.severity or "unknown"
                    target_summary[result.target]["severity_counts"][severity] = (
                        target_summary[result.target]["severity_counts"].get(severity, 0) + 1
                    )
        
        # Sort vulnerabilities by severity and timestamp
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        vulnerabilities.sort(
            key=lambda x: (
                severity_order.get(x["severity"], 5),
                x["timestamp"]
            ),
            reverse=True
        )
        
        return {
            "vulnerabilities": vulnerabilities,
            "target_summary": target_summary,
            "total_vulnerabilities": len(vulnerabilities),
            "unique_targets": len(target_summary),
            "generated_at": datetime.utcnow().isoformat(),
            "filters": {
                "user_id": user_id,
                "severity_filter": severity_filter,
                "start_date": start_date.isoformat() if start_date else None,
                "end_date": end_date.isoformat() if end_date else None,
            }
        }

    def generate_trend_report(
        self,
        db: Session,
        user_id: Optional[int] = None,
        days: int = 30,
    ) -> Dict[str, Any]:
        """
        Generate trend report showing activity over time.
        
        Args:
            db: Database session
            user_id: Optional user ID filter
            days: Number of days to include in trend
            
        Returns:
            Trend report dictionary
        """
        end_date = datetime.utcnow()
        start_date = end_date - timedelta(days=days)
        
        # Build query
        query = db.query(ScanExecution)
        if user_id:
            query = query.join(ScanJob).filter(ScanJob.created_by == user_id)
        
        query = query.filter(
            and_(
                ScanExecution.started_at >= start_date,
                ScanExecution.started_at <= end_date
            )
        )
        
        # Get daily execution counts
        daily_executions = (
            query
            .with_entities(
                func.date(ScanExecution.started_at).label("date"),
                func.count(ScanExecution.id).label("count")
            )
            .group_by(func.date(ScanExecution.started_at))
            .all()
        )
        
        # Get daily success/failure counts
        daily_status = (
            query
            .with_entities(
                func.date(ScanExecution.started_at).label("date"),
                ScanExecution.status,
                func.count(ScanExecution.id).label("count")
            )
            .group_by(func.date(ScanExecution.started_at), ScanExecution.status)
            .all()
        )
        
        # Process data
        execution_trend = {str(date): count for date, count in daily_executions}
        
        status_trend = {}
        for date, status, count in daily_status:
            date_str = str(date)
            if date_str not in status_trend:
                status_trend[date_str] = {}
            status_trend[date_str][status] = count
        
        return {
            "execution_trend": execution_trend,
            "status_trend": status_trend,
            "period": {
                "start_date": start_date.isoformat(),
                "end_date": end_date.isoformat(),
                "days": days,
            },
            "generated_at": datetime.utcnow().isoformat(),
        }

    def export_to_csv(
        self,
        db: Session,
        user_id: Optional[int] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
        include_findings: bool = True,
    ) -> str:
        """
        Export scan results to CSV format.
        
        Args:
            db: Database session
            user_id: Optional user ID filter
            start_date: Optional start date filter
            end_date: Optional end date filter
            include_findings: Whether to include detailed findings
            
        Returns:
            CSV data as string
        """
        # Build query
        query = db.query(ScanResult).join(ScanExecution)
        
        if user_id:
            query = query.join(ScanJob).filter(ScanJob.created_by == user_id)
        
        if start_date:
            query = query.filter(ScanExecution.started_at >= start_date)
        if end_date:
            query = query.filter(ScanExecution.started_at <= end_date)
        
        # Get results
        results = query.all()
        
        # Prepare CSV data
        output = io.StringIO()
        writer = csv.writer(output)
        
        # Write header
        headers = [
            "Target", "Tool", "Timestamp", "Severity", "Execution ID",
            "Job ID", "Findings Count"
        ]
        
        if include_findings:
            headers.append("Findings")
        
        writer.writerow(headers)
        
        # Write data rows
        for result in results:
            row = [
                result.target,
                result.tool,
                result.timestamp.isoformat(),
                result.severity or "",
                result.execution_id,
                result.execution.job_id,
                len(result.findings_list),
            ]
            
            if include_findings:
                row.append(json.dumps(result.findings_list))
            
            writer.writerow(row)
        
        return output.getvalue()

    def export_to_json(
        self,
        db: Session,
        user_id: Optional[int] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> str:
        """
        Export scan results to JSON format.
        
        Args:
            db: Database session
            user_id: Optional user ID filter
            start_date: Optional start date filter
            end_date: Optional end date filter
            
        Returns:
            JSON data as string
        """
        # Build query
        query = db.query(ScanResult).join(ScanExecution)
        
        if user_id:
            query = query.join(ScanJob).filter(ScanJob.created_by == user_id)
        
        if start_date:
            query = query.filter(ScanExecution.started_at >= start_date)
        if end_date:
            query = query.filter(ScanExecution.started_at <= end_date)
        
        # Get results
        results = query.all()
        
        # Convert to JSON-serializable format
        export_data = {
            "export_info": {
                "generated_at": datetime.utcnow().isoformat(),
                "total_results": len(results),
                "filters": {
                    "user_id": user_id,
                    "start_date": start_date.isoformat() if start_date else None,
                    "end_date": end_date.isoformat() if end_date else None,
                }
            },
            "results": []
        }
        
        for result in results:
            result_data = {
                "id": result.id,
                "target": result.target,
                "tool": result.tool,
                "timestamp": result.timestamp.isoformat(),
                "severity": result.severity,
                "findings": result.findings_list,
                "metadata": result.metadata_dict,
                "execution": {
                    "id": result.execution_id,
                    "job_id": result.execution.job_id,
                    "status": result.execution.status,
                    "started_at": result.execution.started_at.isoformat() if result.execution.started_at else None,
                }
            }
            export_data["results"].append(result_data)
        
        return json.dumps(export_data, indent=2)

    def export_to_excel(
        self,
        db: Session,
        user_id: Optional[int] = None,
        start_date: Optional[datetime] = None,
        end_date: Optional[datetime] = None,
    ) -> bytes:
        """
        Export scan results to Excel format.
        
        Args:
            db: Database session
            user_id: Optional user ID filter
            start_date: Optional start date filter
            end_date: Optional end date filter
            
        Returns:
            Excel file as bytes
        """
        # Build query
        query = db.query(ScanResult).join(ScanExecution)
        
        if user_id:
            query = query.join(ScanJob).filter(ScanJob.created_by == user_id)
        
        if start_date:
            query = query.filter(ScanExecution.started_at >= start_date)
        if end_date:
            query = query.filter(ScanExecution.started_at <= end_date)
        
        # Get results
        results = query.all()
        
        # Prepare data for DataFrame
        data = []
        for result in results:
            data.append({
                "Target": result.target,
                "Tool": result.tool,
                "Timestamp": result.timestamp,
                "Severity": result.severity or "",
                "Execution ID": result.execution_id,
                "Job ID": result.execution.job_id,
                "Findings Count": len(result.findings_list),
                "Status": result.execution.status,
            })
        
        # Create DataFrame
        df = pd.DataFrame(data)
        
        # Create Excel file in memory
        output = io.BytesIO()
        with pd.ExcelWriter(output, engine='openpyxl') as writer:
            df.to_excel(writer, sheet_name='Scan Results', index=False)
            
            # Add summary sheet
            summary_data = {
                "Metric": ["Total Results", "Unique Targets", "Tools Used"],
                "Value": [
                    len(results),
                    len(set(result.target for result in results)),
                    len(set(result.tool for result in results)),
                ]
            }
            summary_df = pd.DataFrame(summary_data)
            summary_df.to_excel(writer, sheet_name='Summary', index=False)
        
        output.seek(0)
        return output.getvalue()