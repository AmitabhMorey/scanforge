"""
Reporting and export API endpoints.
"""

from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field, validator
from sqlalchemy.orm import Session

from scanner.auth.dependencies import current_active_user
from scanner.database.base import get_db
from scanner.models import User
from scanner.services.report_generator import ReportGenerator

# Create router
router = APIRouter()

# Initialize report generator
report_generator = ReportGenerator()


class ReportRequest(BaseModel):
    """Schema for report generation request."""
    
    start_date: Optional[datetime] = Field(None, description="Start date for report")
    end_date: Optional[datetime] = Field(None, description="End date for report")
    severity_filter: Optional[List[str]] = Field(None, description="Severity levels to include")
    
    @validator('severity_filter')
    def validate_severity_filter(cls, v):
        """Validate severity filter values."""
        if v is not None:
            valid_severities = ["critical", "high", "medium", "low", "info"]
            for severity in v:
                if severity not in valid_severities:
                    raise ValueError(f"Invalid severity: {severity}")
        return v

    @validator('end_date')
    def validate_date_range(cls, v, values):
        """Validate that end_date is after start_date."""
        if v is not None and 'start_date' in values and values['start_date'] is not None:
            if v <= values['start_date']:
                raise ValueError("End date must be after start date")
        return v


class ExportRequest(BaseModel):
    """Schema for export request."""
    
    format: str = Field(..., description="Export format (csv, json, excel)")
    start_date: Optional[datetime] = Field(None, description="Start date for export")
    end_date: Optional[datetime] = Field(None, description="End date for export")
    include_findings: bool = Field(True, description="Include detailed findings (CSV only)")
    
    @validator('format')
    def validate_format(cls, v):
        """Validate export format."""
        valid_formats = ["csv", "json", "excel"]
        if v not in valid_formats:
            raise ValueError(f"Invalid format. Must be one of: {', '.join(valid_formats)}")
        return v

    @validator('end_date')
    def validate_date_range(cls, v, values):
        """Validate that end_date is after start_date."""
        if v is not None and 'start_date' in values and values['start_date'] is not None:
            if v <= values['start_date']:
                raise ValueError("End date must be after start date")
        return v


@router.get("/summary")
async def get_summary_report(
    db: Session = Depends(get_db),
    current_user: User = Depends(current_active_user),
    start_date: Optional[datetime] = Query(None, description="Start date for report"),
    end_date: Optional[datetime] = Query(None, description="End date for report"),
):
    """
    Get summary report with key metrics.
    
    Args:
        db: Database session
        current_user: Current authenticated user
        start_date: Optional start date filter
        end_date: Optional end date filter
        
    Returns:
        Summary report data
    """
    try:
        # Non-admin users can only see their own data
        user_id = None if current_user.is_admin else current_user.id
        
        report = report_generator.generate_summary_report(
            db=db,
            user_id=user_id,
            start_date=start_date,
            end_date=end_date,
        )
        
        return report
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to generate summary report: {str(e)}"
        )


@router.get("/vulnerabilities")
async def get_vulnerability_report(
    db: Session = Depends(get_db),
    current_user: User = Depends(current_active_user),
    start_date: Optional[datetime] = Query(None, description="Start date for report"),
    end_date: Optional[datetime] = Query(None, description="End date for report"),
    severity_filter: Optional[List[str]] = Query(None, description="Severity levels to include"),
):
    """
    Get vulnerability-focused report.
    
    Args:
        db: Database session
        current_user: Current authenticated user
        start_date: Optional start date filter
        end_date: Optional end date filter
        severity_filter: Optional severity levels to include
        
    Returns:
        Vulnerability report data
    """
    try:
        # Non-admin users can only see their own data
        user_id = None if current_user.is_admin else current_user.id
        
        report = report_generator.generate_vulnerability_report(
            db=db,
            user_id=user_id,
            severity_filter=severity_filter,
            start_date=start_date,
            end_date=end_date,
        )
        
        return report
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to generate vulnerability report: {str(e)}"
        )


@router.get("/trends")
async def get_trend_report(
    db: Session = Depends(get_db),
    current_user: User = Depends(current_active_user),
    days: int = Query(30, ge=1, le=365, description="Number of days to include in trend"),
):
    """
    Get trend report showing activity over time.
    
    Args:
        db: Database session
        current_user: Current authenticated user
        days: Number of days to include in trend
        
    Returns:
        Trend report data
    """
    try:
        # Non-admin users can only see their own data
        user_id = None if current_user.is_admin else current_user.id
        
        report = report_generator.generate_trend_report(
            db=db,
            user_id=user_id,
            days=days,
        )
        
        return report
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to generate trend report: {str(e)}"
        )


@router.post("/export")
async def export_scan_results(
    export_request: ExportRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(current_active_user),
):
    """
    Export scan results in various formats.
    
    Args:
        export_request: Export request data
        db: Database session
        current_user: Current authenticated user
        
    Returns:
        Exported data in requested format
    """
    try:
        # Non-admin users can only export their own data
        user_id = None if current_user.is_admin else current_user.id
        
        if export_request.format == "csv":
            data = report_generator.export_to_csv(
                db=db,
                user_id=user_id,
                start_date=export_request.start_date,
                end_date=export_request.end_date,
                include_findings=export_request.include_findings,
            )
            
            return Response(
                content=data,
                media_type="text/csv",
                headers={
                    "Content-Disposition": f"attachment; filename=scan_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
                }
            )
            
        elif export_request.format == "json":
            data = report_generator.export_to_json(
                db=db,
                user_id=user_id,
                start_date=export_request.start_date,
                end_date=export_request.end_date,
            )
            
            return Response(
                content=data,
                media_type="application/json",
                headers={
                    "Content-Disposition": f"attachment; filename=scan_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
                }
            )
            
        elif export_request.format == "excel":
            data = report_generator.export_to_excel(
                db=db,
                user_id=user_id,
                start_date=export_request.start_date,
                end_date=export_request.end_date,
            )
            
            return Response(
                content=data,
                media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                headers={
                    "Content-Disposition": f"attachment; filename=scan_results_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
                }
            )
        
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid export format"
            )
            
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to export data: {str(e)}"
        )


@router.get("/analytics")
async def get_analytics_data(
    db: Session = Depends(get_db),
    current_user: User = Depends(current_active_user),
    metric: str = Query("summary", description="Analytics metric to retrieve"),
):
    """
    Get analytics data for dashboard widgets.
    
    Args:
        db: Database session
        current_user: Current authenticated user
        metric: Analytics metric to retrieve
        
    Returns:
        Analytics data
    """
    try:
        # Non-admin users can only see their own data
        user_id = None if current_user.is_admin else current_user.id
        
        if metric == "summary":
            return report_generator.generate_summary_report(db=db, user_id=user_id)
        elif metric == "trends":
            return report_generator.generate_trend_report(db=db, user_id=user_id, days=7)
        elif metric == "vulnerabilities":
            return report_generator.generate_vulnerability_report(db=db, user_id=user_id)
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown analytics metric: {metric}"
            )
            
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to get analytics data: {str(e)}"
        )