"""
Scan management API endpoints.
"""

import math
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from scanner.api.dependencies import get_scan_manager_dependency
from scanner.api.schemas import (
    ExecutionListResponse,
    ResultListResponse,
    ScanExecutionResponse,
    ScanJobCreate,
    ScanJobResponse,
    ScanJobUpdate,
    ScanListResponse,
    ScanResultResponse,
    ScanTriggerRequest,
)
from scanner.auth.dependencies import current_active_user, current_analyst_or_admin_user
from scanner.database.base import get_db
from scanner.models import ScanExecution, ScanJob, ScanResult, User
from scanner.services.scan_manager import ScanManager

# Create router
router = APIRouter()


@router.post("/", response_model=ScanJobResponse, status_code=status.HTTP_201_CREATED)
async def create_scan_job(
    scan_job: ScanJobCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(current_analyst_or_admin_user),
):
    """
    Create a new scan job.
    
    Args:
        scan_job: Scan job data
        db: Database session
        current_user: Current authenticated user
        
    Returns:
        Created scan job
    """
    # Create scan job
    db_scan_job = ScanJob(
        name=scan_job.name,
        description=scan_job.description,
        targets_list=scan_job.targets,
        scan_type=scan_job.scan_type,
        tools_list=scan_job.tools,
        exclusions_list=scan_job.exclusions,
        options_dict=scan_job.options,
        schedule=scan_job.schedule,
        created_by=current_user.id,
    )
    
    db.add(db_scan_job)
    db.commit()
    db.refresh(db_scan_job)
    
    return ScanJobResponse(
        id=db_scan_job.id,
        name=db_scan_job.name,
        description=db_scan_job.description,
        targets=db_scan_job.targets_list,
        scan_type=db_scan_job.scan_type,
        tools=db_scan_job.tools_list,
        exclusions=db_scan_job.exclusions_list,
        options=db_scan_job.options_dict,
        schedule=db_scan_job.schedule,
        created_by=db_scan_job.created_by,
        created_at=db_scan_job.created_at,
        updated_at=db_scan_job.updated_at,
        is_active=db_scan_job.is_active,
    )


@router.get("/", response_model=ScanListResponse)
async def list_scan_jobs(
    db: Session = Depends(get_db),
    current_user: User = Depends(current_active_user),
    page: int = Query(1, ge=1, description="Page number"),
    size: int = Query(20, ge=1, le=100, description="Page size"),
    active_only: bool = Query(True, description="Show only active jobs"),
):
    """
    List scan jobs.
    
    Args:
        db: Database session
        current_user: Current authenticated user
        page: Page number
        size: Page size
        active_only: Show only active jobs
        
    Returns:
        List of scan jobs
    """
    query = db.query(ScanJob)
    
    # Filter by active status
    if active_only:
        query = query.filter(ScanJob.is_active == True)
    
    # Non-admin users can only see their own jobs
    if not current_user.is_admin:
        query = query.filter(ScanJob.created_by == current_user.id)
    
    # Get total count
    total = query.count()
    
    # Apply pagination
    offset = (page - 1) * size
    jobs = query.offset(offset).limit(size).all()
    
    # Convert to response format
    job_responses = []
    for job in jobs:
        job_responses.append(ScanJobResponse(
            id=job.id,
            name=job.name,
            description=job.description,
            targets=job.targets_list,
            scan_type=job.scan_type,
            tools=job.tools_list,
            exclusions=job.exclusions_list,
            options=job.options_dict,
            schedule=job.schedule,
            created_by=job.created_by,
            created_at=job.created_at,
            updated_at=job.updated_at,
            is_active=job.is_active,
        ))
    
    return ScanListResponse(
        total=total,
        items=job_responses,
        page=page,
        size=size,
        pages=math.ceil(total / size) if total > 0 else 0,
    )


@router.get("/{scan_id}", response_model=ScanJobResponse)
async def get_scan_job(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(current_active_user),
):
    """
    Get scan job by ID.
    
    Args:
        scan_id: Scan job ID
        db: Database session
        current_user: Current authenticated user
        
    Returns:
        Scan job details
        
    Raises:
        HTTPException: If job not found or access denied
    """
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan job not found"
        )
    
    # Check access permissions
    if not current_user.is_admin and job.created_by != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    return ScanJobResponse(
        id=job.id,
        name=job.name,
        description=job.description,
        targets=job.targets_list,
        scan_type=job.scan_type,
        tools=job.tools_list,
        exclusions=job.exclusions_list,
        options=job.options_dict,
        schedule=job.schedule,
        created_by=job.created_by,
        created_at=job.created_at,
        updated_at=job.updated_at,
        is_active=job.is_active,
    )


@router.patch("/{scan_id}", response_model=ScanJobResponse)
async def update_scan_job(
    scan_id: int,
    scan_job_update: ScanJobUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(current_analyst_or_admin_user),
):
    """
    Update scan job.
    
    Args:
        scan_id: Scan job ID
        scan_job_update: Update data
        db: Database session
        current_user: Current authenticated user
        
    Returns:
        Updated scan job
        
    Raises:
        HTTPException: If job not found or access denied
    """
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan job not found"
        )
    
    # Check access permissions
    if not current_user.is_admin and job.created_by != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    # Update fields
    update_data = scan_job_update.dict(exclude_unset=True)
    for field, value in update_data.items():
        if field == "targets":
            job.targets_list = value
        elif field == "tools":
            job.tools_list = value
        elif field == "exclusions":
            job.exclusions_list = value
        elif field == "options":
            job.options_dict = value
        elif hasattr(job, field):
            setattr(job, field, value)
    
    db.commit()
    db.refresh(job)
    
    return ScanJobResponse(
        id=job.id,
        name=job.name,
        description=job.description,
        targets=job.targets_list,
        scan_type=job.scan_type,
        tools=job.tools_list,
        exclusions=job.exclusions_list,
        options=job.options_dict,
        schedule=job.schedule,
        created_by=job.created_by,
        created_at=job.created_at,
        updated_at=job.updated_at,
        is_active=job.is_active,
    )


@router.delete("/{scan_id}")
async def delete_scan_job(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(current_analyst_or_admin_user),
):
    """
    Delete scan job.
    
    Args:
        scan_id: Scan job ID
        db: Database session
        current_user: Current authenticated user
        
    Returns:
        Success message
        
    Raises:
        HTTPException: If job not found or access denied
    """
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan job not found"
        )
    
    # Check access permissions
    if not current_user.is_admin and job.created_by != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    # Soft delete by marking as inactive
    job.is_active = False
    db.commit()
    
    return {"message": "Scan job deleted successfully"}


@router.post("/{scan_id}/trigger", response_model=ScanExecutionResponse)
async def trigger_scan(
    scan_id: int,
    trigger_request: ScanTriggerRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(current_analyst_or_admin_user),
    scan_manager: ScanManager = Depends(get_scan_manager_dependency),
):
    """
    Trigger a scan job execution.
    
    Args:
        scan_id: Scan job ID
        trigger_request: Trigger request data
        db: Database session
        current_user: Current authenticated user
        scan_manager: Scan manager service
        
    Returns:
        Scan execution details
        
    Raises:
        HTTPException: If job not found or access denied
    """
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan job not found"
        )
    
    # Check access permissions
    if not current_user.is_admin and job.created_by != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    if not job.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot trigger inactive scan job"
        )
    
    # Execute scan
    try:
        execution = await scan_manager.execute_scan(job, db, trigger_request.options)
        
        return ScanExecutionResponse(
            id=execution.id,
            job_id=execution.job_id,
            status=execution.status,
            started_at=execution.started_at,
            completed_at=execution.completed_at,
            error_message=execution.error_message,
            results_count=execution.results_count,
            duration_seconds=execution.duration,
        )
        
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to trigger scan: {str(e)}"
        )


@router.get("/{scan_id}/executions", response_model=ExecutionListResponse)
async def list_scan_executions(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(current_active_user),
    page: int = Query(1, ge=1, description="Page number"),
    size: int = Query(20, ge=1, le=100, description="Page size"),
):
    """
    List scan executions for a job.
    
    Args:
        scan_id: Scan job ID
        db: Database session
        current_user: Current authenticated user
        page: Page number
        size: Page size
        
    Returns:
        List of scan executions
        
    Raises:
        HTTPException: If job not found or access denied
    """
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan job not found"
        )
    
    # Check access permissions
    if not current_user.is_admin and job.created_by != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    # Get executions
    query = db.query(ScanExecution).filter(ScanExecution.job_id == scan_id)
    query = query.order_by(ScanExecution.started_at.desc())
    
    total = query.count()
    offset = (page - 1) * size
    executions = query.offset(offset).limit(size).all()
    
    # Convert to response format
    execution_responses = []
    for execution in executions:
        execution_responses.append(ScanExecutionResponse(
            id=execution.id,
            job_id=execution.job_id,
            status=execution.status,
            started_at=execution.started_at,
            completed_at=execution.completed_at,
            error_message=execution.error_message,
            results_count=execution.results_count,
            duration_seconds=execution.duration,
        ))
    
    return ExecutionListResponse(
        total=total,
        items=execution_responses,
        page=page,
        size=size,
        pages=math.ceil(total / size) if total > 0 else 0,
    )


@router.get("/{scan_id}/results", response_model=ResultListResponse)
async def get_scan_results(
    scan_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(current_active_user),
    execution_id: Optional[int] = Query(None, description="Filter by execution ID"),
    page: int = Query(1, ge=1, description="Page number"),
    size: int = Query(20, ge=1, le=100, description="Page size"),
):
    """
    Get scan results for a job.
    
    Args:
        scan_id: Scan job ID
        db: Database session
        current_user: Current authenticated user
        execution_id: Optional execution ID filter
        page: Page number
        size: Page size
        
    Returns:
        List of scan results
        
    Raises:
        HTTPException: If job not found or access denied
    """
    job = db.query(ScanJob).filter(ScanJob.id == scan_id).first()
    
    if not job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan job not found"
        )
    
    # Check access permissions
    if not current_user.is_admin and job.created_by != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    # Build query
    query = db.query(ScanResult).join(ScanExecution).filter(
        ScanExecution.job_id == scan_id
    )
    
    if execution_id:
        query = query.filter(ScanResult.execution_id == execution_id)
    
    query = query.order_by(ScanResult.timestamp.desc())
    
    total = query.count()
    offset = (page - 1) * size
    results = query.offset(offset).limit(size).all()
    
    # Convert to response format
    result_responses = []
    for result in results:
        result_responses.append(ScanResultResponse(
            id=result.id,
            execution_id=result.execution_id,
            target=result.target,
            tool=result.tool,
            timestamp=result.timestamp,
            findings=result.findings_list,
            severity=result.severity,
            metadata=result.metadata_dict,
        ))
    
    return ResultListResponse(
        total=total,
        items=result_responses,
        page=page,
        size=size,
        pages=math.ceil(total / size) if total > 0 else 0,
    )