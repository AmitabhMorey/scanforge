"""
Scheduling API endpoints.
"""

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, validator
from sqlalchemy.orm import Session

from scanner.api.dependencies import get_scheduler_dependency
from scanner.auth.dependencies import current_active_user, current_analyst_or_admin_user
from scanner.database.base import get_db
from scanner.models import ScanJob, User
from scanner.services.scheduler import SchedulerService

# Create router
router = APIRouter()


class ScheduleRequest(BaseModel):
    """Schema for scheduling a scan job."""
    
    scan_job_id: int = Field(..., description="ID of the scan job to schedule")
    schedule_expression: str = Field(..., description="Schedule expression (cron, interval, or datetime)")
    options: Optional[dict] = Field(default_factory=dict, description="Additional scheduling options")

    @validator('schedule_expression')
    def validate_schedule_expression(cls, v):
        """Validate schedule expression format."""
        if not v or not v.strip():
            raise ValueError("Schedule expression cannot be empty")
        return v.strip()


class ScheduleUpdateRequest(BaseModel):
    """Schema for updating a scheduled job."""
    
    schedule_expression: str = Field(..., description="New schedule expression")
    options: Optional[dict] = Field(default_factory=dict, description="Additional scheduling options")

    @validator('schedule_expression')
    def validate_schedule_expression(cls, v):
        """Validate schedule expression format."""
        if not v or not v.strip():
            raise ValueError("Schedule expression cannot be empty")
        return v.strip()


class ScheduleResponse(BaseModel):
    """Schema for schedule response."""
    
    scan_job_id: int
    scheduler_job_id: str
    name: str
    next_run_time: Optional[str]
    trigger: str
    pending: bool


class ScheduleListResponse(BaseModel):
    """Schema for schedule list response."""
    
    schedules: List[ScheduleResponse]
    total: int


@router.post("/", status_code=status.HTTP_201_CREATED)
async def schedule_scan_job(
    schedule_request: ScheduleRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(current_analyst_or_admin_user),
    scheduler: SchedulerService = Depends(get_scheduler_dependency),
):
    """
    Schedule a scan job for automatic execution.
    
    Args:
        schedule_request: Schedule request data
        db: Database session
        current_user: Current authenticated user
        scheduler: Scheduler service
        
    Returns:
        Success message with scheduler job ID
        
    Raises:
        HTTPException: If job not found, access denied, or scheduling fails
    """
    # Get scan job
    scan_job = db.query(ScanJob).filter(ScanJob.id == schedule_request.scan_job_id).first()
    
    if not scan_job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan job not found"
        )
    
    # Check access permissions
    if not current_user.is_admin and scan_job.created_by != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    if not scan_job.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot schedule inactive scan job"
        )
    
    try:
        # Schedule the job
        scheduler_job_id = await scheduler.schedule_job(
            scan_job,
            schedule_request.schedule_expression,
            schedule_request.options
        )
        
        # Update scan job with schedule
        scan_job.schedule = schedule_request.schedule_expression
        db.commit()
        
        return {
            "message": "Scan job scheduled successfully",
            "scan_job_id": scan_job.id,
            "scheduler_job_id": scheduler_job_id,
            "schedule_expression": schedule_request.schedule_expression,
        }
        
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid schedule expression: {str(e)}"
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to schedule job: {str(e)}"
        )


@router.get("/", response_model=ScheduleListResponse)
async def list_scheduled_jobs(
    db: Session = Depends(get_db),
    current_user: User = Depends(current_active_user),
    scheduler: SchedulerService = Depends(get_scheduler_dependency),
):
    """
    List all scheduled jobs.
    
    Args:
        db: Database session
        current_user: Current authenticated user
        scheduler: Scheduler service
        
    Returns:
        List of scheduled jobs
    """
    # Get scheduled jobs from scheduler
    scheduled_jobs = scheduler.list_scheduled_jobs()
    
    # Filter by user permissions
    if not current_user.is_admin:
        # Get user's scan job IDs
        user_job_ids = set(
            job.id for job in db.query(ScanJob).filter(ScanJob.created_by == current_user.id).all()
        )
        
        # Filter scheduled jobs
        scheduled_jobs = [
            job for job in scheduled_jobs 
            if job["scan_job_id"] in user_job_ids
        ]
    
    # Convert to response format
    schedule_responses = []
    for job in scheduled_jobs:
        schedule_responses.append(ScheduleResponse(
            scan_job_id=job["scan_job_id"],
            scheduler_job_id=job["scheduler_job_id"],
            name=job["name"],
            next_run_time=job["next_run_time"],
            trigger=job["trigger"],
            pending=job["pending"],
        ))
    
    return ScheduleListResponse(
        schedules=schedule_responses,
        total=len(schedule_responses),
    )


@router.get("/{job_id}", response_model=ScheduleResponse)
async def get_scheduled_job(
    job_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(current_active_user),
    scheduler: SchedulerService = Depends(get_scheduler_dependency),
):
    """
    Get scheduled job details.
    
    Args:
        job_id: Scan job ID
        db: Database session
        current_user: Current authenticated user
        scheduler: Scheduler service
        
    Returns:
        Scheduled job details
        
    Raises:
        HTTPException: If job not found or access denied
    """
    # Check if scan job exists and user has access
    scan_job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
    
    if not scan_job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan job not found"
        )
    
    # Check access permissions
    if not current_user.is_admin and scan_job.created_by != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    # Get schedule status
    schedule_status = scheduler.get_job_status(job_id)
    
    if not schedule_status:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scheduled job not found"
        )
    
    return ScheduleResponse(
        scan_job_id=job_id,
        scheduler_job_id=schedule_status["id"],
        name=schedule_status["name"],
        next_run_time=schedule_status["next_run_time"],
        trigger=schedule_status["trigger"],
        pending=schedule_status["pending"],
    )


@router.put("/{job_id}")
async def update_scheduled_job(
    job_id: int,
    schedule_update: ScheduleUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(current_analyst_or_admin_user),
    scheduler: SchedulerService = Depends(get_scheduler_dependency),
):
    """
    Update a scheduled job.
    
    Args:
        job_id: Scan job ID
        schedule_update: Updated schedule data
        db: Database session
        current_user: Current authenticated user
        scheduler: Scheduler service
        
    Returns:
        Success message
        
    Raises:
        HTTPException: If job not found, access denied, or update fails
    """
    # Get scan job
    scan_job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
    
    if not scan_job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan job not found"
        )
    
    # Check access permissions
    if not current_user.is_admin and scan_job.created_by != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    try:
        # Reschedule the job
        scheduler_job_id = await scheduler.reschedule_job(
            scan_job,
            schedule_update.schedule_expression,
            schedule_update.options
        )
        
        # Update scan job schedule
        scan_job.schedule = schedule_update.schedule_expression
        db.commit()
        
        return {
            "message": "Scheduled job updated successfully",
            "scan_job_id": job_id,
            "scheduler_job_id": scheduler_job_id,
            "schedule_expression": schedule_update.schedule_expression,
        }
        
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid schedule expression: {str(e)}"
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to update scheduled job: {str(e)}"
        )


@router.delete("/{job_id}")
async def unschedule_job(
    job_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(current_analyst_or_admin_user),
    scheduler: SchedulerService = Depends(get_scheduler_dependency),
):
    """
    Unschedule a job (remove from scheduler).
    
    Args:
        job_id: Scan job ID
        db: Database session
        current_user: Current authenticated user
        scheduler: Scheduler service
        
    Returns:
        Success message
        
    Raises:
        HTTPException: If job not found or access denied
    """
    # Get scan job
    scan_job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
    
    if not scan_job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan job not found"
        )
    
    # Check access permissions
    if not current_user.is_admin and scan_job.created_by != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    # Unschedule the job
    success = await scheduler.unschedule_job(job_id)
    
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scheduled job not found"
        )
    
    # Clear schedule from scan job
    scan_job.schedule = None
    db.commit()
    
    return {"message": "Job unscheduled successfully"}


@router.post("/{job_id}/pause")
async def pause_scheduled_job(
    job_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(current_analyst_or_admin_user),
    scheduler: SchedulerService = Depends(get_scheduler_dependency),
):
    """
    Pause a scheduled job.
    
    Args:
        job_id: Scan job ID
        db: Database session
        current_user: Current authenticated user
        scheduler: Scheduler service
        
    Returns:
        Success message
        
    Raises:
        HTTPException: If job not found or access denied
    """
    # Check access permissions
    scan_job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
    
    if not scan_job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan job not found"
        )
    
    if not current_user.is_admin and scan_job.created_by != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    # Pause the job
    success = await scheduler.pause_job(job_id)
    
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scheduled job not found"
        )
    
    return {"message": "Scheduled job paused successfully"}


@router.post("/{job_id}/resume")
async def resume_scheduled_job(
    job_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(current_analyst_or_admin_user),
    scheduler: SchedulerService = Depends(get_scheduler_dependency),
):
    """
    Resume a paused scheduled job.
    
    Args:
        job_id: Scan job ID
        db: Database session
        current_user: Current authenticated user
        scheduler: Scheduler service
        
    Returns:
        Success message
        
    Raises:
        HTTPException: If job not found or access denied
    """
    # Check access permissions
    scan_job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
    
    if not scan_job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan job not found"
        )
    
    if not current_user.is_admin and scan_job.created_by != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    # Resume the job
    success = await scheduler.resume_job(job_id)
    
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scheduled job not found"
        )
    
    return {"message": "Scheduled job resumed successfully"}


@router.post("/{job_id}/trigger")
async def trigger_scheduled_job_now(
    job_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(current_analyst_or_admin_user),
    scheduler: SchedulerService = Depends(get_scheduler_dependency),
):
    """
    Trigger a scheduled job to run immediately.
    
    Args:
        job_id: Scan job ID
        db: Database session
        current_user: Current authenticated user
        scheduler: Scheduler service
        
    Returns:
        Success message
        
    Raises:
        HTTPException: If job not found or access denied
    """
    # Check access permissions
    scan_job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
    
    if not scan_job:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan job not found"
        )
    
    if not current_user.is_admin and scan_job.created_by != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    if not scan_job.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot trigger inactive scan job"
        )
    
    # Trigger the job
    success = await scheduler.trigger_job_now(job_id)
    
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scheduled job not found"
        )
    
    return {"message": "Scheduled job triggered successfully"}


@router.get("/stats/scheduler")
async def get_scheduler_stats(
    current_user: User = Depends(current_active_user),
    scheduler: SchedulerService = Depends(get_scheduler_dependency),
):
    """
    Get scheduler statistics (admin only).
    
    Args:
        current_user: Current authenticated user
        scheduler: Scheduler service
        
    Returns:
        Scheduler statistics
        
    Raises:
        HTTPException: If user is not admin
    """
    if not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required"
        )
    
    stats = scheduler.get_scheduler_stats()
    return stats