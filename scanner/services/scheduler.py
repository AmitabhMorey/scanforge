"""
Scheduling service using APScheduler.
"""

import logging
from datetime import datetime
from typing import Any, Dict, List, Optional

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.date import DateTrigger
from apscheduler.triggers.interval import IntervalTrigger
from sqlalchemy.orm import Session

from scanner.database.base import SessionLocal
from scanner.models import ScanJob
from scanner.services.scan_manager import ScanManager

logger = logging.getLogger(__name__)


class SchedulerService:
    """Scheduling service for automated scans."""

    def __init__(self, scan_manager: ScanManager, config: Dict[str, Any]):
        """
        Initialize scheduler service.
        
        Args:
            scan_manager: Scan manager instance
            config: Configuration dictionary
        """
        self.scan_manager = scan_manager
        self.config = config
        
        # Initialize APScheduler
        self.scheduler = AsyncIOScheduler(
            timezone=config.get("timezone", "UTC"),
            job_defaults={
                "coalesce": True,  # Combine multiple pending executions
                "max_instances": config.get("max_job_instances", 1),
                "misfire_grace_time": config.get("misfire_grace_time", 300),  # 5 minutes
            }
        )
        
        # Track scheduled jobs
        self._scheduled_jobs: Dict[int, str] = {}  # job_id -> scheduler_job_id

    async def start(self) -> None:
        """Start the scheduler."""
        logger.info("Starting scheduler service")
        self.scheduler.start()
        
        # Load existing scheduled jobs from database
        await self._load_scheduled_jobs()

    async def stop(self) -> None:
        """Stop the scheduler."""
        logger.info("Stopping scheduler service")
        self.scheduler.shutdown(wait=True)

    async def schedule_job(
        self, 
        scan_job: ScanJob, 
        schedule_expression: str,
        options: Optional[Dict[str, Any]] = None
    ) -> str:
        """
        Schedule a scan job.
        
        Args:
            scan_job: Scan job to schedule
            schedule_expression: Schedule expression (cron, interval, or datetime)
            options: Additional scheduling options
            
        Returns:
            Scheduler job ID
            
        Raises:
            ValueError: If schedule expression is invalid
        """
        trigger = self._parse_schedule_expression(schedule_expression)
        
        # Create job ID
        job_id = f"scan_job_{scan_job.id}"
        
        # Schedule the job
        scheduler_job = self.scheduler.add_job(
            func=self._execute_scheduled_scan,
            trigger=trigger,
            args=[scan_job.id, options or {}],
            id=job_id,
            name=f"Scan: {scan_job.name}",
            replace_existing=True,
        )
        
        # Track the scheduled job
        self._scheduled_jobs[scan_job.id] = scheduler_job.id
        
        logger.info(f"Scheduled job {scan_job.id} with expression '{schedule_expression}'")
        return scheduler_job.id

    async def unschedule_job(self, scan_job_id: int) -> bool:
        """
        Unschedule a scan job.
        
        Args:
            scan_job_id: ID of the scan job to unschedule
            
        Returns:
            True if job was unscheduled successfully
        """
        if scan_job_id not in self._scheduled_jobs:
            return False
        
        scheduler_job_id = self._scheduled_jobs[scan_job_id]
        
        try:
            self.scheduler.remove_job(scheduler_job_id)
            del self._scheduled_jobs[scan_job_id]
            logger.info(f"Unscheduled job {scan_job_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to unschedule job {scan_job_id}: {e}")
            return False

    async def reschedule_job(
        self, 
        scan_job: ScanJob, 
        schedule_expression: str,
        options: Optional[Dict[str, Any]] = None
    ) -> str:
        """
        Reschedule an existing scan job.
        
        Args:
            scan_job: Scan job to reschedule
            schedule_expression: New schedule expression
            options: Additional scheduling options
            
        Returns:
            Scheduler job ID
        """
        # Unschedule existing job if it exists
        await self.unschedule_job(scan_job.id)
        
        # Schedule with new expression
        return await self.schedule_job(scan_job, schedule_expression, options)

    def get_job_status(self, scan_job_id: int) -> Optional[Dict[str, Any]]:
        """
        Get status of a scheduled job.
        
        Args:
            scan_job_id: ID of the scan job
            
        Returns:
            Job status information or None if not found
        """
        if scan_job_id not in self._scheduled_jobs:
            return None
        
        scheduler_job_id = self._scheduled_jobs[scan_job_id]
        
        try:
            job = self.scheduler.get_job(scheduler_job_id)
            if not job:
                return None
            
            return {
                "id": scheduler_job_id,
                "name": job.name,
                "next_run_time": job.next_run_time.isoformat() if job.next_run_time else None,
                "trigger": str(job.trigger),
                "pending": job.pending,
            }
        except Exception as e:
            logger.error(f"Failed to get job status for {scan_job_id}: {e}")
            return None

    def list_scheduled_jobs(self) -> List[Dict[str, Any]]:
        """
        List all scheduled jobs.
        
        Returns:
            List of job information dictionaries
        """
        jobs = []
        
        for scan_job_id, scheduler_job_id in self._scheduled_jobs.items():
            try:
                job = self.scheduler.get_job(scheduler_job_id)
                if job:
                    jobs.append({
                        "scan_job_id": scan_job_id,
                        "scheduler_job_id": scheduler_job_id,
                        "name": job.name,
                        "next_run_time": job.next_run_time.isoformat() if job.next_run_time else None,
                        "trigger": str(job.trigger),
                        "pending": job.pending,
                    })
            except Exception as e:
                logger.error(f"Failed to get job info for {scan_job_id}: {e}")
        
        return jobs

    async def pause_job(self, scan_job_id: int) -> bool:
        """
        Pause a scheduled job.
        
        Args:
            scan_job_id: ID of the scan job to pause
            
        Returns:
            True if job was paused successfully
        """
        if scan_job_id not in self._scheduled_jobs:
            return False
        
        scheduler_job_id = self._scheduled_jobs[scan_job_id]
        
        try:
            self.scheduler.pause_job(scheduler_job_id)
            logger.info(f"Paused job {scan_job_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to pause job {scan_job_id}: {e}")
            return False

    async def resume_job(self, scan_job_id: int) -> bool:
        """
        Resume a paused job.
        
        Args:
            scan_job_id: ID of the scan job to resume
            
        Returns:
            True if job was resumed successfully
        """
        if scan_job_id not in self._scheduled_jobs:
            return False
        
        scheduler_job_id = self._scheduled_jobs[scan_job_id]
        
        try:
            self.scheduler.resume_job(scheduler_job_id)
            logger.info(f"Resumed job {scan_job_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to resume job {scan_job_id}: {e}")
            return False

    async def trigger_job_now(self, scan_job_id: int) -> bool:
        """
        Trigger a scheduled job immediately.
        
        Args:
            scan_job_id: ID of the scan job to trigger
            
        Returns:
            True if job was triggered successfully
        """
        if scan_job_id not in self._scheduled_jobs:
            return False
        
        scheduler_job_id = self._scheduled_jobs[scan_job_id]
        
        try:
            # Add a one-time job to run immediately
            immediate_job_id = f"immediate_{scan_job_id}_{datetime.utcnow().timestamp()}"
            
            self.scheduler.add_job(
                func=self._execute_scheduled_scan,
                trigger=DateTrigger(run_date=datetime.utcnow()),
                args=[scan_job_id, {}],
                id=immediate_job_id,
                name=f"Immediate Scan: {scan_job_id}",
            )
            
            logger.info(f"Triggered immediate execution of job {scan_job_id}")
            return True
        except Exception as e:
            logger.error(f"Failed to trigger job {scan_job_id}: {e}")
            return False

    def _parse_schedule_expression(self, expression: str) -> Any:
        """
        Parse schedule expression into APScheduler trigger.
        
        Args:
            expression: Schedule expression
            
        Returns:
            APScheduler trigger object
            
        Raises:
            ValueError: If expression is invalid
        """
        expression = expression.strip()
        
        # Check for cron expression (5 or 6 fields)
        if self._is_cron_expression(expression):
            try:
                return CronTrigger.from_crontab(expression)
            except ValueError as e:
                raise ValueError(f"Invalid cron expression '{expression}': {e}")
        
        # Check for interval expression
        if expression.startswith("interval:"):
            return self._parse_interval_expression(expression[9:])
        
        # Check for datetime expression
        if expression.startswith("datetime:"):
            return self._parse_datetime_expression(expression[9:])
        
        # Try to parse as cron expression anyway
        try:
            return CronTrigger.from_crontab(expression)
        except ValueError:
            raise ValueError(f"Invalid schedule expression: {expression}")

    def _is_cron_expression(self, expression: str) -> bool:
        """
        Check if expression looks like a cron expression.
        
        Args:
            expression: Expression to check
            
        Returns:
            True if it looks like a cron expression
        """
        parts = expression.split()
        return len(parts) in [5, 6]  # Standard cron (5) or with seconds (6)

    def _parse_interval_expression(self, expression: str) -> IntervalTrigger:
        """
        Parse interval expression.
        
        Args:
            expression: Interval expression (e.g., "30m", "1h", "2d")
            
        Returns:
            IntervalTrigger object
            
        Raises:
            ValueError: If expression is invalid
        """
        expression = expression.strip()
        
        # Parse number and unit
        if not expression:
            raise ValueError("Empty interval expression")
        
        # Extract number and unit
        unit_char = expression[-1].lower()
        try:
            number = int(expression[:-1])
        except ValueError:
            raise ValueError(f"Invalid interval number in '{expression}'")
        
        # Map units to IntervalTrigger parameters
        unit_mapping = {
            's': 'seconds',
            'm': 'minutes',
            'h': 'hours',
            'd': 'days',
            'w': 'weeks',
        }
        
        if unit_char not in unit_mapping:
            raise ValueError(f"Invalid interval unit '{unit_char}'. Use s, m, h, d, or w")
        
        unit = unit_mapping[unit_char]
        kwargs = {unit: number}
        
        return IntervalTrigger(**kwargs)

    def _parse_datetime_expression(self, expression: str) -> DateTrigger:
        """
        Parse datetime expression.
        
        Args:
            expression: Datetime expression (ISO format)
            
        Returns:
            DateTrigger object
            
        Raises:
            ValueError: If expression is invalid
        """
        try:
            run_date = datetime.fromisoformat(expression.strip())
            return DateTrigger(run_date=run_date)
        except ValueError as e:
            raise ValueError(f"Invalid datetime expression '{expression}': {e}")

    async def _execute_scheduled_scan(self, scan_job_id: int, options: Dict[str, Any]) -> None:
        """
        Execute a scheduled scan.
        
        Args:
            scan_job_id: ID of the scan job to execute
            options: Execution options
        """
        logger.info(f"Executing scheduled scan for job {scan_job_id}")
        
        # Get database session
        db = SessionLocal()
        
        try:
            # Get scan job from database
            scan_job = db.query(ScanJob).filter(ScanJob.id == scan_job_id).first()
            
            if not scan_job:
                logger.error(f"Scan job {scan_job_id} not found")
                return
            
            if not scan_job.is_active:
                logger.info(f"Scan job {scan_job_id} is inactive, skipping")
                return
            
            # Execute the scan
            execution = await self.scan_manager.execute_scan(scan_job, db, options)
            
            logger.info(f"Scheduled scan {scan_job_id} completed with status: {execution.status}")
            
        except Exception as e:
            logger.error(f"Failed to execute scheduled scan {scan_job_id}: {e}")
        finally:
            db.close()

    async def _load_scheduled_jobs(self) -> None:
        """Load existing scheduled jobs from database."""
        logger.info("Loading scheduled jobs from database")
        
        db = SessionLocal()
        
        try:
            # Get all active scan jobs with schedules
            scheduled_jobs = db.query(ScanJob).filter(
                ScanJob.is_active == True,
                ScanJob.schedule.isnot(None),
                ScanJob.schedule != "",
            ).all()
            
            loaded_count = 0
            
            for job in scheduled_jobs:
                try:
                    await self.schedule_job(job, job.schedule)
                    loaded_count += 1
                except Exception as e:
                    logger.error(f"Failed to load scheduled job {job.id}: {e}")
            
            logger.info(f"Loaded {loaded_count} scheduled jobs")
            
        except Exception as e:
            logger.error(f"Failed to load scheduled jobs: {e}")
        finally:
            db.close()

    def get_scheduler_stats(self) -> Dict[str, Any]:
        """
        Get scheduler statistics.
        
        Returns:
            Dictionary with scheduler statistics
        """
        return {
            "running": self.scheduler.running,
            "scheduled_jobs_count": len(self._scheduled_jobs),
            "pending_jobs": len([
                job for job in self.scheduler.get_jobs() 
                if hasattr(job, 'pending') and job.pending
            ]),
            "next_run_time": min([
                job.next_run_time for job in self.scheduler.get_jobs() 
                if job.next_run_time
            ], default=None),
        }

    async def cleanup_completed_jobs(self) -> int:
        """
        Clean up completed one-time jobs.
        
        Returns:
            Number of jobs cleaned up
        """
        cleaned_count = 0
        
        for job in self.scheduler.get_jobs():
            # Remove completed one-time jobs (DateTrigger jobs that have run)
            if (isinstance(job.trigger, DateTrigger) and 
                job.next_run_time is None and 
                job.id.startswith("immediate_")):
                
                try:
                    self.scheduler.remove_job(job.id)
                    cleaned_count += 1
                except Exception as e:
                    logger.error(f"Failed to remove completed job {job.id}: {e}")
        
        if cleaned_count > 0:
            logger.info(f"Cleaned up {cleaned_count} completed jobs")
        
        return cleaned_count