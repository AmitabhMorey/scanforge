"""
Core scan management service.
"""

import asyncio
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from scanner.adapters.base import ScanResult
from scanner.adapters.registry import adapter_registry
from scanner.database.base import get_db
from scanner.models import ScanExecution, ScanJob, ScanResult as ScanResultModel
from scanner.utils.normalization import ResultNormalizer

logger = logging.getLogger(__name__)


class ScanManager:
    """Core scan management service."""

    def __init__(self, config: Dict[str, Any]):
        """
        Initialize scan manager.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config
        self.max_concurrent_scans = config.get("max_concurrent_scans", 3)
        self.scan_timeout = config.get("scan_timeout", 3600)
        self.exclusion_lists = config.get("exclusion_lists", [])
        
        # Semaphore to limit concurrent scans
        self._scan_semaphore = asyncio.Semaphore(self.max_concurrent_scans)
        
        # Track running scans
        self._running_scans: Dict[int, asyncio.Task] = {}

    async def execute_scan(
        self, 
        scan_job: ScanJob, 
        db: Session,
        options: Optional[Dict[str, Any]] = None
    ) -> ScanExecution:
        """
        Execute a scan job.
        
        Args:
            scan_job: Scan job to execute
            db: Database session
            options: Additional execution options
            
        Returns:
            ScanExecution object
        """
        # Create scan execution record
        execution = ScanExecution(
            job_id=scan_job.id,
            status="pending",
            started_at=datetime.utcnow(),
        )
        db.add(execution)
        db.commit()
        db.refresh(execution)

        logger.info(f"Starting scan execution {execution.id} for job {scan_job.id}")

        try:
            # Update status to running
            execution.status = "running"
            db.commit()

            # Execute scan with concurrency control
            async with self._scan_semaphore:
                results = await self._execute_scan_internal(scan_job, execution, options or {})

            # Store results in database
            await self._store_results(results, execution, db)

            # Update execution status
            execution.status = "completed"
            execution.completed_at = datetime.utcnow()
            execution.results_count = len(results)
            
        except Exception as e:
            logger.error(f"Scan execution {execution.id} failed: {str(e)}")
            execution.status = "failed"
            execution.error_message = str(e)
            execution.completed_at = datetime.utcnow()
            
        finally:
            db.commit()
            # Remove from running scans
            self._running_scans.pop(execution.id, None)

        return execution

    async def _execute_scan_internal(
        self, 
        scan_job: ScanJob, 
        execution: ScanExecution,
        options: Dict[str, Any]
    ) -> List[ScanResult]:
        """
        Internal scan execution logic.
        
        Args:
            scan_job: Scan job to execute
            execution: Scan execution record
            options: Execution options
            
        Returns:
            List of scan results
        """
        # Get targets and apply exclusions
        targets = self._filter_targets(scan_job.targets_list, scan_job.exclusions_list)
        
        if not targets:
            logger.warning(f"No valid targets for scan job {scan_job.id}")
            return []

        # Get scan tools
        tools = scan_job.tools_list
        if not tools:
            logger.warning(f"No tools specified for scan job {scan_job.id}")
            return []

        # Execute scans with each tool
        all_results = []
        
        for tool_name in tools:
            try:
                tool_results = await self._execute_tool_scan(
                    tool_name, targets, scan_job, options
                )
                all_results.extend(tool_results)
                
            except Exception as e:
                logger.error(f"Tool {tool_name} failed for job {scan_job.id}: {str(e)}")
                # Create error results for this tool
                for target in targets:
                    error_result = ScanResult(
                        target=target,
                        timestamp=datetime.utcnow(),
                        tool=tool_name,
                        status="failed",
                        error_message=str(e)
                    )
                    all_results.append(error_result)

        # Merge results for same targets if multiple tools were used
        if len(tools) > 1:
            all_results = self._merge_target_results(all_results)

        return all_results

    async def _execute_tool_scan(
        self,
        tool_name: str,
        targets: List[str],
        scan_job: ScanJob,
        options: Dict[str, Any]
    ) -> List[ScanResult]:
        """
        Execute scan with a specific tool.
        
        Args:
            tool_name: Name of the tool to use
            targets: List of targets to scan
            scan_job: Scan job configuration
            options: Execution options
            
        Returns:
            List of scan results
        """
        if not adapter_registry.is_registered(tool_name):
            raise ValueError(f"Tool {tool_name} is not registered")

        # Get tool configuration
        tool_config = self._get_tool_config(tool_name)
        
        # Create adapter instance
        adapter = adapter_registry.create_adapter(tool_name, tool_config)
        
        # Merge job options with execution options
        scan_options = {**scan_job.options_dict, **options}
        
        logger.info(f"Executing {tool_name} scan on {len(targets)} targets")
        
        # Execute scan with timeout
        try:
            results = await asyncio.wait_for(
                adapter.scan(targets, scan_job.scan_type, scan_options),
                timeout=self.scan_timeout
            )
            return results
            
        except asyncio.TimeoutError:
            logger.error(f"Scan with {tool_name} timed out after {self.scan_timeout}s")
            raise Exception(f"Scan timeout after {self.scan_timeout} seconds")

    def _get_tool_config(self, tool_name: str) -> Dict[str, Any]:
        """
        Get configuration for a specific tool.
        
        Args:
            tool_name: Name of the tool
            
        Returns:
            Tool configuration dictionary
        """
        tool_configs = {
            "nmap": {
                "nmap_path": self.config.get("nmap_path", "/usr/bin/nmap"),
                "timeout": self.config.get("scan_timeout", 300),
                "max_rate": self.config.get("nmap_max_rate", 1000),
            },
            "shodan": {
                "api_key": self.config.get("shodan_api_key", ""),
                "timeout": self.config.get("scan_timeout", 30),
                "max_retries": self.config.get("shodan_max_retries", 3),
                "retry_delay": self.config.get("shodan_retry_delay", 1),
            }
        }
        
        return tool_configs.get(tool_name, {})

    def _filter_targets(
        self, 
        targets: List[str], 
        job_exclusions: List[str]
    ) -> List[str]:
        """
        Filter targets by applying exclusion lists.
        
        Args:
            targets: Original list of targets
            job_exclusions: Job-specific exclusions
            
        Returns:
            Filtered list of targets
        """
        # Combine global and job-specific exclusions
        all_exclusions = set(self.exclusion_lists + job_exclusions)
        
        filtered_targets = []
        
        for target in targets:
            if not self._is_excluded(target, all_exclusions):
                filtered_targets.append(target)
            else:
                logger.info(f"Target {target} excluded from scan")
        
        return filtered_targets

    def _is_excluded(self, target: str, exclusions: set) -> bool:
        """
        Check if target is in exclusion list.
        
        Args:
            target: Target to check
            exclusions: Set of exclusion patterns
            
        Returns:
            True if target should be excluded
        """
        import ipaddress
        import fnmatch
        
        for exclusion in exclusions:
            # Exact match
            if target == exclusion:
                return True
            
            # Wildcard match
            if fnmatch.fnmatch(target, exclusion):
                return True
            
            # Network range match
            try:
                target_ip = ipaddress.ip_address(target)
                exclusion_network = ipaddress.ip_network(exclusion, strict=False)
                if target_ip in exclusion_network:
                    return True
            except (ipaddress.AddressValueError, ValueError):
                # Not IP addresses, skip network matching
                pass
        
        return False

    def _merge_target_results(self, results: List[ScanResult]) -> List[ScanResult]:
        """
        Merge results from multiple tools for the same targets.
        
        Args:
            results: List of all scan results
            
        Returns:
            List of merged results
        """
        # Group results by target
        target_results = {}
        
        for result in results:
            if result.target not in target_results:
                target_results[result.target] = []
            target_results[result.target].append(result)
        
        # Merge results for each target
        merged_results = []
        
        for target, target_result_list in target_results.items():
            if len(target_result_list) == 1:
                merged_results.append(target_result_list[0])
            else:
                merged_result = ResultNormalizer.merge_results(target_result_list)
                merged_results.append(merged_result)
        
        return merged_results

    async def _store_results(
        self, 
        results: List[ScanResult], 
        execution: ScanExecution, 
        db: Session
    ) -> None:
        """
        Store scan results in database.
        
        Args:
            results: List of scan results
            execution: Scan execution record
            db: Database session
        """
        for result in results:
            # Convert ScanResult to database model
            db_result = ScanResultModel(
                execution_id=execution.id,
                target=result.target,
                tool=result.tool,
                timestamp=result.timestamp,
                findings=result.to_dict()["findings"],  # Store as JSON string
                severity=result.severity or result.get_highest_severity(),
                metadata=result.to_dict()["metadata"],  # Store as JSON string
            )
            
            db.add(db_result)
        
        db.commit()
        logger.info(f"Stored {len(results)} results for execution {execution.id}")

    async def cancel_scan(self, execution_id: int, db: Session) -> bool:
        """
        Cancel a running scan.
        
        Args:
            execution_id: ID of the scan execution to cancel
            db: Database session
            
        Returns:
            True if scan was cancelled successfully
        """
        # Check if scan is running
        if execution_id not in self._running_scans:
            return False
        
        # Cancel the task
        task = self._running_scans[execution_id]
        task.cancel()
        
        # Update database record
        execution = db.query(ScanExecution).filter(
            ScanExecution.id == execution_id
        ).first()
        
        if execution:
            execution.status = "cancelled"
            execution.completed_at = datetime.utcnow()
            execution.error_message = "Scan cancelled by user"
            db.commit()
        
        logger.info(f"Cancelled scan execution {execution_id}")
        return True

    def get_scan_status(self, execution_id: int, db: Session) -> Optional[Dict[str, Any]]:
        """
        Get status of a scan execution.
        
        Args:
            execution_id: ID of the scan execution
            db: Database session
            
        Returns:
            Status information dictionary or None if not found
        """
        execution = db.query(ScanExecution).filter(
            ScanExecution.id == execution_id
        ).first()
        
        if not execution:
            return None
        
        status = {
            "id": execution.id,
            "job_id": execution.job_id,
            "status": execution.status,
            "started_at": execution.started_at.isoformat() if execution.started_at else None,
            "completed_at": execution.completed_at.isoformat() if execution.completed_at else None,
            "results_count": execution.results_count,
            "error_message": execution.error_message,
            "is_running": execution.id in self._running_scans,
        }
        
        # Add duration if completed
        if execution.started_at and execution.completed_at:
            duration = (execution.completed_at - execution.started_at).total_seconds()
            status["duration_seconds"] = duration
        
        return status

    def list_running_scans(self) -> List[int]:
        """
        Get list of currently running scan execution IDs.
        
        Returns:
            List of execution IDs
        """
        return list(self._running_scans.keys())

    async def cleanup_stale_scans(self, db: Session) -> int:
        """
        Clean up stale scan executions that are marked as running but not actually running.
        
        Args:
            db: Database session
            
        Returns:
            Number of cleaned up executions
        """
        # Find executions marked as running but not in our tracking
        stale_executions = db.query(ScanExecution).filter(
            ScanExecution.status == "running",
            ~ScanExecution.id.in_(self._running_scans.keys())
        ).all()
        
        cleaned_count = 0
        
        for execution in stale_executions:
            execution.status = "failed"
            execution.error_message = "Scan process was interrupted"
            execution.completed_at = datetime.utcnow()
            cleaned_count += 1
        
        if cleaned_count > 0:
            db.commit()
            logger.info(f"Cleaned up {cleaned_count} stale scan executions")
        
        return cleaned_count