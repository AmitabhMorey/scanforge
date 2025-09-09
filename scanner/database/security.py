"""
Database security utilities.
"""

import logging
from typing import Any, Dict, List, Optional
from sqlalchemy import text
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError

from scanner.utils.exceptions import DatabaseException, ValidationException

logger = logging.getLogger(__name__)


class DatabaseSecurityManager:
    """Manages database security operations."""

    # Allowed table names for dynamic queries
    ALLOWED_TABLES = {
        'users', 'scan_jobs', 'scan_executions', 'scan_results'
    }
    
    # Allowed column names for dynamic queries
    ALLOWED_COLUMNS = {
        'users': {'id', 'username', 'email', 'role', 'is_active', 'created_at'},
        'scan_jobs': {'id', 'name', 'targets', 'scan_type', 'tools', 'created_by', 'created_at', 'is_active'},
        'scan_executions': {'id', 'job_id', 'status', 'started_at', 'completed_at', 'results_count'},
        'scan_results': {'id', 'execution_id', 'target', 'tool', 'timestamp', 'severity'}
    }
    
    # Allowed operators for dynamic queries
    ALLOWED_OPERATORS = {'=', '!=', '<', '>', '<=', '>=', 'LIKE', 'IN', 'NOT IN'}

    @classmethod
    def validate_table_name(cls, table_name: str) -> str:
        """
        Validate table name for dynamic queries.
        
        Args:
            table_name: Table name to validate
            
        Returns:
            Validated table name
            
        Raises:
            ValidationException: If table name is invalid
        """
        if not table_name or not isinstance(table_name, str):
            raise ValidationException("Table name is required", field_name="table_name")
        
        table_name = table_name.strip().lower()
        
        if table_name not in cls.ALLOWED_TABLES:
            raise ValidationException(
                f"Invalid table name: {table_name}",
                field_name="table_name",
                field_value=table_name
            )
        
        return table_name

    @classmethod
    def validate_column_name(cls, table_name: str, column_name: str) -> str:
        """
        Validate column name for dynamic queries.
        
        Args:
            table_name: Table name
            column_name: Column name to validate
            
        Returns:
            Validated column name
            
        Raises:
            ValidationException: If column name is invalid
        """
        if not column_name or not isinstance(column_name, str):
            raise ValidationException("Column name is required", field_name="column_name")
        
        column_name = column_name.strip().lower()
        
        # Validate table name first
        validated_table = cls.validate_table_name(table_name)
        
        if column_name not in cls.ALLOWED_COLUMNS.get(validated_table, set()):
            raise ValidationException(
                f"Invalid column name: {column_name} for table: {validated_table}",
                field_name="column_name",
                field_value=column_name
            )
        
        return column_name

    @classmethod
    def validate_operator(cls, operator: str) -> str:
        """
        Validate SQL operator for dynamic queries.
        
        Args:
            operator: SQL operator to validate
            
        Returns:
            Validated operator
            
        Raises:
            ValidationException: If operator is invalid
        """
        if not operator or not isinstance(operator, str):
            raise ValidationException("Operator is required", field_name="operator")
        
        operator = operator.strip().upper()
        
        if operator not in cls.ALLOWED_OPERATORS:
            raise ValidationException(
                f"Invalid operator: {operator}",
                field_name="operator",
                field_value=operator
            )
        
        return operator

    @classmethod
    def build_safe_query(
        cls,
        table_name: str,
        columns: Optional[List[str]] = None,
        where_conditions: Optional[Dict[str, Any]] = None,
        order_by: Optional[str] = None,
        limit: Optional[int] = None
    ) -> str:
        """
        Build a safe SQL query with validated components.
        
        Args:
            table_name: Table name
            columns: List of columns to select
            where_conditions: Dictionary of where conditions
            order_by: Column to order by
            limit: Query limit
            
        Returns:
            Safe SQL query string
            
        Raises:
            ValidationException: If any component is invalid
        """
        # Validate table name
        validated_table = cls.validate_table_name(table_name)
        
        # Build SELECT clause
        if columns:
            validated_columns = []
            for col in columns:
                validated_col = cls.validate_column_name(validated_table, col)
                validated_columns.append(validated_col)
            select_clause = f"SELECT {', '.join(validated_columns)}"
        else:
            select_clause = "SELECT *"
        
        # Build FROM clause
        from_clause = f"FROM {validated_table}"
        
        # Build WHERE clause
        where_clause = ""
        if where_conditions:
            conditions = []
            for column, value in where_conditions.items():
                validated_col = cls.validate_column_name(validated_table, column)
                # Use parameterized queries to prevent injection
                conditions.append(f"{validated_col} = :{validated_col}")
            where_clause = f"WHERE {' AND '.join(conditions)}"
        
        # Build ORDER BY clause
        order_clause = ""
        if order_by:
            validated_order_col = cls.validate_column_name(validated_table, order_by)
            order_clause = f"ORDER BY {validated_order_col}"
        
        # Build LIMIT clause
        limit_clause = ""
        if limit:
            if not isinstance(limit, int) or limit <= 0 or limit > 10000:
                raise ValidationException(
                    "Limit must be a positive integer <= 10000",
                    field_name="limit",
                    field_value=limit
                )
            limit_clause = f"LIMIT {limit}"
        
        # Combine clauses
        query_parts = [select_clause, from_clause]
        if where_clause:
            query_parts.append(where_clause)
        if order_clause:
            query_parts.append(order_clause)
        if limit_clause:
            query_parts.append(limit_clause)
        
        return " ".join(query_parts)

    @classmethod
    def execute_safe_query(
        cls,
        db: Session,
        query: str,
        parameters: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """
        Execute a safe parameterized query.
        
        Args:
            db: Database session
            query: SQL query string
            parameters: Query parameters
            
        Returns:
            Query results
            
        Raises:
            DatabaseException: If query execution fails
        """
        try:
            # Log the query for audit purposes
            logger.info(f"Executing safe query: {query}")
            if parameters:
                logger.debug(f"Query parameters: {parameters}")
            
            # Execute parameterized query
            result = db.execute(text(query), parameters or {})
            
            # Convert to list of dictionaries
            rows = []
            for row in result:
                rows.append(dict(row._mapping))
            
            return rows
            
        except SQLAlchemyError as e:
            logger.error(f"Database query failed: {e}")
            raise DatabaseException(
                f"Query execution failed: {str(e)}",
                operation="execute_safe_query"
            )

    @classmethod
    def sanitize_like_pattern(cls, pattern: str) -> str:
        """
        Sanitize LIKE pattern to prevent injection.
        
        Args:
            pattern: LIKE pattern
            
        Returns:
            Sanitized pattern
        """
        if not isinstance(pattern, str):
            return str(pattern)
        
        # Escape special LIKE characters
        pattern = pattern.replace('\\', '\\\\')  # Escape backslashes first
        pattern = pattern.replace('%', '\\%')    # Escape percent signs
        pattern = pattern.replace('_', '\\_')    # Escape underscores
        
        return pattern

    @classmethod
    def validate_pagination_params(cls, page: int, size: int) -> tuple[int, int]:
        """
        Validate pagination parameters.
        
        Args:
            page: Page number (1-based)
            size: Page size
            
        Returns:
            Validated (page, size) tuple
            
        Raises:
            ValidationException: If parameters are invalid
        """
        if not isinstance(page, int) or page < 1:
            raise ValidationException(
                "Page must be a positive integer",
                field_name="page",
                field_value=page
            )
        
        if not isinstance(size, int) or size < 1 or size > 1000:
            raise ValidationException(
                "Size must be a positive integer <= 1000",
                field_name="size",
                field_value=size
            )
        
        return page, size

    @classmethod
    def calculate_offset(cls, page: int, size: int) -> int:
        """
        Calculate SQL OFFSET from page and size.
        
        Args:
            page: Page number (1-based)
            size: Page size
            
        Returns:
            SQL OFFSET value
        """
        page, size = cls.validate_pagination_params(page, size)
        return (page - 1) * size