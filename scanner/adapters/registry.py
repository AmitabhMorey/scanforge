"""
Adapter registry for dynamic tool loading.
"""

from typing import Dict, List, Type

from scanner.adapters.base import ScanAdapter


class AdapterRegistry:
    """Registry for scan adapters."""

    def __init__(self):
        """Initialize empty registry."""
        self._adapters: Dict[str, Type[ScanAdapter]] = {}

    def register(self, adapter_class: Type[ScanAdapter]) -> None:
        """
        Register a scan adapter.
        
        Args:
            adapter_class: Adapter class to register
        """
        # Create temporary instance to get name
        temp_instance = adapter_class({})
        name = temp_instance.name
        self._adapters[name] = adapter_class

    def get_adapter(self, name: str) -> Type[ScanAdapter]:
        """
        Get adapter class by name.
        
        Args:
            name: Adapter name
            
        Returns:
            Adapter class
            
        Raises:
            KeyError: If adapter not found
        """
        if name not in self._adapters:
            raise KeyError(f"Adapter '{name}' not found")
        return self._adapters[name]

    def list_adapters(self) -> List[str]:
        """
        Get list of registered adapter names.
        
        Returns:
            List of adapter names
        """
        return list(self._adapters.keys())

    def is_registered(self, name: str) -> bool:
        """
        Check if adapter is registered.
        
        Args:
            name: Adapter name
            
        Returns:
            True if adapter is registered
        """
        return name in self._adapters

    def create_adapter(self, name: str, config: Dict[str, any]) -> ScanAdapter:
        """
        Create adapter instance.
        
        Args:
            name: Adapter name
            config: Adapter configuration
            
        Returns:
            Adapter instance
            
        Raises:
            KeyError: If adapter not found
        """
        adapter_class = self.get_adapter(name)
        return adapter_class(config)


# Global adapter registry instance
adapter_registry = AdapterRegistry()


def register_adapter(adapter_class: Type[ScanAdapter]) -> Type[ScanAdapter]:
    """
    Decorator to register an adapter.
    
    Args:
        adapter_class: Adapter class to register
        
    Returns:
        The same adapter class
    """
    adapter_registry.register(adapter_class)
    return adapter_class