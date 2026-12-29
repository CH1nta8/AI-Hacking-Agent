"""Base contract for reviewed tool adapters."""
from abc import ABC, abstractmethod
from typing import Any

class ToolAdapter(ABC):
    name = "base"
    # Network adapters bind the authorized target to one explicit argument.
    scope_target_argument = "target"

    @abstractmethod
    def run(self, arguments: dict[str, Any]) -> dict[str, Any]:
        """Execute a narrowly defined, policy-approved adapter operation."""
