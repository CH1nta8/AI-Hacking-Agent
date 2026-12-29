"""Base contract for specialist agents."""
from abc import ABC, abstractmethod
from typing import Any

class BaseAgent(ABC):
    name = "base"

    @abstractmethod
    def run(self, task: dict[str, Any]) -> dict[str, Any]:
        """Run a policy-compliant task and return structured output."""
