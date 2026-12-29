"""Explicit registry for reviewed specialist agents."""
from __future__ import annotations
from typing import Any
import threading
from ai_hacking_agent.agents.base import BaseAgent


class AgentRegistry:
    def __init__(self) -> None:
        self._agents: dict[str, BaseAgent] = {}
        self._run_locks: dict[str, threading.RLock] = {}

    def register(self, agent: BaseAgent) -> None:
        name = getattr(agent, "name", None)
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Agent must define a non-empty string name.")
        key = name.strip().lower()
        if key in self._agents:
            raise ValueError(f"Invalid or duplicate agent name: {name!r}")
        if not isinstance(agent, BaseAgent):
            raise TypeError("Only BaseAgent implementations can be registered.")
        self._agents[key] = agent
        self._run_locks[key] = threading.RLock()

    def get(self, name: str) -> BaseAgent:
        if not isinstance(name, str) or not name.strip():
            raise KeyError("Agent name must be non-empty text.")
        try:
            return self._agents[name.strip().lower()]
        except KeyError as exc:
            raise KeyError(f"Agent is not registered: {name}") from exc

    def list_agents(self) -> list[dict[str, str]]:
        return [{"name": a.name, "description": getattr(a, "description", "")}
                for a in self._agents.values()]

    def run(self, name: str, task: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(task, dict):
            raise ValueError("Agent task must be a JSON object.")
        agent = self.get(name)
        key = name.strip().lower()
        # Registry instances are shared by the worker pool. Serialize calls to
        # the same specialist object while allowing different agents to run in parallel.
        with self._run_locks[key]:
            result = agent.run(task)
        if not isinstance(result, dict):
            raise TypeError(f"Agent {name!r} violated the result contract; expected an object.")
        return result
