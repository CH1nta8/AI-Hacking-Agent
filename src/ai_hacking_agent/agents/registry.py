"""Explicit registry for reviewed specialist agents."""
from __future__ import annotations
from typing import Any
from ai_hacking_agent.agents.base import BaseAgent

class AgentRegistry:
    def __init__(self) -> None:
        self._agents: dict[str, BaseAgent] = {}

    def register(self, agent: BaseAgent) -> None:
        key = agent.name.strip().lower()
        if not key or key in self._agents:
            raise ValueError(f"Invalid or duplicate agent name: {agent.name!r}")
        self._agents[key] = agent

    def get(self, name: str) -> BaseAgent:
        try:
            return self._agents[name.lower()]
        except KeyError as exc:
            raise KeyError(f"Agent is not registered: {name}") from exc

    def list_agents(self) -> list[dict[str, str]]:
        return [{"name": a.name, "description": getattr(a, "description", "")}
                for a in self._agents.values()]

    def run(self, name: str, task: dict[str, Any]) -> dict[str, Any]:
        return self.get(name).run(task)
