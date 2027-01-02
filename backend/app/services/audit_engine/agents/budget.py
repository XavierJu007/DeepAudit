"""Wait for sibling reservations before declaring a concurrent audit out of tokens."""

import asyncio
from collections.abc import AsyncGenerator
from contextlib import aclosing
from typing import Any

from ..runtime import BudgetExhaustedError, LLMGateway, TokenBudget
from ..runtime.gateway import ModelRole, TokenTotals


class _PendingSettlement(Exception):
    def __init__(self, event: asyncio.Event) -> None:
        self.event = event


class AuditTokenBudget(TokenBudget):
    def __init__(self, cap: int | None, *, max_cost_usd: float | None = None) -> None:
        if max_cost_usd is not None and max_cost_usd < 0:
            raise ValueError("max_cost_usd must be nonnegative")
        super().__init__(cap)
        self.max_cost_usd = max_cost_usd
        self.cost_usd: float = 0.0
        self._cost_floor: float = 0.0
        self.in_flight = 0
        self.changed = asyncio.Event()
        self.cost_known = True
        self.has_observed_cost = False

    def _recompute_cost(self) -> None:
        settled_cost = sum(call.usage.cost_usd for call in self._calls.values() if call.settled)
        self.cost_usd = max(settled_cost, 0.0) + self._cost_floor

    def _check_cost_cap(self) -> None:
        if self.max_cost_usd is not None and self.cost_usd >= self.max_cost_usd:
            raise BudgetExhaustedError(
                f"Task cost budget exhausted (${self.cost_usd:.4f} >= ${self.max_cost_usd:.4f})"
            )

    def snapshot(self, agent_id: str | None = None) -> dict[str, Any]:
        return {
            **super().snapshot(agent_id),
            "cost_known": self.cost_known,
            "has_observed_cost": self.has_observed_cost,
            "max_cost_usd": self.max_cost_usd,
            "cost_usd": (
                self.usage_for(agent_id).cost_usd if agent_id is not None else self.cost_usd
            ),
        }

    def restore(self, snapshot: dict[str, Any], *, allow_cap_increase: bool = False) -> None:
        super().restore(snapshot, allow_cap_increase=allow_cap_increase)
        max_cost = snapshot.get("max_cost_usd")
        if max_cost is not None and not allow_cap_increase:
            self.max_cost_usd = (
                max_cost if self.max_cost_usd is None else min(max_cost, self.max_cost_usd)
            )
        snap_cost = snapshot.get("cost_usd")
        if snap_cost is not None:
            snap_calls_cost = sum(
                float((call.get("usage") or {}).get("cost_usd") or 0.0)
                for call in (snapshot.get("calls") or {}).values()
                if call.get("settled")
            )
            excess = max(0.0, float(snap_cost) - snap_calls_cost)
            self._cost_floor = max(self._cost_floor, excess)
        self._recompute_cost()
        self.cost_known &= snapshot.get("cost_known", True)
        self.has_observed_cost |= bool(snapshot.get("has_observed_cost")) or any(
            call.settled and call.usage.cost_usd > 0 for call in self._calls.values()
        )

    def account_interrupted_calls(self) -> None:
        # After process loss no live provider request can settle these reservations.
        # Keep their estimated usage billed, as the gateway does on a broken stream.
        for call in self._calls.values():
            if not call.settled:
                call.settled = True
                self.cost_known = False
        self._recompute_cost()

    def check(self) -> None:
        self._check_cost_cap()
        if not self.in_flight:
            super().check()

    def reserve(self, agent_id: str, prompt: int, output_limit: int) -> tuple[str, int]:
        self._check_cost_cap()
        try:
            reservation = super().reserve(agent_id, prompt, output_limit)
        except BudgetExhaustedError:
            if self.in_flight:
                raise _PendingSettlement(self.changed) from None
            raise
        self.in_flight += 1
        return reservation

    def settle(self, call_id: str, usage: TokenTotals) -> None:
        super().settle(call_id, usage)
        reported_cost = "cost_usd" in usage.model_fields_set
        self.cost_known &= reported_cost
        self.has_observed_cost |= reported_cost
        self._recompute_cost()
        self.in_flight -= 1
        self.changed.set()
        self.changed = asyncio.Event()

    def release(self, call_id: str) -> None:
        if call_id in self._calls:
            was_unsettled = not self._calls[call_id].settled
            super().release(call_id)
            if was_unsettled:
                self.in_flight = max(0, self.in_flight - 1)
                self.changed.set()
                self.changed = asyncio.Event()


class AuditGateway(LLMGateway):
    async def stream(
        self,
        role: ModelRole,
        agent_id: str,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | dict[str, Any] | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncGenerator[dict[str, Any], None]:
        while True:
            self._check_cancelled()
            try:
                async with aclosing(
                    super().stream(
                        role,
                        agent_id,
                        messages,
                        tools=tools,
                        tool_choice=tool_choice,
                        temperature=temperature,
                        max_tokens=max_tokens,
                        reasoning_effort=reasoning_effort,
                    )
                ) as response:
                    async for chunk in response:
                        yield chunk
                return
            except _PendingSettlement as pending:
                # Only a failed reservation is retried. No provider call has started.
                await pending.event.wait()
