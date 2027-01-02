import asyncio
import threading
from collections.abc import Callable
from typing import Any, ParamSpec, TypeVar

_P = ParamSpec("_P")
_R = TypeVar("_R")


async def _join_operation(operation: asyncio.Task[Any]) -> None:
    """Wait uninterruptibly until a worker-thread task finishes."""
    while not operation.done():
        try:
            await asyncio.shield(operation)
        except asyncio.CancelledError:
            pass
        except BaseException:
            break
    if operation.done() and not operation.cancelled():
        operation.exception()


async def prepare_in_thread(  # noqa: UP047  # mypy targets Python 3.11 (PEP 695 requires 3.12+)
    func: Callable[..., _R],
    *args: Any,
    cancel_check: Callable[[], bool] | None = None,
    **kwargs: Any,
) -> _R:
    """Join cancellable file preparation before the caller closes or removes its files."""
    stopped = threading.Event()

    def cancelled() -> bool:
        return stopped.is_set() or (cancel_check is not None and cancel_check())

    operation = asyncio.create_task(asyncio.to_thread(func, *args, **kwargs, cancel_check=cancelled))
    try:
        return await asyncio.shield(operation)
    except asyncio.CancelledError:
        stopped.set()
        await _join_operation(operation)
        raise


async def run_joined_in_thread(  # noqa: UP047  # mypy targets Python 3.11 (PEP 695 requires 3.12+)
    func: Callable[_P, _R], *args: _P.args, **kwargs: _P.kwargs
) -> _R:
    """Run a blocking callable in a thread and join it before unwinding on cancellation."""
    operation = asyncio.create_task(asyncio.to_thread(func, *args, **kwargs))
    try:
        return await asyncio.shield(operation)
    except asyncio.CancelledError:
        await _join_operation(operation)
        raise
