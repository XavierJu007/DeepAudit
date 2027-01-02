import asyncio
import threading


async def _join_operation(operation: asyncio.Task) -> None:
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


async def prepare_in_thread(func, *args, cancel_check=None, **kwargs):
    """Join cancellable file preparation before the caller closes or removes its files."""
    stopped = threading.Event()

    def cancelled():
        return stopped.is_set() or (cancel_check is not None and cancel_check())

    operation = asyncio.create_task(asyncio.to_thread(func, *args, **kwargs, cancel_check=cancelled))
    try:
        return await asyncio.shield(operation)
    except asyncio.CancelledError:
        stopped.set()
        await _join_operation(operation)
        raise


async def run_joined_in_thread(func, *args, **kwargs):
    """Run a blocking callable in a thread and join it before unwinding on cancellation."""
    operation = asyncio.create_task(asyncio.to_thread(func, *args, **kwargs))
    try:
        return await asyncio.shield(operation)
    except asyncio.CancelledError:
        await _join_operation(operation)
        raise
