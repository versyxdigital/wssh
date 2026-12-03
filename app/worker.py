import asyncio
import time
from contextlib import suppress

from tornado.ioloop import IOLoop
from tornado.iostream import IOStream, StreamClosedError
from tornado.websocket import WebSocketClosedError

from .handlers.base import ip_limiter, workers


async def _reap_process(process):
    """Give the worker time to close SSH after its IPC stream reaches EOF."""
    try:
        await asyncio.wait_for(process.wait(), timeout=2)
    except asyncio.TimeoutError:
        with suppress(ProcessLookupError):
            process.kill()
        await process.wait()


class Worker:
    """Bridge one browser WebSocket to a per-session SSH subprocess."""

    def __init__(self, worker_id, sock, process, client_ip, browser_cookie):
        self.id = worker_id
        self.stream = IOStream(sock)
        self.process = process
        self.client_ip = client_ip
        self.browser_cookie = browser_cookie
        self.handler = None
        self.created_at = time.monotonic()
        self.last_activity_at = self.created_at

    def attach(self, handler):
        self.handler = handler
        IOLoop.current().spawn_callback(self._forward_output, handler)

    async def _forward_output(self, handler):
        try:
            while True:
                data = await self.stream.read_bytes(4096, partial=True)
                self.last_activity_at = time.monotonic()
                await handler.write_message(data, binary=True)
        except (StreamClosedError, WebSocketClosedError):
            pass
        finally:
            self.close()

    async def send_to_session(self, message):
        """Wait for the worker to take input before accepting another frame."""
        if isinstance(message, str):
            message = message.encode('utf-8')
        self.last_activity_at = time.monotonic()
        try:
            await self.stream.write(message + b'\n')
        except StreamClosedError:
            self.close()

    def close(self):
        if self.client_ip is None:
            return

        workers.pop(self.id, None)
        ip_limiter.release(self.client_ip)
        self.client_ip = None
        self.stream.close()

        handler = self.handler
        self.handler = None
        if handler is not None:
            handler.close()

        IOLoop.current().spawn_callback(_reap_process, self.process)
