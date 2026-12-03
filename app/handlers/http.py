import asyncio
import base64
import json
import logging
import socket as socket_mod
import sys
import uuid

import tornado

from ..worker import Worker
from .base import (BaseHandler, MAX_SESSIONS_PER_IP, ip_limiter, recycle,
                   workers)


audit = logging.getLogger('wssh.audit')


class HttpHandler(BaseHandler):
    """Spawns a per-session SSH subprocess and hands a SessionProxy
    (``app.worker.Worker``) to the WebSocket handler."""


    async def _spawn_session(self, body_bytes):
        """Start the SSH subprocess with one end of a connected socket pair."""
        worker_id = uuid.uuid4().hex
        proxy_socket, worker_socket = socket_mod.socketpair()
        proc = None
        try:
            with worker_socket:
                on_windows = sys.platform == 'win32'
                # POSIX passes the descriptor at launch. Windows needs the
                # child's PID to duplicate its end of the socket.
                socket_arg = 'shared' if on_windows else str(worker_socket.fileno())
                socket_options = {} if on_windows else {'pass_fds': (worker_socket.fileno(),)}
                proc = await asyncio.create_subprocess_exec(
                    sys.executable, '-m', 'app.session_worker', socket_arg,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    **socket_options,
                )
                try:
                    if on_windows:
                        shared_socket = base64.b64encode(worker_socket.share(proc.pid))
                        proc.stdin.write(shared_socket + b'\n')
                    proc.stdin.write(body_bytes)
                    await proc.stdin.drain()
                finally:
                    proc.stdin.close()

            status_line = await proc.stdout.readline()
            if not status_line:
                raise ValueError('Session worker exited before reporting status.')
            try:
                status = json.loads(status_line)
            except (ValueError, TypeError):
                raise ValueError('Session worker returned invalid status.')
            if status.get('status') != 'ok':
                raise ValueError(status.get('reason') or 'Session worker failed.')

            proxy_socket.setblocking(False)
            return worker_id, proxy_socket, proc
        except BaseException:
            proxy_socket.close()
            if proc is not None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.wait()
            raise


    def get(self):
        """Renders the connection page. Touches ``self.xsrf_token`` so
        Tornado issues the ``_xsrf`` cookie that the JS reads back into
        the X-XSRFToken header."""

        self.xsrf_token  # noqa: B018
        self.render('index.html')


    async def post(self):
        """Spawns a session worker for the supplied credentials and
        registers the resulting Worker proxy in the active sessions map.
        Logs the attempt to the audit log (without credentials)."""

        body_bytes = self.request.body
        client_ip = self.request.remote_ip

        # Best-effort metadata extraction for the audit log only — never
        # touches the password or key. If JSON is malformed the audit
        # entry will say "?".
        target = user = auth = '?'
        try:
            meta = json.loads(body_bytes)
            if isinstance(meta, dict):
                target = '{}:{}'.format(meta.get('hostname', '?'), meta.get('port', '?'))
                user = meta.get('username', '?')
                auth = 'key' if (isinstance(meta.get('privateKey'), str)
                                 and meta['privateKey'].strip()) else 'password'
        except (ValueError, TypeError):
            pass
        meta = None  # release reference

        # Per-IP concurrency check happens before we burn the cost of
        # spawning a subprocess and resolving DNS.
        if not ip_limiter.has_capacity(client_ip):
            body_bytes = None
            status = 'Concurrent connection limit reached ({} per IP).'.format(
                MAX_SESSIONS_PER_IP)
            audit.info('connect ip=%s target=%s user=%s auth=%s status=fail reason=%r',
                       client_ip, target, user, auth, status)
            self.write(dict(id=None, status=status))
            return

        # Acquire the slot pre-spawn; release on failure. On success it's
        # held by the Worker and released in its close().
        ip_limiter.acquire(client_ip)

        worker_id = None
        status = None
        try:
            worker_id, sock, proc = await self._spawn_session(body_bytes)
        except Exception as e:  # noqa: BLE001
            status = str(e)
            ip_limiter.release(client_ip)
        finally:
            # Drop our reference to the credential-bearing body bytes.
            body_bytes = None

        if worker_id is not None:
            worker = Worker(worker_id, sock, proc, target, client_ip)
            workers[worker_id] = worker
            tornado.ioloop.IOLoop.current().call_later(3, recycle, worker)

        if status:
            audit.info('connect ip=%s target=%s user=%s auth=%s status=fail reason=%r',
                       client_ip, target, user, auth, status)
        else:
            audit.info('connect ip=%s target=%s user=%s auth=%s status=ok worker=%s',
                       client_ip, target, user, auth, worker_id)

        self.write(dict(id=worker_id, status=status))
