import os
from urllib.parse import urlsplit

from tornado.web import HTTPError
from tornado.websocket import WebSocketHandler

from .base import workers


def _origin_key(value):
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in ('http', 'https') or not parsed.hostname:
            return None
        if parsed.username is not None or parsed.path not in ('', '/') or parsed.query or parsed.fragment:
            return None
        port = parsed.port
    except ValueError:
        return None

    if port is None:
        port = 443 if parsed.scheme == 'https' else 80
    return parsed.scheme, parsed.hostname, port


_ALLOWED_ORIGINS = {
    origin
    for value in os.environ.get('WSSH_ALLOWED_ORIGINS', '').split(',')
    if (origin := _origin_key(value.strip())) is not None
}


class WebsocketHandler(WebSocketHandler):
    worker = None

    def prepare(self):
        # Enforce WSSH's origin policy even when Tornado skips check_origin.
        origin = self.request.headers.get('Origin', self.request.headers.get('Sec-WebSocket-Origin'))
        if origin is not None and not self.check_origin(origin):
            raise HTTPError(403, reason='Cross-origin WebSocket connection refused.')

    def check_origin(self, origin):
        supplied = _origin_key(origin)
        expected = _origin_key(f'{self.request.protocol}://{self.request.host}')
        return supplied is not None and (supplied == expected or supplied in _ALLOWED_ORIGINS)

    def open(self):
        worker = workers.get(self.get_argument('id', None))
        if (worker is None or worker.handler is not None
                or self.get_cookie('_xsrf') != worker.browser_cookie):
            self.close(code=1008, reason='Invalid or expired session.')
            return

        self.set_nodelay(True)
        self.worker = worker
        worker.attach(self)

    async def on_message(self, message):
        if self.worker is not None:
            await self.worker.send_to_session(message)

    def on_close(self):
        worker = self.worker
        self.worker = None
        if worker is not None:
            worker.close()
