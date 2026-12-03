"""Exercise the HTTP and WebSocket session handoff against a local SSH peer."""

import asyncio
import json
import os
import socket
from unittest.mock import patch

import paramiko
from tornado.testing import AsyncHTTPTestCase, gen_test
from tornado.websocket import websocket_connect

from app import create_app


USERNAME = 'wssh-test'
PASSWORD = 'synthetic-\u0142'
TERMINAL_TEXT = 'message through the session worker'


class EchoServer(paramiko.ServerInterface):
    def check_auth_password(self, username, password):
        if (username, password) == (USERNAME, PASSWORD):
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return (paramiko.OPEN_SUCCEEDED if kind == 'session'
                else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED)

    def check_channel_pty_request(self, channel, term, width, height,
                                  pixelwidth, pixelheight, modes):
        return True

    def check_channel_shell_request(self, channel):
        return True


def serve_echo(listener):
    connection, _ = listener.accept()
    with connection, paramiko.Transport(connection) as transport:
        transport.add_server_key(paramiko.RSAKey.generate(2048))
        transport.start_server(server=EchoServer())
        channel = transport.accept(timeout=5)
        if channel is None:
            raise RuntimeError('SSH client did not open a channel.')
        with channel:
            channel.settimeout(5)
            data = channel.recv(4096)
            channel.sendall(data)
            channel.recv(1)  # Wait for WSSH to close the underlying session.


class SessionTest(AsyncHTTPTestCase):
    def get_app(self):
        return create_app({})

    @gen_test(timeout=15)
    async def test_opens_and_bridges_an_ssh_session(self):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            listener.settimeout(5)
            echo = asyncio.create_task(asyncio.to_thread(serve_echo, listener))
            try:
                await self.check_terminal(listener.getsockname()[1])
            finally:
                await echo

    async def check_terminal(self, port):
        with patch.dict(os.environ, {'WSSH_ALLOW_PRIVATE_TARGETS': '1'}):
            response = await self.http_client.fetch(
                self.get_url('/'), method='POST', request_timeout=8,
                body=json.dumps({
                    'hostname': '127.0.0.1', 'port': port,
                    'username': USERNAME, 'password': PASSWORD,
                }, ensure_ascii=False).encode('utf-8'),
            )
        result = json.loads(response.body)
        self.assertIsNotNone(result['id'], result['status'])

        uri = self.get_url('/ws?id=' + result['id']).replace('http://', 'ws://', 1)
        websocket = await websocket_connect(uri, connect_timeout=5)
        try:
            await websocket.write_message(json.dumps({'data': TERMINAL_TEXT}))
            output = b''
            while TERMINAL_TEXT.encode() not in output:
                frame = await asyncio.wait_for(websocket.read_message(), timeout=5)
                self.assertIsInstance(frame, bytes)
                output += frame
        finally:
            websocket.close()

    @gen_test(timeout=10)
    async def test_worker_reports_invalid_input(self):
        response = await self.http_client.fetch(
            self.get_url('/'), method='POST', body=b'not-json', request_timeout=8,
        )
        self.assertEqual(
            json.loads(response.body),
            {'id': None, 'status': 'invalid request body'},
        )
