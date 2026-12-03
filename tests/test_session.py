"""Exercise the browser session handoff against a loopback SSH peer."""

import asyncio
import json
import os
import socket
import unittest
from contextlib import suppress
from http.cookies import SimpleCookie
from pathlib import Path
from unittest.mock import patch

import paramiko
from tornado.httpclient import HTTPClientError, HTTPRequest
from tornado.testing import AsyncHTTPTestCase, gen_test
from tornado.websocket import websocket_connect

from app import create_app
from app.handlers.base import ip_limiter, workers
from app.handlers.http import HttpHandler
from app.handlers.websocket import _origin_key
from app.session_worker import _open_target_socket, _VerifyFingerprint, _validate_port


USERNAME = 'wssh-test'
PASSWORD = 'synthetic-\u0142'
TERMINAL_TEXT = 'message through the session worker \u0142\n' * 12000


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


def serve_echo(listener, host_key):
    connection, _ = listener.accept()
    with connection, paramiko.Transport(connection) as transport:
        transport.add_server_key(host_key)
        transport.start_server(server=EchoServer())
        channel = transport.accept(timeout=5)
        if channel is None:
            raise RuntimeError('SSH client did not open a channel.')
        try:
            channel.settimeout(5)
            while data := channel.recv(4096):
                channel.sendall(data)
        finally:
            # The client may close the transport as we acknowledge channel EOF.
            with suppress(EOFError, OSError):
                channel.close()


class SessionTest(AsyncHTTPTestCase):
    def get_app(self):
        return create_app({
            'xsrf_cookies': True,
            'template_path': str(Path(__file__).resolve().parents[1] / 'views'),
        })

    @gen_test(timeout=5)
    async def test_websocket_checks_the_origin_scheme(self):
        uri = self.get_url('/ws').replace('http://', 'ws://', 1)
        origin = self.get_url('/').rstrip('/').replace('http://', 'https://', 1)
        with self.assertRaises(HTTPClientError) as response:
            await websocket_connect(HTTPRequest(uri, headers={'Origin': origin}))
        self.assertEqual(response.exception.code, 403)

    async def browser_headers(self):
        page = await self.http_client.fetch(self.get_url('/'))
        cookie = SimpleCookie(page.headers['Set-Cookie'])['_xsrf']
        return {
            'Cookie': f'_xsrf={cookie.value}',
            'X-XSRFToken': cookie.value,
            'Origin': self.get_url('/').rstrip('/'),
        }

    async def post(self, body, headers):
        response = await self.http_client.fetch(
            self.get_url('/'), method='POST', body=body, headers=headers, request_timeout=8,
        )
        return json.loads(response.body)

    @gen_test(timeout=15)
    async def test_streams_a_large_paste_and_output_for_the_owning_browser(self):
        owner = await self.browser_headers()
        other = await self.browser_headers()
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            listener.settimeout(5)
            host_key = paramiko.RSAKey.generate(2048)
            echo = asyncio.create_task(asyncio.to_thread(serve_echo, listener, host_key))
            try:
                await self.check_terminal(listener.getsockname()[1], host_key, owner, other)
            finally:
                await echo

    async def check_terminal(self, port, host_key, owner, other):
        with patch.dict(os.environ, {'WSSH_ALLOW_PRIVATE_TARGETS': '1'}):
            result = await self.post(json.dumps({
                'hostname': '127.0.0.1', 'port': port,
                'username': USERNAME, 'password': PASSWORD,
                'hostKeyFingerprint': host_key.fingerprint,
            }, ensure_ascii=False).encode('utf-8'), owner)
        self.assertIsNotNone(result['id'], result['status'])

        uri = self.get_url('/ws?id=' + result['id']).replace('http://', 'ws://', 1)
        rejected = await websocket_connect(HTTPRequest(uri, headers=other, connect_timeout=5))
        try:
            self.assertIsNone(await asyncio.wait_for(rejected.read_message(), timeout=5))
            self.assertEqual(rejected.close_code, 1008)
        finally:
            rejected.close()

        process = workers[result['id']].process
        websocket = await websocket_connect(HTTPRequest(uri, headers=owner, connect_timeout=5))
        expected = TERMINAL_TEXT.encode('utf-8')
        try:
            await websocket.write_message(json.dumps({'data': TERMINAL_TEXT}))
            output = bytearray()
            while len(output) < len(expected) or not output.endswith(expected):
                frame = await asyncio.wait_for(websocket.read_message(), timeout=5)
                self.assertIsInstance(frame, bytes)
                output.extend(frame)
                self.assertLessEqual(len(output), len(expected) + 512)
            banner, _, terminal_output = output.partition(b'\r\n\r\n')
            self.assertIn(host_key.fingerprint.encode('ascii'), banner)
            self.assertEqual(terminal_output, expected)
        finally:
            websocket.close()
            await asyncio.wait_for(process.wait(), timeout=5)

    @gen_test(timeout=10)
    async def test_worker_reports_invalid_input_and_releases_the_connection_slot(self):
        headers = await self.browser_headers()
        result = await self.post(b'not-json', headers)
        self.assertEqual(result, {'id': None, 'status': 'invalid request body'})
        self.assertEqual(ip_limiter.count('127.0.0.1'), 0)

    @gen_test(timeout=10)
    async def test_worker_timeout_has_a_message_and_releases_the_connection_slot(self):
        headers = await self.browser_headers()
        with patch.object(HttpHandler, '_spawn_session', side_effect=asyncio.TimeoutError):
            result = await self.post(b'{}', headers)
        self.assertEqual(result, {'id': None, 'status': 'The SSH connection timed out.'})
        self.assertEqual(ip_limiter.count('127.0.0.1'), 0)


class ConnectionPolicyTest(unittest.TestCase):
    def test_ssh_port_must_be_a_whole_number(self):
        self.assertEqual(_validate_port(' 22 '), 22)
        for invalid in (True, 22.5, '2.5', 0, 65536):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                _validate_port(invalid)

    def test_fingerprint_must_match_the_trusted_host_key(self):
        key = paramiko.RSAKey.generate(2048)
        _VerifyFingerprint(key.fingerprint).missing_host_key(None, 'example.test', key)
        with self.assertRaisesRegex(ValueError, 'expected fingerprint'):
            _VerifyFingerprint('SHA256:different').missing_host_key(None, 'example.test', key)

    def test_public_address_policy_rejects_shared_addresses(self):
        addresses = [(socket.AF_INET, socket.SOCK_STREAM, 0, '', ('100.64.0.1', 22))]
        with patch.dict(os.environ, {'WSSH_ALLOW_PRIVATE_TARGETS': '0'}):
            with patch('app.session_worker.socket_mod.getaddrinfo', return_value=addresses):
                with self.assertRaisesRegex(ValueError, 'Target host not allowed'):
                    _open_target_socket('example.test', 22)

    def test_socket_connects_to_the_address_selected_by_resolution(self):
        address = ('203.0.113.9', 22)
        addresses = [(socket.AF_INET, socket.SOCK_STREAM, 0, '', address)]
        with (
            patch.dict(os.environ, {'WSSH_ALLOW_PRIVATE_TARGETS': '1'}),
            patch('app.session_worker.socket_mod.getaddrinfo', return_value=addresses) as resolver,
            patch('app.session_worker.socket_mod.socket') as socket_factory,
        ):
            self.assertIs(_open_target_socket('example.test', 22), socket_factory.return_value)
        resolver.assert_called_once_with('example.test', 22, type=socket.SOCK_STREAM)
        socket_factory.return_value.connect.assert_called_once_with(address)

    def test_origin_includes_scheme_and_normalises_the_default_port(self):
        self.assertEqual(_origin_key('https://example.test'), _origin_key('https://example.test:443'))
        self.assertNotEqual(_origin_key('http://example.test'), _origin_key('https://example.test'))
        self.assertIsNone(_origin_key('null'))
