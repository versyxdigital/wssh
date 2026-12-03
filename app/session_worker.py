"""Per-session SSH subprocess.

Spawned by the main Tornado process for every accepted POST /. Owns one
SSH connection in its own address space — the main process never sees the
credentials beyond the brief window where it pipes the raw POST body
through this process's stdin.

CLI:
    python -m app.session_worker <socket_fd|shared>

Stdin (closed by parent after writing):
    With 'shared', one base64 line containing the duplicated Windows socket.
    Then a single JSON object:
        {"hostname": "...", "port": "22", "username": "...",
         "password": "...", "privateKey": "...", "hostKeyFingerprint": "SHA256:..."}

Stdout (one line, then the worker switches to socket mode):
    {"status": "ok"}                          - SSH connected
    {"status": "error", "reason": "..."}     - failed; process exits non-zero

After "ok", the worker bridges bytes over its end of the socket pair:

    Inbound  (main → worker), one JSON envelope per line:
        {"data":   "..."}                    - terminal stdin
        {"resize": [cols, rows]}             - PTY window-change

    Outbound (worker → main): raw bytes (terminal stdout). Main wraps them
        in a binary WebSocket frame.

Either side closing the socket ends the session and the subprocess exits.
"""

import base64
import io
import ipaddress
import json
import os
import socket as socket_mod
import sys
import threading
from contextlib import suppress

import paramiko


class _VerifyFingerprint(paramiko.MissingHostKeyPolicy):
    """Verify a fingerprint supplied by the user before authenticating."""

    def __init__(self, expected):
        self.expected = expected

    def missing_host_key(self, client, hostname, key):
        if key.fingerprint != self.expected:
            raise ValueError('The SSH host key does not match the expected fingerprint.')


def _open_target_socket(hostname, port):
    # Connect using the same addresses that we validate.
    allow_private = os.environ.get('WSSH_ALLOW_PRIVATE_TARGETS', '').lower() in ('1', 'true', 'yes')
    try:
        addresses = socket_mod.getaddrinfo(hostname, port, type=socket_mod.SOCK_STREAM)
    except (socket_mod.gaierror, UnicodeError) as e:
        raise ValueError('Could not resolve the SSH hostname.') from e

    if not allow_private:
        for _, _, _, _, sockaddr in addresses:
            ip = ipaddress.ip_address(sockaddr[0])
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            if not ip.is_global or ip.is_multicast:
                raise ValueError('Target host not allowed. An SSH target must have a public address.')

    for family, kind, protocol, _, address in addresses:
        sock = socket_mod.socket(family, kind, protocol)
        try:
            sock.settimeout(6)
            sock.connect(address)
            return sock
        except OSError:
            sock.close()

    raise ValueError('Unable to connect to the SSH server.')


def _parse_private_key(text, password):
    """Try RSA → ECDSA → Ed25519 and return a paramiko key object."""

    pwd = password.encode('utf-8') if password else None
    for cls in (paramiko.RSAKey, paramiko.ECDSAKey, paramiko.Ed25519Key):
        try:
            return cls.from_private_key(io.StringIO(text), pwd)
        except paramiko.PasswordRequiredException:
            raise ValueError('A password is required to decrypt the private key.')
        except paramiko.SSHException:
            continue
    raise ValueError('Not a valid private key file or wrong password for '
                     'decrypting the private key.')


def _reply(obj):
    sys.stdout.write(json.dumps(obj) + '\n')
    sys.stdout.flush()


def _validate_port(value):
    if isinstance(value, str):
        value = value.strip()
    if type(value) is int or isinstance(value, str) and value.isascii() and value.isdecimal():
        port = int(value)
        if 0 < port < 65536:
            return port
    raise ValueError('Port must be a whole number between 1 and 65535.')


def _text_field(body, name):
    value = body.get(name, '')
    if not isinstance(value, str):
        raise ValueError(f'{name} must be text.')
    return value


def _connect(body):
    """Open and authenticate one verified SSH connection."""

    hostname = _text_field(body, 'hostname').strip()
    port = _validate_port(body.get('port', 22))
    username = _text_field(body, 'username')
    password = _text_field(body, 'password')
    fingerprint = _text_field(body, 'hostKeyFingerprint').strip()
    private_key_text = body.get('privateKey')
    if private_key_text is not None and not isinstance(private_key_text, str):
        raise ValueError('Private key must be text.')

    if not hostname or not username:
        raise ValueError('Hostname and username are required.')

    key = _parse_private_key(private_key_text, password) if private_key_text else None
    ssh = paramiko.SSHClient()
    if fingerprint:
        ssh.set_missing_host_key_policy(_VerifyFingerprint(fingerprint))
    else:
        ssh.load_system_host_keys()

    sock = _open_target_socket(hostname, port)
    try:
        ssh.connect(
            hostname, port=port, username=username, password=None if key else password,
            pkey=key, sock=sock, timeout=6, banner_timeout=6, auth_timeout=10,
            channel_timeout=6, allow_agent=False, look_for_keys=False,
        )
        return ssh, ssh.invoke_shell(term='xterm-256color')
    except BaseException:
        ssh.close()
        sock.close()
        raise


def _forward_input(client_sock, channel):
    try:
        with client_sock.makefile('rb') as input_stream:
            for line in input_stream:
                try:
                    message = json.loads(line)
                except (ValueError, TypeError):
                    continue
                if not isinstance(message, dict):
                    continue

                data = message.get('data')
                if isinstance(data, str):
                    channel.sendall(data.encode('utf-8'))
                elif 'resize' in message:
                    try:
                        width, height = map(int, message['resize'])
                    except (TypeError, ValueError, OverflowError):
                        continue
                    if 0 < width <= 0xffffffff and 0 < height <= 0xffffffff:
                        channel.resize_pty(width=width, height=height)
    except (OSError, EOFError, UnicodeError, paramiko.SSHException):
        pass
    finally:
        with suppress(EOFError, OSError, paramiko.SSHException):
            channel.close()


def _bridge(client_sock, channel):
    """Keep both directions flowing independently when either side is slow."""
    input_thread = threading.Thread(target=_forward_input, args=(client_sock, channel), daemon=True)
    input_thread.start()
    try:
        while data := channel.recv(4096):
            client_sock.sendall(data)
    except (OSError, EOFError, paramiko.SSHException):
        pass
    finally:
        with suppress(OSError):
            client_sock.shutdown(socket_mod.SHUT_RDWR)
        input_thread.join(timeout=1)


def _run_session(client_sock):
    raw = sys.stdin.buffer.read()
    try:
        body = json.loads(raw)
        if not isinstance(body, dict):
            raise ValueError
    except (ValueError, TypeError):
        _reply({'status': 'error', 'reason': 'invalid request body'})
        sys.exit(1)

    try:
        ssh, channel = _connect(body)
    except ValueError as e:
        _reply({'status': 'error', 'reason': str(e)})
        sys.exit(1)
    except Exception as e:  # noqa: BLE001
        _reply({'status': 'error', 'reason': str(e) or 'Connection failed.'})
        sys.exit(1)

    # Capture the metadata we need for the banner before clearing body
    # references (we don't want hostname to vanish with the password).
    hostname = body.get('hostname', '?')
    try:
        host_fp = ssh.get_transport().get_remote_server_key().fingerprint
    except Exception:  # noqa: BLE001
        host_fp = '<unavailable>'

    # Best-effort: drop credential references so the GC can reclaim the
    # strings sooner. Python doesn't guarantee zeroing, but holding fewer
    # live references narrows the post-connect leak window.
    body.clear()
    raw = None

    _reply({'status': 'ok'})

    # Show the identity that was verified during the handshake.
    banner = '\r\n\x1b[2m[wssh] connected to {} ({})\x1b[0m\r\n\r\n'.format(
        hostname, host_fp).encode('utf-8')
    try:
        client_sock.sendall(banner)
    except OSError:
        pass

    try:
        _bridge(client_sock, channel)
    finally:
        try:
            channel.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            ssh.close()
        except Exception:  # noqa: BLE001
            pass


def main():
    if len(sys.argv) != 2:
        _reply({'status': 'error', 'reason': 'usage: session_worker <socket_fd|shared>'})
        sys.exit(2)

    try:
        socket_arg = sys.argv[1]
        if socket_arg == 'shared':
            shared_socket = base64.b64decode(sys.stdin.buffer.readline().strip(), validate=True)
            client_sock = socket_mod.fromshare(shared_socket)
        else:
            client_sock = socket_mod.socket(fileno=int(socket_arg))
    except (OSError, ValueError):
        _reply({'status': 'error', 'reason': 'Could not attach to the parent socket.'})
        sys.exit(1)

    with client_sock:
        _run_session(client_sock)


if __name__ == '__main__':
    main()
