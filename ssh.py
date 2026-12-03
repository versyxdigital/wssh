import asyncio
import ipaddress
import logging
import os
import os.path
import secrets
import sys
from logging.handlers import RotatingFileHandler

from tornado.ioloop import PeriodicCallback
from tornado.options import define, options, parse_command_line
from app import create_app
from app.handlers.base import reaper


# Define base directory
base_dir = os.path.dirname(__file__)


# Define command-line options
define('address', default='127.0.0.1', help='Listen address for the application')
define('port', default=4500, help='Listen port for the application', type=int)


def _env_bool(name, default=False):
    return os.environ.get(name, '').lower() in ('1', 'true', 'yes') if name in os.environ else default


def _harden_process():
    """OS-level hardening that runs before we start serving:
       - disable core dumps so a crash can't write the SSH key to disk
       - skip anything that would need extra capabilities (mlockall etc.)
    """
    if sys.platform == 'win32':
        return

    import resource

    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):
        pass


def _setup_audit_logger():
    """Audit log records every connect attempt with ip / target / user /
    auth method / status - and never the password or key. Goes to a rotating
    file if WSSH_AUDIT_LOG is set, otherwise stderr (-> journald under
    systemd)."""
    log = logging.getLogger('wssh.audit')
    log.setLevel(logging.INFO)
    log.propagate = False
    if log.handlers:
        return
    fmt = logging.Formatter('%(asctime)s [audit] %(message)s',
                            datefmt='%Y-%m-%d %H:%M:%S')
    path = os.environ.get('WSSH_AUDIT_LOG')
    if path:
        handler = RotatingFileHandler(path, maxBytes=10_000_000, backupCount=10)
    else:
        handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(fmt)
    log.addHandler(handler)


def _trust_proxy_headers(address):
    """Accept forwarded addresses and schemes on a loopback listener."""
    if address.lower() == 'localhost':
        return True
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


async def run():
    """
    Starts the tornado application server and listens on the specified address and port.
    """

    # Parse command line arguments
    parse_command_line()

    _harden_process()
    _setup_audit_logger()

    # Set WSSH_COOKIE_SECRET for a stable Tornado cookie signing key.
    cookie_secret = os.environ.get('WSSH_COOKIE_SECRET') or secrets.token_hex(32)
    if not os.environ.get('WSSH_COOKIE_SECRET'):
        print('warning: WSSH_COOKIE_SECRET not set; using an ephemeral signing key',
              file=sys.stderr)

    app = create_app({
        'template_path': os.path.join(base_dir, 'public'),
        'static_path': os.path.join(base_dir, 'public'),
        'cookie_secret': cookie_secret,
        'xsrf_cookies': True,
        'websocket_ping_interval': 30,
        'debug': _env_bool('WSSH_DEBUG', False),
    })

    app.listen(
        options.port, options.address,
        xheaders=_trust_proxy_headers(options.address),
        max_body_size=128 * 1024,
    )

    # Periodic sweep that closes idle / over-aged sessions. 30s cadence is
    # fine - the cap thresholds are minutes-to-hours, not seconds.
    PeriodicCallback(reaper, 30_000).start()

    print("Listening on http://{}:{}".format(options.address, options.port))
    await asyncio.Event().wait()


if __name__ == '__main__':
    asyncio.run(run())
