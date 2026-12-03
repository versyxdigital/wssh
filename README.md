<p align="center">
  <img src="assets/img/wssh-logo.svg" alt="wssh" width="280">
</p>

A small and simple web-based SSH client. Built with [Paramiko](https://www.paramiko.org/), [Tornado](https://www.tornadoweb.org/en/stable/), [XtermJS](https://xtermjs.org/) and [Alpine.js](https://alpinejs.dev/).

<p align="center">
  <img src="docs/wssh-login.png" alt="Login screen" width="49%">
  <img src="docs/wssh-htop.png" alt="Terminal session" width="49%">
</p>

## Trust & Security

> [!WARNING]
> Web-based SSH is a credential-harvesting nightmare by design. Proceed with caution.

wssh is designed to run on infrastructure **you control**. When you upload a
private key it's parsed in memory and held only for the duration of the SSH
session, it's never written to disk, never re-transmitted, and never logged. The SSH worker releases its credential references after connecting.

That said, you should treat any hosted instance the same way you'd treat any
SSH gateway: anyone with shell on the box can dump process memory or modify
the source. **Don't paste production keys into a wssh instance you don't
operate yourself.** For sensitive use, deploy your own copy from this
repository behind HTTPS with `WSSH_DEBUG=0`.

WSSH checks the server identity before authenticating. Enter the server's
`SHA256:…` fingerprint from a trusted source, or leave the field blank to use
the gateway account's `~/.ssh/known_hosts`.

Read [./docs/deployment-guide.md](./docs/deployment-guide.md) if you want to host
your own instance.

## Last successful connection

After the first terminal output arrives, WSSH saves the hostname, port,
username, password, and host key fingerprint for the most recent connection
in this browser's local storage. Select it from the dropdown to fill the form.
The password is stored as plaintext. Private keys and their passphrases stay
out of the saved entry. Clear this site's browser data to remove the entry.

## Installation

Requires Python 3.10 or newer and Node.js 22.12+ on the 22.x line or 24 or newer.

Clone the repository and create your venv:
```sh
$ git clone https://github.com/versyxdigital/wssh.git
$ cd wssh
$ python -m venv .venv
$ . .venv/bin/activate
```

Install Python dependencies:
```sh
$ pip install .
```

Install NPM dependencies:
```sh
$ npm ci
```

Build:
```sh
$ npm run build
```

Run:
```sh
$ python ssh.py --address=127.0.0.1 --port=4500
```

### Run on Windows

In PowerShell, from the checkout, create a virtual environment, build the
browser assets, and start WSSH on a loopback port that can be proxied over HTTPS:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
npm ci
npm run build
.\.venv\Scripts\python.exe ssh.py --address=127.0.0.1 --port=9001
```

WSSH still uses a subprocess for each SSH session on Windows. The Linux
deployment guide covers additional OS-level hardening for Linux deployments.

Run the loopback integration tests with `python -m unittest discover -s tests`
using the same virtual environment.

## Mock SSH

There is a tiny mock SSH server for UI testing available at [`mock_sshd.py`](./mock_sshd.py). It listens on `127.0.0.1:2222`, accepts any username/password, and bridges each session to a real local `/bin/bash`. The mock prints its host key fingerprint on startup.

Run it:
```sh
$ .venv/bin/python mock_sshd.py
```

In another terminal, start a loopback-only WSSH instance for this Linux test:

```sh
WSSH_ALLOW_PRIVATE_TARGETS=1 .venv/bin/python ssh.py --address=127.0.0.1 --port=9001
```

Open `http://127.0.0.1:9001` and connect to `127.0.0.1` on port `2222`
using test credentials and the SHA256 fingerprint printed by the mock.