import '../css/app.css';
import Alpine from 'alpinejs'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'

window.Alpine = Alpine
window.connectionManager = connectionManager

function getCookie(name) {
    const m = document.cookie.match(new RegExp('(?:^|; )' + name + '=([^;]*)'))
    return m ? decodeURIComponent(m[1]) : null
}

const LAST_CONNECTION_KEY = 'wssh:last-connection'
const savedFields = ['hostname', 'port', 'username', 'password', 'hostKeyFingerprint']

function loadLastConnection() {
    try {
        const saved = JSON.parse(localStorage.getItem(LAST_CONNECTION_KEY))
        if (saved && savedFields.every(field => typeof saved[field] === 'string')) {
            return Object.fromEntries(savedFields.map(field => [field, saved[field]]))
        }
    } catch {
        // The form remains usable if storage is blocked or corrupt.
    }
    return null
}

function connectionManager() {
    const connection = {
        hostname: '',
        port: '22',
        username: '',
        password: '',
        privateKey: null,
        hostKeyFingerprint: '',
    }

    return {
        connection,
        lastConnection: loadLastConnection(),

        state: {
            status: '',
            message: '',
            loading: null,
        },

        restoreLastConnection(event) {
            if (!event.target.value || !this.lastConnection) return
            Object.assign(this.connection, this.lastConnection, { privateKey: null })
            this.$refs.privateKey.value = ''
            event.target.value = ''
        },

        rememberConnection(details) {
            this.lastConnection = details
            try {
                localStorage.setItem(LAST_CONNECTION_KEY, JSON.stringify(details))
            } catch {
                // The connection can still be reused until this page closes.
            }
        },

        async initialize() {
            if (this.state.loading) return
            this.setStatus('ok', 'Requesting new connection.', true)

            const { hostname, port, username, password, privateKey, hostKeyFingerprint } = this.connection
            if (privateKey && privateKey.size > 16384) {
                this.setStatus('error', 'Your key size exceeds the maximum limit.')
                return
            }

            try {
                const response = await fetch('/', {
                    mode: 'same-origin',
                    credentials: 'same-origin',
                    method: 'POST',
                    body: JSON.stringify({
                        hostname, port, username, password, hostKeyFingerprint,
                        privateKey: privateKey ? await privateKey.text() : null,
                    }),
                    headers: {
                        'Content-Type': 'application/json',
                        'X-XSRFToken': getCookie('_xsrf') || '',
                    },
                })

                if (!response.ok) {
                    const message = response.status === 403
                        ? 'Reload the page before trying to connect again.'
                        : `WSSH returned HTTP ${response.status}. Try connecting again.`
                    this.setStatus('error', message)
                    return
                }

                const worker = await response.json()
                if (!worker.id) {
                    this.setStatus('error', worker.status || 'Could not start the SSH session.')
                    return
                }

                this.connection.password = ''
                this.connection.privateKey = null
                this.$refs.privateKey.value = ''
                this.connect(worker.id, {
                    hostname, port, username, hostKeyFingerprint,
                    password: privateKey ? '' : password,
                })
            } catch {
                this.setStatus('error', 'Could not start the connection. Try again.')
            }
        },

        showTerminal(visible) {
            this.$refs.container.style.display = visible ? 'none' : ''
            this.$refs.terminalWrapper.classList.toggle('is-hidden', !visible)
        },

        connect(workerId, details) {
            this.setStatus('ok', 'Opening the terminal.', true)

            const url = new URL('/ws', window.location.href)
            url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:'
            url.searchParams.set('id', workerId)
            const websocket = new WebSocket(url)
            websocket.binaryType = 'arraybuffer'
            let opened = false
            let saved = false

            const xterm = new Terminal({
                cursorBlink: true,
                fontFamily: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
                fontSize: 13,
                theme: {
                    background: '#09090b',
                    foreground: '#e4e4e7',
                    cursor: '#fafafa',
                    selectionBackground: 'rgba(255, 255, 255, 0.18)',
                },
            })

            const fitAddon = new FitAddon()
            xterm.loadAddon(fitAddon)

            const fit = () => {
                if (websocket.readyState === WebSocket.OPEN) {
                    fitAddon.fit()
                }
            }
            const resizeObserver = new ResizeObserver(fit)

            websocket.onopen = () => {
                opened = true
                this.showTerminal(true)
                xterm.open(this.$refs.terminal)
                xterm.focus()
                resizeObserver.observe(this.$refs.terminal)
                requestAnimationFrame(fit)
            }

            xterm.onData((data) => {
                if (websocket.readyState === WebSocket.OPEN) {
                    websocket.send(JSON.stringify({ data }))
                }
            })

            xterm.onResize(({ cols, rows }) => {
                if (websocket.readyState === WebSocket.OPEN) {
                    websocket.send(JSON.stringify({ resize: [cols, rows] }))
                }
            })

            websocket.onmessage = (message) => {
                if (!saved) {
                    this.rememberConnection(details)
                    saved = true
                }
                xterm.write(new Uint8Array(message.data))
            }

            websocket.onclose = (event) => {
                resizeObserver.disconnect()
                this.showTerminal(false)
                xterm.dispose()
                const failed = !opened || !event.wasClean || event.code === 1008
                this.setStatus(failed ? 'error' : 'ok',
                    event.reason || (failed ? 'The terminal connection closed unexpectedly.' : 'Connection closed.'))
                if (!failed) this.clearStatusAfter(6000)
            }
        },

        setStatus(status, message, loading = false) {
            if (this._statusTimer) {
                clearTimeout(this._statusTimer)
                this._statusTimer = null
            }
            this.state.status = status
            this.state.message = message
            this.state.loading = loading
        },

        clearStatusAfter(ms) {
            if (this._statusTimer) clearTimeout(this._statusTimer)
            this._statusTimer = setTimeout(() => {
                this.state.status = ''
                this.state.message = ''
                this._statusTimer = null
            }, ms)
        }
    }
}

Alpine.start()
