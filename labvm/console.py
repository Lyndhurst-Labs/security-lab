"""Serial-console access: a terminal-output filter, scripted commands and the shell.

Everything read from the console is produced by the guest, which is assumed to be
hostile. Bytes shown on the user's terminal go through TermFilter first."""
import base64
import os
import re
import secrets
import select
import sys
import termios
import time
import tty

from .core import Busy, LabError, flocked, instance_dir

DETACH = 0x1d   # Ctrl-]
# Restore what a guest could have changed, and stop anything that reports input.
RESET = (b'\x1b[0m\x1b[?25h\x1b[?7h\x1b[?1049l\x1b[?47l\x1b[?2004l\x1b[?1l\x1b>\x1b[4l'
         b'\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1004l\x1b[?1006l\x1b(B\x1b)B\x0f\x1b7\x1b[r\x1b8\r\n')
SAFE_C0 = {0x07, 0x08, 0x09, 0x0a, 0x0d}
SAFE_ESC = set(b'78DEMHc=>')
SAFE_CSI = set(b'@ABCDEFGHIJKLMPSTXZ`adefgmrsu')   # cursor, erase, edit, scroll, SGR
SAFE_MODES = {b'1', b'7', b'12', b'25', b'47', b'1047', b'1048', b'1049', b'2004'}
STRING_START = set(b']P_^X')   # OSC, DCS, APC, PM, SOS: dropped with their payload
MAX_CSI, MAX_STRING, MAX_READ = 64, 1 << 16, 1 << 20


class TermFilter:
    """Stateful allowlist filter for untrusted terminal output.

    Drops OSC/DCS/APC/PM/SOS strings (OSC 52 writes the clipboard), raw and
    UTF-8-encoded C1 controls, ESC/CSI sequences that make the terminal answer
    (DSR, DA, DECRQM, window reports...), mouse/focus reporting modes, and
    invalid UTF-8. Sequences may be split across feed() calls."""

    def __init__(self):
        self.state, self.seq, self.dropped, self.need = 'text', bytearray(), 0, 0

    def feed(self, data):
        out = bytearray()
        for b in data:
            self._byte(b, out)
        return bytes(out)

    def _byte(self, b, out):
        st = self.state
        if st == 'utf8':
            if not 0x80 <= b <= 0xbf:      # truncated sequence: drop it, reprocess b
                self.state = 'text'
                return self._byte(b, out)
            self.seq.append(b)
            if len(self.seq) < self.need:
                return
            self.state = 'text'
            try:
                ch = bytes(self.seq).decode('utf-8')    # strict: no overlongs/surrogates
            except UnicodeDecodeError:
                return
            if not 0x80 <= ord(ch) <= 0x9f:             # UTF-8 encoded C1 control
                out += self.seq
            return
        if st == 'esc':
            self.state = 'text'
            if b == 0x5b:
                self.state, self.seq = 'csi', bytearray()
            elif b in STRING_START:
                self.state, self.dropped = 'string', 0
            elif b in (0x28, 0x29):
                self.state, self.seq = 'charset', bytearray([b])
            elif b == 0x1b:
                self.state = 'esc'
            elif b in SAFE_ESC:
                out += bytes([0x1b, b])
            elif b < 0x20 or b > 0x7e:
                self._byte(b, out)
            return
        if st == 'charset':
            self.state = 'text'
            if b in b'0AB':
                out += bytes([0x1b, self.seq[0], b])
            return
        if st in ('csi', 'csi-drop'):
            if 0x40 <= b <= 0x7e:
                self.state = 'text'
                if st == 'csi' and self._csi_ok(bytes(self.seq), b):
                    out += b'\x1b[' + self.seq + bytes([b])
            elif 0x20 <= b <= 0x3f:
                if st == 'csi':
                    self.seq.append(b)
                    if len(self.seq) > MAX_CSI:
                        self.state, self.seq = 'csi-drop', bytearray()
            else:                        # control/8-bit byte aborts the sequence
                self.state = 'text'
                self._byte(b, out)
            return
        if st in ('string', 'string-esc'):
            self.dropped += 1
            if st == 'string-esc' and b != 0x5c:
                self.state = 'esc'       # ESC + anything else ends the string
                return self._byte(b, out)
            if b in (0x07, 0x18, 0x1a) or st == 'string-esc' or self.dropped > MAX_STRING:
                self.state = 'text'
            elif b == 0x1b:
                self.state = 'string-esc'
            return
        # plain text
        if 0x20 <= b <= 0x7e or b in SAFE_C0:
            out.append(b)
        elif b == 0x1b:
            self.state = 'esc'
        elif 0xc2 <= b <= 0xf4:
            self.state, self.seq, self.need = 'utf8', bytearray([b]), 2 if b < 0xe0 else 3 if b < 0xf0 else 4
        # everything else (other C0, DEL, raw 8-bit C1, stray continuation bytes) is dropped

    @staticmethod
    def _csi_ok(params, final):
        if final in b'hl':
            if params.startswith(b'?'):
                return all(m in SAFE_MODES for m in params[1:].split(b';'))
            return params == b'4'
        if final not in SAFE_CSI:
            return False
        pattern = rb'[0-9;:]*' if final == ord('m') else rb'[0-9]*' if final in b'ST' else rb'[0-9;]*'
        return re.fullmatch(pattern, params) is not None


def open_pty(path):
    if not re.fullmatch(r'/dev/ttys[0-9]{3,4}', path or ''):
        raise LabError(f'unexpected console path {path!r}')
    fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    mode = termios.tcgetattr(fd)
    mode[0] &= ~(termios.BRKINT | termios.ICRNL | termios.INPCK | termios.ISTRIP | termios.IXON)
    mode[1] &= ~termios.OPOST
    mode[3] &= ~(termios.ECHO | termios.ICANON | termios.IEXTEN | termios.ISIG)
    termios.tcsetattr(fd, termios.TCSANOW, mode)   # TCSAFLUSH would discard queued guest output
    return fd


def write_all(fd, data, timeout=30):
    end = time.time() + timeout
    while data:
        if time.time() > end:
            raise TimeoutError('console write timed out')
        select.select([], [fd], [], 0.5)
        try:
            data = data[os.write(fd, data):]
        except BlockingIOError:
            pass


def console_lock(name):
    return flocked(instance_dir(name, must_exist=True) / 'console.lock')


class Session:
    """Run commands on the guest's root shell; caller must hold the console lock."""

    def __init__(self, pty):
        self.fd = open_pty(pty)

    def close(self):
        os.close(self.fd)

    def read(self, timeout, until=None):
        buf, end = b'', time.time() + timeout
        while time.time() < end:
            r, _, _ = select.select([self.fd], [], [], 0.1)
            if r:
                try:
                    chunk = os.read(self.fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    raise LabError('console closed')
                buf = (buf + chunk)[-MAX_READ:]   # a flooding guest cannot exhaust host memory
                if until and until.search(buf):
                    return buf
            elif until is None and buf:
                return buf
        return buf

    def run(self, cmd, timeout=30):
        """Return (exit status, output) of `cmd`; raises TimeoutError without a fresh marker."""
        nonce = secrets.token_hex(8)
        drain_end = time.time() + 2
        while self.read(0.3) and time.time() < drain_end:
            pass                        # discard stale output, bounded
        write_all(self.fd, b'\x03\x15\r')
        self.read(0.3)
        # Markers are split with '' so the echoed command line cannot match them.
        line = (f"stty -echo 2>/dev/null; echo LAB-B''EGIN-{nonce}; {{ {cmd}\n}}; "
                f"echo LAB-E''ND-{nonce} $?; stty echo 2>/dev/null\n")
        write_all(self.fd, line.replace('\n', '\r').encode())
        pat = re.compile(rb'LAB-BEGIN-' + nonce.encode() + rb'\r?\n(.*?)LAB-END-' + nonce.encode()
                         + rb' (\d+)\r?\n', re.S)
        m = pat.search(self.read(timeout, pat))
        if not m:
            raise TimeoutError('no response from guest shell')
        return int(m.group(2)), m.group(1).decode('utf-8', 'replace').replace('\r', '')

    def run_script(self, script, args='', timeout=120):
        b64 = base64.encodebytes(script).decode()
        cmd = f"base64 -d > /run/lab-script <<'__LABEOF__'\n{b64}__LABEOF__\nsh /run/lab-script {args}"
        return self.run(cmd, timeout)


def run_cmd(name, pty, cmd, timeout=30):
    with console_lock(name):
        s = Session(pty)
        try:
            return s.run(cmd, timeout)
        finally:
            s.close()


def wait_ready(name, pty, timeout=180):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if run_cmd(name, pty, 'true', 5)[0] == 0:
                return True
        except (TimeoutError, Busy):
            time.sleep(1)
    return False


def shell(name, pty):
    if not os.isatty(0) or not os.isatty(1):
        raise LabError('shell needs an interactive terminal')
    with console_lock(name):
        fd, old, flt = open_pty(pty), termios.tcgetattr(0), TermFilter()
        size = os.get_terminal_size(1)
        sys.stdout.write(f'[{name}: serial console, guest output filtered. Ctrl-] detaches. Press Enter.]\n'
                         f'[the guest cannot see your window size; to set it, type: '
                         f'stty rows {size.lines} cols {size.columns}]\n')
        sys.stdout.flush()
        try:
            tty.setraw(0, termios.TCSANOW)
            _pump(fd, flt)
        finally:
            termios.tcsetattr(0, termios.TCSADRAIN, old)
            os.write(1, RESET)
            termios.tcflush(0, termios.TCIFLUSH)   # nothing typed is left for the host shell
            os.close(fd)
    print(f'[detached from {name}]')


def _pump(fd, flt):
    while True:
        r, _, _ = select.select([0, fd], [], [])
        if 0 in r:
            data = os.read(0, 4096)
            if not data:
                return
            if DETACH in data:
                write_all(fd, data[:data.index(DETACH)])
                return
            write_all(fd, data)
        if fd in r:
            try:
                data = os.read(fd, 65536)
            except BlockingIOError:
                continue
            except OSError:
                data = b''
            if not data:
                os.write(1, b'\r\n[console closed: VM stopped]\r\n')
                return
            out = flt.feed(data)
            while out:
                out = out[os.write(1, out):]
