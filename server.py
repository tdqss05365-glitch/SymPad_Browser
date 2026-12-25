"""SymPad PC Receiver Server (Hardened Ultra-Low-Latency Edition — Browser + Native App).

Security & Latency Features:
- Validates WebSocket Origin headers (blocks Cross-Site WebSocket Hijacking).
- Enforces per-session cryptographically random one-time token authentication.
- Supports `--usb-only` mode binding strictly to 127.0.0.1 (LAN inaccessible).
- Limits active controller sessions to 1 authenticated client at a time per transport
  (unauthenticated peers cannot disconnect an active session).
- Enforces 5s auth timeout and 256-byte stream limit on Raw TCP, 1024-byte cap on WS,
  sanitized ping payloads, and a bounded key allowlist.
- Windows direct `user32.SendInput` hardware scancode driver for layout-invariant keys
  (with automatic `pynput` fallback for JIS/US-specific symbols and macOS/Linux),
  `HIGH_PRIORITY_CLASS`, 1ms timer, `TCP_NODELAY`, and dual transport:
  WebSocket (port 8765) + Native Raw TCP (port 8766).
"""

import argparse
import asyncio
import hmac
import json
import secrets
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse
from aiohttp import web, WSMsgType
from pynput.keyboard import Controller, Key

DEFAULT_PORT = 8765
DEFAULT_RAW_PORT = 8766
RAW_AUTH_TIMEOUT_SEC = 5.0
RAW_LINE_LIMIT = 256
BASE_DIR = Path(__file__).resolve().parent
INDEX_PATH = BASE_DIR / "index.html"

pynput_keyboard = Controller()

SPECIAL_KEYS = {
    "space": Key.space,
    "enter": Key.enter,
    "shift": Key.shift,
    "ctrl": Key.ctrl,
    "alt": Key.alt,
    "tab": Key.tab,
    "esc": Key.esc,
    "backspace": Key.backspace,
    "caps": Key.caps_lock,
    "del": Key.delete,
    "up": Key.up,
    "down": Key.down,
    "left": Key.left,
    "right": Key.right,
    "f1": Key.f1,
    "f2": Key.f2,
    "f3": Key.f3,
    "f4": Key.f4,
    "f5": Key.f5,
    "f6": Key.f6,
    "f7": Key.f7,
    "f8": Key.f8,
    "f9": Key.f9,
    "f10": Key.f10,
    "f11": Key.f11,
    "f12": Key.f12,
}

# Bounded O(1) key allowlist (no unbounded dynamic insertion)
ALLOWED_CHARS = (
    "abcdefghijklmnopqrstuvwxyz0123456789"
    "-^\\@[;:],./=`'\"!#$%&()~|{}+*<>?_"
)
KEY_CACHE = dict(SPECIAL_KEYS)
for _ch in ALLOWED_CHARS:
    KEY_CACHE[_ch] = _ch


class FastKeyboardBackend:
    """Zero-allocation Windows SendInput scancode driver with pynput fallback."""

    def __init__(self) -> None:
        self.use_win32 = False
        self._down_inputs = {}
        self._up_inputs = {}
        self._send_input = None
        self._input_size = 0
        if sys.platform == "win32":
            self._init_win32()

    def _init_win32(self) -> None:
        try:
            import ctypes
            from ctypes import wintypes

            ULONG_PTR = ctypes.c_uint64 if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_uint32

            class MOUSEINPUT(ctypes.Structure):
                _fields_ = [
                    ("dx", wintypes.LONG),
                    ("dy", wintypes.LONG),
                    ("mouseData", wintypes.DWORD),
                    ("dwFlags", wintypes.DWORD),
                    ("time", wintypes.DWORD),
                    ("dwExtraInfo", ULONG_PTR),
                ]

            class KEYBDINPUT(ctypes.Structure):
                _fields_ = [
                    ("wVk", wintypes.WORD),
                    ("wScan", wintypes.WORD),
                    ("dwFlags", wintypes.DWORD),
                    ("time", wintypes.DWORD),
                    ("dwExtraInfo", ULONG_PTR),
                ]

            class HARDWAREINPUT(ctypes.Structure):
                _fields_ = [
                    ("uMsg", wintypes.DWORD),
                    ("wParamL", wintypes.WORD),
                    ("wParamH", wintypes.WORD),
                ]

            class _INPUT_UNION(ctypes.Union):
                _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT), ("hi", HARDWAREINPUT)]

            class INPUT(ctypes.Structure):
                _fields_ = [("type", wintypes.DWORD), ("union", _INPUT_UNION)]

            INPUT_KEYBOARD = 1
            KEYEVENTF_EXTENDEDKEY = 0x0001
            KEYEVENTF_KEYUP = 0x0002
            KEYEVENTF_SCANCODE = 0x0008

            user32 = ctypes.WinDLL("user32", use_last_error=True)
            map_vk = user32.MapVirtualKeyW
            map_vk.argtypes = [wintypes.UINT, wintypes.UINT]
            map_vk.restype = wintypes.UINT

            send_input = user32.SendInput
            send_input.argtypes = [wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int]
            send_input.restype = wintypes.UINT

            # Layout-invariant keys only (JIS/US-specific symbols fall back safely to pynput)
            vk_map = {
                "backspace": (0x08, False),
                "tab": (0x09, False),
                "enter": (0x0D, False),
                "shift": (0x10, False),
                "ctrl": (0x11, False),
                "alt": (0x12, False),
                "caps": (0x14, False),
                "esc": (0x1B, False),
                "space": (0x20, False),
                "left": (0x25, True),
                "up": (0x26, True),
                "right": (0x27, True),
                "down": (0x28, True),
                "del": (0x2E, True),
                "-": (0xBD, False),
                ",": (0xBC, False),
                ".": (0xBE, False),
                "/": (0xBF, False),
            }
            for i in range(1, 13):
                vk_map[f"f{i}"] = (0x6F + i, False)
            for c in "abcdefghijklmnopqrstuvwxyz":
                vk_map[c] = (ord(c.upper()), False)
            for c in "0123456789":
                vk_map[c] = (ord(c), False)

            for name, (vk, is_ext) in vk_map.items():
                sc = map_vk(vk, 0)
                if not sc:
                    continue
                base_flags = KEYEVENTF_SCANCODE | (KEYEVENTF_EXTENDEDKEY if is_ext else 0)
                down_inp = INPUT(
                    type=INPUT_KEYBOARD,
                    union=_INPUT_UNION(ki=KEYBDINPUT(wVk=0, wScan=sc, dwFlags=base_flags, time=0, dwExtraInfo=0)),
                )
                up_inp = INPUT(
                    type=INPUT_KEYBOARD,
                    union=_INPUT_UNION(
                        ki=KEYBDINPUT(wVk=0, wScan=sc, dwFlags=base_flags | KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)
                    ),
                )
                key_obj = KEY_CACHE.get(name)
                if key_obj is not None:
                    self._down_inputs[key_obj] = down_inp
                    self._up_inputs[key_obj] = up_inp

            self._send_input = send_input
            self._input_size = ctypes.sizeof(INPUT)
            self._byref = ctypes.byref
            self.use_win32 = True
        except Exception:
            self.use_win32 = False

    def press(self, key_obj) -> None:
        if self.use_win32:
            inp = self._down_inputs.get(key_obj)
            if inp is not None:
                self._send_input(1, self._byref(inp), self._input_size)
                return
        pynput_keyboard.press(key_obj)

    def release(self, key_obj) -> None:
        if self.use_win32:
            inp = self._up_inputs.get(key_obj)
            if inp is not None:
                self._send_input(1, self._byref(inp), self._input_size)
                return
        pynput_keyboard.release(key_obj)


keyboard = FastKeyboardBackend()


def resolve_key(key_name: str):
    """Resolve normalized key name to key object using a fixed allowlist."""
    if not isinstance(key_name, str) or len(key_name) > 16:
        return None
    obj = KEY_CACHE.get(key_name)
    if obj is not None:
        return obj
    k = key_name.strip().lower()
    return KEY_CACHE.get(k)


def enable_windows_low_latency_tweaks() -> None:
    """Improve Windows timer granularity to 1ms and boost server process priority."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        ctypes.windll.winmm.timeBeginPeriod(1)
        handle = ctypes.windll.kernel32.GetCurrentProcess()
        ctypes.windll.kernel32.SetPriorityClass(handle, 0x00000080)
    except Exception:
        pass


def try_setup_adb_reverse(ports: list[int]) -> tuple[bool, str]:
    """Attempt to configure `adb reverse` for zero-Wi-Fi Android USB connection."""
    local_adb = BASE_DIR / ("adb.exe" if sys.platform == "win32" else "adb")
    adb_bin = str(local_adb) if local_adb.exists() else shutil.which("adb")
    if not adb_bin:
        return False, "adbが見つかりません（USB直結する場合はPlatform Toolsを導入してください）"

    ok_ports = []
    last_err = "Android端末が認識されませんでした"
    for port in ports:
        try:
            res = subprocess.run(
                [adb_bin, "reverse", f"tcp:{port}", f"tcp:{port}"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if res.returncode == 0:
                ok_ports.append(port)
            else:
                err = (res.stderr or res.stdout or "").strip().splitlines()
                if err:
                    last_err = err[0]
        except Exception as exc:
            last_err = str(exc)

    if ok_ports:
        port_str = ", ".join(str(p) for p in ok_ports)
        return True, f"USB有線ポート転送を設定しました (ポート: {port_str})"
    return False, last_err


def get_local_ip() -> str:
    """Detect the PC's LAN/USB-tethering IP address without sending packets."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def is_loopback_peer(remote: str | None) -> bool:
    return remote in ("127.0.0.1", "::1", "::ffff:127.0.0.1")


def is_allowed_origin(origin: str | None, allowed_origins: set[str]) -> bool:
    if not origin:
        return False
    try:
        parsed = urlparse(origin)
        normalized = f"{parsed.scheme}://{parsed.netloc}".lower()
        return normalized in allowed_origins
    except Exception:
        return False


def token_matches(provided: str | None, expected: str) -> bool:
    if not provided or not isinstance(provided, str):
        return False
    return hmac.compare_digest(provided, expected)


def enable_tcp_nodelay_transport(transport) -> None:
    """Disable Nagle's algorithm on a TCP transport for instant dispatch."""
    try:
        if transport is None:
            return
        sock = transport.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except Exception:
        pass


def release_held(held_keys: set) -> None:
    for k_obj in list(held_keys):
        try:
            keyboard.release(k_obj)
        except Exception:
            pass
    held_keys.clear()


def create_app(
    session_token: str,
    allowed_origins: set[str],
    raw_host: str = "127.0.0.1",
    raw_port: int = DEFAULT_RAW_PORT,
) -> web.Application:
    app = web.Application()
    app["session_token"] = session_token
    app["allowed_origins"] = allowed_origins
    app["active_ws"] = None
    app["active_raw_writer"] = None
    app["raw_server"] = None

    def promote_active_raw_writer(writer: asyncio.StreamWriter) -> None:
        """Replace any previous active raw client ONLY after authentication succeeds."""
        prev_writer = app.get("active_raw_writer")
        if prev_writer is not None and prev_writer is not writer:
            try:
                prev_writer.close()
            except Exception:
                pass
        app["active_raw_writer"] = writer

    async def handle_raw_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Ultra-low-latency raw TCP handler for the SymPad Android Native App."""
        enable_tcp_nodelay_transport(writer.transport)
        peer_info = writer.get_extra_info("peername")
        peer_ip = peer_info[0] if isinstance(peer_info, tuple) and peer_info else None
        is_local = is_loopback_peer(peer_ip)
        authenticated = is_local

        held_keys = set()
        press_fn = keyboard.press
        release_fn = keyboard.release

        if is_local:
            promote_active_raw_writer(writer)
            print(f"[ネイティブ接続] AndroidアプリがUSB接続しました ({peer_ip})")

        try:
            while True:
                read_timeout = 30.0 if authenticated else RAW_AUTH_TIMEOUT_SEC
                try:
                    raw_line = await asyncio.wait_for(reader.readline(), timeout=read_timeout)
                except asyncio.TimeoutError:
                    if not authenticated:
                        print(f"[拒否] 未認証のネイティブ接続がタイムアウトしました ({peer_ip})")
                        break
                    continue
                except (asyncio.LimitOverrunError, ValueError):
                    print(f"[拒否] 異常な長大フレームをブロックしました ({peer_ip})")
                    break

                if not raw_line:
                    break
                if len(raw_line) > 128:
                    continue
                line = raw_line.decode("utf-8", errors="ignore").strip()
                if not line:
                    continue

                if line.startswith("auth:"):
                    provided = line[5:]
                    if token_matches(provided, app["session_token"]):
                        was_auth = authenticated
                        authenticated = True
                        promote_active_raw_writer(writer)
                        writer.write(b"ok\n")
                        await writer.drain()
                        if not was_auth:
                            print(f"[ネイティブ接続] Androidアプリが認証接続しました ({peer_ip})")
                        continue
                    print(f"[拒否] ネイティブアプリのトークン不一致をブロックしました ({peer_ip})")
                    writer.write(b"err:auth\n")
                    await writer.drain()
                    break

                if not authenticated:
                    print(f"[拒否] 未認証のネイティブ接続をブロックしました ({peer_ip})")
                    writer.write(b"err:auth\n")
                    await writer.drain()
                    break

                c0 = line[0]
                if len(line) >= 3 and line[1] == ":":
                    if c0 == "d":
                        key_obj = resolve_key(line[2:])
                        if key_obj is not None and key_obj not in held_keys:
                            press_fn(key_obj)
                            held_keys.add(key_obj)
                        continue
                    if c0 == "u":
                        key_obj = resolve_key(line[2:])
                        if key_obj is not None and key_obj in held_keys:
                            release_fn(key_obj)
                            held_keys.discard(key_obj)
                        continue
                    if c0 == "p":
                        ts = line[2:]
                        if len(ts) <= 16 and ts.isdigit():
                            writer.write(("q:" + ts + "\n").encode("ascii"))
                            await writer.drain()
                        continue
                elif line == "r":
                    release_held(held_keys)
        except Exception:
            pass
        finally:
            release_held(held_keys)
            if app.get("active_raw_writer") is writer:
                app["active_raw_writer"] = None
            try:
                writer.close()
            except Exception:
                pass
            if authenticated:
                print(f"[ネイティブ切断] Androidアプリの接続が終了しました ({peer_ip})")

    app["handle_raw_client"] = handle_raw_client

    async def start_raw_server(_app: web.Application) -> None:
        if raw_port and raw_port > 0:
            _app["raw_server"] = await asyncio.start_server(
                handle_raw_client,
                raw_host,
                raw_port,
                limit=RAW_LINE_LIMIT,
            )

    async def stop_raw_server(_app: web.Application) -> None:
        srv = _app.get("raw_server")
        if srv is not None:
            srv.close()
            await srv.wait_closed()

    app.on_startup.append(start_raw_server)
    app.on_cleanup.append(stop_raw_server)

    async def handle_index(request: web.Request) -> web.StreamResponse:
        if not is_loopback_peer(request.remote):
            provided = request.query.get("token")
            if not token_matches(provided, app["session_token"]):
                return web.Response(
                    status=403,
                    text="403 Forbidden: 認証トークンが無効です。PC画面に表示されたURLまたはQRコードから開いてください。",
                    content_type="text/plain",
                    charset="utf-8",
                )

        raw_html = INDEX_PATH.read_text(encoding="utf-8")
        token_script = f"<script>window.__SYMPAD_TOKEN__ = {json.dumps(app['session_token'])};</script>"
        if "</head>" in raw_html:
            body_html = raw_html.replace("</head>", f"  {token_script}\n</head>", 1)
        else:
            body_html = token_script + raw_html

        return web.Response(
            text=body_html,
            content_type="text/html",
            charset="utf-8",
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                "Pragma": "no-cache",
                "Expires": "0",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
            },
        )

    async def handle_ws(request: web.Request) -> web.StreamResponse:
        origin = request.headers.get("Origin")
        if not is_allowed_origin(origin, app["allowed_origins"]):
            print(f"[拒否] 不正なOriginからの接続をブロックしました: {origin!r} ({request.remote})")
            return web.Response(status=403, text="Forbidden: Invalid Origin")

        provided_token = request.query.get("token")
        if not token_matches(provided_token, app["session_token"]):
            print(f"[拒否] 認証トークン不一致の接続をブロックしました ({request.remote})")
            return web.Response(status=403, text="Forbidden: Invalid Token")

        enable_tcp_nodelay_transport(request.transport)
        ws = web.WebSocketResponse(heartbeat=10.0, compress=False, max_msg_size=1024)
        await ws.prepare(request)

        prev_ws = app.get("active_ws")
        if prev_ws is not None and not prev_ws.closed:
            try:
                await prev_ws.close(code=4000, message=b"Replaced by new connection")
            except Exception:
                pass
        app["active_ws"] = ws

        peer = request.remote or "unknown"
        print(f"[ブラウザ接続] スマートフォンが接続しました ({peer})")

        held_keys = set()
        press_fn = keyboard.press
        release_fn = keyboard.release

        try:
            async for msg in ws:
                if msg.type != WSMsgType.TEXT:
                    continue
                raw = msg.data
                if not raw or len(raw) > 128:
                    continue

                c0 = raw[0]
                if len(raw) >= 3 and raw[1] == ":":
                    if c0 == "d":
                        key_obj = resolve_key(raw[2:])
                        if key_obj is not None and key_obj not in held_keys:
                            press_fn(key_obj)
                            held_keys.add(key_obj)
                        continue
                    if c0 == "u":
                        key_obj = resolve_key(raw[2:])
                        if key_obj is not None and key_obj in held_keys:
                            release_fn(key_obj)
                            held_keys.discard(key_obj)
                        continue
                    if c0 == "p":
                        ts = raw[2:]
                        if len(ts) <= 16 and ts.isdigit():
                            await ws.send_str("q:" + ts)
                        continue
                elif raw == "r":
                    release_held(held_keys)
                    continue

                try:
                    data = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if not isinstance(data, dict):
                    continue

                ev_type = data.get("t")
                if ev_type == "r":
                    release_held(held_keys)
                    continue

                key_obj = resolve_key(data.get("k"))
                if key_obj is None:
                    continue
                if ev_type == "d":
                    if key_obj not in held_keys:
                        press_fn(key_obj)
                        held_keys.add(key_obj)
                elif ev_type == "u":
                    if key_obj in held_keys:
                        release_fn(key_obj)
                        held_keys.discard(key_obj)
        finally:
            release_held(held_keys)
            if app.get("active_ws") is ws:
                app["active_ws"] = None
            print(f"[ブラウザ切断] 接続が終了しました ({peer})")

        return ws

    app.router.add_get("/", handle_index)
    app.router.add_get("/ws", handle_ws)
    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="SymPad PCキー受信サーバー")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="ブラウザ版WebSocketポート (既定: 8765)")
    parser.add_argument(
        "--raw-port",
        type=int,
        default=DEFAULT_RAW_PORT,
        help="Androidネイティブアプリ版Raw TCPポート (既定: 8766)",
    )
    parser.add_argument(
        "--usb-only",
        action="store_true",
        help="127.0.0.1 のみで待ち受け、LAN/Wi-Fi側からの接続を完全に遮断します（Android USB有線専用）",
    )
    args = parser.parse_args()

    port = args.port
    raw_port = args.raw_port
    host = "127.0.0.1" if args.usb_only else "0.0.0.0"
    session_token = secrets.token_urlsafe(16)

    enable_windows_low_latency_tweaks()
    adb_ok, adb_msg = try_setup_adb_reverse([port, raw_port])
    ip = get_local_ip()

    allowed_origins = {
        f"http://localhost:{port}",
        f"http://127.0.0.1:{port}",
    }
    if not args.usb_only and ip not in ("127.0.0.1", "0.0.0.0"):
        allowed_origins.add(f"http://{ip}:{port}")

    wifi_url = f"http://{ip}:{port}/?token={session_token}"
    driver_label = "Win32 SendInput 直叩き (超低遅延)" if keyboard.use_win32 else "pynput"

    print("=" * 64)
    print("  SymPad PCキー受信サーバー (ブラウザ版 + ネイティブアプリ版対応)")
    print("=" * 64)
    print(f"  [キー送信エンジン] {driver_label}")
    if args.usb_only:
        print("  [モード] USB有線専用（127.0.0.1限定バインド / LAN遮断）")
    else:
        print("  [モード] USB有線 ＋ Wi-Fi / USBテザリング対応（トークン認証あり）")
    print("-" * 64)
    if adb_ok:
        print(f"  [USB有線・最速] {adb_msg}")
        print(f"  >> ブラウザ版        : Chromeで http://localhost:{port} を開く")
        print(f"  >> ネイティブアプリ版: アプリから 127.0.0.1:{raw_port} へ接続")
    else:
        print(f"  [USB有線] 未設定: {adb_msg}")
        if args.usb_only:
            print("  ※ Wi-FiやUSBテザリングを使う場合は `python server.py` で起動してください")
    if not args.usb_only:
        print("-" * 64)
        print("  [Wi-Fi / USBテザリング用]")
        print(f"  >> ブラウザ版URL     : {wifi_url}")
        print(f"  >> ネイティブアプリ版: ホスト={ip} / ポート={raw_port} / トークン={session_token}")
    print("-" * 64)
    print("  ※ 終了するには Ctrl + C を押してください")
    print("=" * 64)

    if not args.usb_only:
        try:
            import qrcode
            qr = qrcode.QRCode(border=1)
            qr.add_data(wifi_url)
            qr.print_ascii(invert=True)
        except ImportError:
            pass

    app = create_app(
        session_token=session_token,
        allowed_origins=allowed_origins,
        raw_host=host,
        raw_port=raw_port,
    )
    web.run_app(app, host=host, port=port, print=None)


if __name__ == "__main__":
    main()
