"""Client side of scripts/multi-instance-smoke.sh: prints the lines it waits for, reads its signals from /work."""

import asyncio
import base64
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.request

from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidHandshake

A, B, LB = "http://server-a:8080", "http://server-b:8080", "http://lb:8080"
WORK = "/work"


def say(*words):
    print(*words, flush=True)


def token(user):
    now = int(time.time())
    claims = {
        "sub": user, "iat": now, "exp": now + 3600, "kind": "access", "tier": "business",
        "trial_ends_at": None, "trial_used": False, "is_admin": False, "is_banned": False, "email_verified": True,
    }
    part = lambda d: base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":")).encode()).rstrip(b"=").decode()
    signing = f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(claims)}"
    tag = hmac.new(os.environ["JWT_SECRET"].encode(), signing.encode(), hashlib.sha256).digest()
    return f"{signing}.{base64.urlsafe_b64encode(tag).rstrip(b'=').decode()}"


async def signal(name, within=180):
    deadline = time.monotonic() + within
    while not os.path.exists(f"{WORK}/{name}"):
        if time.monotonic() > deadline:
            raise TimeoutError(f"no {name} signal from the script")
        await asyncio.sleep(0.2)
    with open(f"{WORK}/{name}") as f:
        return f.read().strip()


async def status(url, user, headers=None):
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token(user)}", **(headers or {})})
    def fetch():
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                return response.status
        except urllib.error.HTTPError as e:
            return e.code
    return await asyncio.to_thread(fetch)


class Sse:
    """One /v1/sync/stream, read as the app reads it."""

    async def open(self, base, user):
        host, port = base.removeprefix("http://").split(":")
        self.reader, self.writer = await asyncio.open_connection(host, int(port))
        self.writer.write((
            f"GET /v1/sync/stream HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token(user)}\r\n"
            "Accept: text/event-stream\r\n\r\n"
        ).encode())
        head = (await self.reader.readuntil(b"\r\n\r\n")).decode().lower()
        if not head.startswith("http/1.1 200"):
            raise ConnectionError(head.splitlines()[0])
        self.chunked = "transfer-encoding: chunked" in head
        self.buffer = b""
        return self

    async def _more(self):
        if not self.chunked:
            return await self.reader.read(4096)
        size = int((await self.reader.readline()).strip() or b"0", 16)
        if size == 0:
            return b""
        data = await self.reader.readexactly(size + 2)
        return data[:-2]

    async def data(self):
        """The next `data:` line, or None once the server ends the stream."""
        while True:
            while b"\n" in self.buffer:
                line, self.buffer = self.buffer.split(b"\n", 1)
                if line.startswith(b"data:"):
                    return line[5:].strip().decode()
            try:
                more = await self._more()
            except (asyncio.IncompleteReadError, ConnectionError, ValueError):
                return None
            if not more:
                return None
            self.buffer += more

    async def expect(self, wanted, within):
        async def until():
            while (line := await self.data()) is not None:
                if line == wanted:
                    return True
            return False
        try:
            return await asyncio.wait_for(until(), within)
        except asyncio.TimeoutError:
            return False

    def close(self):
        self.writer.close()


async def cross(u, t):
    """An event caused by a request to B reaches a stream on A."""
    on_a = await Sse().open(A, u)
    on_b = await Sse().open(B, t)
    if not await on_a.expect(f"presence:{t}:online", 10):
        sys.exit("U's stream on A never heard that T opened a stream on B")
    on_b.close()


async def forwarded(u):
    code = await status(f"{LB}/v1/auth/challenge", u, {"X-Forwarded-For": "203.0.113.7"})
    say("STATUS", code)


async def drain_sse(u, t, watch_secs):
    """U's stream through the load balancer survives its instance stopping, with no request failing meanwhile."""
    stream = await Sse().open(LB, u)
    say("U_OPEN")
    observer = await Sse().open(await signal("observer"), t)
    offline, lost = asyncio.Event(), asyncio.Event()

    async def watch():
        while (line := await observer.data()) is not None:
            if line == f"presence:{u}:offline":
                offline.set()
        lost.set()

    requests = {"total": 0, "failed": 0}

    async def load():
        while True:
            requests["total"] += 1
            try:
                if await status(f"{LB}/v1/presence", u) != 200:
                    requests["failed"] += 1
            except Exception:
                requests["failed"] += 1
            await asyncio.sleep(0.1)

    reconnects = 0

    async def keep_open():
        nonlocal stream, reconnects
        while True:
            while await stream.data() is not None:
                pass
            while True:
                try:
                    stream = await Sse().open(LB, u)
                    break
                except Exception:
                    await asyncio.sleep(0.2)
            reconnects += 1
            say("RECONNECTED", reconnects)

    tasks = [asyncio.create_task(job()) for job in (watch, load, keep_open)]
    say("READY")
    await signal("stopped")
    await asyncio.sleep(watch_secs)
    for task in tasks:
        task.cancel()
    result = {**requests, "reconnects": reconnects, "offline_seen": offline.is_set(), "observer_lost": lost.is_set()}
    say("RESULT", json.dumps(result))
    if requests["failed"] or not reconnects or offline.is_set() or lost.is_set():
        sys.exit(1)


async def frames_until(ws, wanted, within=10, snapshot=None):
    """Frames up to the first one `wanted` accepts; a host passes `snapshot` to answer snapshot requests on the way."""
    async def read():
        seen = []
        async for raw in ws:
            frame = json.loads(raw)
            seen.append(frame.get("type"))
            if frame.get("type") == "snapshot_request" and snapshot is not None:
                await ws.send(json.dumps({"type": "snapshot", "data": snapshot}))
            if wanted(frame):
                return frame
        raise ConnectionError(f"closed after {seen}")
    return await asyncio.wait_for(read(), within)


def of_type(kind, **fields):
    return lambda frame: frame.get("type") == kind and all(frame.get(k) == v for k, v in fields.items())


async def join(base, session, user, within=40):
    """A socket admitted to the session, retrying as the app does on 1012 or a refused connection."""
    url = f"{base.replace('http', 'ws')}/v1/terminal-sessions/{session}/ws?token={token(user)}&resume=1"
    deadline = time.monotonic() + within
    while True:
        try:
            ws = await connect(url)
            await frames_until(ws, of_type("participant_list"))
            return ws
        except (ConnectionClosed, InvalidHandshake, ConnectionError, OSError, asyncio.TimeoutError) as e:
            if time.monotonic() > deadline:
                raise ConnectionError(f"not admitted on {base}: {e!r}")
            await asyncio.sleep(0.5)


async def closed_with(ws, within=30):
    """The close code the server sent, None if it dropped the connection without one."""
    async def code():
        try:
            while True:
                await ws.recv()
        except ConnectionClosed as e:
            return e.rcvd.code if e.rcvd else None
    try:
        return await asyncio.wait_for(code(), within)
    except asyncio.TimeoutError:
        return "still open"


async def output(host, guest, data):
    await host.send(json.dumps({"type": "output", "data": data}))
    await frames_until(guest, of_type("output", data=data))


async def terminal(session, host_user, guest_user):
    """Host on A, guest on B: frames both ways, a re-home when A drains, then B is killed with both attached."""
    host = await join(A, session, host_user)
    guest = await join(B, session, guest_user)
    control = asyncio.create_task(frames_until(host, of_type("control_update", requester=guest_user), snapshot="snapshot-1"))
    await output(host, guest, "through-the-relay")
    await guest.send(json.dumps({"type": "request_control"}))
    await control
    say("FLOWING")

    await signal("owner-stopped")
    codes = await asyncio.gather(closed_with(host), closed_with(guest))
    say("CLOSED", *codes)
    if codes != [1012, 1012]:
        sys.exit(f"A's drain should close both resuming sockets with 1012, got {codes}")
    host = await join(B, session, host_user)
    guest_joining = asyncio.create_task(join(B, session, guest_user))
    await frames_until(host, of_type("snapshot_request"), within=40)
    await host.send(json.dumps({"type": "snapshot", "data": "snapshot-2"}))
    guest = await guest_joining
    await frames_until(guest, of_type("output", data="snapshot-2"))
    await output(host, guest, "after-the-rehome")
    say("REHOMED")
    await signal("owner-killed")


COMMANDS = {"cross": cross, "forwarded": forwarded, "drain-sse": drain_sse, "terminal": terminal}

if __name__ == "__main__":
    command, *args = sys.argv[1:]
    asyncio.run(COMMANDS[command](*(int(a) if a.isdigit() else a for a in args)))
