"""InternxtAPI uploads/downloads (single and multipart) against the mock network."""

import hashlib
import os

import httpx
import pytest
import trio

from internxt_fuse import api as api_mod
from internxt_fuse.api import InternxtAPI, InternxtError


@pytest.fixture()
def client(mock):
    return InternxtAPI(mock.creds, save_path=None, transport=mock.transport)


def run(client, coro_fn):
    async def go():
        try:
            return await coro_fn()
        finally:
            await client.aclose()

    return trio.run(go)


async def collect(agen):
    return b"".join([c async for c in agen])


def write(tmp_path, data, name="f.bin"):
    p = tmp_path / name
    p.write_bytes(data)
    return str(p)


def test_single_upload_download_roundtrip(client, mock, tmp_path):
    data = os.urandom(2_500_000)

    async def go():
        fid = await client.upload(write(tmp_path, data))
        return fid, await collect(client.download(fid))

    fid, back = run(client, go)
    assert back == data
    assert mock.blobs[fid]["data"] != data and len(mock.blobs[fid]["data"]) == len(data)


def test_empty_file_has_no_network_object(client, tmp_path):
    assert run(client, lambda: client.upload(write(tmp_path, b""))) is None


def test_multipart_upload(client, mock, tmp_path, monkeypatch):
    monkeypatch.setattr(api_mod, "MULTIPART_THRESHOLD", 500_000)
    monkeypatch.setattr(api_mod, "PART_SIZE", 200_000)
    data = os.urandom(1_234_567)  # 7 parts

    async def go():
        fid = await client.upload(write(tmp_path, data))
        return fid, await collect(client.download(fid))

    fid, back = run(client, go)
    assert back == data
    starts = [c for c in mock.calls if c.endswith("/files/start")]
    assert len(starts) == 1


def _track_puts(client, fail_part=None):
    """Wrap client._http.put to record peak concurrency of part uploads."""
    orig = client._http.put
    state = {"now": 0, "peak": 0, "n": 0}

    async def put(url, *a, **kw):
        state["n"] += 1
        me = state["n"]
        state["now"] += 1
        state["peak"] = max(state["peak"], state["now"])
        try:
            await trio.sleep(0.02)
            if me == fail_part:
                raise api_mod.InternxtError("boom")
            return await orig(url, *a, **kw)
        finally:
            state["now"] -= 1

    client._http.put = put
    return state


def test_multipart_upload_runs_parts_in_parallel(client, tmp_path, monkeypatch):
    monkeypatch.setattr(api_mod, "MULTIPART_THRESHOLD", 500_000)
    monkeypatch.setattr(api_mod, "PART_SIZE", 100_000)
    monkeypatch.setattr(api_mod, "UPLOAD_CONCURRENCY", 3)
    data = os.urandom(1_234_567)  # 13 parts
    state = _track_puts(client)

    async def go():
        fid = await client.upload(write(tmp_path, data))
        return await collect(client.download(fid))

    assert run(client, go) == data
    assert 1 < state["peak"] <= 3


def _small_parts(monkeypatch):
    monkeypatch.setattr(api_mod, "MULTIPART_THRESHOLD", 500_000)
    monkeypatch.setattr(api_mod, "PART_SIZE", 100_000)
    monkeypatch.setattr(api_mod, "PART_RETRY_DELAY", 0)


def test_multipart_upload_failure_aborts(client, tmp_path, monkeypatch):
    _small_parts(monkeypatch)
    _track_puts(client, fail_part=2)  # a non-HTTP error is retried, then given up
    monkeypatch.setattr(api_mod, "PART_ATTEMPTS", 1)
    with pytest.raises(api_mod.InternxtError):
        run(client, lambda: client.upload(write(tmp_path, os.urandom(1_234_567))))


def test_failed_part_is_retried(client, tmp_path, monkeypatch):
    _small_parts(monkeypatch)
    data = os.urandom(1_234_567)
    calls = {"n": 0}
    orig = client._http.put

    async def put(url, *a, **kw):
        calls["n"] += 1
        if calls["n"] == 2:  # second PUT: transient server error
            return httpx.Response(503, text="try later")
        if calls["n"] == 3:  # and a dropped connection
            raise httpx.ReadError("reset")
        return await orig(url, *a, **kw)

    client._http.put = put

    async def go():
        fid = await client.upload(write(tmp_path, data))
        return await collect(client.download(fid))

    assert run(client, go) == data
    assert calls["n"] == 13 + 2  # 13 parts + the two retries


@pytest.mark.parametrize("status, retried", [(503, True), (429, True), (403, False)])
def test_part_gives_up_after_attempts_and_skips_client_errors(client, tmp_path, monkeypatch, status, retried):
    _small_parts(monkeypatch)
    monkeypatch.setattr(api_mod, "UPLOAD_CONCURRENCY", 1)  # one part at a time: exact call counts
    calls = {"n": 0}

    async def put(url, *a, **kw):
        calls["n"] += 1
        return httpx.Response(status, text="no")

    client._http.put = put
    with pytest.raises(api_mod.InternxtError) as ei:
        run(client, lambda: client.upload(write(tmp_path, os.urandom(600_000))))
    assert ei.value.status == status
    assert calls["n"] == (api_mod.PART_ATTEMPTS if retried else 1)


def test_range_downloads_match_plaintext(client, tmp_path):
    data = os.urandom(1_000_000)

    async def go():
        fid = await client.upload(write(tmp_path, data))
        out = {}
        for off, length in [(0, 1), (1, 15), (15, 17), (999_999, 1), (123_457, 65_537), (500_000, None)]:
            out[(off, length)] = await collect(client.download(fid, off, length))
        out["past_end"] = await collect(client.download(fid, 2_000_000, 10))
        out["clipped"] = await collect(client.download(fid, 999_990, 1000))
        return out

    got = run(client, go)
    for (off, length), chunk in [(k, v) for k, v in got.items() if isinstance(k, tuple)]:
        end = len(data) if length is None else off + length
        assert chunk == data[off:end], (off, length)
    assert got["past_end"] == b"" and got["clipped"] == data[999_990:]


def test_server_rejects_data_corrupted_in_transit(client, mock, tmp_path):
    orig = mock._storage

    def corrupting(req):
        r = orig(req)
        if req.method == "PUT":
            key = req.url.path.strip("/")
            data = mock.pending[key]
            mock.pending[key] = bytes([data[0] ^ 0xFF]) + data[1:]
        return r

    mock._storage = corrupting
    with pytest.raises(InternxtError):
        run(client, lambda: client.upload(write(tmp_path, b"abc" * 100)))


def test_failed_storage_upload_raises(client, mock, tmp_path):
    mock.fail_uploads = True
    with pytest.raises(InternxtError):
        run(client, lambda: client.upload(write(tmp_path, b"abc" * 100)))


def test_legacy_v1_files_are_refused(client, mock):
    mock.blobs["legacy"] = {"index": "00" * 32, "data": b"x"}
    orig = mock._network

    def patched(m, path, req, body):
        r = orig(m, path, req, body)
        if path.endswith("/files/legacy/info"):
            import json, httpx
            d = json.loads(r.content)
            d.pop("version")
            return httpx.Response(200, json=d)
        return r

    mock._network = patched
    with pytest.raises(InternxtError, match="v1"):
        run(client, lambda: collect(client.download("legacy")))


def test_folder_and_file_entries(client, mock):
    root = mock.creds.root_folder_uuid

    async def go():
        f = await client.create_folder(root, "Docs")
        entry = await client.create_file_entry(f["uuid"], "report.final.pdf", 0, None)
        await client.rename_file(entry["uuid"], "report.v2.pdf")
        await client.move_file(entry["uuid"], root)
        folders, files = await client.list_folder(root)
        used, limit = await client.usage()
        await client.trash(entry["uuid"], "file")
        await client.trash(f["uuid"], "folder")
        return folders, files, used, limit, await client.list_folder(root)

    folders, files, used, limit, after = run(client, go)
    assert [f["plainName"] for f in folders] == ["Docs"]
    assert [(f["plainName"], f["type"]) for f in files] == [("report.v2", "pdf")]
    assert limit == 10 * 1024 ** 3 and used == 0
    assert after == ([], [])


def test_name_splitting():
    from internxt_fuse.api import join_name, split_name
    assert split_name("archive.tar.gz") == ("archive.tar", "gz")
    assert split_name(".bashrc") == (".bashrc", "")
    assert split_name("README") == ("README", "")
    assert join_name("archive.tar", "gz") == "archive.tar.gz"


# ---- download integrity -----------------------------------------------------

def _upload(client, tmp_path, data):
    async def go():
        return await client.upload(write(tmp_path, data))
    return go


def test_download_detects_modified_ciphertext(client, mock, tmp_path):
    data = os.urandom(100_000)

    async def go():
        fid = await client.upload(write(tmp_path, data))
        blob = bytearray(mock.blobs[fid]["data"])
        blob[10] ^= 1  # bit flip at the storage
        mock.blobs[fid]["data"] = bytes(blob)
        return await collect(client.download(fid))

    with pytest.raises(InternxtError, match="hash mismatch"):
        run(client, go)


def test_range_download_rejects_server_ignoring_range(client, mock, tmp_path, monkeypatch):
    data = os.urandom(100_000)
    orig = mock.transport.handle_async_request

    async def no_range(request):
        request.headers.pop("range", None)
        return await orig(request)

    async def go():
        fid = await client.upload(write(tmp_path, data))
        monkeypatch.setattr(mock.transport, "handle_async_request", no_range)
        return await collect(client.download(fid, 5_000, 1_000))

    with pytest.raises(InternxtError, match="Range"):
        run(client, go)


def _slow_server(chunk=512 * 1024, pause=0.05):
    """Local HTTP server that reads a request body slowly (about 10 MB/s) but steadily."""
    import socket
    import threading
    import time

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    got = {"bytes": 0, "headers": b""}

    def serve():
        conn, _ = srv.accept()
        with conn:
            buf = b""
            while b"\r\n\r\n" not in buf:
                buf += conn.recv(65536)
            head, _, rest = buf.partition(b"\r\n\r\n")
            got["headers"] = head
            length = int([h.split(b":")[1] for h in head.split(b"\r\n") if h.lower().startswith(b"content-length")][0])
            got["bytes"] = len(rest)
            while got["bytes"] < length:
                time.sleep(pause)
                got["bytes"] += len(conn.recv(chunk))
            conn.sendall(b'HTTP/1.1 200 OK\r\nETag: "x"\r\nContent-Length: 0\r\n\r\n')

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return srv.getsockname()[1], got, t


def test_slow_but_steady_part_upload_does_not_hit_write_timeout(client):
    """A part that takes longer than the write timeout in total must succeed while data keeps flowing."""
    port, got, t = _slow_server()
    data = os.urandom(24 * 1024 * 1024)  # ~2.4 s at the server's speed, timeout below is 0.5 s
    client._http = httpx.AsyncClient(timeout=httpx.Timeout(30, connect=5, write=0.5),
                                     event_hooks={"request": [api_mod._check_request_async]})

    async def go():
        try:
            return await client._put_part(f"http://127.0.0.1:{port}/part", data)
        finally:
            await client._http.aclose()

    r = trio.run(go)
    t.join(10)
    assert r.status_code == 200 and got["bytes"] == len(data)
    assert b"transfer-encoding" not in got["headers"].lower()  # sent with Content-Length, not chunked


def test_stalled_part_upload_still_times_out(client):
    import socket
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)  # accepts the connection but never reads
    port = srv.getsockname()[1]
    client._http = httpx.AsyncClient(timeout=httpx.Timeout(0.5, connect=5),
                                     event_hooks={"request": [api_mod._check_request_async]})

    async def go():
        try:
            await client._put_part(f"http://127.0.0.1:{port}/part", os.urandom(64 * 1024 * 1024))
        finally:
            await client._http.aclose()

    with pytest.raises(httpx.TimeoutException):
        trio.run(go)
    srv.close()


def test_final_part_error_names_the_error_type(client, tmp_path, monkeypatch):
    _small_parts(monkeypatch)
    monkeypatch.setattr(api_mod, "PART_ATTEMPTS", 2)

    async def put(url, *a, **kw):
        raise httpx.WriteTimeout("")

    client._http.put = put
    with pytest.raises(api_mod.InternxtError, match="WriteTimeout"):
        run(client, lambda: client.upload(write(tmp_path, os.urandom(600_000))))
