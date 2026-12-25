"""Login flow, credential storage and token refresh against the mock Drive API."""

import base64
import json
import os
import stat
import time

import httpx
import pytest
import trio

from internxt_fuse import api
from internxt_fuse.api import Credentials, InternxtAPI, InternxtError
from tests.mock_internxt import MNEMONIC


@pytest.fixture()
def patched_http(mock, monkeypatch):
    """Route the synchronous login helpers through the mock instead of the network."""
    real_client = httpx.Client
    monkeypatch.setattr(api.httpx, "Client", lambda **kw: real_client(transport=mock.transport, **kw))
    return mock


def test_login_decrypts_mnemonic_and_returns_credentials(patched_http):
    c = patched_http.creds
    got = api.login(c.email.upper(), patched_http.password)  # email is normalised to lower case
    assert got.email == c.email
    assert got.mnemonic == MNEMONIC
    assert (got.bucket, got.bridge_user, got.user_id) == (c.bucket, c.bridge_user, c.user_id)
    assert got.root_folder_uuid == c.root_folder_uuid
    assert got.token == "login-token"


def test_wrong_password_is_rejected(patched_http):
    with pytest.raises(InternxtError) as e:
        api.login(patched_http.creds.email, "wrong")
    assert e.value.status == 401


def test_two_factor(patched_http):
    patched_http.tfa_code = "123456"
    assert api.needs_2fa(patched_http.creds.email) is True
    with pytest.raises(InternxtError):
        api.login(patched_http.creds.email, patched_http.password)
    with pytest.raises(InternxtError):
        api.login(patched_http.creds.email, patched_http.password, "000000")
    assert api.login(patched_http.creds.email, patched_http.password, "123456").mnemonic == MNEMONIC
    patched_http.tfa_code = None
    assert api.needs_2fa(patched_http.creds.email) is False


def test_credentials_file_is_private_and_roundtrips(mock, tmp_path):
    path = tmp_path / "cfg" / "credentials.json"
    mock.creds.save(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert Credentials.load(path) == mock.creds
    assert "password" not in path.read_text().lower()


def _token(exp: float) -> str:
    payload = base64.urlsafe_b64encode(json.dumps({"exp": exp}).encode()).decode().rstrip("=")
    return f"h.{payload}.s"


def test_token_expiry_parsing(mock):
    mock.creds.token = _token(1234.0)
    assert mock.creds.token_expiry() == 1234.0
    mock.creds.token = "garbage"
    assert mock.creds.token_expiry() == 0.0


def test_token_is_refreshed_and_saved_when_close_to_expiry(mock, tmp_path):
    mock.creds.token = _token(time.time() + 3600)  # < 3 days left
    mock.tokens.add(mock.creds.token)
    save = tmp_path / "credentials.json"
    client = InternxtAPI(mock.creds, save_path=save, transport=mock.transport)

    async def go():
        folders, files = await client.list_folder(mock.creds.root_folder_uuid)
        await client.aclose()
        return folders, files

    assert trio.run(go) == ([], [])
    assert mock.creds.token.startswith("refreshed-")
    assert Credentials.load(save).token == mock.creds.token
    assert any(c.endswith("/users/cli/refresh") for c in mock.calls)


def test_fresh_token_is_not_refreshed(mock):
    mock.creds.token = _token(time.time() + 30 * 86400)
    mock.tokens.add(mock.creds.token)
    client = InternxtAPI(mock.creds, save_path=None, transport=mock.transport)

    async def go():
        await client.list_folder(mock.creds.root_folder_uuid)
        await client.aclose()

    trio.run(go)
    assert not any(c.endswith("/users/cli/refresh") for c in mock.calls)


def test_expired_session_surfaces_as_error(mock):
    client = InternxtAPI(mock.creds, save_path=None, transport=mock.transport)
    mock.tokens.clear()

    async def go():
        try:
            await client.list_folder(mock.creds.root_folder_uuid)
        finally:
            await client.aclose()

    with pytest.raises(InternxtError) as e:
        trio.run(go)
    assert e.value.status == 401


def test_forced_refresh_fails_loudly_when_refused(mock):
    mock.tokens.clear()  # the mock now rejects the current token
    client = InternxtAPI(mock.creds, save_path=None, transport=mock.transport)

    async def go():
        try:
            await client.refresh_token()
        finally:
            await client.aclose()

    with pytest.raises(InternxtError, match="refresh failed"):
        trio.run(go)
