"""Test signed requests and token refresh."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from typing import Any
from unittest.mock import MagicMock, patch

import jwt
import pytest
import requests
from botocore.auth import SigV4Auth
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from pypentair import Pentair
from pypentair.exceptions import PentairApiException, PentairAuthenticationError

URL = "https://api.pentair.cloud/device/device-service/user/device/dev1"


def _token(expires_in: int) -> str:
    """Return an id token expiring in the given number of seconds."""
    return str(
        jwt.encode(
            {"exp": int(time.time()) + expires_in},
            "test-secret-key-for-unit-tests-only",
        )
    )


def _response(status: int, body: Any) -> requests.Response:
    """Return a response with the given status and a JSON or text body."""
    response = requests.Response()
    response.status_code = status
    response.reason = "Reason"
    response.url = URL
    content = body if isinstance(body, str) else json.dumps(body)
    response._content = content.encode()  # noqa: SLF001
    return response


@pytest.fixture
def pentair() -> Pentair:
    """Return a Pentair client with a mocked Cognito user and signer."""
    client = Pentair(refresh_token="refresh")
    user = MagicMock(id_token=_token(3600), access_token="a", refresh_token="r")
    client._user = user
    client.get_auth = MagicMock(  # type: ignore[method-assign]
        return_value=SigV4Auth(Credentials("k", "s", "t"), "execute-api", "us-west-2")
    )
    return client


def test_update_device_signs_body(pentair: Pentair) -> None:
    """Test the body is sent and covered by the signature."""
    ok = _response(200, {"data": {"code": "set_device_success"}})
    with patch("pypentair.pentair.requests.request", return_value=ok) as request:
        assert pentair.update_device("dev1", {"s14": "1"}) == {
            "data": {"code": "set_device_success"}
        }

    method, url = request.call_args.args
    kwargs = request.call_args.kwargs
    assert method == "put"
    assert url == URL
    assert json.loads(kwargs["data"]) == {"payload": {"s14": "1"}}
    assert "Authorization" in kwargs["headers"]
    pentair._user.renew_access_token.assert_not_called()  # type: ignore[union-attr]


def test_payload_hash_in_signature(pentair: Pentair) -> None:
    """Test the signed canonical request includes the body hash."""
    ok = _response(200, {"data": {"code": "set_device_success"}})
    auth = pentair.get_auth()
    with (
        patch.object(auth, "add_auth", wraps=auth.add_auth) as add_auth,
        patch("pypentair.pentair.requests.request", return_value=ok) as request,
    ):
        pentair.update_device("dev1", {"s14": "1"})
    signed = add_auth.call_args.args[0]
    sent = request.call_args.kwargs["data"]
    assert signed.body == sent
    assert auth.payload(signed) == hashlib.sha256(sent).hexdigest()


def test_update_device_unexpected_code(pentair: Pentair) -> None:
    """Test an unexpected response code raises."""
    bad = _response(200, {"data": {"code": "nope"}})
    with patch("pypentair.pentair.requests.request", return_value=bad):
        with pytest.raises(PentairApiException):
            pentair.update_device("dev1", {"s14": "1"})


def test_refresh_when_token_near_expiry(pentair: Pentair) -> None:
    """Test tokens are renewed before a request when close to expiry."""
    pentair._user.id_token = _token(60)  # type: ignore[union-attr]
    pentair._auth = MagicMock()
    ok = _response(200, {"data": []})
    with patch("pypentair.pentair.requests.request", return_value=ok):
        pentair.get_devices()
    pentair._user.renew_access_token.assert_called_once()  # type: ignore[union-attr]
    assert pentair._auth is None


def test_refresh_gets_new_credentials() -> None:
    """Test a refresh through get_auth replaces the signer credentials."""
    client = Pentair(refresh_token="refresh")
    client._user = MagicMock(
        check_token=MagicMock(return_value=False),
        id_token=_token(60),
        access_token="a",
        refresh_token="r",
    )
    client._auth = SigV4Auth(
        Credentials("old-access", "old-secret", "old-token"),
        "execute-api",
        "us-west-2",
    )
    identity_client = MagicMock()
    identity_client.get_id.return_value = {"IdentityId": "identity"}
    identity_client.get_credentials_for_identity.return_value = {
        "Credentials": {
            "AccessKeyId": "new-access",
            "SecretKey": "new-secret",
            "SessionToken": "new-token",
        }
    }
    ok = _response(200, {"data": []})
    with (
        patch("pypentair.pentair.boto_client", return_value=identity_client),
        patch("pypentair.pentair.requests.request", return_value=ok),
    ):
        client.get_devices()

    identity_client.get_id.assert_called_once()
    identity_client.get_credentials_for_identity.assert_called_once()
    assert client._auth is not None
    assert client._auth.credentials.access_key == "new-access"
    assert client._auth.credentials.secret_key == "new-secret"
    assert client._auth.credentials.token == "new-token"


@pytest.mark.parametrize("status", [401, 403])
def test_retry_once_on_auth_error(pentair: Pentair, status: int) -> None:
    """Test a 401/403 refreshes tokens and retries once."""
    denied = _response(status, {"message": "denied"})
    ok = _response(200, {"data": {"code": "set_device_success"}})
    with patch(
        "pypentair.pentair.requests.request", side_effect=[denied, ok]
    ) as request:
        pentair.update_device("dev1", {"s14": "1"})
    assert request.call_count == 2
    pentair._user.renew_access_token.assert_called_once()  # type: ignore[union-attr]


def test_retry_only_once(pentair: Pentair) -> None:
    """Test a second auth error is raised instead of retried."""
    denied = _response(403, {"message": "denied"})
    with patch(
        "pypentair.pentair.requests.request", side_effect=[denied, denied]
    ) as request:
        with pytest.raises(requests.HTTPError):
            pentair.get_devices()
    assert request.call_count == 2


@pytest.mark.parametrize(
    "body",
    [
        None,
        ["error"],
        {"data": ["error"]},
        {"data": "error"},
        {"data": None},
        {"message": "ok"},
    ],
)
def test_update_device_non_mapping_response(pentair: Pentair, body: Any) -> None:
    """Test a 200 response without a mapping data field raises the API error."""
    bad = _response(200, body)
    with patch("pypentair.pentair.requests.request", return_value=bad):
        with pytest.raises(PentairApiException):
            pentair.update_device("dev1", {"s14": "1"})


def test_no_retry_after_preemptive_refresh(pentair: Pentair) -> None:
    """Test a rejection right after a refresh is raised instead of retried."""
    pentair._user.id_token = _token(60)  # type: ignore[union-attr]
    denied = _response(403, {"message": "denied"})
    with patch("pypentair.pentair.requests.request", return_value=denied) as request:
        with pytest.raises(requests.HTTPError):
            pentair.get_devices()
    assert request.call_count == 1
    pentair._user.renew_access_token.assert_called_once()  # type: ignore[union-attr]


def test_refresh_error_raises_authentication_error(pentair: Pentair) -> None:
    """Test a rejected refresh token raises PentairAuthenticationError."""
    pentair._user.renew_access_token.side_effect = ClientError(  # type: ignore[union-attr]
        {"Error": {"Code": "NotAuthorizedException"}}, "InitiateAuth"
    )
    with pytest.raises(PentairAuthenticationError):
        pentair.refresh_tokens()


def test_refresh_skips_renew_for_new_user() -> None:
    """Test a new user that already renewed its tokens is not renewed again."""
    client = Pentair(access_token="a", id_token=_token(10), refresh_token="r")
    user = MagicMock(id_token=_token(3600), access_token="a2", refresh_token="r")
    with patch("pypentair.pentair.Cognito", return_value=user):
        client.refresh_tokens()
    user.check_token.assert_called_once()
    user.renew_access_token.assert_not_called()


def test_get_auth_survives_concurrent_refresh() -> None:
    """Test get_auth returns a signer when another thread clears it."""
    client = Pentair(refresh_token="refresh")
    signer = SigV4Auth(Credentials("k", "s", "t"), "execute-api", "us-west-2")
    client._auth = signer

    def clear_auth() -> bool:
        client._auth = None
        return False

    client._user = MagicMock(check_token=MagicMock(side_effect=clear_auth))
    assert client.get_auth() is signer


def test_request_rejects_json_and_data(pentair: Pentair) -> None:
    """Test passing both json and data raises a TypeError."""
    with pytest.raises(TypeError):
        pentair._Pentair__request(  # type: ignore[attr-defined]
            "put", "path", json={"a": 1}, data=b"{}"
        )


def test_request_signs_raw_data(pentair: Pentair) -> None:
    """Test a raw data body is sent and covered by the signature."""
    ok = _response(200, {"data": []})
    auth = pentair.get_auth()
    with (
        patch.object(auth, "add_auth", wraps=auth.add_auth) as add_auth,
        patch("pypentair.pentair.requests.request", return_value=ok) as request,
    ):
        pentair._Pentair__request("post", "path", data=b"raw")  # type: ignore[attr-defined]
    assert add_auth.call_args.args[0].body == b"raw"
    assert request.call_args.kwargs["data"] == b"raw"
    assert "content-type" not in request.call_args.kwargs["headers"]


def test_refresh_renews_new_user_with_valid_tokens() -> None:
    """Test a new user whose tokens were not renewed on creation is renewed."""
    id_token = _token(3600)
    client = Pentair(access_token="a", id_token=id_token, refresh_token="r")
    user = MagicMock(id_token=id_token, access_token="a", refresh_token="r")
    with patch("pypentair.pentair.Cognito", return_value=user):
        client.refresh_tokens()
    user.renew_access_token.assert_called_once()


def test_refresh_transient_error_passes_through(pentair: Pentair) -> None:
    """Test a temporary Cognito error is not reported as an auth failure."""
    error = ClientError({"Error": {"Code": "TooManyRequestsException"}}, "InitiateAuth")
    pentair._user.renew_access_token.side_effect = error  # type: ignore[union-attr]
    with pytest.raises(ClientError) as exc_info:
        pentair.refresh_tokens()
    assert not isinstance(exc_info.value, PentairAuthenticationError)


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("NotAuthorizedException", PentairAuthenticationError),
        ("TooManyRequestsException", ClientError),
    ],
)
def test_new_user_token_check_errors(code: str, expected: type[Exception]) -> None:
    """Test only a rejection on first use is reported as an auth failure."""
    client = Pentair(access_token="a", id_token=_token(10), refresh_token="r")
    user = MagicMock()
    user.check_token.side_effect = ClientError(
        {"Error": {"Code": code}}, "InitiateAuth"
    )
    with patch("pypentair.pentair.Cognito", return_value=user):
        with pytest.raises(expected) as exc_info:
            client.refresh_tokens()
    if expected is ClientError:
        assert not isinstance(exc_info.value, PentairAuthenticationError)


def test_update_device_non_json_success(pentair: Pentair) -> None:
    """Test a 200 reply to a write that isn't JSON raises the API error."""
    bad = _response(200, "<html>ok</html>")
    with patch("pypentair.pentair.requests.request", return_value=bad):
        with pytest.raises(PentairApiException):
            pentair.update_device("dev1", {"s14": "1"})


def test_get_devices_non_json_success(pentair: Pentair) -> None:
    """Test a 200 read reply that isn't JSON still raises the decode error."""
    bad = _response(200, "<html>ok</html>")
    with patch("pypentair.pentair.requests.request", return_value=bad):
        with pytest.raises(ValueError):
            pentair.get_devices()


def test_refresh_waits_for_signer_build() -> None:
    """Test a refresh during a signer build clears the signer it stores."""
    client = Pentair(refresh_token="refresh")
    client._user = MagicMock(
        check_token=MagicMock(return_value=False), id_token=_token(3600)
    )
    building = threading.Event()
    finish = threading.Event()

    def get_credentials(**_: Any) -> dict:
        building.set()
        assert finish.wait(5)
        return {
            "Credentials": {
                "AccessKeyId": "k",
                "SecretKey": "s",
                "SessionToken": "t",
            }
        }

    identity_client = MagicMock()
    identity_client.get_id.return_value = {"IdentityId": "identity"}
    identity_client.get_credentials_for_identity.side_effect = get_credentials
    with (
        patch("pypentair.pentair.boto_client", return_value=identity_client),
        ThreadPoolExecutor(max_workers=2) as executor,
    ):
        build = executor.submit(client.get_auth)
        assert building.wait(5)
        refresh = executor.submit(client.refresh_tokens)
        wait([refresh], timeout=0.2)
        assert not refresh.done()  # Waiting for the build to finish
        finish.set()
        # result() re-raises anything a worker raised
        assert isinstance(build.result(timeout=5), SigV4Auth)
        refresh.result(timeout=5)

    client._user.renew_access_token.assert_called_once()
    assert client._auth is None


def test_concurrent_requests_near_expiry_renew_once(pentair: Pentair) -> None:
    """Test requests that start together near expiry renew the tokens once."""
    user = pentair._user
    user.id_token = _token(60)  # type: ignore[union-attr]

    def renew() -> None:
        time.sleep(0.1)
        user.id_token = _token(3600)  # type: ignore[union-attr]

    user.renew_access_token.side_effect = renew  # type: ignore[union-attr]
    ok = _response(200, {"data": []})
    with (
        patch("pypentair.pentair.requests.request", return_value=ok),
        ThreadPoolExecutor(max_workers=3) as executor,
    ):
        requests_made = [executor.submit(pentair.get_devices) for _ in range(3)]
        # result() re-raises anything a worker raised
        for request in requests_made:
            assert request.result(timeout=5) == {"data": []}
    user.renew_access_token.assert_called_once()  # type: ignore[union-attr]


def test_retry_skips_refresh_after_another_refresh(pentair: Pentair) -> None:
    """Test a rejection is retried without a refresh if tokens already changed."""
    user = pentair._user
    ok = _response(200, {"data": []})

    def respond(*_: Any, **__: Any) -> requests.Response:
        if not respond.calls:  # type: ignore[attr-defined]
            respond.calls = 1  # type: ignore[attr-defined]
            # Another request refreshes while this one is in flight
            user.id_token = _token(7200)  # type: ignore[union-attr]
            return _response(401, {"message": "denied"})
        return ok

    respond.calls = 0  # type: ignore[attr-defined]
    with patch("pypentair.pentair.requests.request", side_effect=respond) as request:
        pentair.get_devices()
    assert request.call_count == 2
    user.renew_access_token.assert_not_called()  # type: ignore[union-attr]
