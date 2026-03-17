import json
import pytest
from unittest.mock import patch, mock_open, MagicMock
from rpc import RpcClient, RpcError


def test_cookie_auth_parsing(tmp_path):
    """Cookie file is parsed into username and password"""
    cookie_file = tmp_path / ".cookie"
    cookie_file.write_text("__cookie__:abc123base64token")
    client = RpcClient.from_cookie(str(tmp_path), "127.0.0.1", 7332)
    assert client.auth == ("__cookie__", "abc123base64token")


def test_cookie_file_missing(tmp_path):
    """Missing cookie file raises FileNotFoundError"""
    with pytest.raises(FileNotFoundError):
        RpcClient.from_cookie(str(tmp_path), "127.0.0.1", 7332)


def test_explicit_auth():
    """Explicit credentials are stored correctly"""
    client = RpcClient.from_credentials("alice", "secret", "127.0.0.1", 7332)
    assert client.auth == ("alice", "secret")


def test_call_success():
    """Successful RPC call returns the result field"""
    client = RpcClient.from_credentials("u", "p", "127.0.0.1", 7332)
    mock_response = MagicMock()
    mock_response.json.return_value = {"result": {"blocks": 100}, "error": None, "id": 1}
    mock_response.raise_for_status = MagicMock()

    with patch("rpc.requests.post", return_value=mock_response) as mock_post:
        result = client.call("getblockcount")
        assert result == {"blocks": 100}
        mock_post.assert_called_once()


def test_call_rpc_error():
    """RPC error response raises RpcError"""
    client = RpcClient.from_credentials("u", "p", "127.0.0.1", 7332)
    mock_response = MagicMock()
    mock_response.json.return_value = {
        "result": None,
        "error": {"code": -1, "message": "something broke"},
        "id": 1,
    }
    mock_response.raise_for_status = MagicMock()

    with patch("rpc.requests.post", return_value=mock_response):
        with pytest.raises(RpcError, match="something broke"):
            client.call("badmethod")


def test_call_sends_correct_payload():
    """RPC call sends correct JSON-RPC 1.0 payload"""
    client = RpcClient.from_credentials("u", "p", "127.0.0.1", 7332)
    mock_response = MagicMock()
    mock_response.json.return_value = {"result": "ok", "error": None, "id": 1}
    mock_response.raise_for_status = MagicMock()

    with patch("rpc.requests.post", return_value=mock_response) as mock_post:
        client.call("getinfo", [42])
        payload = mock_post.call_args[1]["json"]
        assert payload["jsonrpc"] == "1.0"
        assert payload["method"] == "getinfo"
        assert payload["params"] == [42]
