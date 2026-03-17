import pytest
from unittest.mock import MagicMock, patch
from app import create_app


@pytest.fixture
def mock_rpc():
    """Create a mock RPC client with canned responses"""
    rpc = MagicMock()
    rpc.call.side_effect = lambda method, params=None: {
        "getnetworkinfo": {
            "version": "0.1.0",
            "subversion": "/i0coin-rs:0.1.0/",
            "protocolversion": 70015,
            "connections": 8,
        },
        "getblockchaininfo": {
            "chain": "main",
            "blocks": 500000,
            "headers": 500000,
            "bestblockhash": "00000000000000000abc123",
            "difficulty": 1234567.89,
            "chainwork": "0" * 64,
        },
        "getmempoolinfo": {
            "size": 42,
            "bytes": 15360,
            "total_fee": 0.001,
        },
        "getpeerinfo": [
            {
                "addr": "192.168.1.1:7333",
                "version": 70015,
                "subver": "/i0coin-rs:0.1.0/",
                "inbound": False,
                "startingheight": 499999,
                "lastsend": 1710000000,
                "lastrecv": 1710000000,
            }
        ],
    }.get(method, {})
    return rpc


@pytest.fixture
def client(mock_rpc):
    """Flask test client with mocked RPC"""
    app = create_app(mock_rpc)
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


def test_index_returns_200(client):
    """Index page loads successfully"""
    response = client.get("/")
    assert response.status_code == 200
    assert b"i0coin" in response.data


def test_partial_node_info(client):
    """Node info partial returns version data"""
    response = client.get("/partials/node-info")
    assert response.status_code == 200
    assert b"0.1.0" in response.data


def test_partial_blockchain(client):
    """Blockchain partial returns block height"""
    response = client.get("/partials/blockchain")
    assert response.status_code == 200
    # block height formatted with commas: 500,000
    assert b"500,000" in response.data
    # difficulty formatted with commas: 1,234,567.89
    assert b"1,234,567" in response.data


def test_partial_mempool(client):
    """Mempool partial returns tx count"""
    response = client.get("/partials/mempool")
    assert response.status_code == 200
    assert b"42" in response.data


def test_partial_peers(client):
    """Peers partial returns peer address"""
    response = client.get("/partials/peers")
    assert response.status_code == 200
    assert b"192.168.1.1:7333" in response.data


def test_partial_handles_rpc_error(client, mock_rpc):
    """Partials show error state when RPC fails"""
    mock_rpc.call.side_effect = Exception("Connection refused")
    response = client.get("/partials/node-info")
    assert response.status_code == 200  # always 200 for htmx
    assert b"error" in response.data.lower() or b"unavailable" in response.data.lower()
