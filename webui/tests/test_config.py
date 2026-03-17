import pytest
from config import parse_args, Config


def test_defaults():
    """Default config uses expected values"""
    cfg = parse_args([])
    assert cfg.rpc_host == "127.0.0.1"
    assert cfg.rpc_port == 7332
    assert cfg.rpc_user is None
    assert cfg.rpc_password is None
    assert cfg.host == "127.0.0.1"
    assert cfg.port == 5000


def test_explicit_credentials():
    """Both rpcuser and rpcpassword are accepted together"""
    cfg = parse_args(["--rpcuser", "alice", "--rpcpassword", "secret"])
    assert cfg.rpc_user == "alice"
    assert cfg.rpc_password == "secret"


def test_rpcuser_without_password():
    """Providing rpcuser without rpcpassword is an error"""
    with pytest.raises(SystemExit):
        parse_args(["--rpcuser", "alice"])


def test_rpcpassword_without_user():
    """Providing rpcpassword without rpcuser is an error"""
    with pytest.raises(SystemExit):
        parse_args(["--rpcpassword", "secret"])


def test_custom_ports():
    """Custom ports are parsed correctly"""
    cfg = parse_args(["--rpcport", "8332", "--port", "8080"])
    assert cfg.rpc_port == 8332
    assert cfg.port == 8080


def test_datadir():
    """Custom datadir is accepted"""
    cfg = parse_args(["--datadir", "/tmp/testdata"])
    assert cfg.datadir == "/tmp/testdata"
