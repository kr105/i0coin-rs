"""CLI argument parsing and configuration for the i0coin node status webui"""

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Config:
    """Application configuration"""
    rpc_host: str
    rpc_port: int
    rpc_user: str | None
    rpc_password: str | None
    datadir: str
    host: str
    port: int


def parse_args(argv: list[str] | None = None) -> Config:
    """Parse CLI arguments and return a Config.

    Args:
        argv: Argument list. If None, uses sys.argv[1:].

    Returns:
        Validated Config instance.
    """
    parser = argparse.ArgumentParser(description="i0coin node status dashboard")
    parser.add_argument("--rpchost", default="127.0.0.1", help="RPC server host")
    parser.add_argument("--rpcport", type=int, default=7332, help="RPC server port")
    parser.add_argument("--rpcuser", default=None, help="RPC username")
    parser.add_argument("--rpcpassword", default=None, help="RPC password")
    parser.add_argument(
        "--datadir",
        default=str(Path.home() / ".i0coin"),
        help="Data directory for cookie file",
    )
    parser.add_argument("--host", default="127.0.0.1", help="WebUI bind address")
    parser.add_argument("--port", type=int, default=5000, help="WebUI listen port")

    args = parser.parse_args(argv)

    # Validate: both rpcuser and rpcpassword must be provided together
    if (args.rpcuser is None) != (args.rpcpassword is None):
        parser.error("--rpcuser and --rpcpassword must be provided together")

    return Config(
        rpc_host=args.rpchost,
        rpc_port=args.rpcport,
        rpc_user=args.rpcuser,
        rpc_password=args.rpcpassword,
        datadir=args.datadir,
        host=args.host,
        port=args.port,
    )
