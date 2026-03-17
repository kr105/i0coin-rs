"""Flask application for i0coin node status dashboard"""

import sys
from datetime import datetime, timezone

from flask import Flask, render_template

from config import parse_args
from rpc import RpcClient


def create_app(rpc_client: RpcClient) -> Flask:
    """Create and configure the Flask application.

    Args:
        rpc_client: Configured RPC client instance.

    Returns:
        Flask application.
    """
    app = Flask(__name__)
    app.jinja_env.globals["now"] = lambda: datetime.now(timezone.utc)

    def safe_rpc_call(method: str, params: list | None = None):
        """Call RPC and return (result, None) or (None, error_message)"""
        try:
            return rpc_client.call(method, params), None
        except Exception as e:
            return None, str(e)

    @app.template_filter("format_bytes")
    def format_bytes(value):
        """Format byte count as human-readable string"""
        if value is None:
            return "N/A"
        for unit in ("B", "KB", "MB", "GB"):
            if abs(value) < 1024:
                return f"{value:.1f} {unit}" if unit != "B" else f"{value} {unit}"
            value /= 1024
        return f"{value:.1f} TB"

    @app.template_filter("truncate_hash")
    def truncate_hash(value, length=16):
        """Truncate a hash for display, keeping start and end"""
        if value is None or len(str(value)) <= length:
            return value
        s = str(value)
        half = length // 2
        return f"{s[:half]}...{s[-half:]}"

    @app.template_filter("format_timestamp")
    def format_timestamp(value):
        """Format a unix timestamp as relative time or datetime string"""
        if value is None or value == 0:
            return "N/A"
        dt = datetime.fromtimestamp(value, tz=timezone.utc)
        now = datetime.now(timezone.utc)
        diff = now - dt
        seconds = int(diff.total_seconds())
        if seconds < 60:
            return f"{seconds}s ago"
        if seconds < 3600:
            return f"{seconds // 60}m ago"
        if seconds < 86400:
            return f"{seconds // 3600}h ago"
        return dt.strftime("%Y-%m-%d %H:%M UTC")

    @app.route("/")
    def index():
        node_info, node_err = safe_rpc_call("getnetworkinfo")
        blockchain, chain_err = safe_rpc_call("getblockchaininfo")
        mempool, mem_err = safe_rpc_call("getmempoolinfo")
        peers, peers_err = safe_rpc_call("getpeerinfo")
        return render_template(
            "index.html",
            node_info=node_info, node_err=node_err,
            blockchain=blockchain, chain_err=chain_err,
            mempool=mempool, mem_err=mem_err,
            peers=peers, peers_err=peers_err,
        )

    @app.route("/partials/node-info")
    def partial_node_info():
        data, err = safe_rpc_call("getnetworkinfo")
        return render_template("partials/node_info.html", node_info=data, node_err=err)

    @app.route("/partials/blockchain")
    def partial_blockchain():
        data, err = safe_rpc_call("getblockchaininfo")
        return render_template("partials/blockchain.html", blockchain=data, chain_err=err)

    @app.route("/partials/mempool")
    def partial_mempool():
        data, err = safe_rpc_call("getmempoolinfo")
        return render_template("partials/mempool.html", mempool=data, mem_err=err)

    @app.route("/partials/peers")
    def partial_peers():
        data, err = safe_rpc_call("getpeerinfo")
        return render_template("partials/peers.html", peers=data, peers_err=err)

    return app


def main():
    """CLI entrypoint"""
    cfg = parse_args()

    if cfg.rpc_user and cfg.rpc_password:
        rpc = RpcClient.from_credentials(
            cfg.rpc_user, cfg.rpc_password, cfg.rpc_host, cfg.rpc_port
        )
    else:
        try:
            rpc = RpcClient.from_cookie(cfg.datadir, cfg.rpc_host, cfg.rpc_port)
        except FileNotFoundError:
            print(
                f"Error: Cookie file not found at {cfg.datadir}/.cookie\n"
                "Either start the node with --rpc or provide --rpcuser and --rpcpassword",
                file=sys.stderr,
            )
            sys.exit(1)

    app = create_app(rpc)
    app.run(host=cfg.host, port=cfg.port, debug=False)


if __name__ == "__main__":
    main()
