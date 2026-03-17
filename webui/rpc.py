"""JSON-RPC client for i0coin-rs node"""

from pathlib import Path

import requests


class RpcError(Exception):
    """Raised when the RPC server returns an error response"""

    def __init__(self, code: int, message: str):
        self.code = code
        self.message = message
        super().__init__(f"RPC error {code}: {message}")


class RpcClient:
    """JSON-RPC 1.0 client with HTTP Basic Auth"""

    def __init__(self, auth: tuple[str, str], host: str, port: int):
        self.auth = auth
        self.url = f"http://{host}:{port}/"
        self._id = 0

    @classmethod
    def from_cookie(cls, datadir: str, host: str, port: int) -> "RpcClient":
        """Create client using cookie file authentication.

        Args:
            datadir: Path to data directory containing .cookie file.
            host: RPC server host.
            port: RPC server port.

        Raises:
            FileNotFoundError: If the cookie file does not exist.
        """
        cookie_path = Path(datadir) / ".cookie"
        content = cookie_path.read_text().strip()
        username, password = content.split(":", 1)
        return cls(auth=(username, password), host=host, port=port)

    @classmethod
    def from_credentials(
        cls, username: str, password: str, host: str, port: int
    ) -> "RpcClient":
        """Create client using explicit credentials.

        Args:
            username: RPC username.
            password: RPC password.
            host: RPC server host.
            port: RPC server port.
        """
        return cls(auth=(username, password), host=host, port=port)

    def call(self, method: str, params: list | None = None):
        """Make a JSON-RPC call.

        Args:
            method: RPC method name.
            params: Optional list of parameters.

        Returns:
            The result field from the RPC response.

        Raises:
            RpcError: If the RPC server returns an error.
            requests.RequestException: On connection failure.
        """
        self._id += 1
        payload = {
            "jsonrpc": "1.0",
            "id": self._id,
            "method": method,
            "params": params or [],
        }
        response = requests.post(
            self.url, json=payload, auth=self.auth, timeout=5
        )
        response.raise_for_status()
        data = response.json()
        if data.get("error") is not None:
            err = data["error"]
            raise RpcError(err["code"], err["message"])
        return data["result"]
