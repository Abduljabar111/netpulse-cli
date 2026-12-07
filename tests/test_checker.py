from unittest.mock import MagicMock, patch
from netpulse.checker import inspect_target

@patch("netpulse.checker.get_ssl_expiry_days", return_value=45)
@patch("netpulse.checker.socket.create_connection")
@patch("netpulse.checker.resolve_dns", return_value=["93.184.216.34"])
def test_inspect_healthy_https_target(mock_dns, mock_conn, mock_ssl):
    mock_conn.return_value.__enter__.return_value = MagicMock()
    result = inspect_target("example.com", port=443, timeout=2.0)
    assert result.reachable is True
    assert result.healthy is True

@patch("netpulse.checker.resolve_dns", side_effect=OSError("Name or service not known"))
def test_inspect_unreachable_host(mock_dns):
    result = inspect_target("invalid.local", port=443, timeout=1.0)
    assert result.reachable is False
    assert result.healthy is False
