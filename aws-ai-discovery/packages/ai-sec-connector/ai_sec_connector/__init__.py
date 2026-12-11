"""Reusable Python SDK for connecting AWS accounts to the AI Security Control Room."""

from ai_sec_connector.client import AISecurityConnector, ConnectorError

__all__ = ["AISecurityConnector", "ConnectorError"]
__version__ = "0.1.0"
