"""HostGrid Model Context Protocol (MCP) package."""

from __future__ import annotations

from app.mcp.dispatcher import dispatch_mcp_request
from app.mcp.tools import MCP_TOOLS

__all__ = ["MCP_TOOLS", "dispatch_mcp_request"]
