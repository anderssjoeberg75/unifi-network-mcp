"""Structured tool output."""

from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, Field


class ToolResult(BaseModel):
    ok: bool = Field(description="True when the call succeeded.")
    data: Optional[Any] = Field(default=None, description="The result when ok is true.")
    error: Optional[str] = Field(default=None, description="What went wrong when ok is false.")


class ApproveChange(BaseModel):
    approve: bool = Field(description="Approve this change to the UniFi network?")
