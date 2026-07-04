"""Prowler SDK exceptions."""

from __future__ import annotations

from typing import Any


class ProwlerError(Exception):
    """Base exception for the Prowler SDK."""


class ProwlerAPIError(ProwlerError):
    """Raised when the Prowler API returns an error response."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        errors: list[dict[str, Any]] | None = None,
        response_body: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.errors = errors or []
        self.response_body = response_body or {}


class ProwlerAuthenticationError(ProwlerAPIError):
    """Raised when authentication fails."""


class ProwlerNotFoundError(ProwlerAPIError):
    """Raised when a requested resource is not found."""


class ProwlerValidationError(ProwlerAPIError):
    """Raised when request validation fails."""
