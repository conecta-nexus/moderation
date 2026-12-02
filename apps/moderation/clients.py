"""Synchronous inter-service HTTP clients for Challenge and Auth moderation."""

from __future__ import annotations

import logging
import time
from typing import Any
from uuid import UUID

import httpx
from django.conf import settings

logger = logging.getLogger(__name__)


class ModerationClientError(Exception):
    """Base error for downstream moderation synchronization failures."""


class ModerationTargetNotFoundError(ModerationClientError):
    """Raised when the target challenge or user does not exist upstream."""


class ModerationTargetConflictError(ModerationClientError):
    """Raised when the upstream entity cannot transition due to its current state."""


class ModerationUpstreamUnavailableError(ModerationClientError):
    """Raised when an upstream microservice fails, times out, or rejects auth."""


def _build_headers(auth_header: str | None) -> dict[str, str]:
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if auth_header:
        headers["Authorization"] = auth_header
    return headers


def _request_with_cold_start_retry(
    method: str,
    url: str,
    *,
    json: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
    headers: dict[str, str],
    timeout: float,
    service_label: str,
    max_retries: int = 2,
) -> httpx.Response:
    """Execute downstream moderation request retrying transient Cloud Run cold-start errors."""
    for attempt in range(max_retries + 1):
        try:
            with httpx.Client(timeout=timeout) as client:
                response = client.request(
                    method, url, json=json, params=params, headers=headers
                )
        except httpx.RequestError as exc:
            if attempt < max_retries:
                time.sleep(0.25 * (2**attempt))
                continue
            logger.error("%s service request failed during moderation: %s", service_label, exc)
            raise ModerationUpstreamUnavailableError(
                f"{service_label} service is unavailable."
            ) from exc

        if response.status_code >= 500 and attempt < max_retries:
            time.sleep(0.25 * (2**attempt))
            continue
        return response

    raise ModerationUpstreamUnavailableError(f"{service_label} service is unavailable.")


class ChallengeModerationClient:
    """Client to suspend challenges via the Challenge microservice."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        timeout_seconds: float | None = None,
    ) -> None:
        self.base_url = (
            base_url
            if base_url is not None
            else getattr(settings, "CHALLENGE_SERVICE_URL", "http://challenge:8000")
        ).rstrip("/")
        self.timeout = (
            timeout_seconds
            if timeout_seconds is not None
            else getattr(settings, "SERVICE_TIMEOUT_SECONDS", 10.0)
        )

    def suspend_challenge(
        self,
        challenge_id: UUID | str,
        justification: str,
        auth_header: str | None = None,
    ) -> dict[str, Any]:
        """Suspend a challenge upstream by transitioning it to CANCELLED."""
        url = f"{self.base_url}/api/v1/challenges/{challenge_id}/suspend"
        response = _request_with_cold_start_retry(
            "POST",
            url,
            json={"justification": justification},
            headers=_build_headers(auth_header),
            timeout=self.timeout,
            service_label="Challenge",
        )

        if response.status_code == 404:
            raise ModerationTargetNotFoundError("Challenge not found.")
        if response.status_code == 409:
            raise ModerationTargetConflictError(
                "Challenge is already in a terminal state."
            )
        if response.status_code >= 500 or response.status_code in (401, 403):
            raise ModerationUpstreamUnavailableError(
                f"Challenge service rejected suspension (HTTP {response.status_code})."
            )
        if response.status_code >= 400:
            raise ModerationUpstreamUnavailableError(
                f"Challenge service returned HTTP {response.status_code}."
            )
        return response.json()


class AuthModerationClient:
    """Client to deactivate users via the Auth microservice."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        timeout_seconds: float | None = None,
    ) -> None:
        self.base_url = (
            base_url
            if base_url is not None
            else getattr(settings, "AUTH_SERVICE_URL", "http://auth:8000")
        ).rstrip("/")
        self.timeout = (
            timeout_seconds
            if timeout_seconds is not None
            else getattr(settings, "SERVICE_TIMEOUT_SECONDS", 10.0)
        )

    def list_users(
        self,
        *,
        q: str | None = None,
        role: str | None = None,
        is_active: str | None = None,
        extra_user_ids: list[str] | None = None,
        page: int = 1,
        page_size: int = 10,
        auth_header: str | None = None,
    ) -> dict[str, Any]:
        """List or search platform users via GET /api/v1/auth/users."""
        url = f"{self.base_url}/api/v1/auth/users"
        params: dict[str, Any] = {"page": page, "limit": page_size}
        if q:
            params["q"] = q
        if role:
            params["role"] = role
        if is_active is not None:
            params["is_active"] = is_active
        if extra_user_ids:
            params["extra_user_ids"] = ",".join(extra_user_ids)

        response = _request_with_cold_start_retry(
            "GET",
            url,
            params=params,
            headers=_build_headers(auth_header),
            timeout=self.timeout,
            service_label="Auth",
        )

        if response.status_code >= 500 or response.status_code in (401, 403):
            raise ModerationUpstreamUnavailableError(
                f"Auth service rejected user listing (HTTP {response.status_code})."
            )
        if response.status_code >= 400:
            raise ModerationUpstreamUnavailableError(
                f"Auth service returned HTTP {response.status_code}."
            )
        return response.json()


class ProfileModerationClient:
    """Fail-soft HTTP client for searching and enriching profiles in moderation."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        timeout_seconds: float | None = None,
    ) -> None:
        self.base_url = (
            base_url
            if base_url is not None
            else getattr(settings, "PROFILE_SERVICE_URL", "http://profile:8000")
        ).rstrip("/")
        self.timeout = (
            timeout_seconds
            if timeout_seconds is not None
            else getattr(settings, "SERVICE_TIMEOUT_SECONDS", 10.0)
        )

    def lookup_directory(
        self,
        *,
        q: str | None = None,
        role: str | None = None,
        user_ids: list[str] | None = None,
        auth_header: str | None = None,
    ) -> list[dict[str, Any]]:
        """Query student/company display metadata; degrades gracefully to empty list on error."""
        if not self.base_url:
            return []
        params: dict[str, Any] = {}
        if q:
            params["q"] = q
        if role:
            params["role"] = role
        if user_ids:
            params["user_ids"] = ",".join(user_ids)

        url = f"{self.base_url}/api/v1/profiles/admin/directory"
        try:
            response = _request_with_cold_start_retry(
                "GET",
                url,
                params=params,
                headers=_build_headers(auth_header),
                timeout=self.timeout,
                service_label="Profile",
            )
        except ModerationUpstreamUnavailableError as exc:
            logger.warning("Profile directory unavailable during moderation lookup: %s", exc)
            return []

        if response.status_code != 200:
            logger.warning(
                "Profile directory returned HTTP %s during moderation lookup",
                response.status_code,
            )
            return []

        payload = response.json()
        results = payload.get("results", [])
        return results if isinstance(results, list) else []

    def suspend_user(
        self,
        user_id: UUID | str,
        auth_header: str | None = None,
    ) -> dict[str, Any]:
        """Deactivate a user account upstream via PATCH /api/v1/auth/users/{id}/status."""
        url = f"{self.base_url}/api/v1/auth/users/{user_id}/status"
        response = _request_with_cold_start_retry(
            "PATCH",
            url,
            json={"is_active": False},
            headers=_build_headers(auth_header),
            timeout=self.timeout,
            service_label="Auth",
        )

        if response.status_code == 404:
            raise ModerationTargetNotFoundError("User not found.")
        if response.status_code >= 500 or response.status_code in (401, 403):
            raise ModerationUpstreamUnavailableError(
                f"Auth service rejected user suspension (HTTP {response.status_code})."
            )
        if response.status_code >= 400:
            raise ModerationUpstreamUnavailableError(
                f"Auth service returned HTTP {response.status_code}."
            )
        return response.json()


class ProfileModerationClient:
    """Fail-soft HTTP client for searching and enriching profiles in moderation."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        timeout_seconds: float | None = None,
    ) -> None:
        self.base_url = (
            base_url
            if base_url is not None
            else getattr(settings, "PROFILE_SERVICE_URL", "http://profile:8000")
        ).rstrip("/")
        self.timeout = (
            timeout_seconds
            if timeout_seconds is not None
            else getattr(settings, "SERVICE_TIMEOUT_SECONDS", 10.0)
        )

    def lookup_directory(
        self,
        *,
        q: str | None = None,
        role: str | None = None,
        user_ids: list[str] | None = None,
        auth_header: str | None = None,
    ) -> list[dict[str, Any]]:
        """Query student/company display metadata; degrades gracefully to empty list on error."""
        if not self.base_url:
            return []
        params: dict[str, Any] = {}
        if q:
            params["q"] = q
        if role:
            params["role"] = role
        if user_ids:
            params["user_ids"] = ",".join(user_ids)

        url = f"{self.base_url}/api/v1/profiles/admin/directory"
        try:
            response = _request_with_cold_start_retry(
                "GET",
                url,
                params=params,
                headers=_build_headers(auth_header),
                timeout=self.timeout,
                service_label="Profile",
            )
        except ModerationUpstreamUnavailableError as exc:
            logger.warning("Profile directory unavailable during moderation lookup: %s", exc)
            return []

        if response.status_code != 200:
            logger.warning(
                "Profile directory returned HTTP %s during moderation lookup",
                response.status_code,
            )
            return []

        payload = response.json()
        results = payload.get("results", [])
        return results if isinstance(results, list) else []
