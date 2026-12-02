import ipaddress
from datetime import UTC, datetime, time, timedelta
from functools import cached_property

from django.db import transaction
from rest_framework import status
from rest_framework.exceptions import ValidationError
from rest_framework.generics import ListAPIView
from rest_framework.permissions import IsAuthenticated
from rest_framework.renderers import JSONRenderer
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.core.authentication import AuthJWTAuthentication
from apps.core.permissions import (
    CanModerateChallenge,
    CanReadAuditLog,
    CanWriteUserStatus,
    IsPlatformAdmin,
)

from .clients import (
    AuthModerationClient,
    ChallengeModerationClient,
    ModerationTargetConflictError,
    ModerationTargetNotFoundError,
    ModerationUpstreamUnavailableError,
    ProfileModerationClient,
)
from .models import ActionType, ActorRole, AuditLog, TargetType
from .pagination import AuditLogPagination
from .serializers import (
    AuditLogQuerySerializer,
    AuditLogSerializer,
    SuspensionRequestSerializer,
)


class AuditLogListView(ListAPIView):
    authentication_classes = (AuthJWTAuthentication,)
    permission_classes = (IsAuthenticated, IsPlatformAdmin, CanReadAuditLog)
    serializer_class = AuditLogSerializer
    pagination_class = AuditLogPagination
    queryset = AuditLog.objects.all()
    renderer_classes = (JSONRenderer,)

    @cached_property
    def audit_query(self):
        params = self.request.query_params
        query = AuditLogQuerySerializer(data=params.dict())
        duplicates = {
            name: ["Supply this parameter only once."]
            for name in query.fields
            if len(params.getlist(name)) > 1
        }
        if duplicates:
            raise ValidationError(duplicates)
        query.is_valid(raise_exception=True)
        return query.validated_data

    def get_queryset(self):
        query = self.audit_query
        filters = {
            field: query[field]
            for field in ("actor_id", "action_type")
            if field in query
        }
        if "start_date" in query:
            filters["created_at__gte"] = datetime.combine(
                query["start_date"], time.min, UTC
            )
        if "end_date" in query:
            next_day = query["end_date"] + timedelta(days=1)
            filters["created_at__lt"] = datetime.combine(next_day, time.min, UTC)
        return super().get_queryset().filter(**filters)


def _extract_client_ip(request) -> str:
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
    candidate = forwarded.split(",")[0].strip() if forwarded else ""
    if not candidate:
        candidate = (request.META.get("REMOTE_ADDR") or "").strip()
    try:
        ipaddress.ip_address(candidate)
        return candidate
    except ValueError:
        return "127.0.0.1"


class ChallengeSuspendView(APIView):
    """Suspend a challenge upstream and record an immutable AuditLog entry."""

    authentication_classes = (AuthJWTAuthentication,)
    permission_classes = (IsAuthenticated, IsPlatformAdmin, CanModerateChallenge)
    renderer_classes = (JSONRenderer,)

    def get_challenge_client(self) -> ChallengeModerationClient:
        return ChallengeModerationClient()

    def post(self, request, challenge_id, *args, **kwargs):
        serializer = SuspensionRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        justification = serializer.validated_data["justification"]
        auth_header = request.META.get("HTTP_AUTHORIZATION", "")

        try:
            downstream = self.get_challenge_client().suspend_challenge(
                challenge_id, justification, auth_header=auth_header
            )
        except ModerationTargetNotFoundError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_404_NOT_FOUND)
        except ModerationTargetConflictError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
        except ModerationUpstreamUnavailableError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_502_BAD_GATEWAY)

        with transaction.atomic():
            audit_entry = AuditLog.objects.create(
                actor_id=request.user.id,
                actor_email=request.user.email,
                actor_role=ActorRole.ADMIN,
                action_type=ActionType.CHALLENGE_SUSPEND,
                target_id=challenge_id,
                target_type=TargetType.CHALLENGE,
                justification=justification,
                ip_address=_extract_client_ip(request),
            )

        return Response(
            {
                "audit_log": AuditLogSerializer(audit_entry).data,
                "target": downstream,
            },
            status=status.HTTP_200_OK,
        )


class UserSuspendView(APIView):
    """Deactivate a user account upstream and record an immutable AuditLog entry."""

    authentication_classes = (AuthJWTAuthentication,)
    permission_classes = (IsAuthenticated, IsPlatformAdmin, CanWriteUserStatus)
    renderer_classes = (JSONRenderer,)

    def get_auth_client(self) -> AuthModerationClient:
        return AuthModerationClient()

    def post(self, request, user_id, *args, **kwargs):
        serializer = SuspensionRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        justification = serializer.validated_data["justification"]
        auth_header = request.META.get("HTTP_AUTHORIZATION", "")

        try:
            downstream = self.get_auth_client().suspend_user(
                user_id, auth_header=auth_header
            )
        except ModerationTargetNotFoundError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_404_NOT_FOUND)
        except ModerationUpstreamUnavailableError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_502_BAD_GATEWAY)

        with transaction.atomic():
            audit_entry = AuditLog.objects.create(
                actor_id=request.user.id,
                actor_email=request.user.email,
                actor_role=ActorRole.ADMIN,
                action_type=ActionType.USER_SUSPEND,
                target_id=user_id,
                target_type=TargetType.USER,
                justification=justification,
                ip_address=_extract_client_ip(request),
            )

        return Response(
            {
                "audit_log": AuditLogSerializer(audit_entry).data,
                "target": downstream,
            },
            status=status.HTTP_200_OK,
        )


class ModerationUserListView(APIView):
    """Search and list user accounts across Auth and Profile services for moderation."""

    authentication_classes = (AuthJWTAuthentication,)
    permission_classes = (IsAuthenticated, IsPlatformAdmin, CanWriteUserStatus)
    renderer_classes = (JSONRenderer,)

    def get_auth_client(self) -> AuthModerationClient:
        return AuthModerationClient()

    def get_profile_client(self) -> ProfileModerationClient:
        return ProfileModerationClient()

    def get(self, request, *args, **kwargs):
        q = str(request.query_params.get("q", "")).strip()
        role = str(request.query_params.get("role", "")).strip().upper()
        if role and role not in {"STUDENT", "COMPANY", "ADMIN"}:
            raise ValidationError({"role": ["Role must be STUDENT, COMPANY, or ADMIN."]})

        raw_is_active = str(request.query_params.get("is_active", "")).strip().lower()
        if raw_is_active not in {"", "true", "false"}:
            raise ValidationError({"is_active": ["is_active must be 'true' or 'false'."]})

        try:
            page = int(request.query_params.get("page", 1))
            page_size = int(request.query_params.get("page_size", 10))
        except (TypeError, ValueError) as exc:
            raise ValidationError({"page": ["page and page_size must be positive integers."]}) from exc

        if page < 1 or not (1 <= page_size <= 50):
            raise ValidationError(
                {"page_size": ["page must be >= 1 and page_size must be between 1 and 50."]}
            )

        auth_header = request.META.get("HTTP_AUTHORIZATION", "")
        profile_client = self.get_profile_client()
        profile_by_user_id: dict[str, dict] = {}
        extra_user_ids: list[str] = []

        if q and role != "ADMIN":
            matched_profiles = profile_client.lookup_directory(
                q=q,
                role=role or None,
                auth_header=auth_header,
            )
            for profile in matched_profiles:
                uid = str(profile.get("user_id", "")).strip()
                if uid:
                    profile_by_user_id[uid] = profile
                    extra_user_ids.append(uid)

        try:
            auth_payload = self.get_auth_client().list_users(
                q=q or None,
                role=role or None,
                is_active=raw_is_active or None,
                extra_user_ids=extra_user_ids or None,
                page=page,
                page_size=page_size,
                auth_header=auth_header,
            )
        except ModerationUpstreamUnavailableError as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_502_BAD_GATEWAY)

        items = auth_payload.get("items", [])
        returned_ids = [str(u.get("id", "")).strip() for u in items if u.get("id")]
        missing_ids = [uid for uid in returned_ids if uid not in profile_by_user_id]
        if missing_ids and role != "ADMIN":
            enriched_profiles = profile_client.lookup_directory(
                user_ids=missing_ids,
                role=role or None,
                auth_header=auth_header,
            )
            for profile in enriched_profiles:
                uid = str(profile.get("user_id", "")).strip()
                if uid:
                    profile_by_user_id[uid] = profile

        results = []
        for user in items:
            uid = str(user.get("id", "")).strip()
            profile = profile_by_user_id.get(uid)
            results.append(
                {
                    "id": uid,
                    "email": user.get("email"),
                    "role": user.get("role"),
                    "is_active": user.get("is_active"),
                    "is_email_verified": user.get("is_email_verified"),
                    "created_at": user.get("created_at"),
                    "display_name": profile.get("display_name") if profile else None,
                    "subtitle": profile.get("subtitle") if profile else None,
                }
            )

        return Response(
            {
                "count": int(auth_payload.get("total", len(results))),
                "page": int(auth_payload.get("page", page)),
                "page_size": int(auth_payload.get("limit", page_size)),
                "total_pages": int(auth_payload.get("pages", 1)),
                "results": results,
            },
            status=status.HTTP_200_OK,
        )
