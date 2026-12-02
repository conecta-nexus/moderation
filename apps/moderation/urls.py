from django.urls import path

from .views import (
    AuditLogListView,
    ChallengeSuspendView,
    ModerationUserListView,
    UserSuspendView,
)

urlpatterns = [
    path("audit-logs/", AuditLogListView.as_view(), name="audit-log-list"),
    path("users/", ModerationUserListView.as_view(), name="moderation-user-list"),
    path("users", ModerationUserListView.as_view(), name="moderation-user-list-noslash"),
    path(
        "challenges/<uuid:challenge_id>/suspend/",
        ChallengeSuspendView.as_view(),
        name="challenge-suspend",
    ),
    path(
        "users/<uuid:user_id>/suspend/",
        UserSuspendView.as_view(),
        name="user-suspend",
    ),
]
