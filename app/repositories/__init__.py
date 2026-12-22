"""Modular asynchronous MongoDB repositories for Movbee."""

from .admin_authorizations import AdminAuthorizationRepository
from .base import (
    DuplicateResourceError,
    InvalidIdentifierError,
    RepositoryError,
    ensure_utc_datetime,
    format_iso_utc,
    parse_object_id,
    parse_optional_object_id,
    resolve_id_or_legacy_filter,
    serialize_id,
    try_parse_object_id,
    utc_now,
)
from .chat_messages import ChatMessageRepository, VALID_CHAT_TYPES
from .email_verifications import (
    EmailVerificationRepository,
    PinVerificationOutcome,
    VerificationRateLimitError,
    normalize_email,
)
from .google_drive import (
    DRIVE_CONNECTION_STATUSES,
    GoogleDriveConnectionRepository,
    GoogleDriveFileCacheRepository,
    PLAYBACK_METHODS,
    PLAYBACK_SESSION_STATUSES,
    PlaybackSessionRepository,
)
from .otp_repository import OtpRepository
from .permission_audit import PermissionAuditRepository
from .public_drive import (
    PUBLIC_DRIVE_CATEGORIES,
    PUBLIC_DRIVE_COLLECTION_STATUSES,
    PUBLIC_DRIVE_REPORT_STATUSES,
    PublicDriveCollectionRepository,
    PublicDriveItemRepository,
    PublicDriveReportRepository,
)
from .room_memberships import (
    PERMISSION_FULL_ACCESS,
    PERMISSION_STANDARD,
    ROOM_FULL_ACCESS_CAPABILITIES,
    ROOM_ROLE_ADMIN,
    ROOM_ROLE_VIEWER,
    RoomMembershipRepository,
    VALID_ROOM_ROLES,
    normalize_room_role_value,
    resolve_effective_room_role,
)
from .rooms import RoomRepository
from .users import UserRepository
from .videos import VideoRepository, VALID_VIDEO_SOURCES, is_playable_video_doc

__all__ = [
    "AdminAuthorizationRepository",
    "ChatMessageRepository",
    "DRIVE_CONNECTION_STATUSES",
    "DuplicateResourceError",
    "EmailVerificationRepository",
    "GoogleDriveConnectionRepository",
    "GoogleDriveFileCacheRepository",
    "InvalidIdentifierError",
    "OtpRepository",
    "PERMISSION_FULL_ACCESS",
    "PERMISSION_STANDARD",
    "PLAYBACK_METHODS",
    "PLAYBACK_SESSION_STATUSES",
    "PUBLIC_DRIVE_CATEGORIES",
    "PUBLIC_DRIVE_COLLECTION_STATUSES",
    "PUBLIC_DRIVE_REPORT_STATUSES",
    "PermissionAuditRepository",
    "PinVerificationOutcome",
    "PlaybackSessionRepository",
    "PublicDriveCollectionRepository",
    "PublicDriveItemRepository",
    "PublicDriveReportRepository",
    "ROOM_FULL_ACCESS_CAPABILITIES",
    "ROOM_ROLE_ADMIN",
    "ROOM_ROLE_VIEWER",
    "RepositoryError",
    "RoomMembershipRepository",
    "RoomRepository",
    "UserRepository",
    "VALID_CHAT_TYPES",
    "VALID_ROOM_ROLES",
    "VALID_VIDEO_SOURCES",
    "VerificationRateLimitError",
    "VideoRepository",
    "ensure_utc_datetime",
    "format_iso_utc",
    "is_playable_video_doc",
    "normalize_email",
    "normalize_room_role_value",
    "parse_object_id",
    "parse_optional_object_id",
    "resolve_effective_room_role",
    "resolve_id_or_legacy_filter",
    "serialize_id",
    "try_parse_object_id",
    "utc_now",
]
