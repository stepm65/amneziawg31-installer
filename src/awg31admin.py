"""Root-only administrative operations. Never accepts user-specified filesystem paths."""
import base64
import fcntl
import hashlib
import hmac
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import pwd
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from importlib.machinery import SourceFileLoader

VALID_BACKUP = re.compile(r'^awg31-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{10}\.tar\.gz(?:\.gpg)?$')
VALID_AUDIT = {'login_success', 'login_failed', 'password_changed', 'client_added',
               'firewall_applied', 'firewall_confirmed', 'firewall_reverted',
               'client_modified', 'client_renamed', 'client_deleted', 'client_enabled', 'client_disabled',
               'server_created', 'server_started', 'server_stopped', 'server_restarted', 'server_deleted', 'logout',
               'server_settings_changed', 'profile_imported', 'backup_created',
               'backup_downloaded', 'backup_deleted', 'backup_policy_changed', 'backup_pruned',
               'backup_failed', 'client_config_sent', 'totp_enabled', 'totp_disabled',
               'telegram_changed', 'backup_encryption_changed', 'backup_uploaded', 'backup_upload_failed', 'backup_imported',
               'backup_remote_changed', 'logging_changed', 'debug_changed', 'support_report',
               'client_rekeyed', 'client_invite_created', 'client_invite_used', 'totp_recovery_used',
               'totp_recovery_new', 'clients_exported', 'panel_update_started', 'panel_updated',
               'panel_update_failed', 'panel_rolled_back', 'update_checked', 'update_checked_bad', 'panel_release_found', 'update_check_changed', 'update_channel_changed', 'module_update_started', 'subscription_viewed', 'once_link_viewed', 'panel_allow_changed', 'panel_allow_reverted', 'panel_allow_confirmed', 'server_rotated', 'server_rotate_failed',
               'server_settings_trial', 'server_settings_reverted', 'server_settings_revert_failed',
               'mask_profile_applied', 'subscription_created', 'subscription_revoked', 'once_link_created', 'once_link_revoked', 'once_link_used', 'packet_probe',
               'client_moved', 'server_silent', 'server_back',
               'monitor_changed', 'network_alert', 'mon_down', 'mon_back', 'mon_poor', 'mon_ip',
               'owner_created', 'owner_changed', 'owner_deleted', 'group_created', 'group_renamed', 'group_deleted', 'group_members_changed', 'owner_blocked', 'owner_unblocked', 'clients_imported',
               'access_policy_changed', 'action_confirmed', 'confirm_blocked',
               'snapshot_deleted', 'account_created', 'account_changed', 'account_deleted', 'session_ended',
               'passkey_added', 'passkey_deleted', 'backup_verified', 'backup_verify_failed', 'databases_compacted',
               'metrics_changed', 'access_request_granted', 'access_request_refused', 'owners_broadcast', 'quality_report', 'logs_cleaned', 'logs_sent',
               'client_routes_updated', 'country_lists_failed',
               'config_shared', 'routing_template_changed', 'share_guard_changed', 'share_mark_changed', 'subscription_other_device', 'subscription_unbound',
               'routing_lists_refreshed', 'routing_services_changed', 'profile_undone', 'snapshot_keep_changed',
               'dns_changed', 'dns_failed', 'dns_failed_strict', 'dns_back', 'cert_expiring', 'cert_renewed', 'client_dns_changed',
               'node_access_changed', 'node_added', 'node_changed', 'node_deleted', 'node_down', 'node_up'}
ACCOUNT_RE=re.compile(r'^[a-z][a-z0-9_.-]{1,31}$')
ROLES=('admin','viewer')
MAX_ACCOUNTS=20


# 1.27.1: the rest lives in admin/*.py. The parts run here, in this namespace and in this order, exactly as if they
# were written below. Installed they are in /usr/local/libexec/awg31/admin; Python keeps them compiled next to them.
PARTS = ('host', 'base', 'accounts', 'confirm', 'telegram', 'encryption', 'remote', 'verify', 'metrics', 'copies', 'log_settings', 'logs', 'updates', 'guard', 'allow', 'owners', 'groups', 'imports', 'geo', 'nodes')
for _part in PARTS:
    _path = Path(__file__).resolve().with_name('admin') / f'{_part}.py'
    if not _path.is_file(): _path = Path('/usr/local/libexec/awg31/admin') / f'{_part}.py'
    exec(SourceFileLoader(f'awg31_admin_{_part}', str(_path)).get_code(f'awg31_admin_{_part}'), globals())
del _part, _path
