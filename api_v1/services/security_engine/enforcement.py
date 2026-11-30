"""api_v1.services.security_engine.enforcement
Extracted from api_v1/security_engine.py.
"""
from __future__ import annotations

from typing import Any
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from rest_framework.authtoken.models import Token
from dashboard_admin.models import AuditLog
from api_v1.device_security_service import (
    block_device_admin,
    is_developer_device_request,
    record_security_event,
    unblock_device_admin,
)
from api_v1.models import (
    DeviceBlock,
    DeviceSecurityEvent,
    DeviceSession,
    DeviceTrustStatus,
    PlaybackSession,
    RegisteredDevice,
    UserSecurityProfile,
)

from api_v1.services.security_engine.behavioral import (
    compute_behavioral_risk,
    is_protected_admin_user,
)


def filter_active_events(qs):
    """يرجع الأحداث غير المدفونة (النشطة) بشكل متوافق مع SQLite و PostgreSQL."""
    return qs.filter(Q(details__buried__isnull=True) | Q(details__buried=False))


def filter_buried_events(qs):
    """يرجع الأحداث المدفونة / المتغاضى عنها دون حذفها من قاعدة البيانات."""
    return qs.filter(details__buried=True)


@transaction.atomic
def enforce_security_ban(
    *,
    user=None,
    device: RegisteredDevice | None = None,
    installation_id: str = '',
    mode: str = 'device_and_user',
    reason: str = 'تم فرض حظر أمني تلقائي/إداري لحماية المنصة.',
    block_type: str = 'permanent',
    duration_hours: int = 24,
    actor=None,
    request=None,
) -> dict[str, Any]:
    """
    ينفّذ الحظر على:
    - device_only: حظر الجهاز المحدد (أو أجهزة المستخدم المرتبطة) وإبطال جلساته دون حظر الحساب.
    - user_only: حظر الحساب وإبطال جلساته دون وضع DeviceBlock دائم على الجهاز.
    - device_and_user: حظر الحساب والجهاز معاً وإلغاء كافة التوكنات وجلسات التشغيل.
    """
    clean_mode = mode if mode in ('device_only', 'user_only', 'device_and_user') else 'device_and_user'
    clean_inst = str(installation_id or (device.installation_id if device else '') or '').strip()
    now = timezone.now()

    if user is None and device is not None:
        user = device.user

    if is_protected_admin_user(user) and clean_mode in ('user_only', 'device_and_user'):
        # حماية حسابات الإدارة العليا من الحظر الآلي العرضي
        return {
            'enforced': False,
            'mode': 'protected_admin_skip',
            'blocked_devices': 0,
            'user_banned': False,
        }

    blocked_devices = 0
    skipped_developer_devices = 0
    if clean_mode in ('device_only', 'device_and_user'):
        target_devices: list[RegisteredDevice] = []
        if device is not None:
            target_devices.append(device)
        elif clean_inst:
            matched = RegisteredDevice.objects.filter(installation_id=clean_inst).first()
            if matched:
                target_devices.append(matched)
            elif is_developer_device_request(
                request,
                hardware_id=clean_inst if clean_inst.startswith('DEV-') else '',
                installation_id=clean_inst,
            ):
                skipped_developer_devices += 1
            else:
                block_device_admin(
                    device=None,
                    installation_id=clean_inst,
                    hardware_id=clean_inst if clean_inst.startswith('DEV-') else '',
                    admin_user=actor,
                    block_type=block_type,
                    reason=reason,
                    duration_hours=duration_hours,
                    request=request,
                )
                blocked_devices += 1
        elif user is not None:
            target_devices.extend(list(RegisteredDevice.objects.filter(user=user)))

        seen_insts: set[str] = set()
        for dev in target_devices:
            if dev.installation_id in seen_insts:
                continue
            seen_insts.add(dev.installation_id)
            if is_developer_device_request(request, device=dev, installation_id=dev.installation_id):
                skipped_developer_devices += 1
                continue
            block_device_admin(
                device=dev,
                installation_id=dev.installation_id,
                admin_user=actor,
                block_type=block_type,
                reason=reason,
                duration_hours=duration_hours,
                request=request,
            )
            blocked_devices += 1

        if clean_mode == 'device_only' and blocked_devices == 0 and skipped_developer_devices > 0:
            return {
                'enforced': False,
                'reason': 'developer_device_protected',
                'mode': 'developer_device_protected',
                'blocked_devices': 0,
                'user_banned': False,
            }

    user_banned = False
    if clean_mode in ('user_only', 'device_and_user') and user is not None and not is_protected_admin_user(user):
        user.is_banned = True
        user.save(update_fields=['is_banned'])
        user_banned = True

        DeviceSession.objects.filter(user=user, status='active').update(
            status='revoked',
            ended_at=now,
            revoked_reason=f'security_ban:{clean_mode}',
        )
        PlaybackSession.objects.filter(user=user, status='active').update(
            status='revoked',
            revoked_reason=f'security_ban:{clean_mode}',
            view_window_expires_at=now,
        )
        Token.objects.filter(user=user).delete()

    if user is not None:
        sec_prof, _ = UserSecurityProfile.objects.get_or_create(user=user)
        sec_prof.auto_ban_mode = clean_mode
        sec_prof.ban_reason = reason[:255]
        sec_prof.behavior_risk_score = max(sec_prof.behavior_risk_score, 90)
        sec_prof.behavior_risk_level = 'critical'
        sec_prof.save(
            update_fields=[
                'auto_ban_mode',
                'ban_reason',
                'behavior_risk_score',
                'behavior_risk_level',
                'analyzed_at',
            ]
        )

    record_security_event(
        event_type=f'security_ban_{clean_mode}',
        severity='critical',
        risk_score=95,
        user=user,
        device=device,
        installation_id=clean_inst,
        request=request,
        action_taken=clean_mode,
        details={
            'mode': clean_mode,
            'reason': reason,
            'blocked_devices': blocked_devices,
            'user_banned': user_banned,
            'actor_id': getattr(actor, 'id', None),
        },
    )

    if request is not None:
        AuditLog.log(
            request,
            AuditLog.ACTION_BAN if user_banned else AuditLog.ACTION_BLOCK_DEVICE,
            target_label=(
                (user.email or user.username) if user else clean_inst or 'unknown'
            ),
            target_id=getattr(user, 'id', None),
            details={'mode': clean_mode, 'installation_id': clean_inst, 'reason': reason},
        )

    return {
        'enforced': True,
        'mode': clean_mode,
        'blocked_devices': blocked_devices,
        'user_banned': user_banned,
    }


@transaction.atomic
def unban_user_and_devices(
    *,
    user=None,
    installation_id: str = '',
    mode: str = 'both',
    actor=None,
    reason: str = 'رفع الحظر بواسطة مسؤول المنصة',
    request=None,
) -> dict[str, Any]:
    """فك الحظر عن الحساب، الجهاز، أو كليهما مع إعادة ضبط مؤشرات التصعيد."""
    clean_mode = mode if mode in ('user_only', 'device_only', 'both') else 'both'
    user_unbanned = False
    devices_unblocked = 0

    if clean_mode in ('user_only', 'both') and user is not None:
        if user.is_banned:
            user.is_banned = False
            user.save(update_fields=['is_banned'])
        user_unbanned = True
        sec_prof, _ = UserSecurityProfile.objects.get_or_create(user=user)
        sec_prof.auto_ban_mode = 'none'
        sec_prof.ban_reason = ''
        sec_prof.proxy_tamper_strikes = 0
        sec_prof.total_failed_logins = 0
        sec_prof.behavior_risk_score = min(sec_prof.behavior_risk_score, 20)
        sec_prof.behavior_risk_level = 'low'
        sec_prof.save(
            update_fields=[
                'auto_ban_mode',
                'ban_reason',
                'proxy_tamper_strikes',
                'total_failed_logins',
                'behavior_risk_score',
                'behavior_risk_level',
                'analyzed_at',
            ]
        )

    if clean_mode in ('device_only', 'both'):
        if installation_id:
            dev = RegisteredDevice.objects.filter(installation_id=installation_id).first()
            devices_unblocked += unblock_device_admin(
                device=dev,
                installation_id=installation_id,
                hardware_id=installation_id if installation_id.startswith('DEV-') else '',
                admin_user=actor,
                reason=reason,
                request=request,
            )
        elif user is not None:
            for dev in RegisteredDevice.objects.filter(user=user):
                if dev.trust_status == DeviceTrustStatus.BLOCKED or DeviceBlock.objects.filter(
                    installation_id=dev.installation_id, is_active=True
                ).exists():
                    devices_unblocked += unblock_device_admin(
                        device=dev,
                        installation_id=dev.installation_id,
                        admin_user=actor,
                        reason=reason,
                        request=request,
                    )

    if request is not None:
        AuditLog.log(
            request,
            AuditLog.ACTION_UNBAN,
            target_label=(user.email or user.username) if user else installation_id,
            target_id=getattr(user, 'id', None),
            details={'mode': clean_mode, 'devices_unblocked': devices_unblocked, 'reason': reason},
        )

    return {
        'user_unbanned': user_unbanned,
        'devices_unblocked': devices_unblocked,
    }


@transaction.atomic
def bury_security_event(
    event: DeviceSecurityEvent,
    *,
    admin_user=None,
    reason: str = '',
    reset_device_risk: bool = True,
) -> dict[str, Any]:
    """
    التغاضي عن حدث أمني ودفنه في الأرشيف دون حذفه من قاعدة البيانات،
    بحيث يختفي من السجل النشط ولا يُحتسب في نسبة الخطورة مستقبلاً مع بقائه محفوظاً للمراجعة.
    """
    now = timezone.now()
    clean_reason = (reason or 'تم التغاضي عن السجل ودفنه إدارياً').strip()[:255]
    details = dict(event.details) if isinstance(event.details, dict) else {}
    details.update({
        'buried': True,
        'buried_at': now.isoformat(),
        'buried_by_id': getattr(admin_user, 'id', None),
        'buried_by': getattr(admin_user, 'username', '') if admin_user else '',
        'bury_reason': clean_reason,
    })
    event.investigation_status = 'false_positive'
    event.reviewed_by = admin_user
    event.reviewed_at = now
    event.investigation_notes = clean_reason
    event.details = details
    event.save(
        update_fields=[
            'investigation_status',
            'reviewed_by',
            'reviewed_at',
            'investigation_notes',
            'details',
        ]
    )

    device_reset = False
    if reset_device_risk and event.device_id:
        dev = event.device
        if dev is not None and dev.trust_status != DeviceTrustStatus.BLOCKED:
            dev.risk_score = 0
            dev.risk_level = 'low'
            dev.requires_reauth = False
            dev.trust_status = DeviceTrustStatus.TRUSTED
            dev.save(update_fields=['risk_score', 'risk_level', 'requires_reauth', 'trust_status'])
            device_reset = True

    recomputed_score = None
    if event.user_id and event.user is not None:
        prof = UserSecurityProfile.objects.filter(user=event.user).first()
        if prof is not None and prof.proxy_tamper_strikes > 0 and event.event_type in (
            'proxy_mitm_detected',
            'user_ca_mitm_detected',
            'request_tamper_detected',
            'invalid_signature',
            'replay_attack_detected',
        ):
            prof.proxy_tamper_strikes = max(prof.proxy_tamper_strikes - 1, 0)
            prof.save(update_fields=['proxy_tamper_strikes'])
        res = compute_behavioral_risk(event.user)
        recomputed_score = res.get('score')

    return {
        'event_id': event.id,
        'buried': True,
        'device_reset': device_reset,
        'recomputed_score': recomputed_score,
    }


@transaction.atomic
def reset_risk_and_bury_logs(
    *,
    user=None,
    device: RegisteredDevice | None = None,
    admin_user=None,
    reason: str = '',
) -> dict[str, Any]:
    """
    تصفير نسبة الخطورة للمستخدم و/أو الجهاز مع دفن جميع السجلات الأمنية القديمة دون مسحها،
    وتحديد نقطة زمنية (risk_reset_at) بحيث لا تعود السجلات السابقة لرفع نسبة الخطورة مجدداً.
    """
    now = timezone.now()
    clean_reason = (reason or 'تصفير نسبة الخطورة ودفن السجلات القديمة بواسطة الإدارة').strip()[:255]

    if user is None and device is not None and device.user_id:
        user = device.user

    events_q = Q()
    if user is not None and device is not None:
        events_q = Q(user=user) | Q(device=device)
    elif user is not None:
        events_q = Q(user=user)
    elif device is not None:
        events_q = Q(device=device)

    buried_count = 0
    if events_q:
        active_events = list(filter_active_events(DeviceSecurityEvent.objects.filter(events_q)))
        for ev in active_events:
            details = dict(ev.details) if isinstance(ev.details, dict) else {}
            details.update({
                'buried': True,
                'buried_at': now.isoformat(),
                'buried_by_id': getattr(admin_user, 'id', None),
                'buried_by': getattr(admin_user, 'username', '') if admin_user else '',
                'bury_reason': clean_reason,
            })
            ev.investigation_status = 'false_positive'
            ev.reviewed_by = admin_user
            ev.reviewed_at = now
            ev.investigation_notes = clean_reason
            ev.details = details
            ev.save(
                update_fields=[
                    'investigation_status',
                    'reviewed_by',
                    'reviewed_at',
                    'investigation_notes',
                    'details',
                ]
            )
            buried_count += 1

    devices_reset_count = 0
    target_devices: list[RegisteredDevice] = []
    if device is not None:
        target_devices.append(device)
    if user is not None:
        for d in RegisteredDevice.objects.filter(user=user):
            if device is None or d.id != device.id:
                target_devices.append(d)

    for d in target_devices:
        sig = dict(d.integrity_signals) if isinstance(d.integrity_signals, dict) else {}
        sig['risk_reset_at'] = now.isoformat()
        d.integrity_signals = sig
        update_fields = ['integrity_signals']
        if d.trust_status != DeviceTrustStatus.BLOCKED:
            d.risk_score = 0
            d.risk_level = 'low'
            d.requires_reauth = False
            d.trust_status = DeviceTrustStatus.TRUSTED
            update_fields.extend(['risk_score', 'risk_level', 'requires_reauth', 'trust_status'])
        d.save(update_fields=update_fields)
        devices_reset_count += 1

    if user is not None:
        profile, _ = UserSecurityProfile.objects.get_or_create(user=user)
        last_signals = dict(profile.last_signals) if isinstance(profile.last_signals, dict) else {}
        last_signals.update({
            'risk_reset_at': now.isoformat(),
            'buried_events_count': buried_count,
            'reasons': [],
            'failed_15m': 0,
            'burst_1m': 0,
            'distinct_ips_1h': 0,
            'open_high_events': 0,
        })
        profile.behavior_risk_score = 0
        profile.behavior_risk_level = 'low'
        profile.ai_risk_score = 0
        profile.ai_recommended_action = 'none'
        profile.ai_analysis_summary = ''
        profile.proxy_tamper_strikes = 0
        profile.sharing_strikes = 0
        profile.total_failed_logins = 0
        profile.auto_ban_mode = 'none'
        profile.ban_reason = ''
        profile.last_signals = last_signals
        profile.save(
            update_fields=[
                'behavior_risk_score',
                'behavior_risk_level',
                'ai_risk_score',
                'ai_recommended_action',
                'ai_analysis_summary',
                'proxy_tamper_strikes',
                'sharing_strikes',
                'total_failed_logins',
                'auto_ban_mode',
                'ban_reason',
                'last_signals',
                'analyzed_at',
            ]
        )

    return {
        'buried_events_count': buried_count,
        'devices_reset_count': devices_reset_count,
        'risk_reset_at': now.isoformat(),
    }
