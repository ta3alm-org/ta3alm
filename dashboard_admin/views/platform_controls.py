"""dashboard_admin.views.platform_controls
إدارة وضع الصيانة التفصيلي، أزرار وميزات المنصة (عام / حسب الدور / لمستخدم محدد)، وكتم الشات.
"""
from __future__ import annotations

from collections import OrderedDict

from django.contrib import messages
from django.contrib.auth import get_user_model
from django.db.models import Q
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse

from core.models import UserAccessOverride
from core.services.platform_controls import (
    ALL_ROLE_KEYS,
    PLATFORM_FEATURES,
    PLATFORM_SECTIONS,
    ROLE_LABELS_AR,
    get_admin_controls_snapshot,
    save_feature_flags_settings,
    save_maintenance_settings,
    save_user_override_settings,
)
from dashboard_admin.decorators import admin_perm_required
from dashboard_admin.models import AuditLog
from dashboard_admin.views.ajax import (
    ajax_error,
    ajax_success,
    is_ajax_request,
)
from dashboard_admin.views.base import _base_context

User = get_user_model()


def _group_features(features_registry):
    grouped: OrderedDict[str, list[dict]] = OrderedDict()
    for item in features_registry:
        grp = item.get('group') or 'عام'
        grouped.setdefault(grp, []).append(item)
    return grouped


@admin_perm_required('manage_platform_controls', 'ليس لديك صلاحية التحكم في وضع الصيانة وأزرار المنصة.')
def platform_controls(request):
    ctx = _base_context(request)

    active_tab = request.POST.get('tab') or request.GET.get('tab') or 'maintenance'
    if active_tab not in ('maintenance', 'features', 'users'):
        active_tab = 'maintenance'

    active_scope = request.POST.get('scope') or request.GET.get('scope') or 'global'
    if active_scope not in ('global',) + ALL_ROLE_KEYS:
        active_scope = 'global'

    raw_uid = (request.POST.get('user_id') or request.GET.get('user_id') or '').strip()
    target_user = None
    if raw_uid.isdigit():
        target_user = User.objects.filter(pk=int(raw_uid)).first()

    if request.method == 'POST':
        action = (request.POST.get('action') or '').strip()

        if action == 'disable_all_maintenance':
            save_maintenance_settings(
                global_enabled=False,
                global_roles=list(ALL_ROLE_KEYS),
                global_message='',
                sections_payload={
                    sec['key']: {'enabled': False, 'roles': list(sec['default_roles'])}
                    for sec in PLATFORM_SECTIONS
                },
            )
            AuditLog.log(
                request,
                AuditLog.ACTION_TOGGLE_MAINT,
                target_label='إيقاف جميع أوضاع الصيانة (العام + الأقسام)',
                details={'global_enabled': False, 'all_sections_disabled': True},
            )
            msg = 'تم إيقاف وضع الصيانة العام وجميع أقسام المنصة بنجاح.'
            if is_ajax_request(request):
                return ajax_success(msg)
            messages.success(request, msg)
            return redirect(f"{reverse('admin_panel:platform_controls')}?tab=maintenance")

        if action == 'save_maintenance':
            global_enabled = request.POST.get('global_enabled') in ('1', 'true', 'on', 'yes')
            global_roles = [r for r in request.POST.getlist('global_roles') if r in ALL_ROLE_KEYS]
            global_message = request.POST.get('global_message', '')

            sections_payload = {}
            for sec in PLATFORM_SECTIONS:
                skey = sec['key']
                sections_payload[skey] = {
                    'enabled': request.POST.get(f'sec_{skey}_enabled') in ('1', 'true', 'on', 'yes'),
                    'roles': [r for r in request.POST.getlist(f'sec_{skey}_roles') if r in ALL_ROLE_KEYS],
                    'message': request.POST.get(f'sec_{skey}_message', ''),
                }

            save_maintenance_settings(
                global_enabled=global_enabled,
                global_roles=global_roles,
                global_message=global_message,
                sections_payload=sections_payload,
            )
            AuditLog.log(
                request,
                AuditLog.ACTION_TOGGLE_MAINT,
                target_label='تحديث إعدادات الصيانة التفصيلية',
                details={'global_enabled': global_enabled, 'global_roles': global_roles},
            )
            msg = 'تم حفظ إعدادات وضع الصيانة للأقسام والفئات بنجاح.'
            if is_ajax_request(request):
                return ajax_success(msg)
            messages.success(request, msg)
            return redirect(f"{reverse('admin_panel:platform_controls')}?tab=maintenance")

        if action == 'save_features':
            flags = {}
            if active_scope == 'global':
                for feat in PLATFORM_FEATURES:
                    fkey = feat['key']
                    flags[fkey] = request.POST.get(f'feat_{fkey}') in ('1', 'true', 'on', 'yes')
            else:
                for feat in PLATFORM_FEATURES:
                    fkey = feat['key']
                    val = (request.POST.get(f'feat_{fkey}') or 'inherit').strip().lower()
                    if val in ('on', '1', 'true'):
                        flags[fkey] = True
                    elif val in ('off', '0', 'false'):
                        flags[fkey] = False

            save_feature_flags_settings(scope=active_scope, flags=flags)
            scope_label = 'العام' if active_scope == 'global' else ROLE_LABELS_AR.get(active_scope, active_scope)
            AuditLog.log(
                request,
                AuditLog.ACTION_SECURITY_POLICY,
                target_label=f'تحديث أزرار وميزات المنصة ({scope_label})',
                details={'scope': active_scope},
            )
            msg = f'تم حفظ حالة الأزرار والميزات ({scope_label}) بنجاح.'
            if is_ajax_request(request):
                return ajax_success(msg)
            messages.success(request, msg)
            return redirect(f"{reverse('admin_panel:platform_controls')}?tab=features&scope={active_scope}")

        if action == 'save_user_override':
            if target_user is None:
                err = 'يرجى اختيار مستخدم صحيح أولاً.'
                if is_ajax_request(request):
                    return ajax_error(err, status=400)
                messages.error(request, err)
                return redirect(f"{reverse('admin_panel:platform_controls')}?tab=users")

            feat_ov = {}
            for feat in PLATFORM_FEATURES:
                fkey = feat['key']
                val = (request.POST.get(f'user_feat_{fkey}') or 'inherit').strip().lower()
                if val == 'on':
                    feat_ov[fkey] = True
                elif val == 'off':
                    feat_ov[fkey] = False

            sec_ov = {}
            gval = (request.POST.get('user_sec___global__') or 'inherit').strip().lower()
            if gval == 'force':
                sec_ov['__global__'] = True
            elif gval == 'bypass':
                sec_ov['__global__'] = False
            for sec in PLATFORM_SECTIONS:
                skey = sec['key']
                sval = (request.POST.get(f'user_sec_{skey}') or 'inherit').strip().lower()
                if sval == 'force':
                    sec_ov[skey] = True
                elif sval == 'bypass':
                    sec_ov[skey] = False

            save_user_override_settings(
                target_user,
                feature_overrides=feat_ov,
                maintenance_sections=sec_ov,
                notes=request.POST.get('notes', ''),
            )
            AuditLog.log(
                request,
                AuditLog.ACTION_EDIT_USER,
                target_label=f'تخصيص صلاحيات وأزرار: {target_user.get_full_name() or target_user.email}',
                target_id=target_user.id,
                details={'features_count': len(feat_ov), 'sections_count': len(sec_ov)},
            )
            msg = f'تم حفظ التخصيص الفردي للمستخدم {target_user.get_full_name() or target_user.email}.'
            if is_ajax_request(request):
                return ajax_success(msg)
            messages.success(request, msg)
            return redirect(f"{reverse('admin_panel:platform_controls')}?tab=users&user_id={target_user.id}")

        if action == 'clear_user_override':
            if target_user is not None:
                UserAccessOverride.objects.filter(user_id=target_user.id).delete()
                from django.core.cache import cache
                cache.delete(UserAccessOverride.cache_key_for(target_user.id))
                msg = 'تم إلغاء جميع التخصيصات الفردية وإرجاع المستخدم للإعدادات الافتراضية.'
                if is_ajax_request(request):
                    return ajax_success(msg)
                messages.success(request, msg)
                return redirect(f"{reverse('admin_panel:platform_controls')}?tab=users&user_id={target_user.id}")
            return redirect(f"{reverse('admin_panel:platform_controls')}?tab=users")

        if action == 'reset_chat_mute':
            if target_user is not None:
                target_user.chat_violation_count = 0
                target_user.chat_muted_until = None
                target_user.save(update_fields=['chat_violation_count', 'chat_muted_until'])
                msg = 'تم فك كتم الشات وتصفير مخالفات الشات للمستخدم.'
                if is_ajax_request(request):
                    return ajax_success(msg)
                messages.success(request, msg)
                return redirect(f"{reverse('admin_panel:platform_controls')}?tab=users&user_id={target_user.id}")
            return redirect(f"{reverse('admin_panel:platform_controls')}?tab=users")

    snapshot = get_admin_controls_snapshot(target_user=target_user)
    recent_overrides = (
        UserAccessOverride.objects.select_related('user')
        .order_by('-updated_at')[:20]
    )

    # تجهيز بيانات القالب لسهولة القراءة داخل Django Template
    sections_rows = []
    for sec in snapshot['sections_registry']:
        skey = sec['key']
        scfg = snapshot['maintenance']['sections'].get(skey, {})
        sections_rows.append({
            **sec,
            'enabled': bool(scfg.get('enabled', False)),
            'roles': scfg.get('roles') or [],
            'message': scfg.get('message') or '',
        })

    scope_role_map = (
        snapshot['feature_flags']['global']
        if active_scope == 'global'
        else snapshot['feature_flags']['roles'].get(active_scope, {})
    )
    feature_groups = _group_features([
        {
            **feat,
            'global_val': snapshot['feature_flags']['global'].get(feat['key'], True),
            'scope_val': (
                scope_role_map.get(feat['key'], True)
                if active_scope == 'global'
                else (
                    'on'
                    if scope_role_map.get(feat['key']) is True
                    else ('off' if scope_role_map.get(feat['key']) is False else 'inherit')
                )
            ),
        }
        for feat in snapshot['features_registry']
    ])

    user_feature_groups = None
    user_section_rows = None
    user_global_sec_state = 'inherit'
    if snapshot['user_override'] is not None:
        uov = snapshot['user_override']
        ufeat = uov['feature_overrides']
        usec = uov['maintenance_sections']
        ueff = uov['effective_features']
        user_global_sec_state = (
            'force' if usec.get('__global__') is True else ('bypass' if usec.get('__global__') is False else 'inherit')
        )
        user_feature_groups = _group_features([
            {
                **feat,
                'override_state': (
                    'on' if ufeat.get(feat['key']) is True else ('off' if ufeat.get(feat['key']) is False else 'inherit')
                ),
                'effective': bool(ueff.get(feat['key'], True)),
            }
            for feat in snapshot['features_registry']
        ])
        user_section_rows = [
            {
                **sec,
                'override_state': (
                    'force' if usec.get(sec['key']) is True else ('bypass' if usec.get(sec['key']) is False else 'inherit')
                ),
                'effective_blocked': sec['key'] in uov['effective_maintenance']['sections'],
            }
            for sec in snapshot['sections_registry']
        ]

    ctx.update({
        'active_tab': active_tab,
        'active_scope': active_scope,
        'target_user': target_user,
        'snapshot': snapshot,
        'sections_rows': sections_rows,
        'feature_groups': dict(feature_groups),
        'user_feature_groups': dict(user_feature_groups) if user_feature_groups is not None else None,
        'user_section_rows': user_section_rows,
        'user_global_sec_state': user_global_sec_state,
        'recent_overrides': recent_overrides,
        'role_choices': snapshot['roles'],
    })
    return render(request, 'admin_panel/platform_controls.html', ctx)


@admin_perm_required('manage_platform_controls', 'ليس لديك صلاحية التحكم في وضع الصيانة وأزرار المنصة.')
def platform_controls_user_search(request):
    q = (request.GET.get('q') or '').strip()
    qs = User.objects.exclude(is_superuser=True).exclude(role='admin').order_by('-id')
    if q:
        qs = qs.filter(
            Q(first_name__icontains=q)
            | Q(last_name__icontains=q)
            | Q(email__icontains=q)
            | Q(phone__icontains=q)
            | Q(custom_id__icontains=q)
            | Q(username__icontains=q)
        )
    users = [
        {
            'id': u.id,
            'full_name': u.get_full_name() or u.username,
            'email': u.email or '',
            'phone': u.phone or '',
            'custom_id': u.custom_id or '',
            'role': u.role,
            'role_display': u.get_role_display(),
            'chat_violation_count': int(getattr(u, 'chat_violation_count', 0) or 0),
            'is_chat_muted': bool(u.is_chat_muted()) if hasattr(u, 'is_chat_muted') else False,
        }
        for u in qs[:15]
    ]
    return ajax_success(data={'users': users})
