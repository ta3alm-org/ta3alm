"""dashboard_admin.views.staff
Extracted from dashboard_admin/views.py.
"""

import json
from collections import OrderedDict

from django.shortcuts import (
    render,
    redirect,
    get_object_or_404,
)
from django.contrib import messages
from django.contrib.auth import get_user_model
from dashboard_admin.models import (
    ADMIN_PERMISSION_REGISTRY,
    ALL_ADMIN_PERMISSION_KEYS,
    ROLE_DEFAULT_PERMISSIONS,
    AdminProfile,
    AdminRole,
    AuditLog,
)
from dashboard_admin.decorators import admin_perm_required
from dashboard_admin.forms import (
    AppointAdminForm,
    CreateAdminForm,
)

from django.template.loader import render_to_string

from dashboard_admin.views.base import _base_context
from dashboard_admin.views.ajax import (
    ajax_error,
    ajax_success,
    form_errors_dict,
    is_ajax_request,
)

User = get_user_model()


def _grouped_admin_permissions():
    grouped = OrderedDict()
    for item in ADMIN_PERMISSION_REGISTRY:
        grouped.setdefault(item['group'], []).append(item)
    return list(grouped.items())


def _extract_custom_permissions_from_post(request, admin_role: str) -> dict:
    if admin_role == AdminRole.OWNER:
        return {}
    if request.POST.get('permissions_submitted') == '1':
        selected = set(request.POST.getlist('permissions'))
        return {k: (k in selected) for k in ALL_ADMIN_PERMISSION_KEYS}
    defaults = ROLE_DEFAULT_PERMISSIONS.get(admin_role, set())
    return {k: (k in defaults) for k in ALL_ADMIN_PERMISSION_KEYS}


# ==========================================================
# 11. إدارة فريق الإدارة (Staff Management)
# ==========================================================
@admin_perm_required('manage_staff', 'ليس لديك صلاحية إدارة فريق المشرفين.')
def manage_staff(request):
    ctx = _base_context(request)

    staff_list = AdminProfile.objects.select_related('user', 'appointed_by').order_by('admin_role')

    if request.method == 'POST':
        action = request.POST.get('action')
        ok = False
        msg = ''
        errs = {}
        err_status = 400

        if action == 'create':
            form = CreateAdminForm(request.POST)
            if form.is_valid():
                email      = form.cleaned_data['email']
                first_name = form.cleaned_data['first_name']
                last_name  = form.cleaned_data['last_name']
                password   = form.cleaned_data['password']
                admin_role = form.cleaned_data['admin_role']
                custom_perms = _extract_custom_permissions_from_post(request, admin_role)

                target = User.objects.create_user(
                    username=email,
                    email=email,
                    password=password,
                    first_name=first_name,
                    last_name=last_name,
                    role='admin',
                    is_staff=True,
                    is_superuser=(admin_role == 'owner'),
                )
                AdminProfile.objects.create(
                    user=target,
                    admin_role=admin_role,
                    custom_permissions=custom_perms,
                    notes=form.cleaned_data.get('notes', ''),
                    is_active_admin=True,
                    appointed_by=request.user,
                )
                AuditLog.log(request, AuditLog.ACTION_APPOINT_ADMIN,
                             target_label=target.get_full_name() or email,
                             target_id=target.id,
                             details={'role': admin_role, 'created_new': True, 'custom_permissions': custom_perms})
                msg = f"تم إنشاء حساب المسؤول {target.get_full_name()} بنجاح."
                ok = True
                if not is_ajax_request(request):
                    messages.success(request, msg)
            else:
                errs = form_errors_dict(form)
                first_err = next((v[0] for v in errs.values() if v), "بيانات غير صحيحة.")
                msg = first_err
                if not is_ajax_request(request):
                    for field, field_errs in form.errors.items():
                        for err in field_errs:
                            messages.error(request, f"{err}")

        elif action == 'appoint':
            form = AppointAdminForm(request.POST)
            if form.is_valid():
                email = form.cleaned_data['user_email']
                try:
                    target = User.objects.get(email=email)
                    admin_role = form.cleaned_data['admin_role']
                    custom_perms = _extract_custom_permissions_from_post(request, admin_role)
                    target.role = 'admin'
                    target.is_staff = True
                    if admin_role == 'owner':
                        target.is_superuser = True
                    target.save(update_fields=['role', 'is_staff', 'is_superuser'])
                    AdminProfile.objects.update_or_create(
                        user=target,
                        defaults={
                            'admin_role':         admin_role,
                            'custom_permissions': custom_perms,
                            'notes':              form.cleaned_data.get('notes', ''),
                            'is_active_admin':    True,
                            'appointed_by':       request.user,
                        }
                    )
                    AuditLog.log(request, AuditLog.ACTION_APPOINT_ADMIN,
                                 target_label=target.get_full_name() or email,
                                 target_id=target.id,
                                 details={'role': admin_role, 'custom_permissions': custom_perms})
                    msg = f"تم تعيين {target.get_full_name() or email} كمسؤول."
                    ok = True
                    if not is_ajax_request(request):
                        messages.success(request, msg)
                except User.DoesNotExist:
                    msg = "لا يوجد مستخدم بهذا البريد الإلكتروني."
                    errs = {'user_email': [msg]}
                    err_status = 404
                    if not is_ajax_request(request):
                        messages.error(request, msg)
            else:
                errs = form_errors_dict(form)
                msg = next((v[0] for v in errs.values() if v), "بيانات غير صحيحة.")
                if not is_ajax_request(request):
                    messages.error(request, "بيانات غير صحيحة.")

        elif action == 'update_permissions':
            profile_id = request.POST.get('profile_id')
            profile = get_object_or_404(AdminProfile.objects.select_related('user'), id=profile_id)
            new_role = (request.POST.get('admin_role') or profile.admin_role).strip()
            if new_role not in dict(AdminRole.choices):
                new_role = profile.admin_role
            selected = set(request.POST.getlist('permissions'))
            custom_perms = {} if new_role == AdminRole.OWNER else {k: (k in selected) for k in ALL_ADMIN_PERMISSION_KEYS}
            is_active = request.POST.get('is_active_admin') in ('1', 'true', 'on', 'yes')
            profile.admin_role = new_role
            profile.custom_permissions = custom_perms
            profile.is_active_admin = is_active
            profile.save(update_fields=['admin_role', 'custom_permissions', 'is_active_admin'])
            if new_role == AdminRole.OWNER and not profile.user.is_superuser:
                profile.user.is_superuser = True
                profile.user.save(update_fields=['is_superuser'])
            AuditLog.log(
                request,
                AuditLog.ACTION_EDIT_USER,
                target_label=f"تحديث صلاحيات المشرف: {profile.user.get_full_name() or profile.user.email}",
                target_id=profile.user_id,
                details={'role': new_role, 'is_active_admin': is_active, 'permissions': custom_perms},
            )
            msg = f"تم حفظ صلاحيات «{profile.user.get_full_name() or profile.user.email}» بنجاح."
            ok = True
            if not is_ajax_request(request):
                messages.success(request, msg)

        elif action == 'remove':
            profile_id = request.POST.get('profile_id')
            profile = get_object_or_404(AdminProfile, id=profile_id)
            name = profile.user.get_full_name() or profile.user.email
            profile.user.role = 'student'   # إعادة لدور افتراضي محايد
            profile.user.is_staff = False
            profile.user.is_superuser = False
            profile.user.save(update_fields=['role', 'is_staff', 'is_superuser'])
            AuditLog.log(request, AuditLog.ACTION_REMOVE_ADMIN,
                         target_label=name, target_id=profile.user.id)
            profile.delete()
            msg = f"تم إزالة {name} من الفريق الإداري."
            ok = True
            if not is_ajax_request(request):
                messages.warning(request, msg)
        else:
            msg = "إجراء غير معروف."

        if is_ajax_request(request):
            if ok:
                updated_staff = AdminProfile.objects.select_related('user', 'appointed_by').order_by('admin_role')
                updated_rows = []
                for sp in updated_staff:
                    eff_perms = sp.get_effective_permissions()
                    updated_rows.append({
                        'profile': sp,
                        'effective_perms_json': json.dumps(eff_perms),
                        'enabled_count': sum(1 for v in eff_perms.values() if v),
                        'total_count': len(ALL_ADMIN_PERMISSION_KEYS),
                    })
                table_html = render_to_string(
                    'admin_panel/partials/_staff_table.html',
                    {'staff_list': updated_staff, 'staff_rows': updated_rows},
                    request=request,
                )
                return ajax_success(
                    msg,
                    data={
                        'action': action,
                        'staff_count': updated_staff.count(),
                        'table_html': table_html,
                    },
                )
            return ajax_error(msg, errors=errs, status=err_status)

        return redirect('admin_panel:manage_staff')

    role_defaults_map = {
        str(role_key): sorted(list(perms))
        for role_key, perms in ROLE_DEFAULT_PERMISSIONS.items()
    }
    staff_rows = []
    for sp in staff_list:
        eff_perms = sp.get_effective_permissions()
        staff_rows.append({
            'profile': sp,
            'effective_perms_json': json.dumps(eff_perms),
            'enabled_count': sum(1 for v in eff_perms.values() if v),
            'total_count': len(ALL_ADMIN_PERMISSION_KEYS),
        })

    ctx.update({
        'staff_list':         staff_list,
        'staff_rows':         staff_rows,
        'appoint_form':       AppointAdminForm(),
        'create_form':        CreateAdminForm(),
        'admin_roles':        AdminRole.choices,
        'permission_groups':  _grouped_admin_permissions(),
        'role_defaults_json': json.dumps(role_defaults_map),
    })
    return render(request, 'admin_panel/manage_staff.html', ctx)
