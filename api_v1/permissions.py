"""
api_v1/permissions.py
صلاحيات مبنية على الأدوار والملكية وحالة الحظر/الاشتراك.
"""
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import BasePermission


class IsNotBanned(BasePermission):
    message = 'حسابك محظور. يرجى التواصل مع الدعم الفني.'

    def has_permission(self, request, view):
        if not request.user or not request.user.is_authenticated:
            return False
        if getattr(request.user, 'is_banned', False):
            raise PermissionDenied(
                detail={
                    'error': 'حسابك محظور. يرجى التواصل مع الدعم الفني.',
                    'detail': 'حسابك محظور. يرجى التواصل مع الدعم الفني.',
                    'code': 'ACCOUNT_BANNED',
                    'is_banned': True,
                }
            )
        if (
            hasattr(request.user, 'requires_email_verification')
            and request.user.requires_email_verification()
        ):
            raise PermissionDenied(
                detail={
                    'error': 'يرجى تأكيد حسابك برمز التحقق (OTP) أولاً قبل استخدام المنصة.',
                    'detail': 'يرجى تأكيد حسابك برمز التحقق (OTP) أولاً قبل استخدام المنصة.',
                    'code': 'EMAIL_VERIFICATION_REQUIRED',
                    'requires_verification': True,
                }
            )
        return True


class IsStudentRole(IsNotBanned):
    message = 'هذه الخدمة مخصصة للطلاب فقط.'

    def has_permission(self, request, view):
        return super().has_permission(request, view) and request.user.role == 'student'


class IsTeacherRole(IsNotBanned):
    message = 'هذه الخدمة مخصصة للمعلمين المعتمدين فقط.'

    def has_permission(self, request, view):
        if not (super().has_permission(request, view) and request.user.role == 'teacher'):
            return False
        tp = getattr(request.user, 'teacher_profile', None)
        if tp is None or not getattr(tp, 'is_approved', False):
            raise PermissionDenied(
                detail={
                    'error': 'حسابك كمعلم قيد المراجعة حالياً من قِبل إدارة المنصة. ستتمكن من إضافة المجموعات والكورسات فور الموافقة على الحساب.',
                    'detail': 'حسابك كمعلم قيد المراجعة حالياً من قِبل إدارة المنصة.',
                    'code': 'TEACHER_APPROVAL_PENDING',
                    'is_teacher_approved': False,
                }
            )
        return True


class IsAssistantRole(IsNotBanned):
    message = 'هذه الخدمة مخصصة للمساعدين فقط.'

    def has_permission(self, request, view):
        return super().has_permission(request, view) and request.user.role == 'assistant'


class IsTeacherOrAssistantRole(IsNotBanned):
    message = 'هذه الخدمة مخصصة للمعلمين أو المساعدين فقط.'

    def has_permission(self, request, view):
        return super().has_permission(request, view) and request.user.role in ('teacher', 'assistant')


class IsTeacherOrAssistantOrAdminRole(IsNotBanned):
    message = 'هذه الخدمة مخصصة للمعلم أو المساعد أو إدارة المنصة.'

    def has_permission(self, request, view):
        if not super().has_permission(request, view):
            return False
        user = request.user
        if user.role in ('teacher', 'assistant'):
            return True
        if user.is_superuser:
            return True
        profile = getattr(user, 'admin_profile', None)
        if profile is not None:
            return bool(profile.is_active_admin)
        return user.role == 'admin'


class IsPlatformAdmin(IsNotBanned):
    message = 'ليس لديك صلاحيات إدارية للوصول إلى هذا المورد.'

    def has_permission(self, request, view):
        if not super().has_permission(request, view):
            return False
        user = request.user
        if user.is_superuser:
            return True
        profile = getattr(user, 'admin_profile', None)
        return bool(profile and profile.is_active_admin)


class IsPlatformOwner(IsPlatformAdmin):
    message = 'هذا الإجراء متاح لمالك المنصة فقط.'

    def has_permission(self, request, view):
        if not super().has_permission(request, view):
            return False
        user = request.user
        if user.is_superuser:
            return True
        profile = getattr(user, 'admin_profile', None)
        return bool(profile and profile.is_owner)


class IsPlatformFinance(IsPlatformAdmin):
    message = 'ليس لديك صلاحية الوصول للتقارير والعمليات المالية.'

    def has_permission(self, request, view):
        if not super().has_permission(request, view):
            return False
        from dashboard_admin.models import get_user_admin_permissions
        perms = get_user_admin_permissions(request.user)
        return any(
            perms.get(k)
            for k in ('view_finance', 'manage_withdrawals', 'manage_manual_payments')
        )


class IsPlatformModerator(IsPlatformAdmin):
    message = 'ليس لديك صلاحية إدارة المستخدمين.'

    def has_permission(self, request, view):
        if not super().has_permission(request, view):
            return False
        from dashboard_admin.models import get_user_admin_permissions
        perms = get_user_admin_permissions(request.user)
        return any(
            perms.get(k)
            for k in (
                'manage_users',
                'manage_security',
                'send_notifications',
                'manage_support_emails',
                'manage_support_chat',
            )
        )


class HasAdminPermission(IsPlatformAdmin):
    message = 'ليس لديك الصلاحية المحددة للوصول إلى هذا القسم.'

    def has_permission(self, request, view):
        if not super().has_permission(request, view):
            return False
        required = getattr(view, 'required_admin_permission', None)
        if not required:
            return True
        from dashboard_admin.models import get_user_admin_permissions
        perms = get_user_admin_permissions(request.user)
        if isinstance(required, (list, tuple, set)):
            return any(bool(perms.get(k)) for k in required)
        return bool(perms.get(required))


