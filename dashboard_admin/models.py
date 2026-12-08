"""
dashboard_admin/models.py
نماذج نظام الإدارة: أدوار المسؤولين وسجل الأحداث
"""
from django.db import models
from django.conf import settings
from django.utils.translation import gettext_lazy as _
from django.utils import timezone


# ==========================================================
# أدوار الإدارة وصلاحيات الوصول التفصيلية
# ==========================================================
class AdminRole(models.TextChoices):
    OWNER     = 'owner',     _('مالك المنصة')
    MODERATOR = 'moderator', _('مشرف')
    SUPPORT   = 'support',   _('دعم فني')
    FINANCE   = 'finance',   _('مسؤول مالي')


ADMIN_PERMISSION_REGISTRY: tuple[dict, ...] = (
    # لوحة القيادة والإحصاءات
    {'key': 'view_dashboard', 'group': 'نظرة عامة', 'label': 'عرض لوحة القيادة والإحصاءات'},
    # المستخدمون والأمان
    {'key': 'manage_users', 'group': 'المستخدمون والأمان', 'label': 'عرض وتعديل بيانات المستخدمين'},
    {'key': 'ban_users', 'group': 'المستخدمون والأمان', 'label': 'حظر وفك حظر المستخدمين'},
    {'key': 'delete_users', 'group': 'المستخدمون والأمان', 'label': 'حذف حسابات المستخدمين نهائياً'},
    {'key': 'approve_teachers', 'group': 'المستخدمون والأمان', 'label': 'اعتماد أو تعليق المعلمين الجدد'},
    {'key': 'manage_security', 'group': 'المستخدمون والأمان', 'label': 'مركز الأمان وحظر الأجهزة والجلسات'},
    {'key': 'manage_error_reports', 'group': 'المستخدمون والأمان', 'label': 'مراجعة ومعالجة الأخطاء التقنية'},
    # التواصل والدعم
    {'key': 'manage_support_chat', 'group': 'التواصل والدعم', 'label': 'شات الدعم الفني المباشر'},
    {'key': 'manage_support_emails', 'group': 'التواصل والدعم', 'label': 'بريد الدعم الإلكتروني (Zoho)'},
    {'key': 'send_notifications', 'group': 'التواصل والدعم', 'label': 'إرسال الإشعارات المخصصة'},
    # المالية
    {'key': 'view_finance', 'group': 'المالية والمدفوعات', 'label': 'التقارير المالية ومبيعات الحزم والعمولة'},
    {'key': 'manage_withdrawals', 'group': 'المالية والمدفوعات', 'label': 'اعتماد ورفض طلبات سحب المعلمين'},
    {'key': 'manage_manual_payments', 'group': 'المالية والمدفوعات', 'label': 'مراجعة واعتماد طلبات الدفع اليدوي'},
    # المحتوى والباقات والمناهج
    {'key': 'manage_content', 'group': 'المحتوى والمناهج', 'label': 'إدارة المجموعات والحزم الدراسية'},
    {'key': 'manage_plans', 'group': 'المحتوى والمناهج', 'label': 'إدارة باقات اشتراك المعلمين'},
    {'key': 'manage_curriculum', 'group': 'المحتوى والمناهج', 'label': 'إدارة المناهج والوحدات والدروس'},
    # النظام والحوكمة
    {'key': 'manage_platform_controls', 'group': 'النظام والحوكمة', 'label': 'وضع الصيانة والتحكم بأزرار المنصة'},
    {'key': 'manage_app_releases', 'group': 'النظام والحوكمة', 'label': 'إدارة إصدارات التطبيق وملفات APK'},
    {'key': 'manage_staff', 'group': 'النظام والحوكمة', 'label': 'إدارة فريق المشرفين وصلاحياتهم'},
    {'key': 'view_audit_log', 'group': 'النظام والحوكمة', 'label': 'عرض سجل الأحداث الإدارية (Audit Log)'},
)

ALL_ADMIN_PERMISSION_KEYS: tuple[str, ...] = tuple(item['key'] for item in ADMIN_PERMISSION_REGISTRY)

ROLE_DEFAULT_PERMISSIONS: dict[str, set[str]] = {
    AdminRole.OWNER: set(ALL_ADMIN_PERMISSION_KEYS),
    AdminRole.MODERATOR: {
        'view_dashboard',
        'manage_users',
        'ban_users',
        'approve_teachers',
        'manage_security',
        'manage_error_reports',
        'manage_support_chat',
        'send_notifications',
        'manage_content',
    },
    AdminRole.SUPPORT: {
        'view_dashboard',
        'manage_users',
        'manage_support_chat',
        'manage_support_emails',
        'manage_error_reports',
    },
    AdminRole.FINANCE: {
        'view_dashboard',
        'view_finance',
        'manage_withdrawals',
        'manage_manual_payments',
    },
}


def get_user_admin_permissions(user) -> dict[str, bool]:
    if not user or not getattr(user, 'is_authenticated', False):
        return {k: False for k in ALL_ADMIN_PERMISSION_KEYS}
    if getattr(user, 'is_superuser', False):
        return {k: True for k in ALL_ADMIN_PERMISSION_KEYS}
    profile = getattr(user, 'admin_profile', None)
    if profile is not None and getattr(profile, 'is_active_admin', False):
        return profile.get_effective_permissions()
    return {k: False for k in ALL_ADMIN_PERMISSION_KEYS}


# ==========================================================
# بروفايل المسؤول الإداري
# ==========================================================
class AdminProfile(models.Model):
    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='admin_profile',
        verbose_name=_('المستخدم'),
    )
    admin_role = models.CharField(
        max_length=20,
        choices=AdminRole.choices,
        default=AdminRole.MODERATOR,
        verbose_name=_('دور الإدارة'),
    )
    is_active_admin = models.BooleanField(
        default=True,
        verbose_name=_('نشط'),
    )
    custom_permissions = models.JSONField(
        default=dict,
        blank=True,
        verbose_name=_('صلاحيات الوصول المخصصة'),
    )
    notes = models.TextField(
        blank=True,
        verbose_name=_('ملاحظات'),
    )
    appointed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True, blank=True,
        related_name='appointed_admins',
        verbose_name=_('عيَّنه'),
    )
    appointed_at = models.DateTimeField(
        auto_now_add=True,
        verbose_name=_('تاريخ التعيين'),
    )

    class Meta:
        verbose_name = _('بروفايل مسؤول')
        verbose_name_plural = _('بروفايلات المسؤولين')
        ordering = ['admin_role', 'appointed_at']

    def __str__(self):
        return f"{self.user.get_full_name() or self.user.email} ({self.get_admin_role_display()})"

    # --- صلاحيات مُحسَّنة وتفصيلية ---
    @property
    def is_owner(self):
        return self.admin_role == AdminRole.OWNER or self.user.is_superuser

    def get_effective_permissions(self) -> dict[str, bool]:
        if not self.is_active_admin:
            return {k: False for k in ALL_ADMIN_PERMISSION_KEYS}
        if self.is_owner:
            return {k: True for k in ALL_ADMIN_PERMISSION_KEYS}
        defaults = ROLE_DEFAULT_PERMISSIONS.get(self.admin_role, set())
        custom = self.custom_permissions if isinstance(self.custom_permissions, dict) else {}
        resolved: dict[str, bool] = {}
        for k in ALL_ADMIN_PERMISSION_KEYS:
            if k in custom and custom[k] is not None:
                resolved[k] = bool(custom[k])
            else:
                resolved[k] = k in defaults
        return resolved

    def has_perm_key(self, key: str) -> bool:
        if not self.is_active_admin:
            return False
        if self.is_owner:
            return True
        return bool(self.get_effective_permissions().get(key, False))

    @property
    def can_manage_users(self):
        return self.has_perm_key('manage_users')

    @property
    def can_delete_users(self):
        return self.has_perm_key('delete_users')

    @property
    def can_view_finance(self):
        return self.has_perm_key('view_finance')

    @property
    def can_manage_plans(self):
        return self.has_perm_key('manage_plans')

    @property
    def can_view_audit_log(self):
        return self.has_perm_key('view_audit_log')


# ==========================================================
# سجل الأحداث الإدارية (Audit Log)
# ==========================================================
class AuditLog(models.Model):
    # أنواع الأحداث
    ACTION_BAN           = 'ban_user'
    ACTION_UNBAN         = 'unban_user'
    ACTION_DELETE        = 'delete_user'
    ACTION_RENEW_SUB     = 'renew_subscription'
    ACTION_EDIT_USER     = 'edit_user'
    ACTION_ADD_PLAN      = 'add_plan'
    ACTION_EDIT_PLAN     = 'edit_plan'
    ACTION_DELETE_PLAN   = 'delete_plan'
    ACTION_PAY_WITHDRAW    = 'pay_withdrawal'
    ACTION_REJECT_WITHDRAW = 'reject_withdrawal'
    ACTION_TOGGLE_MAINT    = 'toggle_maintenance'
    ACTION_TOGGLE_AI     = 'toggle_ai'
    ACTION_APPOINT_ADMIN = 'appoint_admin'
    ACTION_REMOVE_ADMIN  = 'remove_admin'
    ACTION_ZOHO_REPLY    = 'zoho_reply'
    ACTION_ZOHO_COMPOSE  = 'zoho_compose'
    ACTION_BLOCK_DEVICE  = 'block_device'
    ACTION_UNBLOCK_DEVICE = 'unblock_device'
    ACTION_REVOKE_SESSION = 'revoke_session'
    ACTION_SECURITY_POLICY = 'security_policy'
    ACTION_SEND_NOTIFICATION = 'send_notification'

    ACTION_CHOICES = [
        (ACTION_BAN,           _('حظر مستخدم')),
        (ACTION_UNBAN,         _('رفع حظر')),
        (ACTION_DELETE,        _('حذف مستخدم')),
        (ACTION_RENEW_SUB,     _('تجديد اشتراك')),
        (ACTION_EDIT_USER,     _('تعديل بيانات مستخدم')),
        (ACTION_ADD_PLAN,      _('إضافة باقة')),
        (ACTION_EDIT_PLAN,     _('تعديل باقة')),
        (ACTION_DELETE_PLAN,   _('حذف باقة')),
        (ACTION_PAY_WITHDRAW,    _('تسديد طلب سحب')),
        (ACTION_REJECT_WITHDRAW, _('رفض طلب سحب')),
        (ACTION_TOGGLE_MAINT,    _('تغيير وضع الصيانة')),
        (ACTION_TOGGLE_AI,     _('تشغيل/إيقاف الذكاء الاصطناعي')),
        (ACTION_APPOINT_ADMIN, _('تعيين مسؤول')),
        (ACTION_REMOVE_ADMIN,  _('إزالة مسؤول')),
        (ACTION_ZOHO_REPLY,    _('رد على بريد إلكتروني (Zoho)')),
        (ACTION_ZOHO_COMPOSE,  _('إرسال بريد جديد (Zoho)')),
        (ACTION_BLOCK_DEVICE,  _('حظر جهاز')),
        (ACTION_UNBLOCK_DEVICE,_('فك حظر جهاز')),
        (ACTION_REVOKE_SESSION,_('إنهاء جلسة جهاز')),
        (ACTION_SECURITY_POLICY,_('تحديث سياسات الأمان')),
        (ACTION_SEND_NOTIFICATION, _('إرسال إشعار مخصص')),
    ]

    admin = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        related_name='audit_logs',
        verbose_name=_('المسؤول المنفِّذ'),
    )
    action = models.CharField(
        max_length=50,
        choices=ACTION_CHOICES,
        verbose_name=_('الحدث'),
    )
    target_label = models.CharField(
        max_length=200,
        blank=True,
        verbose_name=_('المستهدف (وصف)'),
    )
    target_id = models.PositiveIntegerField(
        null=True, blank=True,
        verbose_name=_('ID المستهدف'),
    )
    details = models.JSONField(
        default=dict,
        blank=True,
        verbose_name=_('التفاصيل'),
    )
    ip_address = models.GenericIPAddressField(
        null=True, blank=True,
        verbose_name=_('عنوان IP'),
    )
    created_at = models.DateTimeField(
        auto_now_add=True,
        verbose_name=_('وقت الحدث'),
    )

    class Meta:
        verbose_name = _('سجل حدث')
        verbose_name_plural = _('سجل الأحداث الإدارية')
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['admin', 'created_at'], name='auditlog_admin_time_idx'),
            models.Index(fields=['action'], name='auditlog_action_idx'),
        ]

    def __str__(self):
        admin_name = self.admin.get_full_name() if self.admin else 'محذوف'
        return f"[{self.created_at:%Y-%m-%d %H:%M}] {admin_name} — {self.get_action_display()}"

    @classmethod
    def log(cls, request, action, target_label='', target_id=None, details=None):
        """Helper سريع لتسجيل حدث إداري."""
        ip = (
            request.META.get('HTTP_X_FORWARDED_FOR', '').split(',')[0].strip()
            or request.META.get('REMOTE_ADDR')
        )
        return cls.objects.create(
            admin=request.user,
            action=action,
            target_label=target_label,
            target_id=target_id,
            details=details or {},
            ip_address=ip or None,
        )

    @classmethod
    def log_custom_notification(cls, request, result: dict):
        """يسجل عملية إرسال إشعار إداري مخصص بشكل موحّد بين الويب والـ API."""
        return cls.log(
            request,
            cls.ACTION_SEND_NOTIFICATION,
            target_label=result.get('audience_label', ''),
            details={
                'target_mode': result.get('target_mode', ''),
                'segment': result.get('segment', ''),
                'recipient_count': result.get('recipient_count', 0),
                'fcm_user_count': result.get('fcm_user_count', 0),
                'title': result.get('title', ''),
                'link': result.get('link', ''),
            },
        )


# ==========================================================
# إعدادات Zoho Mail REST API (OAuth 2.0)
# ==========================================================
class ZohoMailConfig(models.Model):
    """
    إعدادات وحساب الربط مع Zoho Mail REST API (OAuth 2.0)
    تعتمد على Singleton Pattern بحيث يكون هناك سجل واحد دائمًا (pk=1)
    مع إمكانية القراءة من متغيرات البيئة (.env) كقيم افتراضية.
    """
    client_id = models.CharField(
        max_length=255, blank=True,
        verbose_name=_('Client ID'),
        help_text=_('معرف العميل من Zoho Developer Console')
    )
    client_secret = models.CharField(
        max_length=255, blank=True,
        verbose_name=_('Client Secret'),
        help_text=_('الرمز السري للعميل من Zoho Developer Console')
    )
    refresh_token = models.TextField(
        blank=True,
        verbose_name=_('Refresh Token'),
        help_text=_('توكن التجديد الدائم المستلم عبر OAuth 2.0')
    )
    access_token = models.TextField(
        blank=True,
        verbose_name=_('Access Token الحالي'),
        help_text=_('التوكن المؤقت المستخدم حالياً في استدعاءات REST API')
    )
    token_expires_at = models.DateTimeField(
        null=True, blank=True,
        verbose_name=_('تاريخ انتهاء Access Token')
    )
    account_id = models.CharField(
        max_length=100, blank=True,
        verbose_name=_('Account ID'),
        help_text=_('معرف حساب البريد في Zoho (يتم جلبه تلقائياً)')
    )
    support_email = models.EmailField(
        default='support@ta3alm.online',
        verbose_name=_('البريد المعتمد للدعم'),
        help_text=_('البريد المستخدم للإرسال والاستقبال')
    )
    zoho_accounts_url = models.CharField(
        max_length=255,
        default='https://accounts.zoho.com',
        verbose_name=_('رابط المصادقة لـ Zoho Accounts'),
        help_text=_('حسب نطاق السيرفر الجغرافي (مثل https://accounts.zoho.com أو .eu)')
    )
    zoho_api_url = models.CharField(
        max_length=255,
        default='https://mail.zoho.com/api',
        verbose_name=_('رابط الـ API الأساسي لـ Zoho Mail'),
    )
    is_active = models.BooleanField(
        default=True,
        verbose_name=_('مفعل')
    )
    last_synced_at = models.DateTimeField(
        null=True, blank=True,
        verbose_name=_('آخر وقت مزامنة')
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = _('إعدادات Zoho Mail')
        verbose_name_plural = _('إعدادات Zoho Mail')

    def __str__(self):
        return f"إعدادات Zoho Mail ({self.get_effective_support_email()})"

    CACHE_KEY = 'ta3alm:singleton:zoho_mail_config_v1'

    def save(self, *args, **kwargs):
        from django.core.cache import cache
        self.pk = 1
        super().save(*args, **kwargs)
        cache.set(self.CACHE_KEY, self, timeout=60)

    @classmethod
    def load(cls):
        from django.core.cache import cache
        cached = cache.get(cls.CACHE_KEY)
        if cached is not None:
            return cached
        obj, _ = cls.objects.get_or_create(pk=1)
        cache.set(cls.CACHE_KEY, obj, timeout=60)
        return obj

    def get_effective_client_id(self):
        import os
        return (self.client_id or os.environ.get('ZOHO_CLIENT_ID', '')).strip()

    def get_effective_client_secret(self):
        import os
        return (self.client_secret or os.environ.get('ZOHO_CLIENT_SECRET', '')).strip()

    def get_effective_refresh_token(self):
        import os
        return (self.refresh_token or os.environ.get('ZOHO_REFRESH_TOKEN', '')).strip()

    def get_effective_account_id(self):
        import os
        return (self.account_id or os.environ.get('ZOHO_ACCOUNT_ID', '')).strip()

    def get_effective_support_email(self):
        import os
        return (self.support_email or os.environ.get('ZOHO_SUPPORT_EMAIL', 'support@ta3alm.online')).strip()

    def is_configured(self):
        return bool(self.get_effective_client_id() and self.get_effective_client_secret())

    def is_connected(self):
        return bool(self.is_configured() and self.get_effective_refresh_token())

