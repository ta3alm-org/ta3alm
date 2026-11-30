"""
core/services/platform_controls.py
خدمة التحكم الشاملة في وضع الصيانة التفصيلي (حسب القسم / نوع المستخدم / مستخدم محدد)
وإظهار/إخفاء وتفعيل/تعطيل جميع أزرار وميزات المنصة عالمياً أو حسب الدور أو لمستخدم واحد.
"""
from __future__ import annotations

from typing import Any

from django.core.cache import cache

from core.models import SiteSetting, UserAccessOverride

ALL_ROLE_KEYS = ('student', 'teacher', 'assistant', 'guest')
ROLE_LABELS_AR = {
    'student': 'الطلاب',
    'teacher': 'المعلمون',
    'assistant': 'المساعدون',
    'guest': 'الزوار (غير المسجلين)',
}

# ملاحظة: الترتيب من الأكثر تخصيصاً إلى الأعم لضمان مطابقة دقيقة لمسارات الشات/الامتحانات/الفيديو قبل المجموعات
PLATFORM_SECTIONS: tuple[dict[str, Any], ...] = (
    {
        'key': 'group_chat',
        'label_ar': 'شات المجموعات',
        'description_ar': 'المحادثات الجماعية بين طلاب ومعلم المجموعة.',
        'default_roles': ['student', 'teacher', 'assistant'],
        'web_prefixes': (),
        'web_contains': ('/chat/',),
        'api_prefixes': ('/api/v1/groups/',),
        'api_contains': ('/chat/',),
    },
    {
        'key': 'support_chat',
        'label_ar': 'شات الدعم المباشر',
        'description_ar': 'التواصل المباشر مع فريق الدعم الفني.',
        'default_roles': ['student', 'teacher', 'assistant'],
        'web_prefixes': ('/support/chat/',),
        'web_contains': (),
        'api_prefixes': ('/api/v1/support/chat/',),
        'api_contains': (),
    },
    {
        'key': 'exams',
        'label_ar': 'الامتحانات والاختبارات',
        'description_ar': 'تأدية الامتحانات أو إنشاؤها وتصحيحها.',
        'default_roles': ['student', 'teacher', 'assistant'],
        'web_prefixes': ('/student/exam/', '/exams/'),
        'web_contains': ('/exams/', '/add-exam/', '/take/'),
        'api_prefixes': ('/api/v1/student/exams/', '/api/v1/teacher/exams/', '/api/v1/teacher/questions/'),
        'api_contains': ('/exam',),
    },
    {
        'key': 'lectures',
        'label_ar': 'المحاضرات والفيديوهات',
        'description_ar': 'مشاهدة الدروس وإدارة الفيديوهات والأكواد.',
        'default_roles': ['student', 'teacher', 'assistant'],
        'web_prefixes': ('/student/lecture/', '/teacher/lecture/'),
        'web_contains': ('/lecture/', '/lectures/', '/codes/'),
        'api_prefixes': ('/api/v1/student/lectures/', '/api/v1/teacher/lectures/', '/api/v1/videos/'),
        'api_contains': ('/lectures/', '/codes/'),
    },
    {
        'key': 'payments',
        'label_ar': 'الدفع اليدوي والمدفوعات',
        'description_ar': 'صفحات الدفع وإرسال إيصالات التحويل.',
        'default_roles': ['student', 'teacher'],
        'web_prefixes': ('/checkout/', '/teacher/paymob/'),
        'web_contains': ('/checkout/', '/paymob/'),
        'api_prefixes': ('/api/v1/payments/',),
        'api_contains': (),
    },
    {
        'key': 'packages',
        'label_ar': 'الكورسات والباقات الشاملة',
        'description_ar': 'تصفح وشراء وإدارة الكورسات الشاملة.',
        'default_roles': ['student', 'teacher', 'assistant', 'guest'],
        'web_prefixes': ('/student/packages/', '/student/package/', '/teacher/packages/'),
        'web_contains': (),
        'api_prefixes': ('/api/v1/student/packages/', '/api/v1/teacher/packages/'),
        'api_contains': (),
    },
    {
        'key': 'notifications',
        'label_ar': 'الإشعارات والتنبيهات',
        'description_ar': 'صندوق الإشعارات ومتابعة التنبيهات.',
        'default_roles': ['student', 'teacher', 'assistant'],
        'web_prefixes': ('/notifications/',),
        'web_contains': (),
        'api_prefixes': ('/api/v1/notifications/',),
        'api_contains': (),
    },
    {
        'key': 'teacher_wallet',
        'label_ar': 'محفظة المعلم والاشتراك',
        'description_ar': 'أرباح المعلم وطلبات السحب وتجديد الباقة.',
        'default_roles': ['teacher'],
        'web_prefixes': ('/teacher/wallet/', '/teacher/subscription/'),
        'web_contains': (),
        'api_prefixes': ('/api/v1/teacher/wallet/',),
        'api_contains': (),
    },
    {
        'key': 'teacher_assistants',
        'label_ar': 'إدارة المساعدين ولوحة المساعد',
        'description_ar': 'تعيين المساعدين ولوحة عمل المساعد.',
        'default_roles': ['teacher', 'assistant'],
        'web_prefixes': ('/teacher/assistants/', '/assistant/'),
        'web_contains': (),
        'api_prefixes': ('/api/v1/teacher/assistants/', '/api/v1/assistant/'),
        'api_contains': (),
    },
    {
        'key': 'search_groups',
        'label_ar': 'البحث عن مدرسين ومجموعات',
        'description_ar': 'استعراض المدرسين وطلب الانضمام للمجموعات.',
        'default_roles': ['student', 'guest'],
        'web_prefixes': ('/student/search/', '/student/join/'),
        'web_contains': (),
        'api_prefixes': ('/api/v1/student/groups/search/',),
        'api_contains': ('/join/',),
    },
    {
        'key': 'groups',
        'label_ar': 'المجموعات الدراسية ولوحات العمل',
        'description_ar': 'لوحة الطالب والمعلم ومحتوى المجموعات والدرجات.',
        'default_roles': ['student', 'teacher', 'assistant'],
        'web_prefixes': ('/student/group/', '/teacher/group/', '/student/dashboard/', '/teacher/dashboard/'),
        'web_contains': (),
        'api_prefixes': ('/api/v1/student/dashboard/', '/api/v1/student/groups/', '/api/v1/teacher/dashboard/', '/api/v1/teacher/groups/'),
        'api_contains': (),
    },
    {
        'key': 'profile',
        'label_ar': 'الملف الشخصي والإعدادات',
        'description_ar': 'تعديل البيانات الشخصية وإعدادات الحساب.',
        'default_roles': ['student', 'teacher', 'assistant'],
        'web_prefixes': ('/student/settings/', '/teacher/settings/'),
        'web_contains': (),
        'api_prefixes': ('/api/v1/auth/change-password/',),
        'api_contains': (),
    },
    {
        'key': 'registration',
        'label_ar': 'إنشاء الحسابات الجديدة',
        'description_ar': 'تسجيل الطلاب والمعلمين والمساعدين الجدد.',
        'default_roles': ['guest'],
        'web_prefixes': ('/signup/', '/accounts/signup/'),
        'web_contains': (),
        'api_prefixes': ('/api/v1/auth/register/',),
        'api_contains': (),
    },
    {
        'key': 'guide_legal',
        'label_ar': 'دليل المنصة والسياسات',
        'description_ar': 'دليل الاستخدام وسياسة الخصوصية والشروط.',
        'default_roles': ['student', 'teacher', 'assistant', 'guest'],
        'web_prefixes': ('/guide/', '/privacy/', '/privacy-policy/', '/terms/'),
        'web_contains': (),
        'api_prefixes': ('/api/v1/public/guide/',),
        'api_contains': (),
    },
)

SECTION_MAP = {s['key']: s for s in PLATFORM_SECTIONS}

PLATFORM_FEATURES: tuple[dict[str, Any], ...] = (
    # التنقل والعام
    {'key': 'nav_home', 'group': 'التنقل والعام', 'label_ar': 'تبويب الصفحة الرئيسية', 'roles': ALL_ROLE_KEYS},
    {'key': 'nav_search_groups', 'group': 'التنقل والعام', 'label_ar': 'زر البحث عن مدرس / مجموعة', 'roles': ('student', 'guest'), 'web_prefixes': ('/student/search/',), 'api_prefixes': ('/api/v1/student/groups/search/',)},
    {'key': 'nav_packages_store', 'group': 'التنقل والعام', 'label_ar': 'متجر الكورسات والباقات', 'roles': ('student', 'guest'), 'web_prefixes': ('/student/packages/',), 'api_prefixes': ('/api/v1/student/packages/',)},
    {'key': 'nav_notifications', 'group': 'التنقل والعام', 'label_ar': 'الإشعارات', 'roles': ('student', 'teacher', 'assistant'), 'web_prefixes': ('/notifications/',), 'api_prefixes': ('/api/v1/notifications/',)},
    {'key': 'nav_settings', 'group': 'التنقل والعام', 'label_ar': 'تبويب الإعدادات', 'roles': ALL_ROLE_KEYS},
    {'key': 'nav_trusted_devices', 'group': 'التنقل والعام', 'label_ar': 'الأجهزة المتصلة والأمان', 'roles': ('student', 'teacher', 'assistant'), 'web_prefixes': ('/devices/',), 'api_prefixes': ('/api/v1/security/devices/',)},
    {'key': 'nav_platform_guide', 'group': 'التنقل والعام', 'label_ar': 'دليل استخدام المنصة', 'roles': ALL_ROLE_KEYS, 'web_prefixes': ('/guide/',), 'api_prefixes': ('/api/v1/public/guide/',)},
    {'key': 'nav_privacy_terms', 'group': 'التنقل والعام', 'label_ar': 'سياسة الخصوصية والشروط', 'roles': ALL_ROLE_KEYS},
    {'key': 'btn_whatsapp_contact', 'group': 'التنقل والعام', 'label_ar': 'زر تواصل معنا (واتساب)', 'roles': ALL_ROLE_KEYS},
    {'key': 'btn_support_chat', 'group': 'التنقل والعام', 'label_ar': 'زر شات الدعم الفني المباشر', 'roles': ('student', 'teacher', 'assistant'), 'web_prefixes': ('/support/chat/',), 'api_prefixes': ('/api/v1/support/chat/',)},
    {'key': 'btn_dark_mode', 'group': 'التنقل والعام', 'label_ar': 'زر الوضع الليلي', 'roles': ALL_ROLE_KEYS},
    {'key': 'btn_language_switch', 'group': 'التنقل والعام', 'label_ar': 'زر تغيير اللغة', 'roles': ALL_ROLE_KEYS},
    {'key': 'btn_download_app', 'group': 'التنقل والعام', 'label_ar': 'أزرار تحميل تطبيق الأندرويد', 'roles': ALL_ROLE_KEYS},
    # المصادقة والحساب
    {'key': 'btn_register', 'group': 'المصادقة والملف الشخصي', 'label_ar': 'زر إنشاء حساب جديد', 'roles': ('guest',), 'api_prefixes': ('/api/v1/auth/register/',)},
    {'key': 'btn_google_login', 'group': 'المصادقة والملف الشخصي', 'label_ar': 'زر الدخول بحساب Google', 'roles': ('guest',), 'api_prefixes': ('/api/v1/auth/google/',)},
    {'key': 'btn_profile_edit', 'group': 'المصادقة والملف الشخصي', 'label_ar': 'تعديل الملف الشخصي', 'roles': ('student', 'teacher', 'assistant')},
    {'key': 'btn_change_password', 'group': 'المصادقة والملف الشخصي', 'label_ar': 'تغيير كلمة المرور', 'roles': ('student', 'teacher', 'assistant'), 'api_prefixes': ('/api/v1/auth/change-password/',)},
    # الطالب
    {'key': 'student_dashboard', 'group': 'صلاحيات وأزرار الطالب', 'label_ar': 'لوحة الطالب', 'roles': ('student',), 'web_prefixes': ('/student/dashboard/',), 'api_prefixes': ('/api/v1/student/dashboard/',)},
    {'key': 'student_join_group', 'group': 'صلاحيات وأزرار الطالب', 'label_ar': 'زر الانضمام لمجموعة', 'roles': ('student',), 'web_prefixes': ('/student/join/',), 'api_contains': ('/join/',)},
    {'key': 'student_watch_lectures', 'group': 'صلاحيات وأزرار الطالب', 'label_ar': 'مشاهدة المحاضرات والفيديو', 'roles': ('student',), 'web_prefixes': ('/student/lecture/',), 'api_prefixes': ('/api/v1/student/lectures/', '/api/v1/videos/')},
    {'key': 'student_redeem_video_code', 'group': 'صلاحيات وأزرار الطالب', 'label_ar': 'زر تفعيل كود المحاضرة', 'roles': ('student',)},
    {'key': 'student_take_exams', 'group': 'صلاحيات وأزرار الطالب', 'label_ar': 'تبويب وزر بدء الامتحان', 'roles': ('student',), 'web_prefixes': ('/student/exam/',), 'api_prefixes': ('/api/v1/student/exams/',)},
    {'key': 'student_view_pdfs', 'group': 'صلاحيات وأزرار الطالب', 'label_ar': 'تبويب وقراءة المذكرات PDF', 'roles': ('student',), 'web_contains': ('/files/',)},
    {'key': 'student_group_chat', 'group': 'صلاحيات وأزرار الطالب', 'label_ar': 'تبويب شات المجموعة للطالب', 'roles': ('student',), 'api_contains': ('/chat/',)},
    {'key': 'student_view_marks', 'group': 'صلاحيات وأزرار الطالب', 'label_ar': 'زر سجل الدرجات للطالب', 'roles': ('student',), 'web_contains': ('/marks/',), 'api_contains': ('/marks/',)},
    {'key': 'student_view_ranking', 'group': 'صلاحيات وأزرار الطالب', 'label_ar': 'زر لوحة الشرف والترتيب', 'roles': ('student',), 'web_contains': ('/ranking/',), 'api_contains': ('/ranking/',)},
    {'key': 'student_contact_teacher', 'group': 'صلاحيات وأزرار الطالب', 'label_ar': 'زر مراسلة المعلم المباشرة', 'roles': ('student',), 'web_contains': ('/contact/',), 'api_contains': ('/contact/',)},
    {'key': 'student_buy_package', 'group': 'صلاحيات وأزرار الطالب', 'label_ar': 'زر شراء باقة / دفع يدوي', 'roles': ('student', 'teacher'), 'web_prefixes': ('/checkout/',), 'api_prefixes': ('/api/v1/payments/manual-checkout/',)},
    {'key': 'student_continue_watching', 'group': 'صلاحيات وأزرار الطالب', 'label_ar': 'قسم استكمال المشاهدة', 'roles': ('student',)},
    # المعلم
    {'key': 'teacher_dashboard', 'group': 'صلاحيات وأزرار المعلم', 'label_ar': 'لوحة المعلم ومجموعاته', 'roles': ('teacher',), 'web_prefixes': ('/teacher/dashboard/',), 'api_prefixes': ('/api/v1/teacher/dashboard/',)},
    {'key': 'teacher_create_group', 'group': 'صلاحيات وأزرار المعلم', 'label_ar': 'إنشاء وتعديل المجموعات', 'roles': ('teacher', 'assistant')},
    {'key': 'teacher_manage_lectures', 'group': 'صلاحيات وأزرار المعلم', 'label_ar': 'إدارة المحاضرات', 'roles': ('teacher', 'assistant'), 'api_prefixes': ('/api/v1/teacher/lectures/',)},
    {'key': 'teacher_manage_video_codes', 'group': 'صلاحيات وأزرار المعلم', 'label_ar': 'إنشاء وإدارة أكواد المشاهدة', 'roles': ('teacher', 'assistant'), 'web_contains': ('/codes/',), 'api_contains': ('/codes/',)},
    {'key': 'teacher_manage_exams', 'group': 'صلاحيات وأزرار المعلم', 'label_ar': 'إدارة الامتحانات', 'roles': ('teacher', 'assistant'), 'api_prefixes': ('/api/v1/teacher/exams/',)},
    {'key': 'teacher_manage_pdfs', 'group': 'صلاحيات وأزرار المعلم', 'label_ar': 'رفع وإدارة المذكرات', 'roles': ('teacher', 'assistant'), 'api_prefixes': ('/api/v1/teacher/pdfs/',)},
    {'key': 'teacher_manage_students', 'group': 'صلاحيات وأزرار المعلم', 'label_ar': 'إدارة طلاب المجموعة', 'roles': ('teacher', 'assistant')},
    {'key': 'teacher_bulk_log', 'group': 'صلاحيات وأزرار المعلم', 'label_ar': 'تسجيل الغياب والدرجات الجماعي', 'roles': ('teacher', 'assistant')},
    {'key': 'teacher_packages', 'group': 'صلاحيات وأزرار المعلم', 'label_ar': 'تبويب وإدارة الباقات الشاملة', 'roles': ('teacher', 'assistant'), 'web_prefixes': ('/teacher/packages/',), 'api_prefixes': ('/api/v1/teacher/packages/',)},
    {'key': 'teacher_wallet', 'group': 'صلاحيات وأزرار المعلم', 'label_ar': 'تبويب المحفظة والأرباح', 'roles': ('teacher',), 'web_prefixes': ('/teacher/wallet/',), 'api_prefixes': ('/api/v1/teacher/wallet/',)},
    {'key': 'teacher_withdraw', 'group': 'صلاحيات وأزرار المعلم', 'label_ar': 'زر طلب سحب أرباح', 'roles': ('teacher',)},
    {'key': 'teacher_subscription', 'group': 'صلاحيات وأزرار المعلم', 'label_ar': 'إدارة اشتراك المعلم', 'roles': ('teacher',), 'web_prefixes': ('/teacher/subscription/',)},
    {'key': 'teacher_manage_assistants', 'group': 'صلاحيات وأزرار المعلم', 'label_ar': 'إدارة المساعدين', 'roles': ('teacher',), 'web_prefixes': ('/teacher/assistants/',), 'api_prefixes': ('/api/v1/teacher/assistants/',)},
    {'key': 'teacher_group_chat', 'group': 'صلاحيات وأزرار المعلم', 'label_ar': 'شات المجموعة للمعلم والمساعد', 'roles': ('teacher', 'assistant')},
    # المساعد
    {'key': 'assistant_dashboard', 'group': 'صلاحيات وأزرار المساعد', 'label_ar': 'لوحة المساعد', 'roles': ('assistant',), 'web_prefixes': ('/assistant/dashboard/',), 'api_prefixes': ('/api/v1/assistant/dashboard/',)},
    {'key': 'assistant_find_teacher', 'group': 'صلاحيات وأزرار المساعد', 'label_ar': 'بحث عن عمل مع معلم', 'roles': ('assistant',), 'web_prefixes': ('/assistant/find-teacher/',)},
    {'key': 'assistant_manage_groups', 'group': 'صلاحيات وأزرار المساعد', 'label_ar': 'إدارة مجموعات المعلم للمساعد', 'roles': ('assistant',)},
    {'key': 'assistant_manage_packages', 'group': 'صلاحيات وأزرار المساعد', 'label_ar': 'إدارة باقات المعلم للمساعد', 'roles': ('assistant',)},
)

FEATURE_MAP = {f['key']: f for f in PLATFORM_FEATURES}


def is_admin_exempt(user) -> bool:
    if not user or not getattr(user, 'is_authenticated', False):
        return False
    if getattr(user, 'is_superuser', False) or getattr(user, 'role', '') == 'admin':
        return True
    admin_profile = getattr(user, 'admin_profile', None)
    return bool(admin_profile and getattr(admin_profile, 'is_active_admin', False))


def get_user_role_key(user) -> str:
    if not user or not getattr(user, 'is_authenticated', False):
        return 'guest'
    role = str(getattr(user, 'role', '') or '').strip().lower()
    return role if role in ALL_ROLE_KEYS else 'student'


def get_user_access_override(user) -> UserAccessOverride | None:
    if not user or not getattr(user, 'is_authenticated', False) or not getattr(user, 'pk', None):
        return None
    ckey = UserAccessOverride.cache_key_for(user.pk)
    cached = cache.get(ckey)
    if cached is not None:
        return None if cached == '__NONE__' else cached
    obj = UserAccessOverride.objects.filter(user_id=user.pk).first()
    cache.set(ckey, obj if obj is not None else '__NONE__', timeout=60)
    return obj


def _normalize_maintenance_config(site_settings: SiteSetting) -> dict[str, Any]:
    raw = site_settings.maintenance_config if isinstance(site_settings.maintenance_config, dict) else {}
    global_roles_raw = raw.get('global_roles')
    if isinstance(global_roles_raw, list):
        global_roles = [r for r in global_roles_raw if r in ALL_ROLE_KEYS]
    else:
        global_roles = list(ALL_ROLE_KEYS)
    global_msg = str(
        raw.get('global_message')
        or 'نقوم حالياً ببعض التحسينات والصيانة لخدمتكم بشكل أفضل. سنعود للعمل خلال وقت قصير.'
    ).strip()

    sections_raw = raw.get('sections') if isinstance(raw.get('sections'), dict) else {}
    sections: dict[str, dict[str, Any]] = {}
    for sec in PLATFORM_SECTIONS:
        skey = sec['key']
        entry = sections_raw.get(skey) if isinstance(sections_raw.get(skey), dict) else {}
        roles_list = entry.get('roles')
        clean_roles = (
            [r for r in roles_list if r in ALL_ROLE_KEYS]
            if isinstance(roles_list, list)
            else list(sec['default_roles'])
        )
        sections[skey] = {
            'enabled': bool(entry.get('enabled', False)),
            'roles': clean_roles,
            'message': str(
                entry.get('message')
                or f"قسم «{sec['label_ar']}» في وضع الصيانة والتحديث حالياً. يرجى المحاولة لاحقاً."
            ).strip(),
        }

    return {
        'global_enabled': bool(site_settings.is_maintenance_mode),
        'global_roles': global_roles,
        'global_message': global_msg,
        'sections': sections,
    }


def is_global_maintenance_blocking_all_auth_roles(mcfg: dict[str, Any]) -> bool:
    if not mcfg.get('global_enabled'):
        return False
    roles_set = set(mcfg.get('global_roles') or [])
    return {'student', 'teacher', 'assistant'}.issubset(roles_set)


def _normalize_feature_config(site_settings: SiteSetting) -> dict[str, Any]:
    raw = site_settings.feature_flags_config if isinstance(site_settings.feature_flags_config, dict) else {}
    glob = raw.get('global') if isinstance(raw.get('global'), dict) else {}
    roles_raw = raw.get('roles') if isinstance(raw.get('roles'), dict) else {}
    roles_clean: dict[str, dict[str, bool]] = {}
    for role_key in ALL_ROLE_KEYS:
        rdict = roles_raw.get(role_key) if isinstance(roles_raw.get(role_key), dict) else {}
        roles_clean[role_key] = {k: bool(v) for k, v in rdict.items() if k in FEATURE_MAP}
    return {
        'global': {k: bool(v) for k, v in glob.items() if k in FEATURE_MAP},
        'roles': roles_clean,
    }


def get_effective_features_for_user(user) -> dict[str, bool]:
    if is_admin_exempt(user):
        return {f['key']: True for f in PLATFORM_FEATURES}

    site_settings = SiteSetting.load()
    fcfg = _normalize_feature_config(site_settings)
    role_key = get_user_role_key(user)
    role_map = fcfg['roles'].get(role_key, {})
    override = get_user_access_override(user)
    user_map = override.feature_overrides if (override and isinstance(override.feature_overrides, dict)) else {}

    resolved: dict[str, bool] = {}
    for feat in PLATFORM_FEATURES:
        fkey = feat['key']
        val = True
        if fkey in fcfg['global']:
            val = bool(fcfg['global'][fkey])
        if fkey in role_map:
            val = bool(role_map[fkey])
        if fkey in user_map and user_map[fkey] is not None:
            val = bool(user_map[fkey])
        resolved[fkey] = val
    return resolved


def is_feature_enabled(user, feature_key: str) -> bool:
    if is_admin_exempt(user):
        return True
    if feature_key not in FEATURE_MAP:
        return True
    return get_effective_features_for_user(user).get(feature_key, True)


def get_effective_maintenance_for_user(user) -> dict[str, Any]:
    if is_admin_exempt(user):
        return {
            'global_blocked': False,
            'global_message': '',
            'sections': {},
        }

    site_settings = SiteSetting.load()
    mcfg = _normalize_maintenance_config(site_settings)
    role_key = get_user_role_key(user)
    override = get_user_access_override(user)
    user_sec = override.maintenance_sections if (override and isinstance(override.maintenance_sections, dict)) else {}

    global_blocked = False
    if mcfg['global_enabled'] and role_key in mcfg['global_roles']:
        if role_key == 'guest':
            global_blocked = is_global_maintenance_blocking_all_auth_roles(mcfg)
        else:
            global_blocked = True
    if '__global__' in user_sec and user_sec['__global__'] is not None:
        global_blocked = bool(user_sec['__global__'])

    active_sections: dict[str, dict[str, Any]] = {}
    for sec in PLATFORM_SECTIONS:
        skey = sec['key']
        sec_cfg = mcfg['sections'].get(skey, {})
        blocked = bool(sec_cfg.get('enabled') and role_key in (sec_cfg.get('roles') or []))
        if skey in user_sec and user_sec[skey] is not None:
            blocked = bool(user_sec[skey])
        if blocked:
            active_sections[skey] = {
                'enabled': True,
                'label': sec['label_ar'],
                'message': sec_cfg.get('message') or f"قسم «{sec['label_ar']}» في وضع الصيانة حالياً.",
            }

    return {
        'global_blocked': global_blocked,
        'global_message': mcfg['global_message'],
        'sections': active_sections,
    }


def _strip_lang_prefix(path: str) -> str:
    if path.startswith('/ar/') or path.startswith('/en/'):
        return path[3:]
    if path in ('/ar', '/en'):
        return '/'
    return path


def _matches_rule(path: str, *, is_api: bool, spec: dict[str, Any]) -> bool:
    prefixes = spec.get('api_prefixes' if is_api else 'web_prefixes') or ()
    contains = spec.get('api_contains' if is_api else 'web_contains') or ()
    # استثناءات خاصة بمسارات تتطلب تقاطع (prefix + contains) مقابل مسارات مستقلة
    if spec.get('key') == 'group_chat' and is_api:
        return path.startswith('/api/v1/groups/') and '/chat/' in path
    if any(path.startswith(pref) for pref in prefixes):
        return True
    if contains and any(tok in path for tok in contains):
        return True
    return False


def match_section_for_path(path: str, *, is_api: bool = False) -> dict[str, Any] | None:
    clean_path = path if is_api else _strip_lang_prefix(path)
    for sec in PLATFORM_SECTIONS:
        if _matches_rule(clean_path, is_api=is_api, spec=sec):
            return sec
    return None


def match_features_for_path(path: str, *, is_api: bool = False) -> list[dict[str, Any]]:
    clean_path = path if is_api else _strip_lang_prefix(path)
    matched: list[dict[str, Any]] = []
    for feat in PLATFORM_FEATURES:
        prefixes = feat.get('api_prefixes' if is_api else 'web_prefixes') or ()
        contains = feat.get('api_contains' if is_api else 'web_contains') or ()
        if not prefixes and not contains:
            continue
        if any(clean_path.startswith(p) for p in prefixes) or any(c in clean_path for c in contains):
            matched.append(feat)
    return matched


def evaluate_maintenance_for_request(request, user=None) -> dict[str, Any] | None:
    target_user = user if user is not None else getattr(request, 'user', None)
    if is_admin_exempt(target_user):
        return None

    path = getattr(request, 'path', '') or ''
    is_api = path.startswith('/api/')
    eff = get_effective_maintenance_for_user(target_user)

    if eff['global_blocked']:
        return {
            'code': 'MAINTENANCE_MODE',
            'section': '__global__',
            'title': 'المنصة في وضع الصيانة حالياً',
            'message': eff['global_message'],
            'status': 503,
        }

    sec = match_section_for_path(path, is_api=is_api)
    if sec and sec['key'] in eff['sections']:
        sinfo = eff['sections'][sec['key']]
        return {
            'code': 'SECTION_MAINTENANCE',
            'section': sec['key'],
            'title': f"قسم «{sec['label_ar']}» في وضع الصيانة",
            'message': sinfo['message'],
            'status': 503,
        }

    return None


def evaluate_feature_for_request(request, user=None) -> dict[str, Any] | None:
    target_user = user if user is not None else getattr(request, 'user', None)
    if is_admin_exempt(target_user):
        return None

    path = getattr(request, 'path', '') or ''
    is_api = path.startswith('/api/')
    matched_features = match_features_for_path(path, is_api=is_api)
    if not matched_features:
        return None

    role_key = get_user_role_key(target_user)
    eff_features = get_effective_features_for_user(target_user)
    for feat in matched_features:
        allowed_roles = feat.get('roles') or ALL_ROLE_KEYS
        if role_key not in allowed_roles and len(matched_features) > 1:
            continue
        if not eff_features.get(feat['key'], True):
            return {
                'code': 'FEATURE_DISABLED',
                'feature': feat['key'],
                'title': 'هذه الميزة غير متاحة حالياً',
                'message': f"تم إيقاف «{feat['label_ar']}» مؤقتاً لحسابك أو لدورك من قِبل إدارة المنصة.",
                'status': 403,
            }
    return None


def build_client_controls_payload(user) -> dict[str, Any]:
    eff_maint = get_effective_maintenance_for_user(user)
    return {
        'features': get_effective_features_for_user(user),
        'global_maintenance': {
            'enabled': bool(eff_maint['global_blocked']),
            'message': eff_maint['global_message'] if eff_maint['global_blocked'] else '',
        },
        'maintenance_sections': {
            skey: sdata['message']
            for skey, sdata in eff_maint['sections'].items()
        },
    }


def get_admin_controls_snapshot(target_user=None) -> dict[str, Any]:
    site_settings = SiteSetting.load()
    mcfg = _normalize_maintenance_config(site_settings)
    fcfg = _normalize_feature_config(site_settings)
    override_payload = None
    if target_user is not None and getattr(target_user, 'pk', None):
        ov = UserAccessOverride.objects.filter(user_id=target_user.pk).first()
        override_payload = {
            'user_id': target_user.pk,
            'full_name': target_user.get_full_name() or target_user.username,
            'email': target_user.email or '',
            'role': getattr(target_user, 'role', 'student'),
            'chat_violation_count': int(getattr(target_user, 'chat_violation_count', 0) or 0),
            'is_chat_muted': bool(target_user.is_chat_muted()) if hasattr(target_user, 'is_chat_muted') else False,
            'chat_muted_until': target_user.chat_muted_until.isoformat() if getattr(target_user, 'chat_muted_until', None) else '',
            'feature_overrides': ov.feature_overrides if ov else {},
            'maintenance_sections': ov.maintenance_sections if ov else {},
            'notes': ov.notes if ov else '',
            'effective_features': get_effective_features_for_user(target_user),
            'effective_maintenance': get_effective_maintenance_for_user(target_user),
        }

    return {
        'roles': [{'key': rk, 'label_ar': ROLE_LABELS_AR[rk]} for rk in ALL_ROLE_KEYS],
        'sections_registry': [
            {
                'key': s['key'],
                'label_ar': s['label_ar'],
                'description_ar': s['description_ar'],
                'default_roles': s['default_roles'],
            }
            for s in PLATFORM_SECTIONS
        ],
        'features_registry': [
            {
                'key': f['key'],
                'group': f['group'],
                'label_ar': f['label_ar'],
                'roles': list(f['roles']),
            }
            for f in PLATFORM_FEATURES
        ],
        'maintenance': mcfg,
        'feature_flags': fcfg,
        'user_override': override_payload,
    }


def save_maintenance_settings(
    *,
    global_enabled: bool,
    global_roles: list[str] | None,
    global_message: str,
    sections_payload: dict[str, dict[str, Any]] | None,
) -> dict[str, Any]:
    site_settings, _ = SiteSetting.objects.get_or_create(pk=1)
    if global_roles is None:
        clean_global_roles = list(ALL_ROLE_KEYS)
    else:
        clean_global_roles = [r for r in global_roles if r in ALL_ROLE_KEYS]
    clean_sections: dict[str, dict[str, Any]] = {}
    existing = _normalize_maintenance_config(site_settings)

    for sec in PLATFORM_SECTIONS:
        skey = sec['key']
        incoming = (sections_payload or {}).get(skey)
        if isinstance(incoming, dict):
            s_roles = [r for r in (incoming.get('roles') or []) if r in ALL_ROLE_KEYS]
            clean_sections[skey] = {
                'enabled': bool(incoming.get('enabled', False)),
                'roles': s_roles,
                'message': str(incoming.get('message') or existing['sections'][skey]['message']).strip()[:500],
            }
        else:
            clean_sections[skey] = existing['sections'][skey]

    site_settings.is_maintenance_mode = bool(global_enabled)
    site_settings.maintenance_config = {
        'global_enabled': bool(global_enabled),
        'global_roles': clean_global_roles,
        'global_message': str(global_message or existing['global_message']).strip()[:500],
        'sections': clean_sections,
    }
    site_settings.save()
    return _normalize_maintenance_config(site_settings)


def save_feature_flags_settings(*, scope: str, flags: dict[str, Any]) -> dict[str, Any]:
    site_settings = SiteSetting.load()
    fcfg = _normalize_feature_config(site_settings)
    clean_flags = {k: bool(v) for k, v in (flags or {}).items() if k in FEATURE_MAP}

    if scope == 'global':
        fcfg['global'] = clean_flags
    elif scope in ALL_ROLE_KEYS:
        # نحتفظ فقط بالمفاتيح التي تخص أو تختلف عن الافتراضي حسب اختيار الإدارة
        cleaned_role: dict[str, bool] = {}
        for k, v in (flags or {}).items():
            if k not in FEATURE_MAP or v is None or v == 'inherit':
                continue
            cleaned_role[k] = bool(v) if not isinstance(v, str) else v.lower() in ('1', 'true', 'on', 'yes')
        fcfg['roles'][scope] = cleaned_role
    else:
        raise ValueError('Invalid feature flag scope')

    site_settings.feature_flags_config = fcfg
    site_settings.save()
    return _normalize_feature_config(site_settings)


def save_user_override_settings(
    user,
    *,
    feature_overrides: dict[str, Any] | None = None,
    maintenance_sections: dict[str, Any] | None = None,
    notes: str = '',
) -> UserAccessOverride:
    clean_feats: dict[str, bool] = {}
    for k, v in (feature_overrides or {}).items():
        if k not in FEATURE_MAP or v is None or v == 'inherit':
            continue
        clean_feats[k] = bool(v) if not isinstance(v, str) else v.lower() in ('1', 'true', 'on', 'yes')

    valid_secs = set(SECTION_MAP.keys()) | {'__global__'}
    clean_secs: dict[str, bool] = {}
    for k, v in (maintenance_sections or {}).items():
        if k not in valid_secs or v is None or v == 'inherit':
            continue
        clean_secs[k] = bool(v) if not isinstance(v, str) else v.lower() in ('1', 'true', 'on', 'force', 'yes')

    obj, _ = UserAccessOverride.objects.update_or_create(
        user=user,
        defaults={
            'feature_overrides': clean_feats,
            'maintenance_sections': clean_secs,
            'notes': str(notes or '').strip()[:255],
        },
    )
    return obj
