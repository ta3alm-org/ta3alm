"""
dashboard_admin/services/lexis_ai.py
المساعد الإداري الصارم للقراءة فقط «ليكسيس» (Lexis).
- معلوماتي وإرشادي فقط (لا ينفذ أي أوامر ولا يغيّر أي بيانات).
- يرى فقط الأقسام والأزرار المصرح بها لصلاحيات الأدمن الحالي.
"""
from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from typing import Any

from dashboard_admin.models import ADMIN_PERMISSION_REGISTRY, get_user_admin_permissions


LEXIS_SECTION_GUIDES: dict[str, dict[str, Any]] = {
    'view_dashboard': {
        'title': 'لوحة الإحصاءات الرئيسية',
        'web_path': 'القائمة الجانبية > الرئيسية > لوحة الإحصاءات (/admin-panel/)',
        'flutter_tab': 'التبويب الأول: الإحصاءات والصيانة',
        'buttons': 'بطاقات أعداد المعلمين والطلاب والمساعدين وآخر الأحداث',
        'keywords': ['لوحة', 'الرئيسية', 'احصاءات', 'إحصاءات', 'dashboard', 'stats', 'ارقام', 'ملخص'],
    },
    'manage_users': {
        'title': 'إدارة المستخدمين وتعديل بياناتهم',
        'web_path': 'القائمة الجانبية > الإدارة > المستخدمون (/admin-panel/users/)',
        'flutter_tab': 'تبويب: المستخدمون',
        'buttons': 'شريط البحث، فلترة الدور، زر تعديل البيانات، توليد رابط دخول مباشر، تجديد اشتراك معلم، فك كتم الشات',
        'keywords': ['مستخدم', 'مستخدمين', 'طالب', 'طلاب', 'معلم', 'مساعد', 'بحث', 'تعديل بيانات', 'رابط دخول', 'كتم', 'users'],
    },
    'ban_users': {
        'title': 'حظر المستخدمين وفك الحظر',
        'web_path': 'المستخدمون > إجراءات المستخدم: زر حظر / فك حظر',
        'flutter_tab': 'تبويب: المستخدمون > قائمة الخيارات لكل مستخدم (حظر / فك حظر)',
        'buttons': 'زر حظر الحساب أو حظر الجهاز، وزر فك الحظر',
        'keywords': ['حظر', 'فك حظر', 'محظور', 'ايقاف حساب', 'ban', 'unban'],
    },
    'delete_users': {
        'title': 'حذف المستخدمين نهائياً',
        'web_path': 'المستخدمون > زر حذف نهائي',
        'flutter_tab': 'تبويب: المستخدمون > خيار الحذف النهائي',
        'buttons': 'زر حذف نهائي (أحمر)',
        'keywords': ['حذف مستخدم', 'مسح حساب', 'delete user'],
    },
    'approve_teachers': {
        'title': 'اعتماد المعلمين الجدد أو سحب الاعتماد',
        'web_path': 'المستخدمون > فلتر "بانتظار الاعتماد" > زر اعتماد المعلم / إلغاء الاعتماد',
        'flutter_tab': 'تبويب: المستخدمون (أو تنبيه المعلمين المعلقين في تبويب الإحصاءات)',
        'buttons': 'زر اعتماد وتفعيل معلم، زر سحب الاعتماد',
        'keywords': ['اعتماد', 'موافقة معلم', 'معلم جديد', 'معلمين معلقين', 'تفعيل معلم', 'approve'],
    },
    'manage_security': {
        'title': 'مركز الأمان والأجهزة وأجهزة التطوير',
        'web_path': 'القائمة الجانبية > الإدارة > مركز الأمان (/admin-panel/security/)',
        'flutter_tab': 'تبويب: الأمن والسلوك',
        'buttons': 'تبويبات الأجهزة / المخاطر / الأحداث / الحظر، إضافة جهاز تطوير مستثنى، دفن السجلات وتصفير الخطورة، فحص AI، سياسات الأمان',
        'keywords': ['أمان', 'امان', 'جهاز', 'اجهزة', 'أجهزة', 'تطوير', 'دفن', 'خطورة', 'سياسة', 'vpn', 'adb', 'security'],
    },
    'manage_error_reports': {
        'title': 'تقارير الأخطاء التقنية التلقائية',
        'web_path': 'القائمة الجانبية > الإدارة > الأخطاء التقنية (/admin-panel/errors/)',
        'flutter_tab': 'تبويب: الأخطاء التقنية',
        'buttons': 'فلتر غير المعالجة / المعالجة، زر تعليم كمُعالج، زر إغلاق الكل، زر حذف التقرير',
        'keywords': ['خطأ', 'أخطاء', 'اعطال', 'أعطال', 'تقارير', 'errors', 'crash'],
    },
    'manage_support_chat': {
        'title': 'شات الدعم المباشر داخل المنصة',
        'web_path': 'القائمة الجانبية > الدعم الفني > شات الدعم المباشر (/admin-panel/support-chat/)',
        'flutter_tab': 'تبويب: شات الدعم',
        'buttons': 'تصفية مفتوحة/مغلقة، صندوق الرد الفوري، أزرار إغلاق المحادثة / إعادة فتحها',
        'keywords': ['شات الدعم', 'تذاكر', 'محادثات', 'دعم فني', 'دعم مباشر', 'support chat'],
    },
    'manage_support_emails': {
        'title': 'بريد الدعم (Zoho Mail)',
        'web_path': 'القائمة الجانبية > الدعم الفني > بريد الدعم (/admin-panel/support-inbox/)',
        'flutter_tab': 'تبويب: بريد الدعم (Zoho)',
        'buttons': 'فتح تفاصيل الرسالة، زر رد على الرسالة، زر رسالة جديدة، إعدادات الربط (للمالك)',
        'keywords': ['بريد', 'ايميل', 'إيميل', 'إيميلات', 'zoho', 'زوهو', 'email', 'mail'],
    },
    'send_notifications': {
        'title': 'إرسال الإشعارات المخصصة (FCM وداخل التطبيق)',
        'web_path': 'القائمة الجانبية > الدعم الفني > إرسال إشعارات (/admin-panel/notifications/)',
        'flutter_tab': 'تبويب: إرسال إشعارات',
        'buttons': 'اختيار الفئة المستهدفة أو مستخدمين محددين، معاينة العدد، كتابة العنوان والنص والرابط، زر إرسال الإشعار',
        'keywords': ['اشعار', 'إشعار', 'اشعارات', 'تنبيه', 'notifications', 'fcm'],
    },
    'view_finance': {
        'title': 'التقارير المالية وعمولة المنصة ومدفوعات الطلاب',
        'web_path': 'القائمة الجانبية > المالية والباقات > التقارير المالية ومدفوعات الطلاب (/admin-panel/finance/)',
        'flutter_tab': 'تبويب: الماليات والإيصالات (أو بطاقة تعديل نسبة العمولة في الإحصاءات)',
        'buttons': 'ملخص الإيرادات، تعديل نسبة عمولة المنصة، قائمة مدفوعات الحزم',
        'keywords': ['مالية', 'ماليات', 'ايرادات', 'إيرادات', 'عمولة', 'أرباح', 'مدفوعات', 'finance', 'commission'],
    },
    'manage_withdrawals': {
        'title': 'مراجعة وطلبات سحب المعلمين',
        'web_path': 'القائمة الجانبية > المالية والباقات > طلبات السحب (/admin-panel/finance/withdrawals/)',
        'flutter_tab': 'تبويب: الماليات والإيصالات > قسم طلبات السحب',
        'buttons': 'زر تأكيد التحويل (دفع)، زر رفض مع سبب وإعادة الرصيد لمحفظة المعلم',
        'keywords': ['سحب', 'طلبات سحب', 'محفظة المعلم', 'تحويل', 'withdraw'],
    },
    'manage_manual_payments': {
        'title': 'طلبات الدفع اليدوي والإيصالات',
        'web_path': 'القائمة الجانبية > المالية والباقات > الدفع اليدوي (/admin-panel/finance/manual-payments/)',
        'flutter_tab': 'تبويب: الماليات والإيصالات > قسم الدفع اليدوي',
        'buttons': 'معاينة صورة الإيصال، زر قبول وتفعيل، زر رفض',
        'keywords': ['دفع يدوي', 'ايصال', 'إيصال', 'تحويل يدوي', 'فودافون كاش', 'انستاباي', 'manual'],
    },
    'manage_content': {
        'title': 'مركز المحتوى والمجموعات والباقات',
        'web_path': 'القائمة الجانبية > المالية والباقات > المجموعات والمحتوى (/admin-panel/content-hub/)',
        'flutter_tab': 'تبويب: المحتوى والمجموعات',
        'buttons': 'استعراض المعلمين والمجموعات والباقات، نقل/حذف/تعديل، إدارة أعضاء وشات المجموعات',
        'keywords': ['محتوى', 'مجموعات', 'باقات دراسية', 'محاضرات', 'امتحانات', 'كورسات', 'content'],
    },
    'manage_plans': {
        'title': 'باقات اشتراك المعلمين',
        'web_path': 'القائمة الجانبية > المالية والباقات > باقات الاشتراك (/admin-panel/plans/)',
        'flutter_tab': 'تبويب: الباقات',
        'buttons': 'إضافة باقة، تعديل السعر والحدود، تفعيل كباقة افتراضية، حذف باقة',
        'keywords': ['باقة', 'باقات الاشتراك', 'خطط', 'اسعار المعلمين', 'plans'],
    },
    'manage_curriculum': {
        'title': 'المناهج الدراسية والمواد والوحدات',
        'web_path': 'القائمة الجانبية > المالية والباقات > المناهج الدراسية (/admin-panel/curriculum/)',
        'flutter_tab': 'تبويب: المناهج والمواد',
        'buttons': 'إضافة مادة دراسية، إضافة وحدة، تعديل الدروس، حذف وحدة',
        'keywords': ['منهج', 'مناهج', 'مادة', 'مواد', 'وحدة', 'دروس', 'curriculum', 'subject'],
    },
    'manage_platform_controls': {
        'title': 'الصيانة العامة والجزئية وأزرار وميزات المنصة',
        'web_path': 'القائمة الجانبية > النظام والأمان > الصيانة والتحكم بالميزات (/admin-panel/platform-controls/)',
        'flutter_tab': 'تبويب: الإحصاءات والصيانة (مفتاح الصيانة العام) + شاشة الصيانة والتحكم في الويب',
        'buttons': 'تشغيل/إيقاف الصيانة العامة، صيانة قسم لدور محدد، إيقاف جميع أوضاع الصيانة، إخفاء/تعطيل أزرار المنصة حسب الدور أو المستخدم',
        'keywords': ['صيانة', 'وضع الصيانة', 'أزرار', 'ازرار', 'ميزات', 'اخفاء', 'إخفاء', 'تعطيل', 'maintenance', 'flags'],
    },
    'manage_app_releases': {
        'title': 'إصدارات تطبيق الأندرويد وروابط APK',
        'web_path': 'القائمة الجانبية > النظام والأمان > إصدارات التطبيق و APK (/admin-panel/app-release/)',
        'flutter_tab': 'تبويب: الإحصاءات والصيانة > بطاقة إصدار التطبيق ورابط APK',
        'buttons': 'تحديث رقم الإصدار الأحدث والأدنى، رابط GitHub APK، بصمة SHA-256، خيار التحديث الإجباري',
        'keywords': ['تحديث التطبيق', 'اصدار', 'إصدار', 'apk', 'github', 'sha256', 'release'],
    },
    'manage_staff': {
        'title': 'إدارة فريق المشرفين والصلاحيات الدقيقة',
        'web_path': 'القائمة الجانبية > النظام والأمان > فريق الإدارة (/admin-panel/staff/)',
        'flutter_tab': 'تبويب: فريق الإدارة والسجل > زر إضافة مسؤول وأيقونة تعديل الصلاحيات',
        'buttons': 'إنشاء حساب مسؤول جديد، تعيين مستخدم حالي، تعديل الصلاحيات التفصيلية لكل خانة، حذف من الفريق',
        'keywords': ['مشرف', 'مشرفين', 'ادمن', 'أدمن', 'فريق الادارة', 'صلاحيات', 'تعيين', 'staff', 'permissions'],
    },
    'view_audit_log': {
        'title': 'سجل أحداث النظام (Audit Log)',
        'web_path': 'القائمة الجانبية > النظام والأمان > سجل الأحداث (/admin-panel/audit-log/)',
        'flutter_tab': 'تبويب: فريق الإدارة والسجل > قسم سجل أحداث النظام',
        'buttons': 'فلتر نوع الإجراء، استعراض المنفّذ ووقت التنفيذ وعنوان IP',
        'keywords': ['سجل', 'أحداث', 'احداث', 'audit', 'logs', 'مراقبة'],
    },
}

_ACTION_INTENT_PATTERNS = [
    r'\b(احظر|امسح|احذف|فعل|فعّل|عطل|عطّل|اوقف|أوقف|ابعت|ارسل|أرسل|اعتمد|اقبل|ارفض|غير|غيّر|عدل|عدّل|اضف|أضف|اعمل|نفذ|نفّذ|سوي|سوّي|صفر|صفّر)\b',
    r'\b(ban|unban|delete|remove|disable|enable|toggle|send|approve|reject|update|change|create|execute|run|reset|bury)\b',
    r'(احظرل?ي|امسحل?ي|احذفل?ي|ابعتل?ي|ارسلل?ي|فعّل?لي|وقفلي|عدللي|غيرلي)',
]


def _detect_action_request(question: str) -> bool:
    q = str(question or '').strip().lower()
    if not q:
        return False
    if any(re.search(pat, q, re.IGNORECASE) for pat in _ACTION_INTENT_PATTERNS):
        info_prefixes = ('كيف ', 'فين ', 'أين ', 'وين ', 'ازاي ', 'إزاي ', 'ما هو ', 'ما هي ', 'شرح ', 'مكان ', 'where ', 'how ', 'what ')
        if any(q.startswith(p) for p in info_prefixes):
            return False
        return True
    return False


def _role_display_name(user) -> str:
    if getattr(user, 'is_superuser', False):
        return 'مالك المنصة (Superuser)'
    prof = getattr(user, 'admin_profile', None)
    if prof:
        return prof.get_admin_role_display()
    return 'مسؤول إداري'


def _permitted_entries(perms: dict[str, bool]) -> list[tuple[str, dict[str, Any]]]:
    return [
        (item['key'], LEXIS_SECTION_GUIDES[item['key']])
        for item in ADMIN_PERMISSION_REGISTRY
        if perms.get(item['key']) and item['key'] in LEXIS_SECTION_GUIDES
    ]


def _find_matching_entries(question: str, allowed: list[tuple[str, dict[str, Any]]]) -> list[tuple[str, dict[str, Any]]]:
    q = str(question or '').lower()
    scored: list[tuple[int, str, dict[str, Any]]] = []
    for key, info in allowed:
        score = 0
        for kw in info.get('keywords', []):
            if kw.lower() in q:
                score += max(2, len(kw))
        if info['title'].lower() in q:
            score += 6
        if score > 0:
            scored.append((score, key, info))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [(k, v) for _, k, v in scored[:3]]


def _find_disallowed_match(question: str, perms: dict[str, bool]) -> bool:
    q = str(question or '').lower()
    for item in ADMIN_PERMISSION_REGISTRY:
        key = item['key']
        if perms.get(key):
            continue
        info = LEXIS_SECTION_GUIDES.get(key)
        if not info:
            continue
        if any(kw.lower() in q for kw in info.get('keywords', [])):
            return True
    return False


def _deterministic_lexis_answer(
    user,
    question: str,
    perms: dict[str, bool],
    allowed: list[tuple[str, dict[str, Any]]],
    current_path: str,
    refused_action: bool,
) -> str:
    matches = _find_matching_entries(question, allowed)
    has_disallowed = _find_disallowed_match(question, perms)

    lines: list[str] = []
    if refused_action:
        lines.append(
            'أنا «ليكسيس» (Lexis)، المساعد الإداري الإرشادي للقراءة فقط. لا أستطيع تنفيذ أي أوامر أو تعديل أي بيانات أو أزرار نيابةً عنك.'
        )

    if matches:
        lines.append('بحسب صلاحيات حسابك الحالية، يمكنك الوصول إلى ما طلبته عبر المسارات التالية:')
        for _, info in matches:
            lines.append(
                f"• {info['title']}:\n"
                f"  - في لوحة الويب: {info['web_path']}\n"
                f"  - في التطبيق: {info['flutter_tab']}\n"
                f"  - الأدوات والأزرار المتاحة: {info['buttons']}"
            )
    elif has_disallowed:
        lines.append(
            'تنبيه صلاحيات: القسم أو الإجراء الذي تسأل عنه غير مدرج ضمن صلاحيات حسابك الإداري الحالية، لذا لا يُعرض في قائمتك ولا أستطيع توجيهك إليه. راجع مالك المنصة عند الحاجة لصلاحية إضافية.'
        )
    else:
        role_label = _role_display_name(user)
        lines.append(f'أنا «ليكسيس» (Lexis) — مساعدك الإرشادي الصارم للقراءة فقط. دورك الحالي: {role_label}.')
        if current_path:
            lines.append(f'أنت تتصفح حالياً المسار: {current_path}.')
        lines.append('الأقسام المتاحة في نطاق صلاحياتك الحالية:')
        for _, info in allowed[:8]:
            lines.append(f"• {info['title']} ({info['web_path']} | {info['flutter_tab']})")
        if len(allowed) > 8:
            lines.append(f'• بالإضافة إلى {len(allowed) - 8} أقسام أخرى ضمن صلاحياتك — اذكر اسم الشاشة أو الزر الذي تبحث عنه وسأدلك عليه بدقة.')

    return '\n'.join(lines).strip()


def _call_lexis_llm(
    user,
    question: str,
    allowed: list[tuple[str, dict[str, Any]]],
    current_path: str,
    ai_cfg: dict[str, Any],
) -> str:
    allowed_catalog = [
        {
            'key': k,
            'title': v['title'],
            'web_path': v['web_path'],
            'flutter_tab': v['flutter_tab'],
            'buttons': v['buttons'],
        }
        for k, v in allowed
    ]
    system_prompt = (
        'اسمك «ليكسيس» (Lexis). أنت المساعد الإداري الصارم للقراءة فقط في منصة تعلّم.\n'
        'القواعد الصارمة غير القابلة للكسر:\n'
        '1. دورك إرشادي ومعلوماتي فقط (Read-Only): ممنوع منعاً باتاً تنفيذ أي إجراء أو أوامر أو تعديلات، وإذا طلب منك المشرف تنفيذ أي فعل فارفض بلباقة وحزم واشرح فقط مكان الزر يدوياً إن كان ضمن صلاحياته.\n'
        '2. التزم حصراً بقائمة الأقسام المصرح بها للمشرف الحالي المرفقة أدناه؛ لا تذكر ولا تلمّح لأي قسم أو زر غير موجود في قائمته المصرح بها.\n'
        '3. إذا سأل عن قسم أو زر خارج قائمته المصرح بها، أبلغه بوضوح وحزم أن ذلك خارج نطاق صلاحياته الحالية.\n'
        '4. أجب بالعربية الفصحى الواضحة والمختصرة والمنظمة، واذكر المسار الدقيق في الويب والتطبيق واسم الزر.\n'
        f'دور المشرف الحالي: {_role_display_name(user)}\n'
        f'المسار الحالي: {current_path or "غير محدد"}\n'
        f'الأقسام المصرح بها حصراً:\n{json.dumps(allowed_catalog, ensure_ascii=False)}'
    )

    api_key = ai_cfg['api_key']
    provider = ai_cfg['provider']
    model = ai_cfg['model']

    if provider == 'gemini':
        safe_model = urllib.parse.quote(model or 'gemini-2.5-flash', safe='.-_')
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{safe_model}:generateContent?key={urllib.parse.quote(api_key)}"
        body = {
            'contents': [
                {
                    'role': 'user',
                    'parts': [{'text': f"{system_prompt}\n\nسؤال المشرف:\n{question}"}],
                }
            ],
            'generationConfig': {
                'temperature': 0.15,
                'maxOutputTokens': 600,
            },
        }
        headers = {'Content-Type': 'application/json'}
    else:
        if provider == 'groq':
            url = 'https://api.groq.com/openai/v1/chat/completions'
            default_m = 'llama-3.3-70b-versatile'
        elif provider == 'deepseek':
            url = 'https://api.deepseek.com/chat/completions'
            default_m = 'deepseek-chat'
        else:
            url = 'https://api.openai.com/v1/chat/completions'
            default_m = 'gpt-4o-mini'
        chosen_model = model if (model and not model.startswith('gemini')) else default_m
        body = {
            'model': chosen_model,
            'temperature': 0.15,
            'max_tokens': 600,
            'messages': [
                {'role': 'system', 'content': system_prompt},
                {'role': 'user', 'content': question},
            ],
        }
        headers = {
            'Content-Type': 'application/json',
            'Authorization': f'Bearer {api_key}',
        }

    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode('utf-8'),
        headers=headers,
        method='POST',
    )
    with urllib.request.urlopen(req, timeout=12) as resp:
        raw_resp = json.loads(resp.read().decode('utf-8'))

    if provider == 'gemini':
        text_out = (
            raw_resp.get('candidates', [{}])[0]
            .get('content', {})
            .get('parts', [{}])[0]
            .get('text', '')
        )
    else:
        text_out = (
            raw_resp.get('choices', [{}])[0]
            .get('message', {})
            .get('content', '')
        )
    return str(text_out or '').strip()


def ask_lexis(user, question: str, current_path: str = '') -> dict[str, Any]:
    """الاستعلام من المساعد ليكسيس بدون أي تعديل على البيانات وبحدود صلاحيات الأدمن الحالي."""
    clean_question = str(question or '').strip()
    perms = get_user_admin_permissions(user)
    allowed = _permitted_entries(perms)
    refused_action = _detect_action_request(clean_question)

    if not allowed:
        return {
            'assistant_name': 'ليكسيس (Lexis)',
            'read_only': True,
            'used_ai': False,
            'refused_action': refused_action,
            'role_label': _role_display_name(user),
            'allowed_sections': [],
            'answer': 'لا توجد أي صلاحيات إدارية فعالة لهذا الحساب حالياً. يرجى مراجعة مالك المنصة.',
        }

    if not clean_question:
        return {
            'assistant_name': 'ليكسيس (Lexis)',
            'read_only': True,
            'used_ai': False,
            'refused_action': False,
            'role_label': _role_display_name(user),
            'allowed_sections': [v['title'] for _, v in allowed],
            'answer': _deterministic_lexis_answer(user, '', perms, allowed, current_path, False),
        }

    used_ai = False
    answer = ''
    if not refused_action and not _find_disallowed_match(clean_question, perms):
        try:
            from api_v1.services.security_engine.ai_audit import get_effective_ai_config
            ai_cfg = get_effective_ai_config()
            if ai_cfg.get('configured') and ai_cfg.get('api_key'):
                answer = _call_lexis_llm(user, clean_question, allowed, current_path, ai_cfg)
                used_ai = bool(answer)
        except Exception:
            used_ai = False
            answer = ''

    if not answer:
        answer = _deterministic_lexis_answer(
            user=user,
            question=clean_question,
            perms=perms,
            allowed=allowed,
            current_path=current_path,
            refused_action=refused_action,
        )

    return {
        'assistant_name': 'ليكسيس (Lexis)',
        'read_only': True,
        'used_ai': used_ai,
        'refused_action': refused_action,
        'role_label': _role_display_name(user),
        'allowed_sections': [v['title'] for _, v in allowed],
        'answer': answer,
    }
