"""ta3alm_project.middleware.platform
Extracted from ta3alm_project/middleware.py.
"""

from django.shortcuts import render
from django.http import JsonResponse
from core.models import SiteSetting


class MaintenanceMiddleware:
    """
    يُظهر صفحة الصيانة لغير المشرفين عند تفعيل وضع الصيانة العام أو وضع الصيانة لقسم/نوع مستخدم/مستخدم محدد،
    كما يمنع الوصول إلى الصفحات المرتبطة بميزات أو أزرار تم إيقافها للمستخدم الحالي.
    """
    ALLOWED_PREFIXES = (
        '/admin/',
        '/admin-panel/',
        '/accounts/login/',
        '/accounts/logout/',
        '/accounts/google/',
        '/accounts/password/',
        '/static/',
        '/media/',
        '/.well-known/',
    )

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # استثناء الـ API endpoints (يعالجها ApiSecurityAndActivityAuditMiddleware)
        if request.path.startswith(('/api/', '/teacher/api/')):
            return self.get_response(request)

        # التعامل مع بادئة اللغة (مثال: /ar/admin/)
        path = request.path
        if path.startswith('/ar/') or path.startswith('/en/'):
            path = path[3:]

        # الصفحات المسموح بها دائماً
        if any(path.startswith(p) for p in self.ALLOWED_PREFIXES):
            return self.get_response(request)

        user = request.user if getattr(request.user, 'is_authenticated', False) else None
        try:
            from core.services.platform_controls import (
                evaluate_feature_for_request,
                evaluate_maintenance_for_request,
                is_admin_exempt,
            )
            if is_admin_exempt(user):
                return self.get_response(request)

            maint_block = evaluate_maintenance_for_request(request, user=user)
            if maint_block is not None:
                gate = {
                    'boot_allowed': False,
                    'code': maint_block['code'],
                    'title': maint_block['title'],
                    'message': maint_block['message'],
                    'hardware_id': '',
                    'can_admin_login': False,
                }
                if maint_block['code'] == 'MAINTENANCE_MODE':
                    try:
                        from api_v1.device_security_service import evaluate_boot_security_gate
                        gate = evaluate_boot_security_gate(request, user=user)
                    except Exception:
                        pass
                return render(request, 'core/security_boot_gate.html', {'gate': gate}, status=503)

            feat_block = evaluate_feature_for_request(request, user=user)
            if feat_block is not None:
                gate = {
                    'boot_allowed': False,
                    'code': 'FEATURE_DISABLED',
                    'title': feat_block['title'],
                    'message': feat_block['message'],
                    'hardware_id': '',
                    'can_admin_login': False,
                }
                return render(request, 'core/security_boot_gate.html', {'gate': gate}, status=403)
        except Exception:
            pass

        return self.get_response(request)


class AppVersionEnforcementMiddleware:
    """
    يمنع نسخ تطبيق الأندرويد القديمة (أقل من الحد المطلوب في SiteSetting) من استخدام الـ API
    ويعيد استجابة 426 Upgrade Required مع بيانات التحديث الإجباري ورابط APK.
    """
    EXEMPT_API_PREFIXES = (
        '/api/v1/public/metadata/',
        '/api/v1/public/app-version/',
        '/api/v1/public/app-update/download/',
        '/api/v1/schema/',
        '/api/v1/docs/',
    )

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if not request.path.startswith('/api/v1/'):
            return self.get_response(request)

        if any(request.path.startswith(prefix) for prefix in self.EXEMPT_API_PREFIXES):
            return self.get_response(request)

        raw_build = str(request.META.get('HTTP_X_APP_BUILD', '')).strip()
        if not raw_build or not raw_build.isdigit():
            return self.get_response(request)

        client_build = int(raw_build)
        try:
            site_settings = SiteSetting.load()
            min_required = site_settings.get_effective_min_version_code()
        except Exception:
            return self.get_response(request)

        if client_build < min_required:
            payload = {
                'error': 'يتوفر تحديث إجباري جديد للتطبيق. يرجى تنزيل وتثبيت أحدث إصدار للمتابعة.',
                'code': 'APP_UPDATE_REQUIRED',
                'app_update': site_settings.build_app_update_payload(
                    request=request,
                    client_version_code=client_build,
                ),
            }
            return JsonResponse(payload, status=426)

        return self.get_response(request)
