"""api_v1.views.admin.platform_controls
إدارة وضع الصيانة التفصيلي وأزرار المنصة والتخصيص الفردي عبر REST API.
"""
from __future__ import annotations

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.shortcuts import get_object_or_404
from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView

from api_v1.permissions import HasAdminPermission
from core.models import UserAccessOverride
from core.services.platform_controls import (
    get_admin_controls_snapshot,
    save_feature_flags_settings,
    save_maintenance_settings,
    save_user_override_settings,
)

User = get_user_model()


class AdminPlatformControlsAPIView(APIView):
    """التحكم الكامل في وضع الصيانة الجزئي/الفئوي وأزرار وميزات المنصة (عام / دور / مستخدم)."""
    permission_classes = [HasAdminPermission]
    required_admin_permission = 'manage_platform_controls'

    def get(self, request):
        raw_uid = str(request.query_params.get('user_id') or '').strip()
        target_user = User.objects.filter(pk=int(raw_uid)).first() if raw_uid.isdigit() else None
        return Response(get_admin_controls_snapshot(target_user=target_user), status=status.HTTP_200_OK)

    def post(self, request):
        action = str(request.data.get('action') or '').strip()

        if action == 'save_maintenance':
            maint = save_maintenance_settings(
                global_enabled=bool(request.data.get('global_enabled')),
                global_roles=request.data.get('global_roles'),
                global_message=str(request.data.get('global_message') or ''),
                sections_payload=request.data.get('sections'),
            )
            return Response(
                {'message': 'تم تحديث إعدادات الصيانة بنجاح.', 'maintenance': maint},
                status=status.HTTP_200_OK,
            )

        if action == 'save_features':
            scope = str(request.data.get('scope') or 'global').strip()
            flags = request.data.get('flags')
            if not isinstance(flags, dict):
                return Response({'error': 'حقل flags يجب أن يكون كائناً.'}, status=status.HTTP_400_BAD_REQUEST)
            try:
                fcfg = save_feature_flags_settings(scope=scope, flags=flags)
            except ValueError:
                return Response({'error': 'نطاق غير صالح (scope).'}, status=status.HTTP_400_BAD_REQUEST)
            return Response(
                {'message': 'تم حفظ إعدادات الأزرار والميزات بنجاح.', 'feature_flags': fcfg},
                status=status.HTTP_200_OK,
            )

        if action == 'save_user_override':
            user_id = request.data.get('user_id')
            target = get_object_or_404(User, id=user_id)
            ov = save_user_override_settings(
                target,
                feature_overrides=request.data.get('feature_overrides') or {},
                maintenance_sections=request.data.get('maintenance_sections') or {},
                notes=str(request.data.get('notes') or ''),
            )
            return Response(
                {
                    'message': 'تم حفظ التخصيص الفردي للمستخدم.',
                    'user_id': ov.user_id,
                    'snapshot': get_admin_controls_snapshot(target_user=target)['user_override'],
                },
                status=status.HTTP_200_OK,
            )

        if action == 'clear_user_override':
            user_id = request.data.get('user_id')
            target = get_object_or_404(User, id=user_id)
            UserAccessOverride.objects.filter(user_id=target.id).delete()
            cache.delete(UserAccessOverride.cache_key_for(target.id))
            return Response({'message': 'تم إلغاء التخصيص الفردي للمستخدم.'}, status=status.HTTP_200_OK)

        if action == 'reset_chat_mute':
            user_id = request.data.get('user_id')
            target = get_object_or_404(User, id=user_id)
            target.chat_violation_count = 0
            target.chat_muted_until = None
            target.save(update_fields=['chat_violation_count', 'chat_muted_until'])
            return Response({'message': 'تم فك كتم الشات وتصفير المخالفات عن المستخدم.'}, status=status.HTTP_200_OK)

        return Response({'error': 'إجراء غير معروف.'}, status=status.HTTP_400_BAD_REQUEST)
