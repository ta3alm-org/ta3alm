"""api_v1.views.admin.lexis
نقطة API للمساعد الإداري الصارم للقراءة فقط «ليكسيس» (Lexis).
"""
from __future__ import annotations

from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from api_v1.permissions import IsPlatformAdmin
from dashboard_admin.services.lexis_ai import ask_lexis


class AdminLexisAskAPIView(APIView):
    """المساعد الإرشادي للقراءة فقط «ليكسيس» لإرشاد المشرفين داخل حدود صلاحياتهم."""
    permission_classes = [IsAuthenticated, IsPlatformAdmin]

    def post(self, request):
        question = str(request.data.get('question') or '').strip()
        current_path = str(request.data.get('current_path') or '').strip()
        result = ask_lexis(request.user, question=question, current_path=current_path)
        return Response(result)
