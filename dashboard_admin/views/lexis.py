"""dashboard_admin.views.lexis
نقطة اتصال المساعد الإداري الإرشادي للقراءة فقط «ليكسيس» (Lexis).
"""
from __future__ import annotations

import json

from django.http import JsonResponse

from dashboard_admin.decorators import admin_required
from dashboard_admin.services.lexis_ai import ask_lexis


@admin_required
def lexis_ask(request):
    if request.method != 'POST':
        return JsonResponse({'ok': False, 'message': 'طريقة الطلب غير مدعومة.'}, status=405)

    question = ''
    current_path = ''
    if request.content_type and 'application/json' in request.content_type:
        try:
            payload = json.loads(request.body.decode('utf-8') or '{}')
            if isinstance(payload, dict):
                question = str(payload.get('question') or '')
                current_path = str(payload.get('current_path') or '')
        except Exception:
            return JsonResponse({'ok': False, 'message': 'صيغة JSON غير صالحة.'}, status=400)
    else:
        question = str(request.POST.get('question') or '')
        current_path = str(request.POST.get('current_path') or '')

    result = ask_lexis(request.user, question=question, current_path=current_path)
    return JsonResponse({'ok': True, **result})
