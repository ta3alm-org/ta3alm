"""api_v1.views.admin.support
Extracted from api_v1/views_admin.py.
"""

from email.utils import parseaddr
import html as html_lib
import re

from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from core.notifications_service import maybe_notify_zoho_inbox
from dashboard_admin.models import ZohoMailConfig
from services.zoho_mail_service import ZohoMailService
from api_v1.permissions import HasAdminPermission


def _clean_email_addr(raw_addr: str) -> str:
    unescaped = html_lib.unescape(str(raw_addr or '').strip())
    _, email_addr = parseaddr(unescaped)
    return (email_addr or unescaped).strip()


def _html_to_readable_text(raw_html: str) -> str:
    txt = str(raw_html or '')
    txt = re.sub(r'<(style|script|head)[^>]*>.*?</\1>', ' ', txt, flags=re.IGNORECASE | re.DOTALL)
    txt = re.sub(r'<br\s*/?>', '\n', txt, flags=re.IGNORECASE)
    txt = re.sub(r'</(p|div|li|tr|h[1-6])>', '\n', txt, flags=re.IGNORECASE)
    txt = re.sub(r'<[^>]+>', ' ', txt)
    txt = html_lib.unescape(txt)
    lines = [re.sub(r'[ \t]+', ' ', ln).strip() for ln in txt.splitlines()]
    return '\n'.join(ln for ln in lines if ln).strip()


class AdminSupportInboxAPIView(APIView):
    """بريد الدعم الفني (Zoho Mail REST API) وإعدادات الربط."""
    permission_classes = [IsAuthenticated, HasAdminPermission]
    required_admin_permission = 'manage_support_emails'

    def get(self, request):
        config = ZohoMailConfig.load()
        service = ZohoMailService(config=config)
        message_id = request.query_params.get('message_id', '').strip()
        folder_id = request.query_params.get('folder_id')

        if message_id and service.is_connected():
            try:
                content_data = service.get_message_content(message_id, folder_id=folder_id)
                inner = content_data.get('data') if isinstance(content_data, dict) else None
                detail_obj = dict(inner) if isinstance(inner, dict) else (dict(content_data) if isinstance(content_data, dict) else {})
                raw_html = str(detail_obj.get('content') or detail_obj.get('summary') or '')
                content_text = _html_to_readable_text(raw_html)
                from_raw = str(detail_obj.get('fromAddress') or detail_obj.get('sender') or '')
                detail_obj['messageId'] = str(detail_obj.get('messageId') or message_id)
                detail_obj['content_html'] = raw_html
                detail_obj['content_text'] = content_text
                detail_obj['content'] = content_text or raw_html
                detail_obj['replyToEmail'] = _clean_email_addr(from_raw)
                return Response({'message_detail': detail_obj})
            except Exception as exc:
                return Response({'error': f'تعذر جلب محتوى الرسالة: {exc}'}, status=status.HTTP_400_BAD_REQUEST)

        messages_list = []
        error_message = None
        if service.is_connected():
            q = request.query_params.get('q', '').strip()
            try:
                res = service.list_messages(limit=25, search_key=q or None)
                raw = res.get('data', []) if isinstance(res, dict) else []
                maybe_notify_zoho_inbox(raw)
                for m in raw:
                    from_raw = m.get('fromAddress', '')
                    messages_list.append({
                        'messageId': str(m.get('messageId', '')),
                        'folderId': str(m.get('folderId', '')),
                        'fromAddress': html_lib.unescape(str(from_raw or '')),
                        'replyToEmail': _clean_email_addr(from_raw),
                        'sender': html_lib.unescape(str(m.get('sender') or from_raw or '')),
                        'subject': html_lib.unescape(str(m.get('subject') or '(بدون عنوان)')),
                        'summary': _html_to_readable_text(m.get('summary', '')),
                        'receivedTime': m.get('formatted_date', ''),
                        'isRead': m.get('isRead', m.get('status') == '1'),
                    })
            except Exception as exc:
                error_message = str(exc)

        return Response({
            'is_configured': service.is_configured(),
            'is_connected': service.is_connected(),
            'support_email': service.support_email,
            'account_id': config.get_effective_account_id(),
            'api_domain': config.zoho_api_url,
            'accounts_domain': config.zoho_accounts_url,
            'client_id': config.get_effective_client_id(),
            'messages': messages_list,
            'error_message': error_message,
        })

    def post(self, request):
        config = ZohoMailConfig.load()
        service = ZohoMailService(config=config)
        action = request.data.get('action')

        if action == 'save_settings':
            if not request.user.is_superuser:
                return Response({'error': 'إعدادات الربط متاحة للمالك فقط.'}, status=status.HTTP_403_FORBIDDEN)
            config.support_email = str(request.data.get('support_email', config.support_email)).strip() or 'support@ta3alm.online'
            api_url = request.data.get('zoho_api_url') or request.data.get('api_domain') or config.zoho_api_url
            accounts_url = request.data.get('zoho_accounts_url') or request.data.get('accounts_domain') or config.zoho_accounts_url
            config.zoho_api_url = str(api_url).strip() or 'https://mail.zoho.com/api'
            config.zoho_accounts_url = str(accounts_url).strip() or 'https://accounts.zoho.com'
            config.client_id = str(request.data.get('client_id', config.client_id)).strip()
            client_secret = str(request.data.get('client_secret', '')).strip()
            if client_secret:
                config.client_secret = client_secret
            refresh_token = str(request.data.get('refresh_token', '')).strip()
            if refresh_token:
                config.refresh_token = refresh_token
                config.access_token = ''
            account_id = str(request.data.get('account_id', '')).strip()
            if account_id:
                config.account_id = account_id
            config.save()
            return Response({'message': 'تم حفظ إعدادات بريد الدعم Zoho بنجاح.'})

        if not service.is_connected():
            return Response({'error': 'بريد الدعم Zoho غير مربوط حالياً.'}, status=status.HTTP_400_BAD_REQUEST)

        to_address = _clean_email_addr(str(request.data.get('to_address') or request.data.get('to_email') or '').strip())
        subject = str(request.data.get('subject', '')).strip()
        body_text = str(request.data.get('body') or request.data.get('content') or '').strip()
        reply_message_id = str(request.data.get('message_id') or '').strip()

        if not to_address or not body_text:
            return Response({'error': 'يرجى إدخال البريد المرسل إليه ونص الرسالة.'}, status=status.HTTP_400_BAD_REQUEST)

        try:
            escaped_body = html_lib.escape(body_text).replace('\n', '<br>')
            body_html = f'<div dir="rtl" style="font-family:Cairo,Tahoma,sans-serif;font-size:15px;line-height:1.8;">{escaped_body}</div>'
            if reply_message_id or action == 'reply':
                service.send_reply(
                    to_email=to_address,
                    subject=subject or 'Re: الدعم الفني - منصة تعلّم',
                    content=body_html,
                    message_id=reply_message_id or None,
                )
            else:
                service.compose_new_message(
                    to_email=to_address,
                    subject=subject or 'رسالة من الدعم الفني - منصة تعلّم',
                    content=body_html,
                )
            return Response({'message': f'تم إرسال الرسالة إلى {to_address} بنجاح.'})
        except Exception as exc:
            return Response({'error': f'فشل إرسال البريد: {exc}'}, status=status.HTTP_400_BAD_REQUEST)
