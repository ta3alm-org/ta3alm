"""
api_v1/tests_new_features.py
اختبارات الميزات الجديدة: إجبارية النوع + بوابة القدامى، الشات الجماعي الموحد، صلاحية الأدمن الشاملة ومركز المحتوى، وتنقية الواجهة من التعليقات.
"""
from datetime import timedelta
import tempfile

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.http import HttpResponse
from django.test import Client, RequestFactory, TestCase, override_settings
from django.utils import timezone
from rest_framework import status
from rest_framework.test import APIClient

from accounts.models import EmailVerification, StudentProfile
from api_v1.authentication import generate_jwt_pair
from api_v1.models import DeviceBlock
from api_v1.video_security import unseal_video_reference
from core.models import SiteSetting, Subject, SupportMessage, SupportThread, UserAccessOverride
from core.profanity_filter import detect_profanity
from core.services.platform_controls import (
    save_feature_flags_settings,
    save_maintenance_settings,
    save_user_override_settings,
)
from students.models import Enrollment
from ta3alm_project.middleware.web_device import FrontendHardeningMiddleware
from teachers.models import CoursePackage, Group, GroupChatMessage, Lecture, SubscriptionPlan, TeacherProfile, VideoCode

User = get_user_model()


class NewFeaturesTestSuite(TestCase):
    def setUp(self):
        cache.clear()
        self.client = APIClient()
        self.subject = Subject.objects.create(name='الكيمياء')
        self.plan = SubscriptionPlan.objects.create(
            name='الباقة الأساسية',
            price=100,
            student_limit=100,
            group_limit=1,
            assistant_limit=1,
            allow_online_packages=True,
            is_default=True,
        )

        self.admin_user = User.objects.create_user(
            username='admin_hub',
            email='admin_hub@ta3alm.online',
            password='AdminPassword123!',
            first_name='أدمن',
            last_name='الشامل',
            phone='01000000099',
            role='admin',
            is_staff=True,
            is_superuser=True,
        )

        self.teacher_user = User.objects.create_user(
            username='teacher_hub',
            email='teacher_hub@ta3alm.online',
            password='TeacherPassword123!',
            first_name='أحمد',
            last_name='عادل',
            phone='01011111199',
            gender='male',
            role='teacher',
        )
        EmailVerification.objects.create(
            user=self.teacher_user,
            code='111111',
            is_verified=True,
            expires_at=timezone.now() + timedelta(days=1),
        )
        self.teacher_profile = TeacherProfile.objects.create(
            user=self.teacher_user,
            subject=self.subject,
            subscription_end_date=timezone.now() + timedelta(days=30),
            current_plan=self.plan,
            is_approved=True,
        )

        self.student_user = User.objects.create_user(
            username='student_hub',
            email='student_hub@ta3alm.online',
            password='StudentPassword123!',
            first_name='كريم',
            last_name='سالم',
            phone='01022222299',
            custom_id='S990001',
            national_id='30501010109999',
            gender=None,
            role='student',
        )
        EmailVerification.objects.create(
            user=self.student_user,
            code='222222',
            is_verified=True,
            expires_at=timezone.now() + timedelta(days=1),
        )
        self.student_profile = StudentProfile.objects.create(
            user=self.student_user,
            parent_phone='01099999998',
        )

        self.outsider_user = User.objects.create_user(
            username='outsider_hub',
            email='outsider_hub@ta3alm.online',
            password='StudentPassword123!',
            first_name='سارة',
            last_name='محمود',
            phone='01033333399',
            custom_id='S990002',
            national_id='30501010108888',
            gender='female',
            role='student',
        )
        EmailVerification.objects.create(
            user=self.outsider_user,
            code='333333',
            is_verified=True,
            expires_at=timezone.now() + timedelta(days=1),
        )
        self.outsider_profile = StudentProfile.objects.create(
            user=self.outsider_user,
            parent_phone='01088888887',
        )

        self.group = Group.objects.create(
            teacher=self.teacher_profile,
            name='مجموعة الكيمياء المتقدمة',
            grade='3_sec',
        )
        Enrollment.objects.create(
            student=self.student_profile,
            group=self.group,
            is_active=True,
        )
        self.package = CoursePackage.objects.create(
            teacher=self.teacher_profile,
            title='حزمة المراجعة',
            grade='3_sec',
            price=150,
            is_active=True,
        )

    def _auth_header(self, user):
        tokens = generate_jwt_pair(user)
        return {'HTTP_AUTHORIZATION': f"Bearer {tokens['access']}"}

    def test_gender_required_on_register_and_legacy_gate(self):
        # تسجيل بدون النوع يُرفض
        res_bad = self.client.post('/api/v1/auth/register/', {
            'full_name': 'طالب جديد',
            'email': 'no_gender@ta3alm.online',
            'phone': '01077777777',
            'password': 'Password123!',
            'role': 'student',
        }, format='json')
        self.assertEqual(res_bad.status_code, status.HTTP_400_BAD_REQUEST)

        # تسجيل بنوع صحيح يُقبل
        res_ok = self.client.post('/api/v1/auth/register/', {
            'full_name': 'طالبة جديدة',
            'email': 'female_new@ta3alm.online',
            'phone': '01077777778',
            'gender': 'female',
            'password': 'Password123!',
            'role': 'student',
        }, format='json')
        self.assertEqual(res_ok.status_code, status.HTTP_201_CREATED)
        self.assertEqual(res_ok.data['user']['gender'], 'female')
        self.assertFalse(res_ok.data['user']['requires_gender'])

        # مستخدم قديم بدون النوع: /auth/me/ يعيد requires_gender=True ويقبل PATCH
        legacy_hdr = self._auth_header(self.student_user)
        me_res = self.client.get('/api/v1/auth/me/', **legacy_hdr)
        self.assertEqual(me_res.status_code, status.HTTP_200_OK)
        self.assertTrue(me_res.data['requires_gender'])

        patch_res = self.client.patch('/api/v1/auth/me/', {'gender': 'male'}, format='json', **legacy_hdr)
        self.assertEqual(patch_res.status_code, status.HTTP_200_OK)
        self.student_user.refresh_from_db()
        self.assertEqual(self.student_user.gender, 'male')
        self.assertFalse(self.student_user.requires_gender_selection())

    @override_settings(ENFORCE_GENDER_MIDDLEWARE_IN_TESTS=True)
    def test_gender_completion_middleware_redirects_legacy_non_admin(self):
        web_client = Client()
        web_client.force_login(self.student_user)
        resp = web_client.get('/ar/')
        self.assertEqual(resp.status_code, 302)
        self.assertIn('complete-gender', resp['Location'])

        post_resp = web_client.post('/ar/complete-gender/', {'gender': 'male'})
        self.assertEqual(post_resp.status_code, 302)
        self.student_user.refresh_from_db()
        self.assertEqual(self.student_user.gender, 'male')

        # الأدمن لا يتم تحويله لبوابة النوع
        admin_client = Client()
        admin_client.force_login(self.admin_user)
        admin_resp = admin_client.get('/ar/admin-panel/')
        self.assertEqual(admin_resp.status_code, 200)

    def test_group_chat_permissions_lock_pin_and_clear(self):
        student_hdr = self._auth_header(self.student_user)
        teacher_hdr = self._auth_header(self.teacher_user)
        outsider_hdr = self._auth_header(self.outsider_user)
        admin_hdr = self._auth_header(self.admin_user)

        # غير المشترك مرفوض
        r_out = self.client.get(f'/api/v1/groups/{self.group.id}/chat/', **outsider_hdr)
        self.assertEqual(r_out.status_code, status.HTTP_403_FORBIDDEN)

        # الطالب المشترك يرسل رسالة
        r_send = self.client.post(
            f'/api/v1/groups/{self.group.id}/chat/',
            {'body': 'السلام عليكم يا أستاذ'},
            format='json',
            **student_hdr,
        )
        self.assertEqual(r_send.status_code, status.HTTP_201_CREATED)
        msg_id = r_send.data['message']['id']

        # الأدمن يثبت الرسالة ويقفل الشات
        r_pin = self.client.patch(
            f'/api/v1/groups/{self.group.id}/chat/{msg_id}/',
            {},
            format='json',
            **admin_hdr,
        )
        self.assertEqual(r_pin.status_code, status.HTTP_200_OK)
        self.assertTrue(r_pin.data['message']['is_pinned'])

        r_lock = self.client.post(
            f'/api/v1/groups/{self.group.id}/chat/',
            {'action': 'toggle_lock'},
            format='json',
            **teacher_hdr,
        )
        self.assertEqual(r_lock.status_code, status.HTTP_200_OK)
        self.assertTrue(r_lock.data['is_chat_locked'])

        # الطالب لا يستطيع الإرسال أثناء القفل
        r_blocked = self.client.post(
            f'/api/v1/groups/{self.group.id}/chat/',
            {'body': 'رسالة أثناء القفل'},
            format='json',
            **student_hdr,
        )
        self.assertEqual(r_blocked.status_code, status.HTTP_403_FORBIDDEN)

        # المعلم يمسح الشات
        r_clear = self.client.post(
            f'/api/v1/groups/{self.group.id}/chat/',
            {'action': 'clear'},
            format='json',
            **teacher_hdr,
        )
        self.assertEqual(r_clear.status_code, status.HTTP_200_OK)
        self.assertEqual(GroupChatMessage.objects.filter(group=self.group).count(), 0)

    def test_admin_content_hub_and_full_teacher_content_authority(self):
        admin_hdr = self._auth_header(self.admin_user)
        student_hdr = self._auth_header(self.student_user)

        # الطالب ممنوع من مركز إدارة المحتوى
        r_denied = self.client.get('/api/v1/admin/content-hub/', **student_hdr)
        self.assertEqual(r_denied.status_code, status.HTTP_403_FORBIDDEN)

        # الأدمن يستعرض المركز وينشئ مجموعة وحزمة ويدير محتوى أي معلم
        r_hub = self.client.get('/api/v1/admin/content-hub/', **admin_hdr)
        self.assertEqual(r_hub.status_code, status.HTTP_200_OK)
        self.assertGreaterEqual(len(r_hub.data['groups']), 1)

        r_new_g = self.client.post('/api/v1/admin/content-hub/', {
            'action': 'create_group',
            'teacher_id': self.teacher_profile.id,
            'name': 'مجموعة إدارية ثانية',
            'grade': '3_sec',
        }, format='json', **admin_hdr)
        self.assertEqual(r_new_g.status_code, status.HTTP_201_CREATED)
        second_group_id = r_new_g.data['group_id']

        # حتى لو تعدت المجموعة حد الباقة (group_limit=1)، الأدمن يديرها بالكامل
        r_grp_detail = self.client.get(f'/api/v1/teacher/groups/{second_group_id}/', **admin_hdr)
        self.assertEqual(r_grp_detail.status_code, status.HTTP_200_OK)

        r_pkg_detail = self.client.get(f'/api/v1/teacher/packages/{self.package.id}/', **admin_hdr)
        self.assertEqual(r_pkg_detail.status_code, status.HTTP_200_OK)

        # واجهة الويب للإدارة: مركز المحتوى + مساحات العمل
        web_admin = Client()
        web_admin.force_login(self.admin_user)
        self.assertEqual(web_admin.get('/ar/admin-panel/content-hub/').status_code, 200)
        self.assertEqual(web_admin.get(f'/ar/admin-panel/content-hub/groups/{self.group.id}/').status_code, 200)
        self.assertEqual(web_admin.get(f'/ar/admin-panel/content-hub/packages/{self.package.id}/').status_code, 200)

    def test_frontend_hardening_middleware_strips_html_comments(self):
        rf = RequestFactory()
        req = rf.get('/')

        def view(_request):
            return HttpResponse('<html><body><!-- secret comment --><h1>Hello</h1></body></html>', content_type='text/html; charset=utf-8')

        mw = FrontendHardeningMiddleware(view)
        resp = mw(req)
        body = resp.content.decode('utf-8')
        self.assertNotIn('<!--', body)
        self.assertNotIn('secret comment', body)
        self.assertEqual(resp['X-Content-Type-Options'], 'nosniff')

    def test_profanity_filter_catches_obfuscation_and_allows_curriculum_words(self):
        bad_samples = [
            'شرموطة',
            'شَـرْمُـوْطَـة',
            'كـ سـ مـ ك',
            'مـ*ـتـ*ـنـ*ـاك',
            'ششششرمووووطه',
            'fuuuuuck',
            'شرموته',
            'مطناكه',
            'كصمك',
            'كثمك',
            'عرث',
            'كحبه',
            'a7a',
            '5awal',
            '3ars',
            'kosomak',
            'ك0مك',
            'شرم9ط',
            'f.u.c.k',
            'p0rn',
            'b!tch',
        ]
        for sample in bad_samples:
            res = detect_profanity(sample)
            self.assertTrue(res.detected, f'Expected profanity match for: {sample}')

        safe_samples = [
            'عنصر النيكل عنصر انتقالي هام في الكيمياء',
            'قضيب مغناطيسي منتظم',
            'شرح درس لا النافية للجنس في النحو',
            'تحليل المقدار الجبري',
            'موعد السكشن الأول غداً',
            'رسالة مني وعنك في المراجعة',
            'مبارك حفل عرس سعيد',
        ]
        for safe in safe_samples:
            res = detect_profanity(safe)
            self.assertFalse(res.detected, f'False positive on safe curriculum text: {safe} ({res})')

    def test_student_profanity_graduated_3_strikes_and_zero_delivery(self):
        self.student_user.gender = 'male'
        self.student_user.save(update_fields=['gender'])
        student_hdr = self._auth_header(self.student_user)
        install_id = 'test-install-profanity-group-001'

        # المخالفة الأولى: تحذير + قفل الشات 30 دقيقة + عدم وصول الرسالة للشات
        r_s1 = self.client.post(
            f'/api/v1/groups/{self.group.id}/chat/',
            {'body': 'شَـرْمُـوْطَـة'},
            format='json',
            HTTP_X_DEVICE_ID=install_id,
            **student_hdr,
        )
        self.assertEqual(r_s1.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(r_s1.data.get('code'), 'CHAT_PROFANITY_WARN_MUTE')
        self.assertEqual(r_s1.data.get('mute_minutes'), 30)
        self.assertFalse(r_s1.data.get('is_banned'))
        self.assertEqual(GroupChatMessage.objects.filter(group=self.group).count(), 0)

        self.student_user.refresh_from_db()
        self.assertFalse(self.student_user.is_banned)
        self.assertEqual(self.student_user.chat_violation_count, 1)
        self.assertTrue(self.student_user.is_chat_muted())

        # محاولة إرسال رسالة محترمة أثناء الكتم -> مرفوضة بـ CHAT_MUTED
        r_muted = self.client.post(
            f'/api/v1/groups/{self.group.id}/chat/',
            {'body': 'السلام عليكم يا أصدقائي'},
            format='json',
            HTTP_X_DEVICE_ID=install_id,
            **student_hdr,
        )
        self.assertEqual(r_muted.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(r_muted.data.get('code'), 'CHAT_MUTED')
        self.assertEqual(GroupChatMessage.objects.filter(group=self.group).count(), 0)

        # إنهاء فترة الكتم الأولى لمحاكاة انتهاء الـ 30 دقيقة
        self.student_user.chat_muted_until = timezone.now() - timedelta(minutes=1)
        self.student_user.save(update_fields=['chat_muted_until'])

        # المخالفة الثانية: تحذير أخير + قفل الشات 3 ساعات (180 دقيقة) + عدم وصول الرسالة
        r_s2 = self.client.post(
            f'/api/v1/groups/{self.group.id}/chat/',
            {'body': 'كـ سـ مـ ك'},
            format='json',
            HTTP_X_DEVICE_ID=install_id,
            **student_hdr,
        )
        self.assertEqual(r_s2.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(r_s2.data.get('code'), 'CHAT_PROFANITY_WARN_MUTE')
        self.assertEqual(r_s2.data.get('mute_minutes'), 180)
        self.assertFalse(r_s2.data.get('is_banned'))
        self.assertEqual(GroupChatMessage.objects.filter(group=self.group).count(), 0)

        self.student_user.refresh_from_db()
        self.assertEqual(self.student_user.chat_violation_count, 2)
        self.assertGreater(self.student_user.chat_mute_remaining_seconds(), 10000)

        # إنهاء فترة الكتم الثانية لمحاكاة انتهاء الـ 3 ساعات
        self.student_user.chat_muted_until = timezone.now() - timedelta(minutes=1)
        self.student_user.save(update_fields=['chat_muted_until'])

        # المخالفة الثالثة: حظر نهائي للحساب والجهاز + عدم وصول الرسالة
        r_s3 = self.client.post(
            f'/api/v1/groups/{self.group.id}/chat/',
            {'body': 'متناك'},
            format='json',
            HTTP_X_DEVICE_ID=install_id,
            **student_hdr,
        )
        self.assertEqual(r_s3.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(r_s3.data.get('code'), 'DEVICE_BLOCKED')
        self.assertTrue(r_s3.data.get('is_banned'))
        self.assertEqual(GroupChatMessage.objects.filter(group=self.group).count(), 0)

        self.student_user.refresh_from_db()
        self.assertTrue(self.student_user.is_banned)
        self.assertEqual(self.student_user.chat_violation_count, 3)
        self.assertTrue(
            DeviceBlock.objects.filter(installation_id=install_id, is_active=True).exists()
        )

        r_meta = self.client.get(
            '/api/v1/public/metadata/',
            HTTP_X_DEVICE_ID=install_id,
            **student_hdr,
        )
        self.assertEqual(r_meta.status_code, status.HTTP_200_OK)
        self.assertFalse(r_meta.data['boot_gate']['boot_allowed'])

        # التحقق من حارس طبقة النماذج (Defense-in-Depth) في GroupChatMessage و SupportMessage
        clean_student = User.objects.create_user(
            username='student_profanity_model',
            email='stud_prof_model@ta3alm.online',
            password='StudentPassword123!',
            first_name='يوسف',
            last_name='حسين',
            phone='01055554444',
            gender='male',
            role='student',
        )
        with self.assertRaises(ValidationError):
            GroupChatMessage.objects.create(group=self.group, sender=clean_student, body='شرموطة')
        self.assertEqual(GroupChatMessage.objects.filter(group=self.group).count(), 0)

        thread = SupportThread.objects.create(user=clean_student)
        with self.assertRaises(ValidationError):
            SupportMessage.objects.create(thread=thread, sender=clean_student, body='كسمك', is_from_admin=False)
        self.assertEqual(SupportMessage.objects.filter(sender=clean_student).count(), 0)

    def test_account_only_ban_blocks_metadata_boot_gate_and_web_client(self):
        banned_user = User.objects.create_user(
            username='account_banned_only',
            email='acct_ban@ta3alm.online',
            password='StudentPassword123!',
            first_name='كريم',
            last_name='سعيد',
            phone='01077778888',
            gender='male',
            role='student',
            is_banned=True,
        )
        EmailVerification.objects.create(
            user=banned_user,
            code='777777',
            is_verified=True,
            expires_at=timezone.now() + timedelta(days=1),
        )
        hdr = self._auth_header(banned_user)

        r_meta = self.client.get(
            '/api/v1/public/metadata/',
            HTTP_X_DEVICE_ID='clean-device-install-999',
            **hdr,
        )
        self.assertEqual(r_meta.status_code, status.HTTP_200_OK)
        self.assertFalse(r_meta.data['boot_gate']['boot_allowed'])
        self.assertEqual(r_meta.data['boot_gate']['code'], 'ACCOUNT_BANNED')

        web_client = Client()
        web_client.force_login(banned_user)
        web_resp = web_client.get('/ar/')
        self.assertEqual(web_resp.status_code, 403)
        html = web_resp.content.decode('utf-8')
        self.assertIn('هذا الحساب محظور من استخدام المنصة', html)

    def test_apk_download_supports_http_range_partial_content(self):
        with tempfile.TemporaryDirectory() as tmp_media:
            with override_settings(
                MEDIA_ROOT=tmp_media,
                STORAGES={
                    'default': {'BACKEND': 'django.core.files.storage.FileSystemStorage'},
                    'staticfiles': {'BACKEND': 'django.contrib.staticfiles.storage.StaticFilesStorage'},
                },
            ):
                settings_obj = SiteSetting.load()
                apk_bytes = b'PK\x03\x040123456789ABCDEF'
                settings_obj.android_apk_file = SimpleUploadedFile(
                    'ta3alm-test.apk',
                    apk_bytes,
                    content_type='application/vnd.android.package-archive',
                )
                settings_obj.android_apk_url = ''
                settings_obj.save()

                resp = self.client.get('/api/v1/public/app-update/download/', HTTP_RANGE='bytes=0-3')
                self.assertEqual(resp.status_code, 206)
                self.assertEqual(resp['Accept-Ranges'], 'bytes')
                self.assertEqual(resp['Content-Range'], f'bytes 0-3/{len(apk_bytes)}')
                body = b''.join(resp.streaming_content) if getattr(resp, 'streaming', False) else resp.content
                self.assertEqual(body, b'PK\x03\x04')

                head_resp = self.client.head('/api/v1/public/app-update/download/')
                self.assertEqual(head_resp.status_code, 200)
                self.assertEqual(head_resp['Accept-Ranges'], 'bytes')
                self.assertEqual(head_resp['Content-Length'], str(len(apk_bytes)))

    def test_universal_video_link_classification_and_sealed_authorize(self):
        self.student_user.gender = 'male'
        self.student_user.save(update_fields=['gender'])
        hdr = self._auth_header(self.student_user)

        mp4_url = 'https://cdn.example.com/lectures/lesson1.mp4'
        hls_url = 'https://cdn.example.com/hls/lesson2/playlist.m3u8'
        drive_url = 'https://drive.google.com/file/d/1AbCdEfGhIjKlMnOpQrStUvWxYz/view?usp=sharing'
        vimeo_url = 'https://vimeo.com/987654321'
        generic_embed = 'https://iframe.mediadelivery.net/play/1234/abcd-efgh'

        lec_mp4 = Lecture.objects.create(group=self.group, title='MP4 Direct', video_link=mp4_url, is_active=True)
        lec_hls = Lecture.objects.create(group=self.group, title='HLS Direct', video_link=hls_url, is_active=True)
        lec_drive = Lecture.objects.create(group=self.group, title='Drive Lesson', video_link=drive_url, is_active=True)
        lec_vimeo = Lecture.objects.create(group=self.group, title='Vimeo Lesson', video_link=vimeo_url, is_active=True)
        lec_bunny = Lecture.objects.create(group=self.group, title='Bunny Lesson', video_link=generic_embed, is_active=True)

        VideoCode.objects.create(lecture=lec_mp4, code='MP4001', max_views=3)
        VideoCode.objects.create(lecture=lec_hls, code='HLS001', max_views=3)
        VideoCode.objects.create(lecture=lec_drive, code='DRV001', max_views=3)
        VideoCode.objects.create(lecture=lec_vimeo, code='VIM001', max_views=3)
        VideoCode.objects.create(lecture=lec_bunny, code='BNY001', max_views=3)

        r_mp4 = self.client.post(f'/api/v1/videos/{lec_mp4.id}/authorize/', {'code': 'MP4001', 'device_id': 'dev-univ-1'}, **hdr)
        self.assertEqual(r_mp4.status_code, 200)
        self.assertTrue(r_mp4.data['source']['is_native_protected'])
        self.assertEqual(r_mp4.data['source']['source_type'], 'mp4_protected')
        self.assertNotIn(mp4_url, str(r_mp4.data))
        self.assertEqual(
            unseal_video_reference(r_mp4.data['source']['sealed_video_ref'], r_mp4.data['session_id'], r_mp4.data['playback_token']),
            mp4_url,
        )

        r_hls = self.client.post(f'/api/v1/videos/{lec_hls.id}/authorize/', {'code': 'HLS001', 'device_id': 'dev-univ-1'}, **hdr)
        self.assertEqual(r_hls.status_code, 200)
        self.assertTrue(r_hls.data['source']['is_native_protected'])
        self.assertEqual(r_hls.data['source']['source_type'], 'hls_protected')
        self.assertEqual(
            unseal_video_reference(r_hls.data['source']['sealed_video_ref'], r_hls.data['session_id'], r_hls.data['playback_token']),
            hls_url,
        )

        r_drv = self.client.post(f'/api/v1/videos/{lec_drive.id}/authorize/', {'code': 'DRV001', 'device_id': 'dev-univ-1'}, **hdr)
        self.assertEqual(r_drv.status_code, 200)
        self.assertFalse(r_drv.data['source']['is_native_protected'])
        self.assertEqual(r_drv.data['source']['source_type'], 'embedded_shield')
        self.assertNotIn('drive.google.com', str(r_drv.data))
        self.assertEqual(
            unseal_video_reference(r_drv.data['source']['sealed_video_ref'], r_drv.data['session_id'], r_drv.data['playback_token']),
            'https://drive.google.com/file/d/1AbCdEfGhIjKlMnOpQrStUvWxYz/preview',
        )

        r_vim = self.client.post(f'/api/v1/videos/{lec_vimeo.id}/authorize/', {'code': 'VIM001', 'device_id': 'dev-univ-1'}, **hdr)
        self.assertEqual(r_vim.status_code, 200)
        self.assertFalse(r_vim.data['source']['is_native_protected'])
        self.assertEqual(r_vim.data['source']['source_type'], 'embedded_shield')
        self.assertNotIn('vimeo.com', str(r_vim.data))
        self.assertIn(
            'https://player.vimeo.com/video/987654321',
            unseal_video_reference(r_vim.data['source']['sealed_video_ref'], r_vim.data['session_id'], r_vim.data['playback_token']),
        )

        r_bny = self.client.post(f'/api/v1/videos/{lec_bunny.id}/authorize/', {'code': 'BNY001', 'device_id': 'dev-univ-1'}, **hdr)
        self.assertEqual(r_bny.status_code, 200)
        self.assertEqual(r_bny.data['source']['source_type'], 'embedded_shield')
        self.assertIn(
            'https://iframe.mediadelivery.net/embed/1234/abcd-efgh',
            unseal_video_reference(r_bny.data['source']['sealed_video_ref'], r_bny.data['session_id'], r_bny.data['playback_token']),
        )

    def test_granular_maintenance_and_feature_toggles_and_user_overrides(self):
        self.student_user.gender = 'male'
        self.student_user.save(update_fields=['gender'])
        self.teacher_user.gender = 'male'
        self.teacher_user.save(update_fields=['gender'])

        student_hdr = self._auth_header(self.student_user)
        teacher_hdr = self._auth_header(self.teacher_user)
        admin_hdr = self._auth_header(self.admin_user)

        # 1) صيانة عامة موجهة لفئة الطلاب فقط -> تمنع الطالب وتسمح للمعلم والإدارة
        save_maintenance_settings(
            global_enabled=True,
            global_roles=['student'],
            global_message='صيانة مخصصة للطلاب فقط',
            sections_payload={},
        )
        r_stud_dash = self.client.get('/api/v1/student/dashboard/', **student_hdr)
        self.assertEqual(r_stud_dash.status_code, 503)
        self.assertEqual(r_stud_dash.json().get('code'), 'MAINTENANCE_MODE')

        r_teach_dash = self.client.get('/api/v1/teacher/dashboard/', **teacher_hdr)
        self.assertEqual(r_teach_dash.status_code, 200)

        # 2) صيانة جزئية لقسم شات المجموعة لفئة الطلاب فقط
        save_maintenance_settings(
            global_enabled=False,
            global_roles=['student', 'teacher', 'assistant', 'guest'],
            global_message='صيانة عامة',
            sections_payload={
                'group_chat': {
                    'enabled': True,
                    'roles': ['student'],
                    'message': 'شات المجموعات تحت التحديث للطلاب',
                }
            },
        )
        r_chat_stud = self.client.get(f'/api/v1/groups/{self.group.id}/chat/', **student_hdr)
        self.assertEqual(r_chat_stud.status_code, 503)
        self.assertEqual(r_chat_stud.json().get('code'), 'SECTION_MAINTENANCE')
        self.assertEqual(r_chat_stud.json().get('section'), 'group_chat')

        # بقية أقسام الطالب تعمل بشكل طبيعي، والمعلم يدخل الشات بشكل طبيعي
        self.assertEqual(self.client.get('/api/v1/student/dashboard/', **student_hdr).status_code, 200)
        self.assertEqual(self.client.get(f'/api/v1/groups/{self.group.id}/chat/', **teacher_hdr).status_code, 200)

        # إلغاء الصيانة الجزئية لقسم الشات
        save_maintenance_settings(
            global_enabled=False,
            global_roles=['student', 'teacher', 'assistant', 'guest'],
            global_message='صيانة عامة',
            sections_payload={
                'group_chat': {
                    'enabled': False,
                    'roles': ['student'],
                    'message': '',
                }
            },
        )

        # 3) تعطيل زر/تبويب student_group_chat لفئة الطلاب مع تفعيله لطالب واحد محدد عبر UserAccessOverride
        save_feature_flags_settings(scope='student', flags={'student_group_chat': False})
        r_chat_disabled = self.client.get(f'/api/v1/groups/{self.group.id}/chat/', **student_hdr)
        self.assertEqual(r_chat_disabled.status_code, 403)
        self.assertEqual(r_chat_disabled.json().get('code'), 'FEATURE_DISABLED')

        r_meta_off = self.client.get('/api/v1/public/metadata/', **student_hdr)
        self.assertFalse(r_meta_off.data['platform_controls']['features']['student_group_chat'])

        # استثناء فردي لهذا الطالب فقط
        save_user_override_settings(
            self.student_user,
            feature_overrides={'student_group_chat': True},
            notes='سماح تجريبي',
        )
        r_chat_ov = self.client.get(f'/api/v1/groups/{self.group.id}/chat/', **student_hdr)
        self.assertEqual(r_chat_ov.status_code, 200)

        r_meta_on = self.client.get('/api/v1/public/metadata/', **student_hdr)
        self.assertTrue(r_meta_on.data['platform_controls']['features']['student_group_chat'])

        # 4) اختبار لوحة الإدارة (الويب و API) لإدارة هذه الضوابط وتصفير كتم الشات
        r_api_get = self.client.get(f'/api/v1/admin/platform-controls/?user_id={self.student_user.id}', **admin_hdr)
        self.assertEqual(r_api_get.status_code, 200)
        self.assertEqual(r_api_get.data['user_override']['user_id'], self.student_user.id)

        r_api_post = self.client.post(
            '/api/v1/admin/platform-controls/',
            {'action': 'reset_chat_mute', 'user_id': self.student_user.id},
            format='json',
            **admin_hdr,
        )
        self.assertEqual(r_api_post.status_code, 200)

        web_admin = Client()
        web_admin.force_login(self.admin_user)
        self.assertEqual(web_admin.get('/ar/admin-panel/platform-controls/').status_code, 200)
        self.assertEqual(web_admin.get('/ar/admin-panel/platform-controls/?tab=features&scope=student').status_code, 200)
        self.assertEqual(web_admin.get(f'/ar/admin-panel/platform-controls/?tab=users&user_id={self.student_user.id}').status_code, 200)

    def test_maintenance_login_isolation_and_wallet_section_reset(self):
        self.student_user.set_password('Pass@123456')
        self.student_user.save(update_fields=['password'])
        self.teacher_user.set_password('Pass@123456')
        self.teacher_user.save(update_fields=['password'])

        teacher_hdr = self._auth_header(self.teacher_user)
        student_hdr = self._auth_header(self.student_user)

        # Bug 1: صيانة للطلاب فقط (حتى مع اختيار guest) لا تمنع المعلم من شاشة الدخول أو تسجيل الدخول، وتمنع الطالب فقط عند الدخول
        save_maintenance_settings(
            global_enabled=True,
            global_roles=['student', 'guest'],
            global_message='صيانة مخصصة للطلاب فقط',
            sections_payload={},
        )
        r_meta_guest = self.client.get('/api/v1/public/metadata/')
        self.assertTrue(r_meta_guest.data['boot_gate']['boot_allowed'])

        r_login_teacher = self.client.post(
            '/api/v1/auth/login/',
            {'identifier': self.teacher_user.email, 'password': 'Pass@123456'},
            format='json',
        )
        self.assertEqual(r_login_teacher.status_code, 200)

        r_login_student = self.client.post(
            '/api/v1/auth/login/',
            {'identifier': self.student_user.email, 'password': 'Pass@123456'},
            format='json',
        )
        self.assertEqual(r_login_student.status_code, 503)
        self.assertEqual(r_login_student.json().get('code'), 'MAINTENANCE_MODE')

        # Bug 2 & 3: تفعيل صيانة المحفظة فقط لا يوقف المنصة بالكامل، وعند إيقافها تعود فوراً للعمل
        save_maintenance_settings(
            global_enabled=False,
            global_roles=[],
            global_message='صيانة عامة',
            sections_payload={
                'teacher_wallet': {
                    'enabled': True,
                    'roles': ['teacher'],
                    'message': 'المحفظة تحت الصيانة',
                }
            },
        )
        r_wallet_blocked = self.client.get('/api/v1/teacher/wallet/', **teacher_hdr)
        self.assertEqual(r_wallet_blocked.status_code, 503)
        self.assertEqual(r_wallet_blocked.json().get('code'), 'SECTION_MAINTENANCE')
        self.assertEqual(self.client.get('/api/v1/teacher/dashboard/', **teacher_hdr).status_code, 200)
        self.assertEqual(self.client.get('/api/v1/student/dashboard/', **student_hdr).status_code, 200)

        save_maintenance_settings(
            global_enabled=False,
            global_roles=[],
            global_message='صيانة عامة',
            sections_payload={
                'teacher_wallet': {
                    'enabled': False,
                    'roles': ['teacher'],
                    'message': '',
                }
            },
        )
        self.assertEqual(self.client.get('/api/v1/teacher/wallet/', **teacher_hdr).status_code, 200)

    def test_developer_device_immunity_and_bury_logs_reset_risk(self):
        from api_v1.models import (
            DeviceActivity,
            DeviceBlock,
            DeviceSecurityEvent,
            DeviceTrustStatus,
            RegisteredDevice,
            SecurityPolicyConfig,
            UserSecurityProfile,
        )
        from api_v1.device_security_service import (
            block_device_admin,
            evaluate_boot_security_gate,
            get_device_hardware_id,
        )
        from api_v1.security_engine import (
            bury_security_event,
            compute_behavioral_risk,
            enforce_security_ban,
            reset_risk_and_bury_logs,
        )

        dev_device = RegisteredDevice.objects.create(
            user=self.teacher_user,
            installation_id='dev-inst-001',
            device_name='Pixel Dev',
            manufacturer='Google',
            model='Pixel 8',
            os_name='Android',
            cpu_arch='arm64-v8a',
            gpu_renderer='Mali-G715',
            trust_status=DeviceTrustStatus.TRUSTED,
        )
        other_device = RegisteredDevice.objects.create(
            user=self.teacher_user,
            installation_id='regular-inst-002',
            device_name='Other Phone',
            manufacturer='Samsung',
            model='A54',
            os_name='Android',
            cpu_arch='arm64-v8a',
            gpu_renderer='Mali-G68',
            trust_status=DeviceTrustStatus.TRUSTED,
        )
        dev_hw_id = get_device_hardware_id(dev_device)

        policy = SecurityPolicyConfig.load()
        policy.set_developer_device(dev_hw_id, enabled=True)
        policy.save()

        # 1) منع حظر جهاز التطوير يدوياً أو آلياً، بينما الجهاز الآخر لنفس الحساب يمكن حظره (الحماية للجهاز لا للحساب)
        with self.assertRaises(ValueError):
            block_device_admin(
                device=dev_device,
                installation_id=dev_device.installation_id,
                hardware_id=dev_hw_id,
                admin_user=self.admin_user,
                reason='اختبار',
            )

        ban_res = enforce_security_ban(
            user=self.teacher_user,
            mode='device_only',
            reason='اختبار الحماية',
            actor=self.admin_user,
        )
        self.assertTrue(ban_res['enforced'])
        dev_device.refresh_from_db()
        other_device.refresh_from_db()
        self.assertNotEqual(dev_device.trust_status, DeviceTrustStatus.BLOCKED)
        self.assertEqual(other_device.trust_status, DeviceTrustStatus.BLOCKED)
        self.assertFalse(
            DeviceBlock.objects.filter(installation_id=dev_device.installation_id, is_active=True).exists()
        )

        # بوابة الإقلاع تسمح لجهاز التطوير حتى مع إشارات ADB/VPN
        rf = self.client.request if False else None
        from django.test import RequestFactory
        req = RequestFactory().get(
            '/api/v1/public/metadata/',
            HTTP_X_INSTALLATION_ID=dev_device.installation_id,
            HTTP_X_HARDWARE_ID=dev_hw_id,
        )
        gate = evaluate_boot_security_gate(
            req,
            client_signals={'vpn_interface_active': True, 'adb_enabled': True, 'developer_options_enabled': True},
        )
        self.assertTrue(gate['boot_allowed'])
        self.assertTrue(gate['is_developer_device'])

        # 2) دفن السجلات وتصفير نسبة الخطورة دون حذف السجلات من قاعدة البيانات
        ev1 = DeviceSecurityEvent.objects.create(
            user=self.student_user,
            device=other_device,
            installation_id=other_device.installation_id,
            event_type='proxy_mitm_detected',
            severity='critical',
            risk_score=95,
            investigation_status='open',
            action_taken='blocked_request',
        )
        ev2 = DeviceSecurityEvent.objects.create(
            user=self.student_user,
            device=other_device,
            installation_id=other_device.installation_id,
            event_type='account_sharing_suspected',
            severity='high',
            risk_score=70,
            investigation_status='open',
            action_taken='monitored',
        )
        for _ in range(5):
            DeviceActivity.objects.create(
                user=self.student_user,
                device=other_device,
                activity_type='login_failed',
            )

        prof, _ = UserSecurityProfile.objects.get_or_create(user=self.student_user)
        prof.proxy_tamper_strikes = 2
        prof.sharing_strikes = 2
        prof.total_failed_logins = 5
        prof.save()

        before = compute_behavioral_risk(self.student_user)
        self.assertGreater(before['score'], 0)

        # تغاضي ودفن سجل واحد
        bury_res = bury_security_event(ev1, admin_user=self.admin_user, reason='إنذار اختباري')
        self.assertTrue(bury_res['buried'])
        ev1.refresh_from_db()
        self.assertTrue(ev1.details.get('buried'))
        self.assertEqual(ev1.investigation_status, 'false_positive')

        # تصفير نسبة الخطورة ودفن باقي السجلات دون حذف
        reset_res = reset_risk_and_bury_logs(user=self.student_user, admin_user=self.admin_user, reason='تصفير شامل')
        self.assertEqual(reset_res['buried_events_count'], 1)
        self.assertEqual(DeviceSecurityEvent.objects.filter(user=self.student_user).count(), 2)
        ev2.refresh_from_db()
        self.assertTrue(ev2.details.get('buried'))

        prof.refresh_from_db()
        self.assertEqual(prof.behavior_risk_score, 0)
        self.assertEqual(prof.behavior_risk_level, 'low')

        # إعادة حساب المخاطر يجب أن تبقى 0 لأن السجلات القديمة مدفونة قبل نقطة التصفير
        recomputed = compute_behavioral_risk(self.student_user)
        self.assertEqual(recomputed['score'], 0)
        self.assertEqual(recomputed['level'], 'low')

        # التحقق من عرض لوحة الإدارة لفلتر السجلات المدفونة وإجراءات API
        admin_hdr = self._auth_header(self.admin_user)
        r_buried = self.client.get('/api/v1/security/admin/actions/?event_scope=buried', **admin_hdr)
        self.assertEqual(r_buried.status_code, 200)
        self.assertGreaterEqual(r_buried.data['metrics']['buried_events_count'], 2)

        r_dev_toggle = self.client.post(
            '/api/v1/security/admin/actions/',
            {'action': 'toggle_developer_device', 'hardware_id': dev_hw_id, 'enabled': True},
            format='json',
            **admin_hdr,
        )
        self.assertEqual(r_dev_toggle.status_code, 200)
        self.assertIn(dev_hw_id, r_dev_toggle.data['developer_devices'])

        web_admin = Client()
        web_admin.force_login(self.admin_user)
        self.assertEqual(web_admin.get('/ar/admin-panel/security/?event_scope=buried').status_code, 200)
        self.assertEqual(web_admin.get(f'/ar/admin-panel/security/devices/{dev_device.id}/').status_code, 200)

    def test_banned_account_and_blocked_device_support_chat_and_logout(self):
        from api_v1.models import RegisteredDevice

        self.student_user.is_banned = True
        self.student_user.save(update_fields=['is_banned'])
        student_hdr = self._auth_header(self.student_user)

        # Normal protected endpoint stays blocked for banned account
        r_dash = self.client.get('/api/v1/student/dashboard/', **student_hdr)
        self.assertEqual(r_dash.status_code, 403)

        # Support chat works for banned account (GET + POST)
        r_chat_get = self.client.get('/api/v1/support/chat/', **student_hdr)
        self.assertEqual(r_chat_get.status_code, 200)
        r_chat_post = self.client.post(
            '/api/v1/support/chat/',
            {'body': 'التماس لفك الحظر من الحساب'},
            format='json',
            **student_hdr,
        )
        self.assertEqual(r_chat_post.status_code, 201)
        self.assertTrue(SupportMessage.objects.filter(body__icontains='التماس لفك الحظر').exists())

        # Banned account can still log out cleanly
        r_logout = self.client.post('/api/v1/auth/logout/', {}, format='json', **student_hdr)
        self.assertIn(r_logout.status_code, (200, 204))

        # Blocked device (without valid session user) can still contact support via device headers
        self.student_user.is_banned = False
        self.student_user.save(update_fields=['is_banned'])
        blk_install = 'blocked-dev-install-001'
        blk_hw = 'blocked-dev-hw-001'
        RegisteredDevice.objects.create(
            user=self.student_user,
            installation_id=blk_install,
            current_fingerprint=blk_hw,
            device_name='Test Phone',
        )
        DeviceBlock.objects.create(
            user=self.student_user,
            installation_id=blk_install,
            fingerprint_hash=blk_hw,
            reason='اختبار حظر الجهاز',
            is_active=True,
        )
        dev_headers = {
            'HTTP_X_INSTALLATION_ID': blk_install,
            'HTTP_X_HARDWARE_ID': blk_hw,
        }
        r_dev_get = self.client.get('/api/v1/support/chat/', **dev_headers)
        self.assertEqual(r_dev_get.status_code, 200)
        r_dev_post = self.client.post(
            '/api/v1/support/chat/',
            {'body': 'رسالة دعم من جهاز محظور'},
            format='json',
            **dev_headers,
        )
        self.assertEqual(r_dev_post.status_code, 201)

    def test_role_filtered_platform_guide(self):
        # Guest
        r_guest = self.client.get('/api/v1/public/guide/')
        self.assertEqual(r_guest.status_code, 200)
        self.assertEqual(r_guest.data['role'], 'guest')

        # Student sees ONLY student guide
        student_hdr = self._auth_header(self.student_user)
        r_stu = self.client.get('/api/v1/public/guide/', **student_hdr)
        self.assertEqual(r_stu.status_code, 200)
        self.assertEqual(r_stu.data['role'], 'student')
        self.assertTrue(all(sec['role'] == 'student' for sec in r_stu.data['sections']))

        # Teacher sees ONLY teacher guide
        teacher_hdr = self._auth_header(self.teacher_user)
        r_tch = self.client.get('/api/v1/public/guide/', **teacher_hdr)
        self.assertEqual(r_tch.status_code, 200)
        self.assertEqual(r_tch.data['role'], 'teacher')
        self.assertTrue(all(sec['role'] == 'teacher' for sec in r_tch.data['sections']))

    def test_zoho_nested_message_detail_and_reply(self):
        from unittest.mock import patch

        admin_hdr = self._auth_header(self.admin_user)
        fake_msg = {
            'messageId': '998877',
            'folderId': '1122',
            'subject': 'مشكلة في الباقة',
            'fromAddress': '&lt;parent@example.com&gt;',
            'summary': 'تفاصيل مختصرة',
        }
        fake_detail = {
            'status': {'code': 200},
            'data': {
                'messageId': '998877',
                'content': '<style>.x{color:red;}</style><div>أهلاً <b>بالدعم</b><br>أحتاج مساعدة</div>',
                'fromAddress': '"ولي الأمر" <parent@example.com>',
            },
        }
        with patch('api_v1.views.admin.support.ZohoMailService') as MockZoho:
            inst = MockZoho.return_value
            inst.is_configured.return_value = True
            inst.is_connected.return_value = True
            inst.support_email = 'support@ta3alm.online'
            inst.list_messages.return_value = {'data': [fake_msg]}
            inst.get_message_content.return_value = fake_detail

            r_detail = self.client.get('/api/v1/admin/support/?message_id=998877&folder_id=1122', **admin_hdr)
            self.assertEqual(r_detail.status_code, 200)
            detail = r_detail.data['message_detail']
            self.assertIn('أهلاً بالدعم', detail['content_text'])
            self.assertNotIn('color:red', detail['content_text'])
            self.assertEqual(detail['replyToEmail'], 'parent@example.com')

            r_reply = self.client.post(
                '/api/v1/admin/support/',
                {
                    'action': 'reply',
                    'to_email': 'parent@example.com',
                    'subject': 'Re: مشكلة في الباقة',
                    'content': 'تم الحل بنجاح',
                    'message_id': '998877',
                },
                format='json',
                **admin_hdr,
            )
            self.assertEqual(r_reply.status_code, 200)
            inst.send_reply.assert_called_once()
            reply_kwargs = inst.send_reply.call_args.kwargs
            self.assertEqual(reply_kwargs['to_email'], 'parent@example.com')
            self.assertEqual(reply_kwargs['subject'], 'Re: مشكلة في الباقة')
            self.assertIn('تم الحل بنجاح', reply_kwargs['content'])
            self.assertEqual(reply_kwargs['message_id'], '998877')

    def test_granular_admin_permissions_and_lexis_read_only(self):
        from dashboard_admin.models import AdminProfile, AdminRole

        sub_admin = User.objects.create_user(
            username='sub_mod@ta3alm.online',
            email='sub_mod@ta3alm.online',
            password='Password123!',
            first_name='مشرف',
            last_name='محدود',
            phone='01099988877',
            role='admin',
            is_staff=True,
        )
        AdminProfile.objects.create(
            user=sub_admin,
            admin_role=AdminRole.MODERATOR,
            is_active_admin=True,
            custom_permissions={
                'view_dashboard': True,
                'manage_users': True,
                'ban_users': False,
                'delete_users': False,
                'approve_teachers': False,
                'manage_security': False,
                'view_finance': False,
                'manage_withdrawals': False,
                'manage_staff': False,
                'manage_plans': False,
            },
        )
        sub_hdr = self._auth_header(sub_admin)

        self.assertEqual(self.client.get('/api/v1/admin/dashboard/', **sub_hdr).status_code, 200)
        self.assertEqual(self.client.get('/api/v1/admin/users/', **sub_hdr).status_code, 200)
        self.assertEqual(self.client.get('/api/v1/admin/finance/', **sub_hdr).status_code, 403)
        self.assertEqual(self.client.get('/api/v1/admin/plans-staff/', **sub_hdr).status_code, 403)

        # Cannot ban when ban_users=False
        r_ban = self.client.post(
            '/api/v1/admin/users/',
            {'action': 'ban', 'user_id': self.student_user.id},
            format='json',
            **sub_hdr,
        )
        self.assertEqual(r_ban.status_code, 403)
        self.student_user.refresh_from_db()
        self.assertFalse(self.student_user.is_banned)

        # Lexis refuses action execution & refuses unauthorized sections
        r_lex_ban = self.client.post(
            '/api/v1/admin/lexis/ask/',
            {'question': 'احظر الطالب ده دلوقتي'},
            format='json',
            **sub_hdr,
        )
        self.assertEqual(r_lex_ban.status_code, 200)
        self.assertTrue(r_lex_ban.data['read_only'])
        self.assertTrue(r_lex_ban.data['refused_action'])
        self.assertEqual(r_lex_ban.data['assistant_name'], 'ليكسيس (Lexis)')
        self.student_user.refresh_from_db()
        self.assertFalse(self.student_user.is_banned)

        r_lex_fin = self.client.post(
            '/api/v1/admin/lexis/ask/',
            {'question': 'فين زر طلبات السحب والماليات؟'},
            format='json',
            **sub_hdr,
        )
        self.assertEqual(r_lex_fin.status_code, 200)
        self.assertNotIn('/admin-panel/finance/withdrawals/', r_lex_fin.data['answer'])




