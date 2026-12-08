"""
Django settings for ta3alm_project project.
"""

from pathlib import Path
import os
from dotenv import load_dotenv
# ==========================================================
# المسارات الأساسية
# ==========================================================
BASE_DIR = Path(__file__).resolve().parent.parent

# تحميل ملف .env
load_dotenv(BASE_DIR / '.env')

# ==========================================================
# الإعدادات الأساسية (Core Settings)
# ==========================================================
import sys

SECRET_KEY = os.environ.get('SECRET_KEY')
if not SECRET_KEY:
    if 'collectstatic' in sys.argv or os.environ.get('VERCEL') or os.environ.get('CI'):
        SECRET_KEY = 'django-insecure-dummy-build-key-change-in-production'
    else:
        SECRET_KEY = os.environ.get('SECRET_KEY', 'django-insecure-development-local-key')

DEBUG = os.environ.get('DEBUG', 'False') == 'True'

ALLOWED_HOSTS = [
    host.strip()
    for host in os.environ.get(
        'ALLOWED_HOSTS',
        'localhost,127.0.0.1'
    ).split(',')
    if host.strip()
]

# دائماً تأكد من وجود الدومينات الأساسية للمنصة ونطاقات Vercel
DEFAULT_PRODUCTION_HOSTS = [
    'ta3alm.online',
    'www.ta3alm.online',
    'admin.ta3alm.online',
    '.ta3alm.online',
    '.vercel.app',
    'vercel.app',
]
for h in DEFAULT_PRODUCTION_HOSTS:
    if h not in ALLOWED_HOSTS:
        ALLOWED_HOSTS.append(h)

# ==========================================================
# التطبيقات المثبتة (Installed Apps)
# ==========================================================
INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'django.contrib.sites',
    'django.contrib.sitemaps',
    # Third party
    'allauth',
    'allauth.account',
    'allauth.socialaccount',
    'allauth.socialaccount.providers.google',
    'cloudinary_storage',
    'cloudinary',
    'robots',
    'rest_framework',
    'rest_framework.authtoken',
    'corsheaders',
    # Local Apps
    'core',
    'accounts',
    'teachers',
    'students',
    'exams',
    'centers',
    'assistants',
    'bot_api',
    'dashboard_admin',   # ✅ لوحة الإدارة المستقلة
    'api_v1',            # ✅ واجهة برمجة التطبيقات المتكاملة لتطبيق الموبايل
]

AUTH_USER_MODEL = 'accounts.User'

# ==========================================================
# Cache — locmem للتطوير، Redis للإنتاج
# ==========================================================
REDIS_URL = os.environ.get('REDIS_URL')
if REDIS_URL:
    CACHES = {
        "default": {
            "BACKEND": "django.core.cache.backends.redis.RedisCache",
            "LOCATION": REDIS_URL,
        }
    }
else:
    CACHES = {
        "default": {
            "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
            "LOCATION": "ta3alm-cache",
        }
    }

# ==========================================================
# Middleware
# ==========================================================
MIDDLEWARE = [
    'ta3alm_project.middleware.SubdomainAdminMiddleware',  # ← أول شيء حتى يعمل قبل كل شيء
    'ta3alm_project.middleware.FrontendHardeningMiddleware',
    'django.middleware.security.SecurityMiddleware',
    'corsheaders.middleware.CorsMiddleware',               # ← قبل أي Middleware آخر لضمان عمل CORS مع Flutter Web/Mobile
    'whitenoise.middleware.WhiteNoiseMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.locale.LocaleMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'ta3alm_project.middleware.TokenAuthMiddleware',
    'ta3alm_project.middleware.BanMiddleware',
    'ta3alm_project.middleware.EmailVerificationMiddleware',
    'ta3alm_project.middleware.GenderCompletionMiddleware',
    'ta3alm_project.middleware.WebDeviceSecurityMiddleware',
    'ta3alm_project.middleware.AppVersionEnforcementMiddleware',
    'ta3alm_project.middleware.ApiSecurityAndActivityAuditMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
    'allauth.account.middleware.AccountMiddleware',
    'ta3alm_project.middleware.MaintenanceMiddleware',
]

# ==========================================================
# Django REST Framework
# ==========================================================
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'api_v1.authentication.JWTAndTokenAuthentication',
        'rest_framework.authentication.TokenAuthentication',
        'rest_framework.authentication.SessionAuthentication',
    ],
    'DEFAULT_PERMISSION_CLASSES': [
        'rest_framework.permissions.IsAuthenticatedOrReadOnly',
    ],
    'DEFAULT_PAGINATION_CLASS': 'api_v1.pagination.StandardResultsSetPagination',
    'PAGE_SIZE': 20,
    'DEFAULT_THROTTLE_CLASSES': [
        'rest_framework.throttling.AnonRateThrottle',
        'rest_framework.throttling.UserRateThrottle',
    ],
    'DEFAULT_THROTTLE_RATES': {
        'anon': '300/hour',
        'user': '3000/hour',
    },
}

# ==========================================================
# CORS — السماح لتطبيق Flutter (Web / Mobile / Desktop) بالاتصال بـ API
# ==========================================================
CORS_ALLOW_ALL_ORIGINS = True
CORS_URLS_REGEX = r'^/api/.*$'
CORS_ALLOW_CREDENTIALS = True
from corsheaders.defaults import default_headers
CORS_ALLOW_HEADERS = (
    *default_headers,
    'x-device-id',
    'x-installation-id',
    'x-hardware-id',
    'x-device-model',
    'x-device-gpu',
    'x-vpn-active',
    'x-dev-options',
    'x-adb-enabled',
    'x-proxy-detected',
    'x-port-forwarding',
    'x-abnormal-dns',
    'x-app-build',
    'x-app-version',
    'x-client-platform',
    'x-ta3alm-ts',
    'x-ta3alm-nonce',
    'x-ta3alm-sig',
    'x-ta3alm-client',
)

# ==========================================================
# إعدادات الأمان (Security Settings)
# ==========================================================
SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')
SECURE_SSL_REDIRECT = not DEBUG
SECURE_REDIRECT_EXEMPT = [r'^\.well-known/assetlinks\.json$']
SECURE_HSTS_SECONDS = 31536000 if not DEBUG else 0
SECURE_HSTS_INCLUDE_SUBDOMAINS = not DEBUG
SECURE_HSTS_PRELOAD = not DEBUG
SESSION_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_SECURE = not DEBUG
SESSION_COOKIE_AGE = 60 * 60 * 24 * 30
SESSION_SAVE_EVERY_REQUEST = True
X_FRAME_OPTIONS = 'DENY'

CSRF_TRUSTED_ORIGINS = [
    'https://ta3alm.online',
    'https://www.ta3alm.online',
    'https://admin.ta3alm.online',       # ← سب دومين الأدمن
    'https://ta3alm-production.up.railway.app',
    'http://admin.localhost:8000',        # ← للتطوير المحلي
    'http://admin.127.0.0.1:8000',
    'https://*.vercel.app',
]

# ==========================================================
# Authentication Backends
# ==========================================================
AUTHENTICATION_BACKENDS = [
    'accounts.backends.MultiFieldAuthBackend',
    'allauth.account.auth_backends.AuthenticationBackend',
]



ROOT_URLCONF = 'ta3alm_project.urls'

# ==========================================================
# Templates
# ==========================================================
TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [os.path.join(BASE_DIR, 'templates')],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
                'core.context_processors.notifications',
            ],
        },
    },
]

WSGI_APPLICATION = 'ta3alm_project.wsgi.application'

# ==========================================================
# قاعدة البيانات (Database)
# ==========================================================
import urllib.parse

IS_TEST_RUN = 'test' in sys.argv
DATABASE_URL = os.environ.get('DATABASE_URL') or os.environ.get('POSTGRES_URL')
TEST_DATABASE_URL = os.environ.get('TEST_DATABASE_URL', '').strip()
raw_use_sqlite = os.environ.get('USE_SQLITE', '').strip().lower()
use_postgres_for_tests = os.environ.get('USE_POSTGRES_FOR_TESTS', '').strip().lower() in ('true', '1', 'yes')
force_sqlite = (
    raw_use_sqlite in ('true', '1', 'yes')
    or (IS_TEST_RUN and not TEST_DATABASE_URL and not use_postgres_for_tests)
)
active_postgres_url = (
    TEST_DATABASE_URL
    if (IS_TEST_RUN and TEST_DATABASE_URL)
    else (None if force_sqlite else DATABASE_URL)
)

if active_postgres_url:
    url = urllib.parse.urlparse(active_postgres_url)
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.postgresql',
            'NAME': url.path.lstrip('/'),
            'USER': url.username or '',
            'PASSWORD': url.password or '',
            'HOST': url.hostname or 'localhost',
            'PORT': url.port or 5432,
            'CONN_MAX_AGE': 60,
            'CONN_HEALTH_CHECKS': True,
            'OPTIONS': {
                'sslmode': 'require',
                'connect_timeout': 10,
            },
        }
    }
elif not force_sqlite and (raw_use_sqlite in ('false', '0', 'no') or os.environ.get('DB_HOST')):
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.postgresql',
            'NAME': os.environ.get('DB_NAME', 'neondb'),
            'USER': os.environ.get('DB_USER', ''),
            'PASSWORD': os.environ.get('DB_PASSWORD', ''),
            'HOST': os.environ.get('DB_HOST', 'localhost'),
            'PORT': os.environ.get('DB_PORT', '5432'),
            'CONN_MAX_AGE': 60,
            'CONN_HEALTH_CHECKS': True,
            'OPTIONS': {
                'sslmode': 'require',
                'connect_timeout': 10,
            },
        }
    }
else:
    # بيئة محلية أو الاختبارات المحلية بـ SQLite (Django يدير :memory: تلقائياً للاختبارات)
    db_file = Path('/tmp') / 'db.sqlite3' if 'VERCEL' in os.environ else BASE_DIR / 'db.sqlite3'
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME': db_file,
        }
    }

# ==========================================================
# التحقق من كلمات المرور
# ==========================================================
AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator'},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

# ==========================================================
# التدويل (Internationalization)
# ==========================================================
LANGUAGE_CODE = 'ar'
USE_I18N = True
USE_L10N = True
USE_TZ = True
TIME_ZONE = 'Africa/Cairo'

LANGUAGES = [
    ('ar', 'العربية'),
    ('en', 'English'),
]

LOCALE_PATHS = [
    BASE_DIR / 'locale',
]

# ==========================================================
# الملفات الثابتة والوسائط (Static & Media Files)
# ==========================================================
STATIC_URL = '/static/'
STATICFILES_DIRS = [BASE_DIR / 'static']
STATIC_ROOT = BASE_DIR / 'staticfiles'

# ==========================================================
# Cloudinary — تخزين الصور والميديا
# ==========================================================
CLOUDINARY_STORAGE = {
    'CLOUD_NAME': os.environ.get('CLOUDINARY_CLOUD_NAME', ''),
    'API_KEY':    os.environ.get('CLOUDINARY_API_KEY', ''),
    'API_SECRET': os.environ.get('CLOUDINARY_API_SECRET', ''),
    'SECURE': True,
}

STORAGES = {
    "default": {
        "BACKEND": "cloudinary_storage.storage.MediaCloudinaryStorage",
    },
    "staticfiles": {
        "BACKEND": (
            "django.contrib.staticfiles.storage.StaticFilesStorage"
            if (DEBUG or 'test' in sys.argv)
            else "whitenoise.storage.CompressedManifestStaticFilesStorage"
        ),
    },
}

MEDIA_URL = '/media/'

# ==========================================================
# AllAuth — إعدادات المصادقة
# ==========================================================
SITE_ID = 1
PREPEND_WWW = os.environ.get('PREPEND_WWW', 'False') == 'True'

LOGIN_REDIRECT_URL = 'custom_login_redirect'
LOGOUT_REDIRECT_URL = '/'

ACCOUNT_LOGIN_METHODS = {'email'}                          # تسجيل الدخول بالإيميل فقط
ACCOUNT_SIGNUP_FIELDS = ['email*', 'password1*', 'password2*']  # الحقول المطلوبة عند التسجيل
ACCOUNT_EMAIL_VERIFICATION = 'none'                        # لا إيميل تفعيل
ACCOUNT_LOGOUT_ON_GET = True                               # تسجيل الخروج المباشر لتجنب تعارض القوالب

SOCIALACCOUNT_AUTO_SIGNUP = True
SOCIALACCOUNT_EMAIL_VERIFICATION = 'none'
SOCIALACCOUNT_QUERY_EMAIL = True

SOCIALACCOUNT_PROVIDERS = {
    'google': {
        'SCOPE': ['profile', 'email'],
        'AUTH_PARAMS': {'access_type': 'online'},
        'EMAIL_AUTHENTICATION': True,
    }
}

# ==========================================================
# Paymob — بوابة الدفع
# ==========================================================
PAYMOB_API_KEY = os.environ.get('PAYMOB_API_KEY', '')
PAYMOB_INTEGRATION_ID = int(os.environ.get('PAYMOB_INTEGRATION_ID', '0'))
PAYMOB_IFRAME_ID = int(os.environ.get('PAYMOB_IFRAME_ID', '0'))
PAYMOB_WALLET_INTEGRATION_ID = int(os.environ.get('PAYMOB_WALLET_INTEGRATION_ID', '0'))

# ==========================================================
# Bot API Key
# ==========================================================
BOT_API_KEY = os.environ.get('BOT_API_KEY', '')
if not BOT_API_KEY and not DEBUG and 'collectstatic' not in sys.argv and not IS_TEST_RUN:
    raise ValueError("BOT_API_KEY environment variable is not set.")

# ==========================================================
# Logging (تسجيل الأحداث)
# ==========================================================
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'verbose': {
            'format': '{levelname} {asctime} {module} {message}',
            'style': '{',
        },
    },
    'handlers': {
        'console': {
            'class': 'logging.StreamHandler',
            'formatter': 'verbose',
        },
    },
    'root': {
        'handlers': ['console'],
        'level': 'WARNING',
    },
    'loggers': {
        'django': {
            'handlers': ['console'],
            'level': 'INFO' if DEBUG else 'WARNING',
            'propagate': False,
        },
    },
}

# ==========================================================
# إعدادات Firebase Cloud Messaging (FCM HTTP v1) لإرسال الإشعارات اللحظية
# يمكن ضبطها بمحتوى ملف Service Account JSON أو مسار الملف على الخادم
# ==========================================================
FIREBASE_SERVICE_ACCOUNT_JSON = os.environ.get('FIREBASE_SERVICE_ACCOUNT_JSON', '').strip()
FIREBASE_SERVICE_ACCOUNT_FILE = (
    os.environ.get('FIREBASE_SERVICE_ACCOUNT_FILE', '').strip()
    or os.environ.get('GOOGLE_APPLICATION_CREDENTIALS', '').strip()
)

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# ==========================================================
# إعدادات الذكاء الاصطناعي للأمن وتحليل سلوك المستخدمين (AI Security Analyst)
# ضع مفتاح الـ API الخاص بك هنا (يدعم Google Gemini أو OpenAI / Groq / DeepSeek)
# ==========================================================
AI_SECURITY_API_KEY = next(
    (
        val
        for val in (
            os.environ.get(name, '').strip()
            for name in (
                'AI_SECURITY_API_KEY',
                'GEMINI_API_KEY',
                'GOOGLE_API_KEY',
                'OPENAI_API_KEY',
                'GROQ_API_KEY',
            )
        )
        if val and val != 'PUT_YOUR_AI_API_KEY_HERE'
    ),
    'PUT_YOUR_AI_API_KEY_HERE',  # <--- ضع الـ API KEY الخاص بك هنا أو من إعدادات الأمان في لوحة الأدمن
)
AI_SECURITY_PROVIDER = os.environ.get('AI_SECURITY_PROVIDER', 'auto').strip()  # auto | gemini | openai
AI_SECURITY_MODEL = os.environ.get('AI_SECURITY_MODEL', 'gemini-2.5-flash').strip()
AI_SECURITY_HOURLY_ENABLED = os.environ.get('AI_SECURITY_HOURLY_ENABLED', 'True') == 'True'

