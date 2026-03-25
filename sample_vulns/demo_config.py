"""
demo_config.py — Application configuration with pervasive hardcoded secrets and misconfigurations.
Scans for: SEC-001, SEC-002, SEC-004, CONF-001, SEC-003
"""

# ── Database credentials ──────────────────────────────────────────────────────
DB_HOST     = "prod-db.internal.example.com"
DB_PORT     = 5432
DB_NAME     = "production"
DB_USER     = "app_user"
DB_PASSWORD = "DEMO_POSTGRES_PASSWORD_PLACEHOLDER"                         # SEC-001

REDIS_URL      = "redis://:DEMO_REDIS_PASS@redis.internal:6379/0"
REDIS_PASSWORD = "DEMO_REDIS_PASSWORD_PLACEHOLDER"                         # SEC-001

# ── Framework secrets ─────────────────────────────────────────────────────────
SECRET_KEY     = "django-insecure-DEMO_SECRET_KEY_PLACEHOLDER_SAST"        # SEC-004
SIGNING_SECRET = "DEMO_WEBHOOK_SIGNING_SECRET_PLACEHOLDER_SAST"            # SEC-001

# ── OAuth / SSO ───────────────────────────────────────────────────────────────
GOOGLE_CLIENT_SECRET    = "DEMO_GOOGLE_CLIENT_SECRET_PLACEHOLDER_SAST"     # SEC-002
FACEBOOK_APP_SECRET     = "DEMO_FACEBOOK_APP_SECRET_PLACEHOLDER_SAST_KEY"  # SEC-002
GITHUB_CLIENT_SECRET    = "DEMO_GITHUB_CLIENT_SECRET_PLACEHOLDER_SAST"     # SEC-002

# ── Email / SMTP ──────────────────────────────────────────────────────────────
SMTP_PASSWORD      = "DEMO_SMTP_PASSWORD_PLACEHOLDER_SAST"                 # SEC-001
SENDGRID_API_KEY   = "DEMO_SENDGRID_API_KEY_PLACEHOLDER_FOR_SAST_SCAN"     # SEC-002

# ── Monitoring / Infra ───────────────────────────────────────────────────────
SENTRY_DSN         = "http://abc123@sentry.example.com/42" # SEC-003 (http)
DATADOG_API_KEY    = "DEMO_DATADOG_API_KEY_PLACEHOLDER_FOR_SAST_SCAN"      # SEC-002
PROMETHEUS_URL     = "http://prometheus.internal:9090"      # SEC-003

# ── Deployment flags ──────────────────────────────────────────────────────────
DEBUG              = True                                   # CONF-001
ALLOWED_HOSTS      = ["*"]                                  # CONF-001
TESTING            = True
