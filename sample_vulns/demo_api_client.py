"""
demo_api_client.py — Third-party API integration client with hardcoded credentials and insecure calls.
Scans for: SEC-001, SEC-002, SEC-003, LOG-001, INJ-002
"""

import os
import subprocess

# ── Hardcoded third-party API credentials ─────────────────────────────────────
TWILIO_ACCOUNT_SID  = "DEMO_TWILIO_SID_PLACEHOLDER_FOR_SAST_TESTING"     # SEC-002
TWILIO_AUTH_TOKEN   = "DEMO_TWILIO_TOKEN_PLACEHOLDER_FOR_SAST_TESTING"    # SEC-002
OPENAI_API_KEY      = "DEMO_OPENAI_API_KEY_PLACEHOLDER_FOR_SAST_SCAN"     # SEC-002
AWS_ACCESS_KEY      = "DEMO_AWS_ACCESS_KEY_PLACEHOLDER_SAST_TESTING"      # SEC-002
AWS_SECRET          = "DEMO_AWS_SECRET_KEY_PLACEHOLDER_FOR_SAST_TESTING"  # SEC-002
GITHUB_TOKEN        = "DEMO_GITHUB_TOKEN_PLACEHOLDER_FOR_SAST_SCAN_ONLY" # SEC-002

# ── Insecure HTTP API calls ───────────────────────────────────────────────────
ANALYTICS_URL   = "http://analytics.example.com/events"       # SEC-003
SMS_GATEWAY_URL = "http://sms.provider.example.com/send"      # SEC-003
WEBHOOK_URL     = "http://hooks.myapp.example.com/incoming"   # SEC-003

# ── Command injection via API tooling ─────────────────────────────────────────
def invoke_aws_cli(bucket, key):
    os.system(f"aws s3 cp {key} s3://{bucket}/")              # INJ-002

def run_curl_request(endpoint, token):
    subprocess.call(f"curl -H 'Authorization: {token}' {endpoint}", shell=True)  # INJ-002

# ── Logging sensitive API responses ──────────────────────────────────────────
def send_payment(amount, token):
    print(f"Sending ${amount} with auth token: {token}")       # LOG-001

def refresh_oauth_token(client_secret, refresh_token):
    print(f"Refreshing token — secret={client_secret}")        # LOG-001
