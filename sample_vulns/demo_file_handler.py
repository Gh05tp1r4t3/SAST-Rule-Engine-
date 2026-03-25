"""
demo_file_handler.py — File processing service with dangerous deserialization and command injection.
Scans for: SER-001, SER-002, INJ-002, CRYPT-001
"""

import os
import subprocess
import pickle
import hashlib
import yaml

# ── Pickle deserialization of untrusted files ─────────────────────────────────
def load_user_cache(cache_file):
    """Loads a user-submitted cache file directly with pickle."""
    with open(cache_file, "rb") as f:
        return pickle.load(f)                              # SER-001

def restore_session(session_bytes):
    """Restores session from uploaded bytes."""
    session = pickle.loads(session_bytes)                  # SER-001
    return session

# ── YAML loading without SafeLoader ──────────────────────────────────────────
def parse_pipeline_config(config_text):
    """Parses CI/CD pipeline config from user-uploaded YAML."""
    config = yaml.load(config_text)                        # SER-002
    return config

def load_app_config(path):
    with open(path) as f:
        return yaml.load(f.read())                         # SER-002

# ── Command injection via file operations ─────────────────────────────────────
def convert_document(filename):
    """Converts uploaded document using shell command."""
    os.system(f"pandoc {filename} -o output.pdf")          # INJ-002

def resize_image(image_path, width, height):
    cmd = f"convert {image_path} -resize {width}x{height} output.jpg"
    subprocess.call(cmd, shell=True)                       # INJ-002

def compress_upload(filepath):
    subprocess.call(f"tar -czf archive.tar.gz {filepath}", shell=True)  # INJ-002

# ── File integrity check with MD5 (near auth context) ────────────────────────
def verify_binary_auth_token(token_bytes):
    """Uses MD5 to verify an auth token — weak."""
    return hashlib.md5(token_bytes).hexdigest()            # CRYPT-001
