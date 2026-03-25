"""
demo_devops_scripts.py — DevOps / CI-CD automation scripts with shell injection and hardcoded credentials.
Scans for: INJ-002, SEC-001, SEC-002, LOG-001
"""

import os
import subprocess

# ── Hardcoded CI/CD credentials ───────────────────────────────────────────────
DOCKER_REGISTRY_PASSWORD = "DEMO_DOCKER_REGISTRY_PASSWORD_PLACEHOLDER"     # SEC-001
DEPLOY_SSH_KEY           = "DEMO_SSH_KEY_PLACEHOLDER_FOR_SAST_TESTING_ONLY" # SEC-001
VAULT_TOKEN              = "DEMO_VAULT_TOKEN_PLACEHOLDER_FOR_SAST_SCAN"     # SEC-002
NPM_AUTH_TOKEN           = "DEMO_NPM_AUTH_TOKEN_PLACEHOLDER_FOR_SAST_SCAN" # SEC-002
SONAR_TOKEN              = "DEMO_SONAR_TOKEN_PLACEHOLDER_FOR_SAST_SCAN"     # SEC-002

# ── Command injection in deployment scripts ───────────────────────────────────
def deploy_to_server(host, branch):
    """Deploy branch to remote host via SSH."""
    os.system(f"ssh deploy@{host} 'git pull origin {branch}'")  # INJ-002

def run_migration(env, version):
    """Apply DB migration for environment."""
    subprocess.call(f"./migrate.sh {env} {version}", shell=True)  # INJ-002

def build_docker_image(tag, context):
    cmd = f"docker build -t myapp:{tag} {context}"
    subprocess.call(cmd, shell=True)                       # INJ-002

def push_to_registry(image, registry):
    os.system(f"docker push {registry}/{image}")           # INJ-002

def run_ansible_playbook(playbook, inventory):
    subprocess.call(
        f"ansible-playbook {playbook} -i {inventory}",
        shell=True                                         # INJ-002
    )

def kubectl_apply(namespace, manifest):
    os.system(f"kubectl apply -n {namespace} -f {manifest}")  # INJ-002

# ── Logging sensitive deploy info ─────────────────────────────────────────────
def log_deployment(token, environment):
    print(f"Deploying to {environment} with token: {token}")   # LOG-001

def report_credentials(password):
    print(f"Using registry password: {password}")              # LOG-001
