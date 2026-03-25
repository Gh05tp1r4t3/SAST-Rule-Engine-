/**
 * vuln_demo.js — Intentionally vulnerable JavaScript file for testing the SAST engine.
 * DO NOT use this code in production.
 */

const crypto = require('crypto');
const { exec } = require('child_process');

// ── A02: Hardcoded credentials ────────────────────────────────────────────────
const api_key = "DEMO_API_KEY_PLACEHOLDER_FOR_SAST_SCAN_1234";  // SEC-002 — hardcoded API key
const password = "DEMO_HARDCODED_PASSWORD_PLACEHOLDER";                  // SEC-001 — hardcoded password

// ── A03: eval() injection ─────────────────────────────────────────────────────
function calculate(expr) {
    return eval(expr);                                  // INJ-003
}

// ── A03: Command injection (child_process.exec) ───────────────────────────────
function listFiles(directory) {
    exec(`ls -la ${directory}`, (err, stdout) => {     // INJ-002
        console.log(stdout);
    });
}

// ── A03: Command injection (execSync) ─────────────────────────────────────────
const { execSync } = require('child_process');
function buildProject(projectName) {
    execSync(`make ${projectName}`);                   // INJ-002
}

// ── A02: Weak cryptography — MD5 ─────────────────────────────────────────────
function hashPassword(password) {
    return crypto.createHash('md5').update(password).digest('hex');  // CRYPT-001
}

// ── A02: Weak cryptography — SHA1 ────────────────────────────────────────────
function legacySignature(data) {
    return crypto.createHash('sha1').update(data).digest('hex');     // CRYPT-002
}

// ── A02: Insecure randomness for token ───────────────────────────────────────
function generateToken() {
    const token = Math.random().toString(36);          // CRYPT-003
    return token;
}

// ── A02: Plain HTTP endpoint ──────────────────────────────────────────────────
const PAYMENT_API = "http://api.payments.example.com/charge"; // SEC-003

// ── A09: Sensitive data logging ───────────────────────────────────────────────
function login(username, password) {
    console.log(`Login attempt: user=${username} password=${password}`); // LOG-001
}

// ── A02: Hardcoded secret token ───────────────────────────────────────────────
const auth_token = "Bearer DEMO_JWT_TOKEN_PLACEHOLDER_FOR_SAST_TESTING"; // SEC-002
