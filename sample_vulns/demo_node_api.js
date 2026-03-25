/**
 * demo_node_api.js — Express.js REST API with backend security vulnerabilities.
 * Scans for: INJ-002, INJ-003, SEC-001, SEC-002, SEC-003, CRYPT-001, CRYPT-002, LOG-001
 */

const crypto  = require('crypto');
const { exec, execSync } = require('child_process');

// ── Hardcoded credentials ─────────────────────────────────────────────────────
const DB_PASSWORD     = "DEMO_MONGO_PASSWORD_PLACEHOLDER_SAST";            // SEC-001
const JWT_SECRET      = "DEMO_JWT_SIGNING_SECRET_PLACEHOLDER_FOR_SAST";    // SEC-002
const STRIPE_SECRET   = "DEMO_STRIPE_SECRET_KEY_PLACEHOLDER_FOR_SAST";     // SEC-002
const SENDGRID_KEY    = "DEMO_SENDGRID_API_KEY_PLACEHOLDER_FOR_SAST_SCAN"; // SEC-002

// ── Insecure endpoints ────────────────────────────────────────────────────────
const PAYMENT_API     = "http://payments.example.com/charge"; // SEC-003
const ANALYTICS_API   = "http://analytics.example.com/events"; // SEC-003

// ── Command injection ─────────────────────────────────────────────────────────
function convertFile(filename) {
    exec(`ffmpeg -i ${filename} output.mp4`, (err, stdout) => { // INJ-002
        console.log(stdout);
    });
}

function runSystemReport(reportType) {
    const output = execSync(`generate-report --type ${reportType}`); // INJ-002
    return output.toString();
}

// ── eval injection ────────────────────────────────────────────────────────────
function processTemplate(templateStr) {
    return eval(templateStr);                                // INJ-003
}

function calculateDiscount(formula) {
    const result = eval(formula);                            // INJ-003
    return result;
}

// ── Weak cryptography ─────────────────────────────────────────────────────────
function hashPassword(password) {
    return crypto.createHash('md5').update(password).digest('hex'); // CRYPT-001
}

function signPayload(payload) {
    return crypto.createHash('sha1').update(payload).digest('hex'); // CRYPT-002
}

// ── Insecure random for tokens ────────────────────────────────────────────────
function generateSessionToken() {
    const token = Math.random().toString(36).slice(2);       // CRYPT-003
    return token;
}

function generateApiKey() {
    const secret = Math.random() * 1e16;                    // CRYPT-003
    return secret.toString(16);
}

// ── Sensitive data logging ────────────────────────────────────────────────────
function authenticateUser(username, password) {
    console.log(`Auth attempt: ${username} password=${password}`); // LOG-001
}

function handlePayment(amount, token) {
    console.log(`Payment token: ${token}, amount: $${amount}`);    // LOG-001
}
