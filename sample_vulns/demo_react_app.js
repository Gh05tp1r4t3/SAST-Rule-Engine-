/**
 * demo_react_app.js — Frontend JavaScript with client-side security mistakes.
 * Scans for: SEC-002, SEC-003, CRYPT-003, INJ-003, LOG-001
 */

// ── Hardcoded API keys embedded in frontend bundle ────────────────────────────
const GOOGLE_MAPS_KEY   = "DEMO_GOOGLE_MAPS_API_KEY_PLACEHOLDER_FOR_SAST"; // SEC-002
const FIREBASE_API_KEY  = "DEMO_FIREBASE_API_KEY_PLACEHOLDER_FOR_SAST_SCAN"; // SEC-002
const PUSHER_APP_KEY    = "DEMO_PUSHER_APP_KEY_PLACEHOLDER_FOR_SAST_SCAN";   // SEC-002
const MIXPANEL_TOKEN    = "DEMO_MIXPANEL_TOKEN_PLACEHOLDER_FOR_SAST_SCAN";   // SEC-002

// ── Plain HTTP API calls ──────────────────────────────────────────────────────
const API_BASE          = "http://api.myapp.example.com/v1";        // SEC-003
const CDN_URL           = "http://cdn.example.com/assets";          // SEC-003
const TRACKING_PIXEL    = "http://track.analytics.example.com/px";  // SEC-003

// ── eval for dynamic component rendering ─────────────────────────────────────
function renderDynamicComponent(componentCode) {
    return eval(componentCode);                              // INJ-003
}

function executeUserMacro(macroString) {
    const result = eval(macroString);                        // INJ-003
    return result;
}

// ── Insecure random for UI tokens / CSRF ─────────────────────────────────────
function generateCSRFToken() {
    const token = Math.random().toString(36);                // CRYPT-003
    return token;
}

function generateUploadNonce() {
    return Math.random().toString(16).slice(2);              // CRYPT-003
}

function generateOTPCode() {
    const otp = Math.floor(Math.random() * 900000) + 100000; // CRYPT-003
    return otp;
}

// ── Sensitive data in console logs ────────────────────────────────────────────
function handleLogin(username, password) {
    console.log(`Login: user=${username} password=${password}`); // LOG-001
    fetch(`${API_BASE}/auth`, {
        method: 'POST',
        body: JSON.stringify({ username, password })
    });
}

function storeAuthToken(token) {
    console.log(`Storing auth token: ${token}`);             // LOG-001
    localStorage.setItem('auth_token', token);
}

function debugUserSession(secret) {
    console.log(`Session secret: ${secret}`);                // LOG-001
}
