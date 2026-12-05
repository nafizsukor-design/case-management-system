// ==========================================
// MITRANS Portal Auth Guard
// ==========================================

// Safeguard against redeclaration errors across different pages
if (typeof APPS_SCRIPT_URL === 'undefined') {
    var APPS_SCRIPT_URL = "https://script.google.com/macros/s/AKfycbwcRsAeeco8O7hYGJMDL7Mei-5bz1KA2aOaIhH05DrblvQhNDYnxqTrb7P_dS8iFK7H/exec";
}

const INACTIVITY_LIMIT = 60 * 60 * 1000; // 1 Hour in milliseconds

// Helper: Get session token from localStorage
function getAuthToken() {
    return localStorage.getItem('migo_token') || '';
}

// Helper: Get logged in user from localStorage
function getLoggedInUser() {
    const userStr = localStorage.getItem('migo_logged_in_user');
    if (!userStr) return null;
    try {
        return JSON.parse(userStr);
    } catch (e) {
        return null;
    }
}

// Helper: Clear auth session keys and redirect to login
function clearAuthSessionAndRedirect() {
    localStorage.removeItem('migo_token');
    localStorage.removeItem('migo_logged_in_user');
    localStorage.removeItem('migo_last_activity');
    window.location.href = 'login_user.html';
}

// 1. Guard for Protected Pages (Pre-Meeting, Post-Meeting, Profile, Dashboard)
function enforceAuthGuard() {
    const user = getLoggedInUser();
    const token = getAuthToken();
    if (!user || !token) {
        alert("Unauthorized access. Please sign in first.");
        clearAuthSessionAndRedirect();
        return;
    }

    initInactivityTimer();
}

// 1.B Guard Exclusively for Admin Pages (Enforces Single Admin Verification)
async function enforceAdminGuard() {
    const user = getLoggedInUser();
    const token = getAuthToken();
    if (!user || !user.email || !token) {
        alert("Unauthorized access. Please sign in first.");
        clearAuthSessionAndRedirect();
        return;
    }

    try {
        const url = `${APPS_SCRIPT_URL}?action=verifyAdmin&email=${encodeURIComponent(user.email)}&token=${encodeURIComponent(token)}`;
        const response = await fetch(url);
        const result = await response.json();

        if (result.status !== 'success') {
            if (String(result.message || "").toLowerCase().includes("unauthorized")) {
                alert("Session expired or unauthorized. Please sign in again.");
                clearAuthSessionAndRedirect();
                return;
            }
            alert("Access Denied: This page is strictly restricted to the active system administrator.");
            window.location.href = 'index.html';
            return;
        }

        if (result.isAdmin !== true) {
            alert("Access Denied: This page is strictly restricted to the active system administrator.");
            window.location.href = 'index.html';
            return;
        }
    } catch (err) {
        console.error("Admin verification check failed:", err);
        alert("Security verification failed. Redirecting to home.");
        window.location.href = 'index.html';
        return;
    }

    initInactivityTimer();
}

// 2. Guard for Login/Register Pages (If already logged in, skip login page and go to dashboard)
function enforceGuestGuard() {
    const user = getLoggedInUser();
    const token = getAuthToken();
    if (user && token) {
        window.location.href = 'index.html';
    }
}

// 3. 1-Hour Inactivity Auto-Logout Mechanism
function resetInactivityTimer() {
    if (!getLoggedInUser() || !getAuthToken()) return;
    localStorage.setItem('migo_last_activity', Date.now());
}

function checkInactivity() {
    const lastActivity = localStorage.getItem('migo_last_activity');
    if (lastActivity && (getLoggedInUser() || getAuthToken())) {
        const elapsed = Date.now() - parseInt(lastActivity, 10);
        if (elapsed > INACTIVITY_LIMIT) {
            alert("Session expired due to 1 hour of inactivity. Please sign in again.");
            clearAuthSessionAndRedirect();
        }
    }
}

function initInactivityTimer() {
    ['mousemove', 'keydown', 'click', 'scroll', 'touchstart'].forEach(event => {
        window.addEventListener(event, resetInactivityTimer);
    });

    if (!localStorage.getItem('migo_last_activity')) {
        resetInactivityTimer();
    }

    setInterval(checkInactivity, 30000);
}

// 4. Global Sign Out Helper
function handleSignOut(event) {
    if (event) event.preventDefault();
    clearAuthSessionAndRedirect();
}