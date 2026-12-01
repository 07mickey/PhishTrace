/**
 * PhishTrace API Client (Vanilla ES Module)
 *
 * Uses the configured Vite `/api` proxy directly and consistently.
 * Strictly passive client: never fetches, resolves, or navigates to target URLs.
 */

const API_BASE = '/api';

/**
 * Custom API Error containing status code and error details.
 */
export class ApiError extends Error {
  constructor(message, status = 0, data = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.data = data;
  }
}

/**
 * Perform a consistent JSON API request.
 * @param {string} endpoint - Path relative to /api (e.g. '/health' or '/scan')
 * @param {RequestInit} [options] - Fetch options
 * @returns {Promise<any>}
 */
async function requestJson(endpoint, options = {}) {
  const url = `${API_BASE}${endpoint}`;
  let response;

  try {
    response = await fetch(url, {
      credentials: 'include',
      ...options,
      headers: {
        Accept: 'application/json',
        ...(options.headers || {}),
      },
    });
  } catch (networkError) {
    throw new ApiError(
      'Could not reach the PhishTrace server. Make sure the backend is running and try again.',
      0
    );
  }

  const contentType = response.headers.get('content-type') || '';
  const isJson = contentType.includes('application/json');

  if (!response.ok) {
    let errorMessage = `Request failed (error ${response.status}). Please try again.`;
    let errorData = null;

    if (isJson) {
      try {
        errorData = await response.json();
        if (errorData && errorData.error) {
          errorMessage = errorData.error;
        }
      } catch {
        // Fallback to default message
      }
    } else {
      const text = await response.text();
      if (response.status === 502 || response.status === 504) {
        errorMessage = 'The PhishTrace server is not responding right now. Please try again in a moment.';
      } else if (response.status === 500) {
        errorMessage = 'Something went wrong on our server while checking this link. Please try again.';
      } else if (text) {
        errorMessage = text.slice(0, 120);
      }
    }

    if (response.status === 429) {
      const retryHeader = response.headers.get('Retry-After');
      const seconds = retryHeader || (errorData && errorData.retry_after) || 60;
      errorMessage = `Too many requests right now. Please wait ${seconds} seconds before checking another link.`;
    }

    throw new ApiError(errorMessage, response.status, errorData);
  }

  if (!isJson) {
    throw new ApiError(
      'The server sent back an unexpected reply. Please try again.',
      response.status
    );
  }

  return await response.json();
}

/**
 * Check backend API health status.
 * @returns {Promise<{service: string, status: string}>}
 */
export async function checkHealth() {
  const data = await requestJson('/health', { method: 'GET' });
  if (!data || data.status !== 'ok') {
    throw new ApiError('The PhishTrace server reported a problem.', 500, data);
  }
  return data;
}

/**
 * Validate URL client-side before network submission.
 * Strictly adheres to backend url_validator rules:
 * - Scheme must be http:// or https:// (auto-prepends https:// if missing)
 * - Maximum 2048 characters
 * - Valid hostname required
 * - Embedded credentials (user:pass@host) rejected
 * @param {string} input - Raw URL
 * @returns {{ valid: boolean, normalizedUrl?: string, error?: string }}
 */
export function validateUrlClient(input) {
  if (!input || typeof input !== 'string') {
    return { valid: false, error: 'Please enter a web link to check.' };
  }

  let trimmed = input.trim();
  if (trimmed.length === 0) {
    return { valid: false, error: 'Please enter a web link—this field cannot be blank.' };
  }

  if (trimmed.length > 2048) {
    return { valid: false, error: 'This link is too long (maximum 2,048 characters).' };
  }

  // Check for explicit scheme (e.g. ftp://, javascript:) vs host:port
  const schemeMatch = trimmed.match(/^([A-Za-z][A-Za-z0-9+.-]*):/);
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    const isHostPort = /^(?:\[[^\]]+\]|[^/:?#]+):(\d+)(?:[/?#]|$)/.test(trimmed);
    if (scheme !== 'http' && scheme !== 'https' && !isHostPort) {
      return { valid: false, error: 'Only standard web links (http:// or https://) are supported.' };
    }
  }

  // Auto-prepend https:// if scheme is missing
  if (!/^https?:\/\//i.test(trimmed)) {
    trimmed = 'https://' + trimmed;
  }

  try {
    const parsed = new URL(trimmed);
    const protocol = parsed.protocol.toLowerCase();

    if (protocol !== 'http:' && protocol !== 'https:') {
      return { valid: false, error: 'Only standard web links (http:// or https://) are supported.' };
    }

    if (parsed.username || parsed.password) {
      return { valid: false, error: 'Links that include a username or password (user:pass@site) are not allowed.' };
    }

    if (!parsed.hostname) {
      return { valid: false, error: 'Please enter a valid website name or IP address.' };
    }

    return { valid: true, normalizedUrl: trimmed };
  } catch (err) {
    return { valid: false, error: 'Malformed URL syntax. Please check domain and structure.' };
  }
}

/**
 * Submit URL to PhishTrace scan endpoint.
 * @param {string} rawUrl - Submitted URL
 * @returns {Promise<object>} Complete scan result payload
 */
export async function scanUrl(rawUrl) {
  const validation = validateUrlClient(rawUrl);
  if (!validation.valid) {
    throw new ApiError(validation.error, 400);
  }

  return await requestJson('/scan', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ url: validation.normalizedUrl }),
  });
}

/**
 * Check current authentication state via server-managed session.
 * @returns {Promise<{authenticated: boolean, user: object|null}>}
 */
export async function getAuthStatus() {
  return await requestJson('/auth/me', { method: 'GET' });
}

/**
 * Sign in user with username/email and password.
 * @param {string} identifier - Username or Email
 * @param {string} password - Password
 * @returns {Promise<object>}
 */
export async function loginUser(identifier, password) {
  return await requestJson('/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: identifier, password }),
  });
}

/**
 * Register a new user account.
 * @param {string} username - Username (3-30 chars)
 * @param {string} password - Password (min 8 chars)
 * @param {string} [email] - Optional email address
 * @returns {Promise<object>}
 */
export async function registerUser(username, password, email = null) {
  const payload = { username, password };
  if (email && email.trim()) {
    payload.email = email.trim();
  }
  return await requestJson('/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

/**
 * Sign out current session.
 * @returns {Promise<object>}
 */
export async function logoutUser() {
  return await requestJson('/auth/logout', { method: 'POST' });
}

/**
 * Retrieve AI Assistant configuration status.
 * @returns {Promise<object>}
 */
export async function getAssistantStatus() {
  return await requestJson('/assistant/status', { method: 'GET' });
}

/**
 * Send grounded query to AI Assistant.
 * @param {string} message - User question
 * @param {object} [context] - Telemetry grounding context
 * @returns {Promise<object>}
 */
export async function sendAssistantMessage(message, context = null) {
  return await requestJson('/assistant/chat', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ message, context }),
  });
}
