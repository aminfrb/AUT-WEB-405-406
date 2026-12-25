export const DEFAULT_API_BASE_URL = 'http://localhost:4010';

export const LIMITS = Object.freeze({
  USERNAME_MIN: 3,
  USERNAME_MAX: 32,
  USERNAME_PATTERN: /^[a-zA-Z0-9_]+$/,
  PASSWORD_MIN: 8,
  PASSWORD_MAX: 64,
  URL_MAX: 2048,
  INTERVAL_MIN: 30,
  INTERVAL_MAX: 300,
  THRESHOLD_MIN: 0,
  THRESHOLD_MAX: 100,
  MAX_URLS: 20,
});

const KEYS = Object.freeze({
  BASE_URL: 'http_monitor_api_base_url',
  TOKEN: 'http_monitor_access_token',
  USERNAME: 'http_monitor_username',
});

function readStorage(key) {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeStorage(key, value) {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Ignore storage quota or privacy-mode errors.
  }
}

function removeStorage(key) {
  try {
    window.localStorage.removeItem(key);
  } catch {
    // Ignore storage access errors.
  }
}

export function normalizeBaseUrl(rawUrl) {
  const trimmed = String(rawUrl ?? '').trim();
  if (!/^https?:\/\//i.test(trimmed)) {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || !parsed.hostname) {
      return null;
    }
    return parsed.href.replace(/\/+$/, '');
  } catch {
    return null;
  }
}

export function getApiBaseUrl() {
  const stored = readStorage(KEYS.BASE_URL);
  return normalizeBaseUrl(stored) ?? DEFAULT_API_BASE_URL;
}

export function setApiBaseUrl(rawUrl) {
  const normalized = normalizeBaseUrl(rawUrl);
  if (!normalized) {
    throw new Error('Base URL must start with http:// or https://');
  }
  writeStorage(KEYS.BASE_URL, normalized);
  return normalized;
}

export function resetApiBaseUrl() {
  removeStorage(KEYS.BASE_URL);
  return DEFAULT_API_BASE_URL;
}

export function getSession() {
  const token = readStorage(KEYS.TOKEN);
  if (!token) {
    return null;
  }
  return {
    token,
    username: readStorage(KEYS.USERNAME) || '',
  };
}

export function setSession({ token, username }) {
  writeStorage(KEYS.TOKEN, token);
  writeStorage(KEYS.USERNAME, username || '');
}

export function clearSession() {
  removeStorage(KEYS.TOKEN);
  removeStorage(KEYS.USERNAME);
}
