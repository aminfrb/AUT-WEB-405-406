import { clearSession, getApiBaseUrl, getSession } from './config.js';

let unauthorizedHandler = null;

export class ApiError extends Error {
  constructor(message, { status = 0, code = '', isNetworkError = false } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.isNetworkError = isNetworkError;
  }
}

export function setUnauthorizedHandler(handler) {
  unauthorizedHandler = handler;
}

function mapErrorMessage(status, code, serverMessage, { isLogin = false } = {}) {
  if (status === 409) {
    if (code === 'url_limit_reached') {
      return 'URL limit reached. Each account can monitor at most 20 URLs.';
    }
    if (code === 'conflict') {
      return 'This username already exists. Choose a different username.';
    }
  }

  if (status === 404 || code === 'not_found') {
    return 'The requested URL was not found.';
  }

  if (status === 401 || code === 'unauthorized') {
    return isLogin
      ? 'Invalid username or password.'
      : 'Your session is missing or expired. Sign in again to continue.';
  }

  if (status === 400 || code === 'invalid_request') {
    return serverMessage || 'The server rejected the request due to invalid input.';
  }

  if (status === 415 || code === 'unsupported_media_type') {
    return 'The server expected a JSON request body (application/json).';
  }

  if (status >= 500) {
    return 'The server encountered an unexpected error. Try again shortly.';
  }

  return serverMessage || `Request failed with status ${status}.`;
}

async function parseJsonSafe(response) {
  const text = await response.text();
  if (!text) {
    return null;
  }
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

async function request(path, { method = 'GET', body, auth = true, isLogin = false, signal } = {}) {
  const baseUrl = getApiBaseUrl();
  const headers = { Accept: 'application/json' };

  if (auth) {
    const session = getSession();
    if (!session?.token) {
      clearSession();
      const message = mapErrorMessage(401, 'unauthorized', '');
      unauthorizedHandler?.(message);
      throw new ApiError(message, { status: 401, code: 'unauthorized' });
    }
    headers.Authorization = `Bearer ${session.token}`;
  }

  const init = { method, headers, signal };

  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }

  let response;
  try {
    response = await fetch(`${baseUrl}${path}`, init);
  } catch (error) {
    if (error.name === 'AbortError') {
      throw error;
    }
    throw new ApiError(
      `Could not reach ${baseUrl}. Check that the API or mock server is running and allows CORS.`,
      { isNetworkError: true },
    );
  }

  const data = await parseJsonSafe(response);

  if (!response.ok) {
    const code = typeof data?.code === 'string' ? data.code : '';
    const serverMessage = typeof data?.message === 'string' ? data.message : '';
    const message = mapErrorMessage(response.status, code, serverMessage, { isLogin });

    if (response.status === 401 && auth) {
      clearSession();
      unauthorizedHandler?.(message);
    }

    throw new ApiError(message, { status: response.status, code });
  }

  return data;
}

export function registerUser({ username, password }) {
  return request('/users', {
    method: 'POST',
    auth: false,
    body: { username, password },
  });
}

export function loginUser({ username, password }) {
  return request('/login', {
    method: 'POST',
    auth: false,
    isLogin: true,
    body: { username, password },
  });
}

export function listUrls({ signal } = {}) {
  return request('/urls', { method: 'GET', signal });
}

export function createUrl({ url, interval_seconds, failure_threshold }) {
  return request('/urls', {
    method: 'POST',
    body: { url, interval_seconds, failure_threshold },
  });
}

export function updateUrl(id, payload) {
  return request(`/urls/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: payload,
  });
}

export function getDailyStatistics(id, date, { signal } = {}) {
  const params = new URLSearchParams({ date });
  return request(`/urls/${encodeURIComponent(id)}/statistics?${params.toString()}`, {
    method: 'GET',
    signal,
  });
}

export function listAlerts(id, { signal } = {}) {
  return request(`/urls/${encodeURIComponent(id)}/alerts`, {
    method: 'GET',
    signal,
  });
}
