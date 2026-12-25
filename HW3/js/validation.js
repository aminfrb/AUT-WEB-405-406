import { LIMITS, normalizeBaseUrl } from './config.js';

const announcer = document.getElementById('sr-announcer');
const supportsUserInvalid = typeof CSS !== 'undefined' && CSS.supports?.('selector(:user-invalid)');
let announceTimer;

export function announce(message) {
  if (!announcer) {
    return;
  }
  clearTimeout(announceTimer);
  announcer.textContent = '';
  announceTimer = setTimeout(() => {
    announcer.textContent = message;
  }, 100);
}

export function validateUsername(rawValue) {
  const value = String(rawValue ?? '');
  if (!value) {
    return 'Enter a username.';
  }
  if (value.length < LIMITS.USERNAME_MIN || value.length > LIMITS.USERNAME_MAX) {
    return `Username must be ${LIMITS.USERNAME_MIN} to ${LIMITS.USERNAME_MAX} characters.`;
  }
  if (!LIMITS.USERNAME_PATTERN.test(value)) {
    return 'Use only English letters, numbers, and underscores.';
  }
  return '';
}

export function validatePassword(rawValue) {
  const value = String(rawValue ?? '');
  if (!value) {
    return 'Enter a password.';
  }
  if (value.length < LIMITS.PASSWORD_MIN || value.length > LIMITS.PASSWORD_MAX) {
    return `Password must be ${LIMITS.PASSWORD_MIN} to ${LIMITS.PASSWORD_MAX} characters.`;
  }
  return '';
}

export function validateHttpUrl(rawValue) {
  const value = String(rawValue ?? '').trim();
  if (!value) {
    return 'Enter an endpoint URL.';
  }
  if (value.length > LIMITS.URL_MAX) {
    return `URL must be at most ${LIMITS.URL_MAX} characters.`;
  }
  if (!/^https?:\/\//i.test(value)) {
    return 'URL must start with http:// or https://.';
  }
  try {
    const parsed = new URL(value);
    if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || !parsed.hostname) {
      return 'Enter a valid http:// or https:// URL.';
    }
  } catch {
    return 'Enter a valid http:// or https:// URL.';
  }
  return '';
}

export function validateBaseUrl(rawValue) {
  return normalizeBaseUrl(rawValue)
    ? ''
    : 'Enter a valid server origin starting with http:// or https://.';
}

export function validateIntegerRange(rawValue, { label, min, max }) {
  const text = String(rawValue ?? '').trim();
  if (!text) {
    return `Enter ${label}.`;
  }
  if (!/^-?\d+$/.test(text)) {
    return `${label} must be a whole number.`;
  }
  const num = Number.parseInt(text, 10);
  if (!Number.isSafeInteger(num) || num < min || num > max) {
    return `${label} must be between ${min} and ${max}.`;
  }
  return '';
}

export function validateUtcDate(rawValue) {
  const value = String(rawValue ?? '').trim();
  if (!value) {
    return 'Select a UTC date.';
  }
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (!match) {
    return 'Date must follow YYYY-MM-DD format.';
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const check = new Date(Date.UTC(year, month - 1, day));
  if (
    check.getUTCFullYear() !== year
    || check.getUTCMonth() + 1 !== month
    || check.getUTCDate() !== day
  ) {
    return 'Enter a valid calendar date.';
  }
  return '';
}

function linkError(input, shown) {
  const errorId = input.dataset.error;
  if (!errorId) {
    return;
  }
  const current = (input.getAttribute('aria-describedby') || '')
    .split(/\s+/)
    .filter((id) => id && id !== errorId);
  if (shown) {
    current.push(errorId);
  }
  if (current.length) {
    input.setAttribute('aria-describedby', current.join(' '));
  } else {
    input.removeAttribute('aria-describedby');
  }
}

export function setFieldError(input, message) {
  const errorEl = input.dataset.error ? document.getElementById(input.dataset.error) : null;
  const hasError = Boolean(message);

  input.setCustomValidity(message || '');
  input.setAttribute('aria-invalid', hasError ? 'true' : 'false');
  if (!supportsUserInvalid) {
    input.classList.toggle('user-invalid-fallback', hasError);
  }
  linkError(input, hasError);

  if (errorEl) {
    errorEl.textContent = message || '';
    errorEl.hidden = !hasError;
  }
}

export function clearFormErrors(form) {
  const fields = form.querySelectorAll('input, select, textarea');
  for (const field of fields) {
    setFieldError(field, '');
  }
}

export function bindFormValidation(form, validators) {
  const touched = new WeakSet();

  const validateField = (input) => {
    const validator = validators[input.name];
    if (!validator) {
      return true;
    }
    const message = input.validity.badInput
      ? 'Enter a valid whole number.'
      : validator(input.value);
    setFieldError(input, message);
    return !message;
  };

  form.addEventListener('blur', (event) => {
    const input = event.target;
    if (!(input instanceof HTMLInputElement) || !validators[input.name]) {
      return;
    }
    if (touched.has(input) || input.value !== '') {
      validateField(input);
    }
  }, true);

  form.addEventListener('input', (event) => {
    const input = event.target;
    if (!(input instanceof HTMLInputElement) || !validators[input.name]) {
      return;
    }
    touched.add(input);
    if (input.getAttribute('aria-invalid') === 'true') {
      validateField(input);
    }
  });

  form.addEventListener('reset', () => {
    setTimeout(() => clearFormErrors(form));
  });

  return function validateAll() {
    let firstInvalid = null;
    for (const name of Object.keys(validators)) {
      const input = form.elements.namedItem(name);
      if (!(input instanceof HTMLInputElement)) {
        continue;
      }
      touched.add(input);
      const ok = validateField(input);
      if (!ok && !firstInvalid) {
        firstInvalid = input;
      }
    }
    if (firstInvalid) {
      firstInvalid.focus();
      announce(firstInvalid.validationMessage);
      return false;
    }
    return true;
  };
}
