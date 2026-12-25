import { loginUser, registerUser } from './api.js';
import { setSession } from './config.js';
import { hideNotice, setButtonBusy, setNotice } from './format.js';
import {
  announce,
  bindFormValidation,
  clearFormErrors,
  validatePassword,
  validateUsername,
} from './validation.js';

export function initAuth({ onAuthenticated }) {
  const tabLogin = document.getElementById('tab-login');
  const tabRegister = document.getElementById('tab-register');
  const authBanner = document.getElementById('auth-banner');

  const loginForm = document.getElementById('login-form');
  const loginFeedback = document.getElementById('login-feedback');
  const loginSubmit = document.getElementById('login-submit');

  const registerForm = document.getElementById('register-form');
  const registerFeedback = document.getElementById('register-feedback');
  const registerSubmit = document.getElementById('register-submit');

  const validateLogin = bindFormValidation(loginForm, {
    username: validateUsername,
    password: validatePassword,
  });

  const validateRegister = bindFormValidation(registerForm, {
    username: validateUsername,
    password: validatePassword,
  });

  function setMode(mode) {
    const isLogin = mode === 'login';
    tabLogin.setAttribute('aria-selected', String(isLogin));
    tabRegister.setAttribute('aria-selected', String(!isLogin));
    loginForm.hidden = !isLogin;
    registerForm.hidden = isLogin;
    hideNotice(loginFeedback);
    hideNotice(registerFeedback);
    clearFormErrors(loginForm);
    clearFormErrors(registerForm);
  }

  tabLogin.addEventListener('click', () => {
    setMode('login');
    loginForm.elements.namedItem('username')?.focus();
  });

  tabRegister.addEventListener('click', () => {
    setMode('register');
    registerForm.elements.namedItem('username')?.focus();
  });

  document.querySelectorAll('[data-toggle-password]').forEach((button) => {
    button.addEventListener('click', () => {
      const targetId = button.dataset.togglePassword;
      const input = document.getElementById(targetId);
      if (!input) {
        return;
      }
      const reveal = input.type === 'password';
      input.type = reveal ? 'text' : 'password';
      button.setAttribute('aria-pressed', String(reveal));
      button.setAttribute('aria-label', reveal ? 'Hide password' : 'Show password');
      button.textContent = reveal ? 'Hide' : 'Show';
    });
  });

  registerForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    hideNotice(authBanner);
    hideNotice(registerFeedback);

    if (!validateRegister()) {
      return;
    }

    const username = registerForm.elements.namedItem('username').value;
    const password = registerForm.elements.namedItem('password').value;

    setButtonBusy(registerSubmit, true, 'Creating account...');
    try {
      const created = await registerUser({ username, password });
      const returnedUsername = created?.username || username;
      const returnedId = created?.id;

      setNotice(registerFeedback, {
        type: 'success',
        title: 'Account created',
        detail: returnedId !== undefined
          ? `Registered "${returnedUsername}" (ID #${returnedId}). You can now sign in.`
          : `Registered "${returnedUsername}". You can now sign in.`,
      });
      announce('Account created successfully.');

      const loginUsernameInput = loginForm.elements.namedItem('username');
      if (loginUsernameInput && !loginUsernameInput.value) {
        loginUsernameInput.value = returnedUsername;
      }
      registerForm.reset();
      clearFormErrors(registerForm);
    } catch (error) {
      setNotice(registerFeedback, {
        type: 'error',
        title: 'Registration failed',
        detail: error.message,
      });
    } finally {
      setButtonBusy(registerSubmit, false);
    }
  });

  loginForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    hideNotice(authBanner);
    hideNotice(loginFeedback);

    if (!validateLogin()) {
      return;
    }

    const username = loginForm.elements.namedItem('username').value;
    const password = loginForm.elements.namedItem('password').value;

    setButtonBusy(loginSubmit, true, 'Signing in...');
    try {
      const result = await loginUser({ username, password });
      if (!result?.access_token) {
        throw new Error('Server response did not include an access token.');
      }

      setSession({ token: result.access_token, username });
      loginForm.reset();
      clearFormErrors(loginForm);
      onAuthenticated();
    } catch (error) {
      setNotice(loginFeedback, {
        type: 'error',
        title: 'Sign in failed',
        detail: error.message,
      });
    } finally {
      setButtonBusy(loginSubmit, false);
    }
  });

  function showBanner(options) {
    if (options) {
      setNotice(authBanner, options);
    } else {
      hideNotice(authBanner);
    }
  }

  function resetToLogin(bannerOptions = null) {
    setMode('login');
    showBanner(bannerOptions);
  }

  return {
    setMode,
    showBanner,
    resetToLogin,
  };
}
