import { setUnauthorizedHandler } from './api.js';
import { initAuth } from './auth.js';
import {
  clearSession,
  getApiBaseUrl,
  getSession,
  resetApiBaseUrl,
  setApiBaseUrl,
} from './config.js';
import { hideNotice, setNotice, setupDialogDismiss } from './format.js';
import { initMonitoring } from './monitoring.js';
import { initUrls } from './urls.js';
import { announce, bindFormValidation, clearFormErrors, validateBaseUrl } from './validation.js';

const authView = document.getElementById('auth-view');
const dashboardView = document.getElementById('dashboard-view');
const sessionControls = document.getElementById('session-controls');
const sessionUsername = document.getElementById('session-username');
const logoutBtn = document.getElementById('logout-btn');

const activeServerLabel = document.getElementById('active-server-label');
const authServerLabel = document.getElementById('auth-server-label');
const openServerBtn = document.getElementById('open-server-settings');
const authChangeServerBtn = document.getElementById('auth-change-server');

const dashboardNotice = document.getElementById('dashboard-notice');
const dismissNoticeBtn = document.getElementById('dismiss-notice-btn');

const serverDialog = document.getElementById('server-dialog');
const serverForm = document.getElementById('server-form');
const serverUrlInput = document.getElementById('server-url-input');
const resetServerBtn = document.getElementById('reset-server-btn');
const editDialog = document.getElementById('edit-url-dialog');

setupDialogDismiss(serverDialog);
setupDialogDismiss(editDialog);

document.querySelectorAll('[data-close-dialog]').forEach((button) => {
  button.addEventListener('click', () => {
    const dialog = document.getElementById(button.dataset.closeDialog);
    dialog?.close();
  });
});

function syncServerLabels() {
  const baseUrl = getApiBaseUrl();
  activeServerLabel.textContent = baseUrl;
  authServerLabel.textContent = baseUrl;
}

function showDashboardNotice(options) {
  setNotice(dashboardNotice, options);
}

dismissNoticeBtn.addEventListener('click', () => {
  hideNotice(dashboardNotice);
});

let urlsController;
let monitoringController;

function showAuthView(bannerOptions = null) {
  dashboardView.hidden = true;
  sessionControls.hidden = true;
  authView.hidden = false;
  hideNotice(dashboardNotice);
  urlsController.reset();
  monitoringController.reset();
  authController.resetToLogin(bannerOptions);
}

function showDashboardView() {
  const session = getSession();
  if (!session) {
    showAuthView();
    return;
  }
  authView.hidden = true;
  dashboardView.hidden = false;
  sessionControls.hidden = false;
  sessionUsername.textContent = session.username || 'Signed in';
  hideNotice(dashboardNotice);
  urlsController.loadUrls();
}

const authController = initAuth({
  onAuthenticated: () => {
    showDashboardView();
  },
});

monitoringController = initMonitoring({
  onSelectionChange: (id) => {
    urlsController.selectUrl(id, false);
  },
});

urlsController = initUrls({
  onUrlsChanged: (urls, selectedId, options) => {
    monitoringController.syncUrls(urls, selectedId, options);
  },
  onSelectUrl: (id) => {
    monitoringController.selectUrl(id);
  },
  onNotify: showDashboardNotice,
});

setUnauthorizedHandler((message) => {
  if (!authView.hidden) {
    return;
  }
  showAuthView({
    type: 'error',
    title: 'Authentication required',
    detail: message,
  });
  announce('Session expired. Please sign in again.');
});

logoutBtn.addEventListener('click', () => {
  clearSession();
  showAuthView({
    type: 'info',
    title: 'Signed out',
    detail: 'Your session token has been cleared.',
  });
  announce('Signed out.');
});

const validateServerForm = bindFormValidation(serverForm, {
  base_url: validateBaseUrl,
});

function openServerModal() {
  serverUrlInput.value = getApiBaseUrl();
  clearFormErrors(serverForm);
  serverDialog.showModal();
}

openServerBtn.addEventListener('click', openServerModal);
authChangeServerBtn.addEventListener('click', openServerModal);

document.querySelectorAll('[data-server-preset]').forEach((button) => {
  button.addEventListener('click', () => {
    serverUrlInput.value = button.dataset.serverPreset;
    clearFormErrors(serverForm);
    serverUrlInput.focus();
  });
});

resetServerBtn.addEventListener('click', () => {
  const defaultUrl = resetApiBaseUrl();
  serverUrlInput.value = defaultUrl;
  syncServerLabels();
  clearFormErrors(serverForm);
  serverDialog.close();
  if (!dashboardView.hidden) {
    showDashboardNotice({
      type: 'info',
      title: 'API server reset',
      detail: `Using default server ${defaultUrl}.`,
    });
    urlsController.loadUrls();
  }
});

serverForm.addEventListener('submit', (event) => {
  event.preventDefault();
  if (!validateServerForm()) {
    return;
  }
  const saved = setApiBaseUrl(serverUrlInput.value);
  syncServerLabels();
  serverDialog.close();
  announce(`API base URL set to ${saved}.`);
  if (!dashboardView.hidden) {
    showDashboardNotice({
      type: 'info',
      title: 'API server updated',
      detail: `Requests will now be sent to ${saved}.`,
    });
    urlsController.loadUrls();
  }
});

syncServerLabels();
if (getSession()) {
  showDashboardView();
} else {
  showAuthView();
}
