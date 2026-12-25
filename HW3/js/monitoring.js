import { getDailyStatistics, listAlerts } from './api.js';
import {
  formatPercent,
  formatUtcTimestamp,
  getTodayUtcDate,
  hideNotice,
  setButtonBusy,
  setNotice,
} from './format.js';
import { bindFormValidation, clearFormErrors, validateUtcDate } from './validation.js';

export function initMonitoring({ onSelectionChange }) {
  const urlSelect = document.getElementById('monitor-url-select');

  const statsForm = document.getElementById('stats-form');
  const statsDateInput = document.getElementById('stats-date');
  const loadStatsBtn = document.getElementById('load-stats-btn');
  const statsLoading = document.getElementById('stats-loading');
  const statsError = document.getElementById('stats-error');
  const statsEmptySelection = document.getElementById('stats-empty-selection');
  const statsContent = document.getElementById('stats-content');
  const statsContext = document.getElementById('stats-context');
  const statTotal = document.getElementById('stat-total');
  const statSuccess = document.getElementById('stat-success');
  const statFailed = document.getElementById('stat-failed');
  const statSuccessPct = document.getElementById('stat-success-pct');
  const statFailedPct = document.getElementById('stat-failed-pct');
  const statsChartArea = document.getElementById('stats-chart-area');
  const statsStackedBar = document.getElementById('stats-stacked-bar');
  const barSuccessValue = document.getElementById('bar-success-value');
  const barFailedValue = document.getElementById('bar-failed-value');
  const statsZeroState = document.getElementById('stats-zero-state');

  const refreshAlertsBtn = document.getElementById('refresh-alerts-btn');
  const alertsLoading = document.getElementById('alerts-loading');
  const alertsError = document.getElementById('alerts-error');
  const alertsEmptySelection = document.getElementById('alerts-empty-selection');
  const alertsEmpty = document.getElementById('alerts-empty');
  const alertsList = document.getElementById('alerts-list');

  let selectedUrlId = null;
  let statsController = null;
  let alertsController = null;

  statsDateInput.value = getTodayUtcDate();

  const validateStats = bindFormValidation(statsForm, {
    date: validateUtcDate,
  });

  function renderNoSelection() {
    statsController?.abort();
    alertsController?.abort();

    statsLoading.hidden = true;
    hideNotice(statsError);
    statsContent.hidden = true;
    statsEmptySelection.hidden = false;

    alertsLoading.hidden = true;
    hideNotice(alertsError);
    alertsEmpty.hidden = true;
    alertsList.hidden = true;
    alertsList.replaceChildren();
    alertsEmptySelection.hidden = false;

    loadStatsBtn.disabled = true;
    refreshAlertsBtn.disabled = true;
  }

  async function loadStatistics() {
    if (selectedUrlId === null) {
      return;
    }
    if (!validateStats()) {
      return;
    }

    statsController?.abort();
    statsController = new AbortController();

    const date = statsDateInput.value.trim();
    hideNotice(statsError);
    statsEmptySelection.hidden = true;
    statsContent.hidden = true;
    statsLoading.hidden = false;
    setButtonBusy(loadStatsBtn, true, 'Loading...');

    try {
      const stats = await getDailyStatistics(selectedUrlId, date, {
        signal: statsController.signal,
      });

      const total = Number(stats?.total_checks ?? 0);
      const success = Number(stats?.successful_checks ?? 0);
      const failed = Number(stats?.failed_checks ?? 0);
      const returnedDate = stats?.date || date;
      const returnedId = stats?.url_id ?? selectedUrlId;

      statsContext.textContent = `URL #${returnedId} · ${returnedDate} (UTC)`;
      statTotal.textContent = String(total);
      statSuccess.textContent = String(success);
      statFailed.textContent = String(failed);

      const successPctLabel = formatPercent(success, total);
      const failedPctLabel = formatPercent(failed, total);
      statSuccessPct.textContent = successPctLabel;
      statFailedPct.textContent = failedPctLabel;

      if (total <= 0) {
        statsChartArea.hidden = true;
        statsZeroState.hidden = false;
      } else {
        const successPct = (success / total) * 100;
        const failPct = (failed / total) * 100;
        statsChartArea.style.setProperty('--success-pct', `${successPct}%`);
        statsChartArea.style.setProperty('--fail-pct', `${failPct}%`);
        barSuccessValue.textContent = `${success} (${successPctLabel})`;
        barFailedValue.textContent = `${failed} (${failedPctLabel})`;
        statsStackedBar.setAttribute(
          'aria-label',
          `${success} successful (${successPctLabel}) and ${failed} failed (${failedPctLabel}) out of ${total} checks`,
        );
        statsChartArea.hidden = false;
        statsZeroState.hidden = true;
      }

      statsContent.hidden = false;
    } catch (error) {
      if (error.name === 'AbortError') {
        return;
      }
      if (error.status !== 401) {
        setNotice(statsError, {
          type: 'error',
          title: 'Could not load statistics',
          detail: error.message,
        });
      }
    } finally {
      statsLoading.hidden = true;
      setButtonBusy(loadStatsBtn, false);
    }
  }

  async function loadAlerts() {
    if (selectedUrlId === null) {
      return;
    }

    alertsController?.abort();
    alertsController = new AbortController();

    hideNotice(alertsError);
    alertsEmptySelection.hidden = true;
    alertsEmpty.hidden = true;
    alertsList.hidden = true;
    alertsLoading.hidden = false;
    setButtonBusy(refreshAlertsBtn, true, 'Refreshing...');

    try {
      const items = await listAlerts(selectedUrlId, {
        signal: alertsController.signal,
      });

      if (!Array.isArray(items) || items.length === 0) {
        alertsList.replaceChildren();
        alertsEmpty.hidden = false;
        return;
      }

      const nodes = items.map((alert) => {
        const li = document.createElement('li');
        li.className = 'alert-item';

        const top = document.createElement('div');
        top.className = 'alert-top';

        const idEl = document.createElement('span');
        idEl.className = 'alert-id mono';
        idEl.textContent = `Alert #${alert.id}`;

        const timeEl = document.createElement('time');
        timeEl.className = 'alert-time mono';
        timeEl.dateTime = alert.created_at || '';
        timeEl.textContent = formatUtcTimestamp(alert.created_at) || 'Unknown time';

        top.append(idEl, timeEl);

        const details = document.createElement('div');
        details.className = 'alert-details';

        const failuresSpan = document.createElement('span');
        failuresSpan.append(document.createTextNode('Failures recorded: '));
        const failuresStrong = document.createElement('strong');
        failuresStrong.className = 'mono';
        failuresStrong.textContent = String(alert.failure_count);
        failuresSpan.append(failuresStrong);

        const thresholdSpan = document.createElement('span');
        thresholdSpan.append(document.createTextNode('Threshold at alert: '));
        const thresholdStrong = document.createElement('strong');
        thresholdStrong.className = 'mono';
        thresholdStrong.textContent = String(alert.failure_threshold);
        thresholdSpan.append(thresholdStrong);

        details.append(failuresSpan, thresholdSpan);
        li.append(top, details);
        return li;
      });

      alertsList.replaceChildren(...nodes);
      alertsList.hidden = false;
    } catch (error) {
      if (error.name === 'AbortError') {
        return;
      }
      if (error.status !== 401) {
        setNotice(alertsError, {
          type: 'error',
          title: 'Could not load alerts',
          detail: error.message,
        });
      }
    } finally {
      alertsLoading.hidden = true;
      setButtonBusy(refreshAlertsBtn, false);
    }
  }

  function syncUrls(urls, activeId, { forceRefresh = false } = {}) {
    if (!urls.length) {
      const placeholder = document.createElement('option');
      placeholder.value = '';
      placeholder.textContent = 'No URLs available';
      urlSelect.replaceChildren(placeholder);
      urlSelect.disabled = true;
      selectedUrlId = null;
      renderNoSelection();
      return;
    }

    const options = urls.map((item) => {
      const opt = document.createElement('option');
      opt.value = String(item.id);
      opt.textContent = `#${item.id} — ${item.url} (${item.status})`;
      return opt;
    });

    urlSelect.replaceChildren(...options);
    urlSelect.disabled = false;

    const nextId = activeId ?? urls[0].id;
    const changed = nextId !== selectedUrlId;
    selectedUrlId = nextId;
    urlSelect.value = String(selectedUrlId);

    loadStatsBtn.disabled = false;
    refreshAlertsBtn.disabled = false;

    if (forceRefresh || changed || (statsContent.hidden && statsError.hidden)) {
      loadStatistics();
      loadAlerts();
    }
  }

  function selectUrl(id) {
    if (id === null || id === undefined) {
      selectedUrlId = null;
      renderNoSelection();
      return;
    }
    selectedUrlId = id;
    urlSelect.value = String(id);
    loadStatsBtn.disabled = false;
    refreshAlertsBtn.disabled = false;
    loadStatistics();
    loadAlerts();
  }

  urlSelect.addEventListener('change', () => {
    const parsed = Number.parseInt(urlSelect.value, 10);
    if (!Number.isSafeInteger(parsed)) {
      return;
    }
    selectedUrlId = parsed;
    onSelectionChange(parsed);
    loadStatistics();
    loadAlerts();
  });

  statsForm.addEventListener('submit', (event) => {
    event.preventDefault();
    loadStatistics();
  });

  refreshAlertsBtn.addEventListener('click', () => {
    loadAlerts();
  });

  function reset() {
    statsController?.abort();
    alertsController?.abort();
    selectedUrlId = null;
    statsDateInput.value = getTodayUtcDate();
    clearFormErrors(statsForm);

    const placeholder = document.createElement('option');
    placeholder.value = '';
    placeholder.textContent = 'No URLs available';
    urlSelect.replaceChildren(placeholder);
    urlSelect.disabled = true;
    renderNoSelection();
  }

  return {
    syncUrls,
    selectUrl,
    reset,
  };
}
