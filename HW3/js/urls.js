import { createUrl, listUrls, updateUrl } from './api.js';
import { LIMITS } from './config.js';
import {
  formatUtcTimestamp,
  hideNotice,
  setButtonBusy,
  setNotice,
  statusMeta,
} from './format.js';
import {
  announce,
  bindFormValidation,
  clearFormErrors,
  validateHttpUrl,
  validateIntegerRange,
} from './validation.js';

export function initUrls({ onUrlsChanged, onSelectUrl, onNotify }) {
  const summaryTotal = document.getElementById('summary-total');
  const summaryUp = document.getElementById('summary-up');
  const summaryDown = document.getElementById('summary-down');
  const summaryPending = document.getElementById('summary-pending');

  const refreshBtn = document.getElementById('refresh-urls-btn');
  const loadingEl = document.getElementById('urls-loading');
  const errorEl = document.getElementById('urls-error');
  const emptyEl = document.getElementById('urls-empty');
  const tableWrapper = document.getElementById('urls-table-wrapper');
  const tbody = document.getElementById('urls-tbody');

  const createForm = document.getElementById('create-url-form');
  const createFeedback = document.getElementById('create-url-feedback');
  const createSubmit = document.getElementById('create-url-submit');

  const editDialog = document.getElementById('edit-url-dialog');
  const editReadonlyUrl = document.getElementById('edit-url-readonly');
  const editForm = document.getElementById('edit-url-form');
  const editIntervalInput = document.getElementById('edit-interval');
  const editThresholdInput = document.getElementById('edit-threshold');
  const editFeedback = document.getElementById('edit-url-feedback');
  const editSubmit = document.getElementById('edit-url-submit');

  let urls = [];
  let selectedId = null;
  let editingUrl = null;
  let listController = null;

  const validateCreate = bindFormValidation(createForm, {
    url: validateHttpUrl,
    interval_seconds: (v) => validateIntegerRange(v, {
      label: 'Check interval',
      min: LIMITS.INTERVAL_MIN,
      max: LIMITS.INTERVAL_MAX,
    }),
    failure_threshold: (v) => validateIntegerRange(v, {
      label: 'Failure threshold',
      min: LIMITS.THRESHOLD_MIN,
      max: LIMITS.THRESHOLD_MAX,
    }),
  });

  const validateEdit = bindFormValidation(editForm, {
    interval_seconds: (v) => validateIntegerRange(v, {
      label: 'Check interval',
      min: LIMITS.INTERVAL_MIN,
      max: LIMITS.INTERVAL_MAX,
    }),
    failure_threshold: (v) => validateIntegerRange(v, {
      label: 'Failure threshold',
      min: LIMITS.THRESHOLD_MIN,
      max: LIMITS.THRESHOLD_MAX,
    }),
  });

  function updateSummary() {
    let up = 0;
    let down = 0;
    let pending = 0;

    for (const item of urls) {
      if (item.status === 'up') up += 1;
      else if (item.status === 'down') down += 1;
      else pending += 1;
    }

    summaryTotal.textContent = `${urls.length} / ${LIMITS.MAX_URLS}`;
    summaryUp.textContent = String(up);
    summaryDown.textContent = String(down);
    summaryPending.textContent = String(pending);
  }

  function buildLastCheckCell(item) {
    const td = document.createElement('td');
    td.dataset.label = 'Last check';

    const hasTime = Boolean(item.last_checked_at);
    const hasCode = item.last_status_code !== null && item.last_status_code !== undefined;

    if (!hasTime && !hasCode) {
      const span = document.createElement('span');
      span.className = 'unchecked-label';
      span.textContent = 'Not checked yet';
      td.append(span);
      return td;
    }

    const wrap = document.createElement('div');
    wrap.className = 'last-check-cell';

    const codeEl = document.createElement('span');
    codeEl.className = 'http-code mono';
    if (hasCode) {
      codeEl.textContent = `HTTP ${item.last_status_code}`;
      if (item.last_status_code >= 200 && item.last_status_code < 400) {
        codeEl.classList.add('http-code-ok');
      } else if (item.last_status_code >= 400) {
        codeEl.classList.add('http-code-err');
      }
    } else {
      codeEl.textContent = 'No HTTP status';
    }

    const timeEl = document.createElement('span');
    timeEl.className = 'check-time mono';
    timeEl.textContent = hasTime ? formatUtcTimestamp(item.last_checked_at) : 'Not checked yet';

    wrap.append(codeEl, timeEl);
    td.append(wrap);
    return td;
  }

  function renderTable() {
    updateSummary();

    if (urls.length === 0) {
      tbody.replaceChildren();
      tableWrapper.hidden = true;
      emptyEl.hidden = false;
      return;
    }

    emptyEl.hidden = true;
    tableWrapper.hidden = false;

    const rows = urls.map((item) => {
      const isSelected = item.id === selectedId;
      const tr = document.createElement('tr');
      if (isSelected) {
        tr.classList.add('is-selected');
      }

      const th = document.createElement('th');
      th.scope = 'row';
      th.className = 'endpoint-cell';

      const endpointBtn = document.createElement('button');
      endpointBtn.type = 'button';
      endpointBtn.className = 'endpoint-trigger';
      endpointBtn.title = item.url;
      if (isSelected) {
        endpointBtn.setAttribute('aria-current', 'true');
      }
      endpointBtn.addEventListener('click', () => selectUrl(item.id, true));

      const idSpan = document.createElement('span');
      idSpan.className = 'endpoint-id mono';
      idSpan.textContent = `#${item.id}`;

      const urlSpan = document.createElement('span');
      urlSpan.className = 'endpoint-url mono';
      urlSpan.textContent = item.url;

      endpointBtn.append(idSpan, urlSpan);
      th.append(endpointBtn);

      const statusTd = document.createElement('td');
      statusTd.dataset.label = 'Status';
      const meta = statusMeta(item.status);
      const badge = document.createElement('span');
      badge.className = `status-badge ${meta.badgeClass}`;
      const dot = document.createElement('span');
      dot.className = `status-dot ${meta.dotClass}`;
      dot.setAttribute('aria-hidden', 'true');
      badge.append(dot, document.createTextNode(meta.label));
      statusTd.append(badge);

      const intervalTd = document.createElement('td');
      intervalTd.dataset.label = 'Interval';
      intervalTd.className = 'mono';
      intervalTd.textContent = `${item.interval_seconds}s`;

      const thresholdTd = document.createElement('td');
      thresholdTd.dataset.label = 'Threshold';
      thresholdTd.className = 'mono';
      thresholdTd.textContent = String(item.failure_threshold);

      const lastCheckTd = buildLastCheckCell(item);

      const failuresTd = document.createElement('td');
      failuresTd.dataset.label = 'Consecutive failures';
      failuresTd.className = 'mono failure-count';
      const failCount = Number(item.consecutive_failures ?? 0);
      failuresTd.textContent = String(failCount);
      if (item.status === 'down' || (failCount > 0 && failCount >= item.failure_threshold)) {
        failuresTd.classList.add('failure-count-alert');
      }

      const actionsTd = document.createElement('td');
      actionsTd.dataset.label = 'Actions';
      const actionsWrap = document.createElement('div');
      actionsWrap.className = 'row-actions';

      const inspectBtn = document.createElement('button');
      inspectBtn.type = 'button';
      inspectBtn.className = isSelected ? 'btn btn-primary btn-sm' : 'btn btn-ghost btn-sm';
      inspectBtn.textContent = isSelected ? 'Inspecting' : 'Inspect';
      inspectBtn.setAttribute('aria-pressed', String(isSelected));
      inspectBtn.addEventListener('click', () => selectUrl(item.id, true));

      const editBtn = document.createElement('button');
      editBtn.type = 'button';
      editBtn.className = 'btn btn-secondary btn-sm';
      editBtn.textContent = 'Edit';
      editBtn.addEventListener('click', () => openEditModal(item));

      actionsWrap.append(inspectBtn, editBtn);
      actionsTd.append(actionsWrap);

      tr.append(th, statusTd, intervalTd, thresholdTd, lastCheckTd, failuresTd, actionsTd);
      return tr;
    });

    tbody.replaceChildren(...rows);
  }

  function selectUrl(id, notify = false) {
    selectedId = id;
    renderTable();
    if (notify) {
      onSelectUrl(selectedId);
    }
  }

  function upsertUrl(record) {
    const idx = urls.findIndex((item) => item.id === record.id);
    if (idx >= 0) {
      urls[idx] = record;
    } else {
      urls.push(record);
      urls.sort((a, b) => a.id - b.id);
    }
    if (selectedId === null) {
      selectedId = record.id;
    }
    renderTable();
    onUrlsChanged(urls, selectedId);
  }

  function openEditModal(item) {
    editingUrl = item;
    editReadonlyUrl.textContent = `#${item.id} · ${item.url}`;
    editIntervalInput.value = String(item.interval_seconds);
    editThresholdInput.value = String(item.failure_threshold);
    hideNotice(editFeedback);
    clearFormErrors(editForm);
    editDialog.showModal();
  }

  async function loadUrls() {
    listController?.abort();
    listController = new AbortController();

    hideNotice(errorEl);
    loadingEl.hidden = false;
    emptyEl.hidden = true;
    setButtonBusy(refreshBtn, true, 'Refreshing...');

    try {
      const data = await listUrls({ signal: listController.signal });
      urls = Array.isArray(data) ? [...data].sort((a, b) => a.id - b.id) : [];

      if (urls.length === 0) {
        selectedId = null;
      } else if (!urls.some((item) => item.id === selectedId)) {
        selectedId = urls[0].id;
      }

      renderTable();
      onUrlsChanged(urls, selectedId, { forceRefresh: true });
    } catch (error) {
      if (error.name === 'AbortError') {
        return;
      }
      if (error.status !== 401) {
        setNotice(errorEl, {
          type: 'error',
          title: 'Failed to load URLs',
          detail: error.message,
        });
      }
    } finally {
      loadingEl.hidden = true;
      setButtonBusy(refreshBtn, false);
    }
  }

  refreshBtn.addEventListener('click', () => {
    loadUrls();
  });

  createForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    hideNotice(createFeedback);

    if (!validateCreate()) {
      return;
    }

    const url = createForm.elements.namedItem('url').value.trim();
    const intervalSeconds = Number.parseInt(createForm.elements.namedItem('interval_seconds').value, 10);
    const failureThreshold = Number.parseInt(createForm.elements.namedItem('failure_threshold').value, 10);

    setButtonBusy(createSubmit, true, 'Registering...');
    try {
      const created = await createUrl({
        url,
        interval_seconds: intervalSeconds,
        failure_threshold: failureThreshold,
      });

      const lastCheckText = created.last_checked_at
        ? formatUtcTimestamp(created.last_checked_at)
        : 'Not checked yet';

      const detail = `${created.url} · status: ${created.status} · interval: ${created.interval_seconds}s · threshold: ${created.failure_threshold} · last check: ${lastCheckText}`;

      onNotify({
        type: 'success',
        title: `Server created URL #${created.id}`,
        detail,
      });
      announce(`Registered URL ${created.url}.`);

      upsertUrl(created);
      createForm.reset();
      clearFormErrors(createForm);
    } catch (error) {
      if (error.status !== 401) {
        setNotice(createFeedback, {
          type: 'error',
          title: 'Could not register URL',
          detail: error.message,
        });
      }
    } finally {
      setButtonBusy(createSubmit, false);
    }
  });

  editForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    hideNotice(editFeedback);

    if (!editingUrl || !validateEdit()) {
      return;
    }

    const nextInterval = Number.parseInt(editIntervalInput.value, 10);
    const nextThreshold = Number.parseInt(editThresholdInput.value, 10);

    const payload = {};
    if (nextInterval !== editingUrl.interval_seconds) {
      payload.interval_seconds = nextInterval;
    }
    if (nextThreshold !== editingUrl.failure_threshold) {
      payload.failure_threshold = nextThreshold;
    }
    if (Object.keys(payload).length === 0) {
      payload.interval_seconds = nextInterval;
      payload.failure_threshold = nextThreshold;
    }

    setButtonBusy(editSubmit, true, 'Saving...');
    try {
      const updated = await updateUrl(editingUrl.id, payload);
      editDialog.close();
      upsertUrl(updated);

      const detail = `${updated.url} · interval: ${updated.interval_seconds}s · threshold: ${updated.failure_threshold} · status: ${updated.status}`;
      onNotify({
        type: 'success',
        title: `Updated settings for URL #${updated.id}`,
        detail,
      });
      announce(`Updated monitoring settings for URL #${updated.id}.`);
    } catch (error) {
      if (error.status === 401) {
        editDialog.close();
        return;
      }
      setNotice(editFeedback, {
        type: 'error',
        title: 'Update failed',
        detail: error.message,
      });
    } finally {
      setButtonBusy(editSubmit, false);
    }
  });

  editDialog.addEventListener('close', () => {
    editingUrl = null;
    editForm.reset();
    hideNotice(editFeedback);
    clearFormErrors(editForm);
  });

  function reset() {
    listController?.abort();
    urls = [];
    selectedId = null;
    editingUrl = null;
    if (editDialog.open) {
      editDialog.close();
    }
    tbody.replaceChildren();
    tableWrapper.hidden = true;
    emptyEl.hidden = true;
    loadingEl.hidden = true;
    hideNotice(errorEl);
    hideNotice(createFeedback);
    clearFormErrors(createForm);
    updateSummary();
  }

  return {
    loadUrls,
    selectUrl,
    reset,
  };
}
