export function getTodayUtcDate() {
  return new Date().toISOString().slice(0, 10);
}

export function formatUtcTimestamp(isoString) {
  if (!isoString) {
    return null;
  }
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) {
    return String(isoString);
  }
  const yyyy = date.getUTCFullYear();
  const mm = String(date.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(date.getUTCDate()).padStart(2, '0');
  const hh = String(date.getUTCHours()).padStart(2, '0');
  const min = String(date.getUTCMinutes()).padStart(2, '0');
  const sec = String(date.getUTCSeconds()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd} ${hh}:${min}:${sec} UTC`;
}

export function formatPercent(count, total) {
  if (!total || total <= 0) {
    return '0%';
  }
  const raw = (count / total) * 100;
  const rounded = Math.round(raw * 10) / 10;
  return Number.isInteger(rounded) ? `${rounded}%` : `${rounded.toFixed(1)}%`;
}

export function statusMeta(status) {
  if (status === 'up') {
    return { label: 'Up', badgeClass: 'status-up', dotClass: 'status-dot-up' };
  }
  if (status === 'down') {
    return { label: 'Down', badgeClass: 'status-down', dotClass: 'status-dot-down' };
  }
  return { label: 'Pending', badgeClass: 'status-pending', dotClass: 'status-dot-pending' };
}

export function setNotice(element, { type = 'info', title = '', detail = '' }) {
  if (!element) {
    return;
  }
  element.classList.remove('notice-info', 'notice-success', 'notice-error');
  element.classList.add(`notice-${type}`);

  const container = element.querySelector('.notice-body') || element;
  const parts = [];

  if (title) {
    const heading = document.createElement('div');
    heading.className = 'notice-title';
    heading.textContent = title;
    parts.push(heading);
  }

  if (detail) {
    const meta = document.createElement('div');
    meta.className = 'notice-meta';
    meta.textContent = detail;
    parts.push(meta);
  }

  container.replaceChildren(...parts);
  element.hidden = false;
}

export function hideNotice(element) {
  if (!element) {
    return;
  }
  element.hidden = true;
  const container = element.querySelector('.notice-body') || element;
  container.replaceChildren();
}

export function setButtonBusy(button, busy, busyLabel) {
  if (!button) {
    return;
  }
  if (busy) {
    if (!button.dataset.idleLabel) {
      button.dataset.idleLabel = button.textContent.trim();
    }
    button.disabled = true;
    button.setAttribute('aria-busy', 'true');
    const labelSpan = button.querySelector('span');
    if (labelSpan) {
      labelSpan.textContent = busyLabel;
    } else {
      button.textContent = busyLabel;
    }
  } else {
    button.disabled = false;
    button.removeAttribute('aria-busy');
    if (button.dataset.idleLabel) {
      const labelSpan = button.querySelector('span');
      if (labelSpan) {
        labelSpan.textContent = button.dataset.idleLabel;
      } else {
        button.textContent = button.dataset.idleLabel;
      }
    }
  }
}

export function setupDialogDismiss(dialog) {
  if (!dialog) {
    return;
  }

  if (!('closedBy' in HTMLDialogElement.prototype)) {
    const isOutside = (event) => {
      const rect = dialog.getBoundingClientRect();
      return (
        event.clientX < rect.left
        || event.clientX > rect.right
        || event.clientY < rect.top
        || event.clientY > rect.bottom
      );
    };

    let pressedOutside = false;
    dialog.addEventListener('pointerdown', (event) => {
      pressedOutside = isOutside(event);
    });
    dialog.addEventListener('pointerup', (event) => {
      if (pressedOutside && isOutside(event)) {
        dialog.close();
      }
    });
  }
}
