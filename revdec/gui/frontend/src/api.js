// 与 Python 后端（revdec/gui/server.py）的接口封装
const json = async (res) => {
  const text = await res.text();
  try {
    return text ? JSON.parse(text) : {};
  } catch (e) {
    return { error: text };
  }
};

export async function health() {
  try {
    const res = await fetch('/api/health', { cache: 'no-store' });
    return await json(res);
  } catch (e) {
    return { ok: false, error: String(e) };
  }
}

export async function chooseFile() {
  return json(await fetch('/api/choose-file', { method: 'POST' }));
}

export async function chooseDir() {
  return json(await fetch('/api/choose-dir', { method: 'POST' }));
}

export function upload(file, onProgress) {
  return new Promise((resolve) => {
    const form = new FormData();
    form.append('file', file);
    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/api/upload');
    xhr.upload.onprogress = (ev) => {
      if (ev.lengthComputable && onProgress) onProgress(Math.round((ev.loaded / ev.total) * 100));
    };
    xhr.onload = () => {
      try {
        resolve(JSON.parse(xhr.responseText || '{}'));
      } catch (e) {
        resolve({ error: xhr.responseText || String(e) });
      }
    };
    xhr.onerror = () => resolve({ error: '网络错误' });
    xhr.send(form);
  });
}

export async function createJob(target, profile, force, vmTrace, outputDir) {
  return json(await fetch('/api/jobs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target, profile, force, vm_trace: vmTrace, output_dir: outputDir || '' }),
  }));
}

export async function getJob(id) {
  return json(await fetch(`/api/jobs/${encodeURIComponent(id)}`, { cache: 'no-store' }));
}

export async function cancelJob(id) {
  return json(await fetch(`/api/jobs/${encodeURIComponent(id)}/cancel`, { method: 'POST' }));
}

export async function openPath(path) {
  return json(await fetch('/api/open', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ path }),
  }));
}

export function prettySize(bytes) {
  if (!bytes || bytes < 0) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let n = bytes;
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i += 1; }
  return `${n.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

export function prettyTime(seconds) {
  const s = Math.max(0, Math.round(seconds || 0));
  if (s < 60) return `${s} 秒`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} 分 ${s % 60} 秒`;
  const h = Math.floor(m / 60);
  return `${h} 小时 ${m % 60} 分`;
}
