'use strict';
const el = id => document.getElementById(id);
const set = (id, text) => { el(id).textContent = text; };
const number = n => n.toLocaleString('vi-VN', { maximumFractionDigits: 1 });
const time = ms => new Date(ms).toLocaleTimeString('vi-VN', { hour: '2-digit', minute: '2-digit' });
const percent = (part, total) => total ? number(100 * part / total) + '%' : '—';
const bound = n => n === null ? '—' : (typeof n === 'number' ? '≤ ' + n : n) + ' ms';
const circuit = c => c ? ({ closed: 'Đang cho phép', open: 'Tạm ngắt', half_open: 'Thử lại' })[c.state] : 'Chưa bật';
let token = '';
let pending;

function details(id, rows) {
  el(id).replaceChildren(...rows.map(([label, value]) => {
    const row = document.createElement('div');
    const key = document.createElement('dt');
    const item = document.createElement('dd');
    key.textContent = label;
    item.textContent = typeof value === 'number' ? number(value) : value;
    row.append(key, item);
    return row;
  }));
}

function chart(series) {
  const peak = Math.max(...series.map(p => p.queries));
  const max = Math.max(1, peak);
  set('peak', 'Đỉnh ' + number(peak) + '/phút');
  const bars = series.map(p => {
    const bar = document.createElement('button');
    const description = time(p.time) + ' · ' + number(p.queries) + ' truy vấn · ' + number(p.blocked) + ' bị chặn';
    bar.setAttribute('aria-label', description);
    for (const count of [p.queries - p.blocked, p.blocked]) {
      const part = document.createElement('i');
      part.style.height = (100 * count / max) + '%';
      bar.append(part);
    }
    const show = () => set('point', description);
    bar.onfocus = bar.onpointerenter = bar.onclick = show;
    return bar;
  });
  el('chart').replaceChildren(...bars);
  set('from', time(series[0].time));
  set('to', time(series.at(-1).time));
  set('point', series.some(p => p.queries) ? 'Chọn một phút để xem số liệu' : 'Chưa có truy vấn trong khoảng này');
}

function render(data) {
  const { totals: t, latency_ms: latency, cache, rules, circuits } = data;
  const since = data.first_query === null ? '' : ' từ ' + time(data.first_query);
  set('scope', (data.runtime === 'pages' ? 'Pages' : 'Worker') + ' · Một isolate' + since + ' · Cập nhật lúc ' + time(data.as_of));
  set('queries', number(t.queries));
  set('rate', percent(t.blocked, t.queries));
  set('blocked', number(t.blocked) + ' truy vấn');
  set('mean', latency.mean === null ? '—' : number(latency.mean) + ' ms');
  set('percentiles', 'P50 ' + bound(latency.p50_upper) + ' · P95 ' + bound(latency.p95_upper));
  set('failopen', number(t.fail_open));
  chart(data.series);
  details('blocks', [['Tên miền', t.domain], ['Tên miền nội bộ', t.private], ['Loại truy vấn', t.type], ['Tổng cộng', t.blocked]]);
  details('gateway', [['Lượt thử lỗi', t.gateway_errors], ['Phản hồi SERVFAIL', t.servfail],
    ['Gateway chính', circuit(circuits.primary)], ['Gateway phụ', circuit(circuits.fallback)]]);
  details('cache', [['Tỷ lệ cache hit', percent(cache.hits, cache.hits + cache.misses)],
    ['Hit / Miss', number(cache.hits) + ' / ' + number(cache.misses)], ['Lỗi đọc / ghi', cache.read_errors + ' / ' + cache.write_errors],
    ['Quy tắc trong bộ lọc', rules.count], ['Trạng thái', ({
      uninitialized: 'Chưa nạp', ready: 'Sẵn sàng', stale: 'Dùng bản trước', degraded: 'Dự phòng'
    })[rules.status]]]);
}

function logout() {
  pending?.abort();
  pending = undefined;
  token = el('token').value = '';
  for (const id of ['chart','blocks','gateway','cache','queries','blocked','rate','mean','percentiles',
    'failopen','point','from','to','scope','peak']) el(id).replaceChildren();
  el('report').hidden = el('notice').hidden = el('logout').hidden = true;
  el('login').hidden = false;
  el('token').focus();
}

async function refresh() {
  pending?.abort();
  const controller = pending = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);
  el('refresh').disabled = el('access').querySelector('button').disabled = true;
  el('notice').hidden = true;
  try {
    const res = await fetch('/metrics?minutes=' + el('minutes').value, {
      headers: { Authorization: 'Bearer ' + token }, cache: 'no-store',
      mode: 'same-origin', redirect: 'error', signal: controller.signal
    });
    if (pending !== controller) return;
    if (res.status === 401) {
      logout();
      set('notice', 'Token không hợp lệ hoặc Worker chưa cấu hình token.');
      el('notice').hidden = false;
      return;
    }
    if (!res.ok) throw new Error();
    const data = await res.json();
    if (pending !== controller) return;
    render(data);
    el('login').hidden = true;
    el('report').hidden = el('logout').hidden = false;
  } catch {
    if (pending !== controller) return;
    set('notice', 'Không thể tải số liệu. Hãy kiểm tra kết nối và thử lại.');
    el('notice').hidden = false;
    if (!el('report').hidden) set('scope', 'Đang hiển thị số liệu cũ của ' + el('chart').childElementCount + ' phút.');
    else token = '';
  } finally {
    clearTimeout(timeout);
    if (!pending || pending === controller) {
      pending = undefined;
      el('refresh').disabled = el('access').querySelector('button').disabled = false;
    }
  }
}

el('access').onsubmit = event => {
  event.preventDefault();
  token = el('token').value.trim();
  el('token').value = '';
  refresh();
};
el('refresh').onclick = el('minutes').onchange = refresh;
el('logout').onclick = logout;
window.addEventListener('pagehide', logout);
