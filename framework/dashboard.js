'use strict';

const $ = id => document.getElementById(id);
const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, char => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
})[char]);
const number = new Intl.NumberFormat('vi-VN');
const dateTime = new Intl.DateTimeFormat('vi-VN', {
  timeZone: 'Asia/Ho_Chi_Minh', dateStyle: 'short', timeStyle: 'medium', hourCycle: 'h23',
});
const localDay = new Intl.DateTimeFormat('vi-VN', { timeZone: 'Asia/Ho_Chi_Minh', dateStyle: 'medium' });
const localClock = new Intl.DateTimeFormat('vi-VN', { timeZone: 'Asia/Ho_Chi_Minh', timeStyle: 'medium', hourCycle: 'h23' });
const time = value => Number.isFinite(value) ? dateTime.format(value * 1000) : '—';
const date = value => time(Date.parse(value) / 1000);
const score = value => Number.isFinite(value) ? value.toFixed(6) : '—';
const caseLink = id => '#cases/' + escapeHtml(encodeURIComponent(id));
const empty = message => '<p class="empty">' + escapeHtml(message) + '</p>';
const failure = message => '<p class="empty error" role="alert">' + escapeHtml(message) + '</p>';
const tag = (text, tone = '') => '<span class="tag ' + tone + '">' + escapeHtml(text) + '</span>';

const sources = { eve: 'Suricata', archives: 'Wazuh Archives', alerts: 'Wazuh Alerts' };
const verdicts = {
  benign: 'Hoạt động hợp lệ', confirmed_threat: 'Xác nhận mối đe dọa',
  insufficient_evidence: 'Chưa đủ bằng chứng', controlled_scenario: 'Đã xác minh hoạt động',
};
const columnNames = {
  start: 'Bắt đầu', event_time: 'Thời gian', process_time: 'Tạo tiến trình', source: 'Nguồn',
  event_type: 'Loại', host: 'Máy', src_ip: 'IP nguồn', dst_ip: 'IP đích', src_port: 'Cổng nguồn',
  dst_port: 'Cổng đích', rule_id: 'Mã luật', score: 'Điểm AI', max_score: 'Điểm cao nhất',
  flow_count: 'Số flow', process_id: 'PID', process_guid: 'ProcessGuid', match_basis: 'Căn cứ đối chiếu',
  image: 'Tiến trình', parent_image: 'Tiến trình cha', username: 'Tài khoản', message: 'Nội dung',
  auth_result: 'Kết quả xác thực', http_method: 'Phương thức HTTP', http_status: 'Mã HTTP',
  flow_id: 'Chi tiết flow', event_id: 'Log gốc', process_event_id: 'Log tiến trình',
  network_event_id: 'Log kết nối', pcap_sha256: 'SHA-256 PCAP',
};
const featureNames = {
  'Destination Port': 'Cổng đích', 'PSH Flag Count': 'Số cờ PSH', 'ACK Flag Count': 'Số cờ ACK',
  Init_Win_bytes_forward: 'Cửa sổ TCP ban đầu chiều đi', min_seg_size_forward: 'Segment nhỏ nhất chiều đi',
  'Average Packet Size': 'Kích thước gói trung bình', 'Avg Bwd Segment Size': 'Kích thước segment trung bình chiều về',
  'Packet Length Mean': 'Độ dài gói trung bình', 'Packet Length Std': 'Độ lệch chuẩn độ dài gói',
  'Packet Length Variance': 'Phương sai độ dài gói', 'Min Packet Length': 'Độ dài gói nhỏ nhất',
  'Max Packet Length': 'Độ dài gói lớn nhất', 'Fwd Packet Length Min': 'Độ dài gói nhỏ nhất chiều đi',
  'Bwd Packet Length Min': 'Độ dài gói nhỏ nhất chiều về', 'Bwd Packet Length Max': 'Độ dài gói lớn nhất chiều về',
  'Bwd Packet Length Mean': 'Độ dài gói trung bình chiều về', 'Bwd Packet Length Std': 'Độ lệch chuẩn độ dài gói chiều về',
  'Flow Duration': 'Thời lượng flow', 'Flow IAT Max': 'Khoảng cách lớn nhất giữa hai gói',
  'Fwd IAT Max': 'Khoảng cách gói lớn nhất chiều đi', 'Fwd IAT Total': 'Tổng khoảng cách gói chiều đi',
  'Fwd IAT Std': 'Độ lệch chuẩn khoảng cách gói chiều đi', 'Bwd IAT Total': 'Tổng khoảng cách gói chiều về',
  'Idle Mean': 'Thời gian rỗi trung bình', 'Idle Max': 'Thời gian rỗi lớn nhất',
};
const checkNames = {
  network: 'Suricata', endpoint: 'Wazuh', flows: 'Flow PCAP',
  ports: 'Cổng đích (nguồn → đích)', ssh: 'Xác thực SSH (Wazuh)', windows: 'Kết nối Sysmon (Wazuh)',
};
const eventNames = {
  alert: 'Cảnh báo mạng', flow: 'Lưu lượng mạng', http: 'Giao dịch HTTP', ssh: 'Kết nối SSH',
  'Sysmon 1': 'Windows · tạo tiến trình', 'Sysmon 3': 'Windows · kết nối mạng',
  'Sysmon 11': 'Windows · tạo tệp',
};
const vintage = ['start', 'end', 'event_time', 'collected_time', 'process_time'];
const pages = ['overview', 'cases', 'sources'];
const pageSize = 20;

let route = '';
let currentCase;
let caseVersion = 0;
let evidenceVersion = 0;
let recordVersion = 0;
let analystName = '';
let summary;
let activityVersion = 0;
let activityPending = false;
let activitySnapshot;
let activityFilter = new URLSearchParams(new FormData($('activity-filters')));
let activityPage = 0;
let activityCursors = [null];
let queueVersion = 0;
let queueFilter = new URLSearchParams();
let queuePage = 0;
let queuePending = false;
let queueSnapshot;
let prioritySnapshot;
let overviewPending = false;

async function api(path, data) {
  const options = data === undefined ? { cache: 'no-store' } : {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data),
  };
  const response = await fetch('/api/' + path, options).catch(error => {
    connection('Mất kết nối', 'warn');
    throw error;
  });
  connection('Đã kết nối', 'ok');
  const value = await response.json();
  if (!response.ok) throw new Error(value.error || response.statusText);
  return value;
}

function connection(text, tone = '') {
  $('connection').textContent = text;
  $('connection').className = 'connection ' + tone;
}

function table(headers, rows, label, className = '', keys = []) {
  const attribute = index => keys[index] ? ' data-column="' + escapeHtml(keys[index]) + '"' : '';
  return '<div class="table-scroll ' + className + '" role="region" aria-label="' +
    escapeHtml(label) + '" tabindex="0"><table><thead><tr>' +
    headers.map((header, index) => '<th scope="col"' + attribute(index) + '>' + escapeHtml(header) + '</th>').join('') +
    '</tr></thead><tbody>' + rows.map(row => '<tr>' +
      row.map((cell, index) => '<td' + attribute(index) + '>' + cell + '</td>').join('') + '</tr>').join('') +
    '</tbody></table></div>';
}

function facts(items) {
  return '<dl class="facts">' + items.map(([label, value]) =>
    '<div><dt>' + escapeHtml(label) + '</dt><dd>' + escapeHtml(value) + '</dd></div>').join('') + '</dl>';
}

function investigationStatus(value, threshold) {
  if (!Number.isFinite(value)) return 'Chưa có điểm';
  if (!Number.isFinite(threshold)) return 'Đã chấm';
  return value > threshold ? 'Vượt ngưỡng' : 'Trong ngưỡng';
}

function priorityTag(value, threshold) {
  return tag(investigationStatus(value, threshold),
    Number.isFinite(value) && Number.isFinite(threshold) && value > threshold ? 'warn' : '');
}

function reviewTag(verdict) {
  return tag(verdicts[verdict] || 'Chưa rà soát', verdict === 'confirmed_threat' ? 'danger' : verdict === 'benign' ? 'ok' : '');
}

function eventTitle(row) {
  if (row.event_type === 'sshd') {
    if (row.message?.includes('Failed password')) return 'SSH xác thực thất bại';
    if (row.message?.includes('Accepted password')) return 'SSH đăng nhập thành công';
    if (row.message?.includes('Accepted publickey')) return 'SSH đăng nhập bằng khóa';
    return 'Xác thực SSH';
  }
  return eventNames[row.event_type] || row.event_type || 'Sự kiện';
}

function recordButton(kind, id, label, unitId, ip) {
  return id ? '<button class="text-button" type="button" data-record-kind="' + kind +
    '" data-record-id="' + escapeHtml(id) + '"' +
    (unitId ? ' data-record-case="' + escapeHtml(unitId) + '"' : '') +
    (ip ? ' data-record-ip="' + escapeHtml(ip) + '"' : '') +
    '>' + escapeHtml(label) + '</button>' : '—';
}

function logRows(rows) {
  return table(['Thời gian', 'Sự kiện', 'Máy / IP', 'Nguồn', 'Điểm cửa sổ', 'Chi tiết'], rows.map(row => [
    '<time class="date">' + escapeHtml(time(row.event_time)) + '</time>' +
      (row.used_wazuh_time ? '<span class="row-note">Giờ Wazuh nhận</span>' : ''),
    '<strong>' + escapeHtml(eventTitle(row)) + '</strong>' +
      (row.message ? '<span class="row-note excerpt">' + escapeHtml(row.message) + '</span>' : ''),
    '<span>' + escapeHtml(row.host || '—') + '</span>' + (row.src_ip || row.dst_ip ?
      '<span class="row-note address">' + escapeHtml((row.src_ip || '—') + ' → ' + (row.dst_ip || '—')) + '</span>' : ''),
    escapeHtml(sources[row.source] || row.source),
    row.unit_id ? '<a class="numeric" href="' + caseLink(row.unit_id) + '" title="Điểm AI cao nhất trong cửa sổ cùng cặp IP và thời gian">' +
      (Number.isFinite(row.window_score) ? score(row.window_score) : 'Mở hồ sơ') + '</a>' : '—',
    recordButton('event', row.event_id, 'Xem log', row.unit_id, row.src_ip || row.dst_ip),
  ]), 'Nhật ký sự kiện', 'activity-table');
}

function resetActivityPages() {
  activityPage = 0;
  activityCursors = [null];
  activitySnapshot = undefined;
  $('activity-pages').hidden = true;
}

async function loadActivity(automatic = false, page = activityPage) {
  if (automatic && (activityPage || activityPending || !$('activity-auto').checked || $('record-dialog').open)) return;
  const version = ++activityVersion;
  const output = $('activity-events');
  const filters = new URLSearchParams(activityFilter);
  const cursor = activityCursors[page];
  if (cursor) {
    filters.set('before_time', String(cursor.event_time));
    filters.set('before_id', cursor.event_id);
  }
  activityPending = true;
  $('activity-pages').setAttribute('aria-busy', 'true');
  if (!automatic) $('activity-status').textContent = 'Đang tải…';
  try {
    const { rows, next_cursor } = await api('activity?' + filters.toString());
    if (version !== activityVersion) return;
    const signature = JSON.stringify(rows);
    if (signature !== activitySnapshot) {
      const prior = output.querySelector('.table-scroll');
      const focused = output.contains(document.activeElement) ? document.activeElement.dataset.recordId : null;
      output.innerHTML = rows.length ? logRows(rows) : empty('Chưa có sự kiện phù hợp.');
      const next = output.querySelector('.table-scroll');
      if (next && prior) {
        next.scrollLeft = prior.scrollLeft;
        if (page === activityPage && activitySnapshot !== undefined) next.scrollTop = prior.scrollTop;
      }
      if (focused) {
        [...output.querySelectorAll('[data-record-id]')].find(button =>
          button.dataset.recordId === focused)?.focus({ preventScroll: true });
      }
      activitySnapshot = signature;
    }
    activityPage = page;
    activityCursors.length = page + 1;
    if (next_cursor) activityCursors.push(next_cursor);
    $('activity-pages').hidden = page === 0 && !next_cursor;
    $('activity-prev').disabled = page === 0;
    $('activity-next').disabled = !next_cursor;
    $('activity-page').textContent = 'Trang ' + number.format(page + 1);
    $('activity-status').textContent = number.format(rows.length) + ' sự kiện trên trang';
  } catch (error) {
    if (version !== activityVersion) return;
    $('activity-status').textContent = activitySnapshot ? 'Đang xem lần tải trước' : 'Không tải được sự kiện';
    if (!activitySnapshot) output.innerHTML = failure(error.message);
  } finally {
    if (version === activityVersion) {
      activityPending = false;
      $('activity-pages').removeAttribute('aria-busy');
    }
  }
}

function observationTable(rows, threshold) {
  return table(['Thời gian bắt đầu', 'Cặp địa chỉ IP', 'Flow', 'Điểm AI', 'Rà soát', 'Hồ sơ'],
    rows.map(row => [
      '<time class="date">' + escapeHtml(time(row.start)) + '</time>',
      '<span class="address">' + escapeHtml((row.actor_ip || '—') + ' ↔ ' + (row.target_ip || '—')) + '</span>',
      number.format(row.flow_count),
      '<strong class="numeric">' + score(row.score) + '</strong><span class="row-note">' +
        priorityTag(row.score, threshold) + '</span>',
      reviewTag(row.verdict),
      '<a href="' + caseLink(row.unit_id) + '">Mở hồ sơ</a>',
    ]), 'Cửa sổ quan sát', 'observations');
}

async function loadPriority(automatic = false) {
  const target = $('priority-list');
  if (automatic && target.contains(document.activeElement)) return;
  try {
    const data = await api('investigations?status=priority&sort=score&limit=4');
    const snapshot = JSON.stringify(data);
    if (prioritySnapshot === snapshot) return;
    target.innerHTML = data.rows.length ? observationTable(data.rows, data.threshold) : empty(
      Number.isFinite(data.threshold) ? 'Chưa có hồ sơ ưu tiên cần rà soát.' : 'Chưa cấu hình ngưỡng ưu tiên cho kho này.');
    prioritySnapshot = snapshot;
  } catch (error) {
    if (automatic && prioritySnapshot) return;
    prioritySnapshot = undefined;
    target.innerHTML = failure(error.message);
  }
}

async function loadQueue(automatic = false) {
  if (automatic && (queuePending || $('case-results').contains(document.activeElement))) return;
  const version = ++queueVersion;
  const filters = new URLSearchParams(queueFilter);
  filters.set('offset', String(queuePage * pageSize));
  filters.set('limit', String(pageSize));
  queuePending = true;
  if (!automatic) $('case-count').textContent = 'Đang tải…';
  try {
    const result = await api('investigations?' + filters.toString());
    if (version !== queueVersion || route !== 'cases' || $('case-queue').hidden) return;
    const snapshot = JSON.stringify(result);
    if (queueSnapshot !== snapshot) {
      $('case-results').innerHTML = result.rows.length
        ? observationTable(result.rows, result.threshold) : empty('Chưa có cửa sổ phù hợp.');
      queueSnapshot = snapshot;
    }
    $('case-count').textContent = result.rows.length
      ? number.format(queuePage * pageSize + 1) + '–' + number.format(queuePage * pageSize + result.rows.length) + ' hồ sơ'
      : '0 hồ sơ';
    $('case-pages').hidden = !queuePage && !result.has_more;
    $('prev-page').disabled = queuePage === 0;
    $('next-page').disabled = !result.has_more;
    $('case-page').textContent = 'Trang ' + number.format(queuePage + 1);
  } catch (error) {
    if (version !== queueVersion) return;
    if (automatic && queueSnapshot) return;
    queueSnapshot = undefined;
    $('case-results').innerHTML = failure(error.message);
    $('case-count').textContent = 'Không tải được hồ sơ';
    $('case-pages').hidden = true;
  } finally {
    if (version === queueVersion) queuePending = false;
  }
}

function featureTable(flow) {
  const rows = flow?.explanations || [];
  if (!rows.length) return empty('Chưa có giải thích cho flow này.');
  return table(['Đặc trưng', 'Giá trị', 'Đóng góp SHAP'], rows.map(row => {
    const contribution = row.contribution_log_odds;
    const label = score(contribution);
    return [
      escapeHtml(featureNames[row.feature] || row.feature),
      escapeHtml(row.value ?? 'Điền thiếu'),
      '<span class="numeric">' + (contribution > 0 ? '+' : '') + label + '</span>',
    ];
  }), 'Đóng góp SHAP');
}

function renderReviews(reviews) {
  $('review-history').innerHTML = reviews.length ? reviews.map(item =>
    '<article class="history-item"><header>' + reviewTag(item.verdict) +
    '<span>' + escapeHtml(item.analyst) + ' · ' + escapeHtml(date(item.at)) + '</span></header>' +
    (item.hypothesis ? '<p class="subtle">Giả thuyết: ' + escapeHtml(item.hypothesis) + '</p>' : '') +
    '<p>' + escapeHtml(item.notes) + '</p></article>').join('') : empty('Chưa có kết luận được lưu.');
  const state = $('case-review-state');
  if (state) state.innerHTML = reviewTag(reviews[0]?.verdict);
}

function renderCase(data) {
  const unit = data.observation;
  const threshold = summary?.metadata?.priority_policy?.threshold;
  $('case-title').textContent = (unit.actor_ip || '—') + ' ↔ ' + (unit.target_ip || '—');
  const start = unit.start * 1000;
  const end = unit.end * 1000;
  $('case-time').textContent = (Number.isFinite(unit.start) && Number.isFinite(unit.end) &&
    localDay.format(start) === localDay.format(end)
    ? localClock.format(start) + '–' + localClock.format(end) + ' · ' + localDay.format(start)
    : time(unit.start) + ' – ' + time(unit.end)) + ' · Giờ Việt Nam';
  $('case-summary').innerHTML =
    '<div><dt>Flow quan sát</dt><dd>' + number.format(unit.ai.observed_flows) + '</dd></div>' +
    '<div><dt>Điểm AI cao nhất</dt><dd class="numeric">' + score(unit.ai.score) + '</dd></div>' +
    '<div><dt>Ưu tiên</dt><dd id="case-priority">' + priorityTag(unit.ai.score, threshold) + '</dd></div>' +
    '<div><dt>Rà soát</dt><dd id="case-review-state"></dd></div>';
  $('case-explanation').open = false;
  $('case-explanation').hidden = true;
  $('case-shap').replaceChildren();
  $('case-guidance').innerHTML = empty('Đang tải gợi ý điều tra…');
  $('case-reference').innerHTML = facts([
    ['Mã tra cứu', unit.unit_id], ['Bắt đầu', time(unit.start)], ['Kết thúc', time(unit.end)],
  ]);
  $('case-content').hidden = false;
  $('go-review').hidden = false;
  $('case-state').textContent = '';
  renderReviews(data.reviews);
  $('hypothesis').value = data.reviews[0]?.hypothesis || '';
  loadEvidence('network');
}

async function loadCaseGuidance(id, version) {
  try {
    const guidance = await api('guidance?id=' + encodeURIComponent(id));
    if (version !== caseVersion || currentCase?.observation.unit_id !== id) return;
    currentCase.guidance = guidance;
    const { peak_flow: peak, suggestions } = guidance;
    $('case-priority').innerHTML = priorityTag(currentCase.observation.ai.score, guidance.priority_threshold);
    $('case-explanation').hidden = !peak;
    $('case-shap').innerHTML = peak ? '<p class="subtle">Đóng góp dương làm tăng điểm thô của flow, đóng góp âm làm giảm điểm.</p>' +
      featureTable(peak) + '<div>' + recordButton('flow', peak.flow_id, 'Xem flow có điểm cao nhất') + '</div>' : '';
    $('case-guidance').innerHTML = suggestions.map((item, index) =>
      '<article class="lead"><h3>' + escapeHtml(item.title) + '</h3><p>' + escapeHtml(item.basis) +
      '</p><p class="subtle">' + escapeHtml(item.draft) + '</p><button type="button" class="text-button" data-suggestion="' +
      index + '">Dùng giả thuyết và xem bằng chứng</button></article>').join('');
  } catch (error) {
    if (version === caseVersion && currentCase?.observation.unit_id === id) {
      $('case-guidance').innerHTML = failure(error.message);
    }
  }
}

async function loadCase(id) {
  const version = ++caseVersion;
  currentCase = undefined;
  $('case-title').textContent = 'Chi tiết điều tra';
  $('case-time').textContent = '';
  $('case-state').textContent = 'Đang tải hồ sơ…';
  $('case-content').hidden = true;
  $('go-review').hidden = true;
  $('review-form').reset();
  $('analyst').value = analystName;
  $('save-review').disabled = false;
  $('review-status').textContent = '';
  try {
    const query = '?id=' + encodeURIComponent(id);
    const [observation, reviews] = await Promise.all([api('unit' + query), api('feedback' + query)]);
    if (version !== caseVersion || route !== 'cases') return;
    const data = { observation, reviews };
    currentCase = data;
    renderCase(data);
    loadCaseGuidance(id, version);
  } catch (error) {
    if (version === caseVersion) $('case-state').innerHTML = failure(error.message);
  }
}

function dataValue(key, value) {
  if (value === null || value === undefined || value === '') return '—';
  if (vintage.includes(key)) return escapeHtml(time(value));
  if (key === 'event_id' || key === 'process_event_id' || key === 'network_event_id') {
    return recordButton('event', value, 'Xem log');
  }
  if (key === 'flow_id') return recordButton('flow', value, 'Xem flow');
  if (key === 'score' || key === 'max_score') return score(value);
  if (key === 'source') return escapeHtml(sources[value] || value);
  return escapeHtml(typeof value === 'object' ? JSON.stringify(value) : value);
}

function resultsTable(rows, label) {
  if (!rows.length) return empty('Không có bản ghi phù hợp.');
  const keys = Object.keys(rows[0]);
  return table(keys.map(key => columnNames[key] || key),
    rows.map(row => keys.map(key => dataValue(key, row[key]))), label, 'result-table', keys);
}

async function loadEvidence(key, focus = false) {
  if (!currentCase || !Object.hasOwn(checkNames, key)) return;
  const version = ++evidenceVersion;
  const observation = currentCase.observation;
  const selector = $('evidence-check');
  selector.value = key;
  if (selector.value !== key) {
    $('evidence-suggested').textContent = checkNames[key];
    selector.value = '';
  }
  const note = $('evidence-note');
  note.textContent = key === 'ports'
    ? 'Đếm flow có cổng đích hợp lệ theo chiều ' + observation.actor_ip + ' → ' + observation.target_ip + '.'
    : '';
  note.hidden = !note.textContent;
  $('evidence-status').textContent = 'Đang truy xuất…';
  $('evidence-rows').replaceChildren();
  $('evidence-query').hidden = true;
  $('evidence-query').open = false;
  if (focus) $('evidence-title').focus();
  try {
    const result = await api('guidance/evidence?id=' + encodeURIComponent(observation.unit_id) + '&check=' + encodeURIComponent(key));
    if (version !== evidenceVersion || currentCase?.observation !== observation) return;
    $('evidence-status').textContent = number.format(result.rows.length) + (result.rows.length === 1000 ? '+ bản ghi' : ' bản ghi');
    const rows = key === 'flows'
      ? result.rows.map(({ source_row, ...flow }) => flow)
      : result.rows;
    $('evidence-rows').innerHTML = resultsTable(rows, checkNames[key]);
    $('evidence-sql').textContent = result.sql;
    $('evidence-params').textContent = JSON.stringify(result.params);
    $('evidence-query').hidden = false;
  } catch (error) {
    if (version !== evidenceVersion || currentCase?.observation !== observation) return;
    $('evidence-rows').innerHTML = failure(error.message);
    $('evidence-status').textContent = '';
  }
}

async function saveReview(event) {
  event.preventDefault();
  if (!currentCase) return;
  const unitId = currentCase.observation.unit_id;
  const version = caseVersion;
  const button = $('save-review');
  button.disabled = true;
  $('review-status').textContent = 'Đang lưu…';
  try {
    const analyst = $('analyst').value.trim();
    await api('feedback', {
      unit_id: unitId, analyst, verdict: $('verdict').value,
      hypothesis: $('hypothesis').value.trim(), notes: $('notes').value.trim(),
    });
    analystName = analyst;
    if (version !== caseVersion) return;
    $('review-status').textContent = 'Đã lưu kết luận.';
    $('verdict').value = '';
    $('notes').value = '';
    const reviews = await api('feedback?id=' + encodeURIComponent(unitId));
    if (version === caseVersion) renderReviews(reviews);
  } catch (error) {
    if (version === caseVersion) $('review-status').textContent = error.message;
  } finally {
    if (version === caseVersion) button.disabled = false;
  }
}

async function openRecord(kind, id, unitId, ip) {
  const dialog = $('record-dialog');
  const version = ++recordVersion;
  $('record-title').textContent = kind === 'flow' ? 'Chi tiết flow' : 'Bản ghi gốc';
  $('record-caption').textContent = '';
  $('record-body').innerHTML = empty('Đang tải…');
  dialog.showModal();
  try {
    const record = await api(kind + '?id=' + encodeURIComponent(id));
    if (version !== recordVersion || !dialog.open) return;
    const isFlow = kind === 'flow';
    if (isFlow) $('record-caption').textContent = time(record.start);
    const data = isFlow ? record : (record.event || record);
    const related = unitId
      ? '<a class="record-case-link" href="' + caseLink(unitId) + '">Mở hồ sơ điều tra</a>'
      : ip ? '<a class="record-case-link" href="#cases?search=' + escapeHtml(encodeURIComponent(ip)) +
        '">Tìm hồ sơ cùng IP</a>' : '';
    $('record-body').innerHTML =
      (isFlow ? facts([
        ['IP / cổng nguồn', (record.src_ip || '—') + ':' + (record.src_port ?? '—')],
        ['IP / cổng đích', (record.dst_ip || '—') + ':' + (record.dst_port ?? '—')],
    ['Điểm AI', score(record.score)],
        ...(record.capture_files ? [['Tệp PCAP của flow', number.format(record.capture_files.length)]] : []),
      ]) + featureTable(record) + '<details class="fold"><summary>Dữ liệu flow</summary><pre></pre></details>' :
        related + '<pre></pre>');
    $('record-body').querySelector('pre').textContent = JSON.stringify(data, null, 2);
  } catch (error) {
    if (version === recordVersion && dialog.open) $('record-body').innerHTML = failure(error.message);
  }
}

function collectorState(snapshot) {
  const info = snapshot.metadata.live_telemetry;
  const age = Date.now() - Date.parse(info?.checked_at);
  const fresh = info?.state === 'running' && Number.isFinite(age) &&
    age <= Math.max(45000, (info.interval_s || 10) * 3000);
  const interrupted = Object.entries(sources)
    .filter(([key]) => info?.sources?.[key]?.state === 'error')
    .map(([, name]) => name);
  return {
    label: fresh ? (interrupted.length ? 'Gián đoạn · ' + interrupted.join(', ') : 'Đang nhận log') : 'Bộ thu chưa cập nhật gần đây',
    tone: fresh && !interrupted.length ? 'ok' : 'warn',
    fresh,
  };
}

async function loadSummary(overview = false) {
  try {
    const snapshot = await api(overview ? 'summary?view=overview' : 'summary');
    summary = snapshot;
    const state = collectorState(snapshot);
    const latest = snapshot.sources.map(row => row.last).filter(Number.isFinite);
    const capture = snapshot.metadata.live_telemetry?.capture;
    const captureFresh = state.fresh && Date.now() - Date.parse(capture?.checked_at) <= 45000;
    const captureLabels = {
      ok: 'Sensor đang thu gói', catching_up: 'Đang xử lý gói đã thu',
      inactive: 'Sensor đã dừng thu gói', error: 'Gián đoạn nhận gói từ sensor',
    };
    const captureLabel = captureFresh ? captureLabels[capture.state] : 'Chưa có trạng thái thu gói';
    $('activity-health').innerHTML = tag(state.label, state.tone) +
      tag(captureLabel, captureFresh && capture.state === 'ok' ? 'ok' : 'warn') +
      (captureFresh && capture.active_flows > 0
        ? '<span>' + number.format(capture.active_flows) + ' flow đang chờ chốt</span>' : '') +
      '<span>Log mới nhất trên toàn bộ nguồn · ' + escapeHtml(latest.length ? time(Math.max(...latest)) : 'Chưa có dữ liệu') + '</span>' +
      '<a href="#sources">Chi tiết nguồn dữ liệu</a>';
    if (overview) return;
    $('collector-status').className = 'tag ' + state.tone;
    $('collector-status').textContent = state.label;
    const listing = Object.entries(sources).map(([key, name]) => {
      const row = snapshot.sources.find(item => item.source === key);
      const status = state.fresh ? snapshot.metadata.live_telemetry.sources?.[key]?.state : null;
      const labels = { ok: 'Đang nhận', catching_up: 'Đang đọc bù', error: 'Gián đoạn' };
      return [
        escapeHtml(name), number.format(row?.n || 0), escapeHtml(time(row?.last)),
        tag(labels[status] || (row ? 'Dữ liệu đã lưu' : 'Chưa có dữ liệu'),
          status === 'ok' ? 'ok' : status === 'error' ? 'warn' : ''),
      ];
    });
    $('source-list').innerHTML = table(['Nguồn', 'Số sự kiện', 'Log mới nhất', 'Trạng thái'], listing, 'Tình trạng từng nguồn');
    $('model-settings').innerHTML = facts([
      ['Thuật toán', snapshot.metadata.algorithm || 'XGBoost'],
      ['Số đặc trưng', snapshot.metadata.features?.length ?? '—'],
      ['Ngưỡng ưu tiên', score(snapshot.metadata.priority_policy?.threshold)],
      ['Flow đã chấm', number.format(snapshot.counts.flows)],
      ...(captureFresh && Number.isInteger(capture.active_flows)
        ? [['Flow đang chờ chốt', number.format(capture.active_flows)]] : []),
      ['Thu gói', captureLabel],
    ]);
  } catch (error) {
    connection('Mất kết nối', 'warn');
    if (!summary) {
      $('activity-health').innerHTML = failure('Không kiểm tra được trạng thái nguồn log.');
      $('source-list').innerHTML = failure(error.message);
    }
  }
}

async function loadEvaluation() {
  const target = $('model-results');
  try {
    const report = await api('training');
    const models = report.frozen.models;
    const labels = { random_forest: 'Random Forest', xgboost_smote: 'XGBoost + SMOTE' };
    target.innerHTML = table(['Mô hình', 'Precision', 'Recall', 'F1'], Object.entries(labels)
      .filter(([key]) => models[key]?.test).map(([key, name]) => {
        const result = models[key].test;
        return [escapeHtml(name), score(result.precision), score(result.recall), score(result.f1)];
      }), 'Kết quả đánh giá mô hình');
  } catch (error) {
    target.innerHTML = failure(error.message);
  }
}

async function refreshOverview(automatic = false) {
  if (overviewPending) return;
  overviewPending = true;
  try {
    await Promise.all([loadSummary(true), loadActivity(automatic), loadPriority(automatic)]);
  } finally {
    overviewPending = false;
  }
}

function navigate(moveFocus = true) {
  const wasDetail = !$('case-detail').hidden;
  const [path, query] = location.hash.slice(1).split('?');
  if (path === 'main') return;
  const [page, encoded] = path.split('/');
  route = pages.includes(page) ? page : page === 'model' || page === 'queries' ? 'sources' :
    page === 'feedback' ? 'cases' : 'overview';
  for (const name of pages) $(name).hidden = name !== route;
  for (const link of $('nav').querySelectorAll('a')) {
    if (link.dataset.page === route) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  if (route !== 'cases' || !encoded) {
    currentCase = undefined;
    caseVersion++;
  }

  const showCase = route === 'cases' && Boolean(encoded);
  $('case-detail').hidden = !showCase;
  $('case-queue').hidden = showCase;
  if (showCase) {
    let id;
    try { id = decodeURIComponent(encoded); } catch { id = encoded; }
    loadCase(id);
  } else if (route === 'cases') {
    if (!wasDetail || query) {
      const params = new URLSearchParams(query);
      const status = params.get('status') || 'all';
      $('case-filters').elements.search.value = (params.get('search') || '').slice(0, 120);
      $('case-filters').elements.status.value = ['priority', 'unreviewed', 'reviewed'].includes(status) ? status : 'all';
      $('case-filters').elements.sort.value = params.get('sort') === 'score' ? 'score' : 'recent';
      queueFilter = new URLSearchParams(new FormData($('case-filters')));
      queuePage = 0;
    }
    loadQueue();
  } else if (route === 'sources') {
    loadSummary();
    if (page === 'model') $('model-evaluation').open = true;
  } else {
    if (query) {
      const params = new URLSearchParams(query);
      const form = $('activity-filters');
      form.elements.search.value = (params.get('search') || '').slice(0, 120);
      form.elements.scope.value = params.get('scope') === 'all' ? 'all' : 'lab';
      const source = params.get('source');
      form.elements.source.value = ['eve', 'archives', 'alerts'].includes(source) ? source : '';
      activityFilter = new URLSearchParams(new FormData(form));
      resetActivityPages();
      if (overviewPending) loadActivity();
    }
    refreshOverview();
  }
  window.scrollTo(0, 0);
  if (moveFocus) {
    const heading = showCase ? $('case-title') : page === 'queries' ? $('query-title') : $(route + '-title');
    heading.tabIndex = -1;
    heading.focus({ preventScroll: true });
  }
  if (page === 'queries') $('query-title').scrollIntoView();
}

window.addEventListener('hashchange', () => navigate());
$('activity-filters').addEventListener('submit', event => {
  event.preventDefault();
  activityFilter = new URLSearchParams(new FormData(event.currentTarget));
  resetActivityPages();
  loadActivity();
});
$('activity-filters').addEventListener('reset', () => {
  activityFilter = new URLSearchParams({ scope: 'lab' });
  resetActivityPages();
  loadActivity();
});
$('activity-prev').addEventListener('click', () => {
  if (!activityPending && activityPage > 0) loadActivity(false, activityPage - 1);
});
$('activity-next').addEventListener('click', () => {
  if (!activityPending && activityCursors[activityPage + 1]) loadActivity(false, activityPage + 1);
});
$('activity-auto').addEventListener('change', () => { if ($('activity-auto').checked) loadActivity(); });
$('refresh-activity').addEventListener('click', () => refreshOverview());
$('refresh-sources').addEventListener('click', () => loadSummary());
$('case-filters').addEventListener('submit', event => {
  event.preventDefault();
  queueFilter = new URLSearchParams(new FormData(event.currentTarget));
  queuePage = 0;
  loadQueue();
});
$('case-filters').elements.sort.addEventListener('change', event => {
  event.currentTarget.form.requestSubmit();
});
$('case-filters').addEventListener('reset', () => {
  queueFilter = new URLSearchParams();
  queuePage = 0;
  loadQueue();
});
$('prev-page').addEventListener('click', () => { if (queuePage) { queuePage--; loadQueue(); } });
$('next-page').addEventListener('click', () => { queuePage++; loadQueue(); });
$('case-guidance').addEventListener('click', event => {
  const button = event.target.closest('[data-suggestion]');
  const suggestion = button && currentCase?.guidance?.suggestions[Number(button.dataset.suggestion)];
  if (!suggestion) return;
  $('hypothesis').value = suggestion.draft;
  loadEvidence(suggestion.checks[0].key, true);
});
$('evidence-check').addEventListener('change', event => loadEvidence(event.target.value));
$('go-review').addEventListener('click', () => $('review-title').focus());
$('review-form').addEventListener('submit', saveReview);
$('model-evaluation').addEventListener('toggle', () => {
  if ($('model-evaluation').open && !$('model-results').hasChildNodes()) loadEvaluation();
});
$('query-form').addEventListener('submit', async event => {
  event.preventDefault();
  $('run-query').disabled = true;
  $('query-status').textContent = 'Đang truy vấn…';
  try {
    const result = await api('query', { sql: $('sql').value });
    $('query-results').innerHTML = resultsTable(result.rows, 'Kết quả SQL');
    $('query-status').textContent = number.format(result.rows.length) + ' bản ghi';
  } catch (error) {
    $('query-results').innerHTML = failure(error.message);
    $('query-status').textContent = '';
  } finally {
    $('run-query').disabled = false;
  }
});
document.addEventListener('click', event => {
  const button = event.target.closest('[data-record-id]');
  if (button) openRecord(button.dataset.recordKind, button.dataset.recordId, button.dataset.recordCase, button.dataset.recordIp);
});
$('record-dialog').addEventListener('click', event => {
  if (event.target.closest('.record-case-link')) $('record-dialog').close();
});
function refreshVisiblePage() {
  if (document.hidden) return;
  if (route === 'overview') refreshOverview(true);
  if (route === 'cases' && !$('case-queue').hidden) loadQueue(true);
}
setInterval(refreshVisiblePage, 5000);
document.addEventListener('visibilitychange', refreshVisiblePage);
navigate(false);
