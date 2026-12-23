"""Build investigation suggestions from the evidence in one observation window."""

import json
import math


FLOW_SCOPE = """FROM flows
JOIN json_each(?) AS ids ON flows.flow_id = ids.value
WHERE flows.start >= ? AND flows.start < ?
  AND ((src_ip = ? AND dst_ip = ?) OR (src_ip = ? AND dst_ip = ?))"""
FLOW_ROWS = """SELECT flow_id, start, src_ip, dst_ip, src_port, dst_port, score,
       pcap_sha256, source_row """ + FLOW_SCOPE + " ORDER BY start, flow_id"
PORTS = """SELECT dst_port, COUNT(*) AS flow_count, MAX(score) AS max_score """ + FLOW_SCOPE + """
  AND src_ip = ? AND dst_ip = ? AND dst_port BETWEEN 1 AND 65535
GROUP BY dst_port ORDER BY dst_port"""

NETWORK = """SELECT event_id, event_time, event_type, src_ip, dst_ip, rule_id,
       json_extract(body, '$.event.http.http_method') AS http_method,
       json_extract(body, '$.event.http.status') AS http_status
FROM events
WHERE source = 'eve' AND event_time >= ? AND event_time < ?
  AND ((src_ip = ? AND dst_ip = ?) OR (src_ip = ? AND dst_ip = ?))
ORDER BY event_time, event_id"""

ENDPOINT = """WITH scope(start, end, actor, target) AS (VALUES (?, ?, ?, ?)),
associated_hosts AS (
    SELECT DISTINCT e.host FROM scope s CROSS JOIN events e
    WHERE e.event_time >= s.start AND e.event_time < s.end
      AND e.source IN ('archives', 'alerts') AND e.host <> ''
      AND ((e.src_ip = s.actor AND e.dst_ip = s.target) OR (e.src_ip = s.target AND e.dst_ip = s.actor))
)
SELECT e.event_id, e.event_time, e.source, e.host, e.event_type, e.rule_id,
       substr(COALESCE(json_extract(e.body, '$.event.rule.description'),
              json_extract(e.body, '$.event.data.win.eventdata.image'),
              json_extract(e.body, '$.event.full_log'), ''), 1, 300) AS message
FROM scope s CROSS JOIN events e
WHERE e.source IN ('archives', 'alerts') AND e.event_time >= s.start AND e.event_time < s.end
  AND (json_extract(e.body, '$.event.agent.ip') IN (s.actor, s.target)
       OR e.host IN (SELECT host FROM associated_hosts))
ORDER BY e.event_time, e.event_id"""

AUTH = """WITH matching AS (
    SELECT event_id, event_time, source, host,
           json_extract(body, '$.event.data.dstuser') AS username,
           json_extract(body, '$.event.full_log') AS message
    FROM events
    WHERE event_time >= ? AND event_time < ? AND source IN ('archives', 'alerts')
      AND event_type = 'sshd' AND src_ip = ?
      AND (dst_ip = ? OR json_extract(body, '$.event.agent.ip') = ?)
), deduplicated AS (
    SELECT *, ROW_NUMBER() OVER (
        PARTITION BY host, message ORDER BY source = 'archives' DESC, event_time, event_id
    ) AS copy
    FROM matching WHERE message LIKE '%Failed password for %' OR message LIKE '%Accepted %'
)
SELECT event_id, event_time, source, host, username, message,
       CASE WHEN message LIKE '%Failed password for %' THEN 'Thất bại'
            ELSE 'Thành công' END AS auth_result
FROM deduplicated WHERE copy = 1 ORDER BY event_time, event_id"""

# Use the time index for the case window and each connection's process lookup.
WINDOWS = """WITH connections AS (
    SELECT event_id, event_time, host, src_ip, dst_ip, process_id, process_guid
    FROM events INDEXED BY event_time
    WHERE event_time >= ? AND event_time < ? AND source = 'archives'
      AND event_type = 'Sysmon 3' AND host <> '' AND process_id <> ''
      AND ((src_ip = ? AND dst_ip = ?) OR (src_ip = ? AND dst_ip = ?))
), candidates AS (
    SELECT c.event_id AS network_event_id, c.event_time, c.host, c.src_ip, c.dst_ip,
           c.process_id, p.event_id AS process_event_id, p.event_time AS process_time,
           p.process_guid,
           json_extract(p.body, '$.event.data.win.eventdata.image') AS image,
           json_extract(p.body, '$.event.data.win.eventdata.parentImage') AS parent_image,
           CASE WHEN c.process_guid = p.process_guid AND c.process_guid NOT IN
                    ('', '{00000000-0000-0000-0000-000000000000}')
                THEN 'ProcessGuid và máy' ELSE 'PID, máy và thời gian (ứng viên)' END AS match_basis,
           ROW_NUMBER() OVER (
               PARTITION BY c.event_id ORDER BY p.event_time DESC, p.event_id
           ) AS candidate_rank
    FROM connections c CROSS JOIN events p INDEXED BY event_time
    WHERE p.source = 'archives' AND p.event_type = 'Sysmon 1'
      AND p.host = c.host AND p.process_id = c.process_id
      AND p.event_time BETWEEN MAX(?, c.event_time - 3) AND c.event_time
      AND (c.process_guid IS NULL OR c.process_guid IN
           ('', '{00000000-0000-0000-0000-000000000000}') OR p.process_guid = c.process_guid)
)
SELECT network_event_id, event_time, host, src_ip, dst_ip, process_id, process_event_id,
       process_time, process_guid, image, parent_image, match_basis
FROM candidates WHERE candidate_rank = 1 ORDER BY event_time, network_event_id"""

QUERY_LABELS = {
    'flows': 'Xem flow trong cửa sổ',
    'ports': 'Kiểm tra các cổng đích',
    'network': 'Đối chiếu Suricata EVE',
    'endpoint': 'Log của máy liên quan',
    'ssh': 'Đối chiếu xác thực SSH',
    'windows': 'Đối chiếu tiến trình và kết nối Sysmon',
}
SCAN_PORTS = 8


def case_queries(unit):
    source, target = unit['actor_ip'], unit['target_ip']
    start, end = unit['start'], unit['end']
    pair = (start, end, source, target, target, source)
    evidence_end = unit.get('evidence_end', end)
    evidence_pair = (start, evidence_end, *pair[2:])
    flow = (json.dumps(unit.get('ai', {}).get('flow_ids') or []), *pair)
    return {
        'flows': (FLOW_ROWS, flow),
        'ports': (PORTS, (*flow, source, target)),
        'network': (NETWORK, evidence_pair),
        'endpoint': (ENDPOINT, (start, evidence_end, source, target)),
        'ssh': (AUTH, (start, evidence_end, source, target, target)),
        'windows': (WINDOWS, (*evidence_pair, start)),
    }


def evidence(store, unit_id, key):
    unit = store.case(unit_id)
    sql, params = case_queries(unit)[key]
    return {'label': QUERY_LABELS[key], 'sql': sql, 'params': params,
            'rows': store.query(sql, params)}


def ssh_suggestion(rows):
    if not rows:
        return None
    failed = [row for row in rows if row['auth_result'] == 'Thất bại']
    accepted = [row for row in rows if row['auth_result'] == 'Thành công']
    linked = any(
        failure['username'] and failure['username'] == success['username']
        and failure['host'] == success['host'] and failure['event_time'] < success['event_time']
        for failure in failed for success in accepted
    )
    if linked:
        title = 'Kiểm tra đăng nhập sau các lần xác thực thất bại'
        draft = 'Có dấu hiệu một tài khoản đăng nhập SSH thành công sau lần xác thực thất bại. Đối chiếu tài khoản, thời điểm, phương thức đăng nhập và quyền thực hiện phiên đó.'
    elif failed:
        title = 'Rà soát các lần xác thực SSH thất bại'
        draft = 'Kiểm tra các lần xác thực SSH thất bại và đối chiếu tài khoản, thời điểm cùng log máy đích để xác định bối cảnh.'
    else:
        title = 'Xác minh phiên SSH ghi nhận thành công'
        draft = 'Đối chiếu tài khoản và phương thức xác thực của phiên SSH thành công với hoạt động được phép trong cửa sổ.'
    return suggestion(title, f'Log sshd ghi {len(failed)} lần thất bại và {len(accepted)} lần thành công sau khi gộp bản sao giữa archives và alerts.', draft, 'ssh', 'network')


def suggestion(title, basis, draft, *keys):
    return {'title': title, 'basis': basis, 'draft': draft,
            'checks': [{'key': key, 'label': QUERY_LABELS[key]} for key in keys]}


def summarize(store, unit_id):
    unit = store.case(unit_id)
    queries = case_queries(unit)
    flow_sql, flow_params = queries['flows']
    port_sql, port_params = queries['ports']
    network_sql, network_params = queries['network']
    peak = store.query(
        'SELECT body FROM (' + flow_sql + ') AS scoped '
        'JOIN flows USING (flow_id) WHERE scoped.score IS NOT NULL '
        'ORDER BY scoped.score DESC, scoped.start, scoped.flow_id LIMIT 1',
        flow_params,
    )
    port_count = store.query('SELECT COUNT(*) AS n FROM (' + port_sql + ')', port_params)[0]['n']
    http_count = store.query("SELECT COUNT(*) AS n FROM (" + network_sql + ") WHERE event_type = 'http'",
                             network_params)[0]['n']
    ssh = ssh_suggestion(store.query(*queries['ssh']))
    windows = store.query('SELECT COUNT(*) AS n FROM (' + WINDOWS + ')', queries['windows'][1])[0]['n']
    suggestions = []
    if port_count >= SCAN_PORTS:
        suggestions.append(suggestion(
            'Kiểm tra dấu hiệu thăm dò dịch vụ',
            f'Có {port_count} cổng đích khác nhau theo chiều nguồn → đích. Quy tắc gợi ý từ {SCAN_PORTS} cổng trong cùng cửa sổ.',
            'Nguồn có thể đang khảo sát nhiều dịch vụ ở đích. Kiểm tra danh sách cổng, sự kiện Suricata và xác minh hoạt động khảo sát có được phép hay không.',
            'ports', 'network',
        ))
    if ssh:
        suggestions.append(ssh)
    if windows:
        suggestions.append(suggestion(
            'Kiểm tra tiến trình Windows có kết nối mạng',
            f'Có {windows} kết nối Sysmon khớp cặp IP và có tiến trình ứng viên trên cùng máy.',
            'Đối chiếu sự kiện tạo tiến trình với kết nối mạng. Kiểm tra tiến trình cha, chương trình, thời điểm và ứng dụng có được phép thực hiện kết nối hay không.',
            'windows', 'network',
        ))
    if http_count:
        suggestions.append(suggestion(
            'Xác minh bối cảnh giao dịch HTTP',
            f'Suricata EVE ghi {http_count} sự kiện HTTP cho cặp IP trong cửa sổ.',
            'Kiểm tra phương thức, mã phản hồi và flow HTTP liên quan, rồi đối chiếu với hoạt động đã được phép.',
            'network', 'flows',
        ))
    if not suggestions:
        suggestions.append(suggestion(
            'Rà soát lưu lượng trong cửa sổ',
            'Các mẫu kiểm tra hiện có chưa tạo được giả thuyết cụ thể từ dữ liệu của cửa sổ.',
            'Đối chiếu flow và log mạng theo cặp IP, thời gian và dịch vụ để xác định đầu mối cần kiểm chứng.',
            'flows', 'network',
        ))
    threshold = (store.metadata().get('priority_policy') or {}).get('threshold')
    threshold = threshold if type(threshold) in (int, float) and math.isfinite(threshold) else None
    return {'peak_flow': json.loads(peak[0]['body']) if peak else None,
            'priority_threshold': threshold, 'suggestions': suggestions}
