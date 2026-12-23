import base64
import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path

from framework.store import Store
from framework.guidance import evidence
from framework.packet_ingest import windows_for_flows


class ActivityTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store = Store(folder.name, Path.cwd())

    def add_event(self, event_id, at, source='eve', kind='flow', src='10.0.0.1', dst='10.0.0.2',
                  message='Lab record'):
        event = {'full_log': message, 'agent': {'ip': dst or '10.0.0.2'}}
        with self.store.connection() as conn:
            conn.execute('INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', (
                event_id, source, at, at, kind, 'lab-host', src, dst, '', 0,
                '', '', '', '', 0, json.dumps({'event': event}),
            ))

    def add_window(self, unit, start, end, score):
        with self.store.connection() as conn:
            conn.execute('INSERT INTO units VALUES (?,?,?,?,?,?,?,?,?,?,?)', (
                unit, 'test', start, end, '10.0.0.2', '10.0.0.1', score, 1, None, '', '{}',
            ))

    def test_sorts_and_filters_recent_events(self):
        now = time.time()
        self.add_event('old', now - 3601)
        self.add_event('eve', now - 3)
        self.add_event('archive', now - 1, source='archives')
        self.assertEqual([r['event_id'] for r in self.store.recent_activity()], ['archive', 'eve', 'old'])
        self.assertEqual([r['event_id'] for r in self.store.recent_activity('eve', '1h', 'LAB RECORD')], ['eve'])
        self.assertEqual(self.store.recent_activity(search="%"), [])
        with self.assertRaises(ValueError):
            self.store.recent_activity(period='bad')

    def test_fast_windows_clock_uses_wazuh_time_and_keeps_raw_timestamp(self):
        received = '2026-12-17T08:27:37+00:00'
        endpoint_time = '2026-12-17T23:27:22.9186160Z'
        payload = {
            'timestamp': received,
            'data': {'win': {'system': {'eventID': '3', 'systemTime': endpoint_time}}},
        }
        raw = json.dumps(payload).encode()
        record = {
            'event': payload, 'offset': 0, 'sha256': hashlib.sha256(raw).hexdigest(),
            'raw_base64': base64.b64encode(raw).decode(),
        }
        (self.store.root / 'archives.jsonl').write_text(json.dumps(record) + '\n', encoding='utf8')
        self.store.import_sources(self.store.root)
        self.store.import_sources(self.store.root)

        row, = self.store.recent_activity()
        self.assertEqual(row['used_wazuh_time'], 1)
        self.assertEqual(row['event_time'], 1797496057)
        saved, = self.store.query('SELECT body,sha256 FROM events')
        self.assertEqual(saved['sha256'], record['sha256'])
        self.assertEqual(json.loads(saved['body']), record)
        self.assertEqual(self.store.source_summary()[0]['last'], row['event_time'])

    def test_only_links_a_unique_window_matching_ip_pair_and_time(self):
        self.add_window('exact', 10, 30, 0.15)
        self.add_event('end', 30)
        self.add_event('other-host', 24, dst='10.0.0.9')
        self.add_event('auth', 22, source='archives', kind='sshd', dst='')
        self.add_event('network', 20)
        result = {r['event_id']: r for r in self.store.recent_activity()}
        self.assertEqual(result['network']['window_score'], 0.15)
        self.assertEqual(result['auth']['unit_id'], 'exact')
        self.assertIsNone(result['other-host']['unit_id'])
        self.assertIsNone(result['end']['unit_id'])
        self.add_window('overlap', 21, 25, 0.3)
        self.assertIsNone(next(r for r in self.store.recent_activity() if r['event_id'] == 'auth')['window_score'])

    def test_lab_scope_keeps_ssh_visible_after_many_background_events(self):
        kali = json.loads((Path.cwd() / 'lab/config.json').read_text(encoding='utf8'))['kali']
        self.add_event('auth', 100, source='alerts', kind='sshd', src=kali)
        self.add_event('response', 102, dst=kali)
        for index in range(60):
            self.add_event(f'management-{index}', 110 + index, kind='sshd')
        self.assertNotIn('auth', [row['event_id'] for row in self.store.recent_activity()])
        self.assertEqual([row['event_id'] for row in self.store.recent_activity(scope='lab')],
                         ['response', 'auth'])

    def test_pages_with_matching_timestamps_and_both_ip_directions(self):
        kali = json.loads((Path.cwd() / 'lab/config.json').read_text(encoding='utf8'))['kali']
        for index in range(53):
            src, dst = (kali, '10.0.0.2') if index % 2 else ('10.0.0.2', kali)
            if index == 50:
                src = dst = kali
            self.add_event(f'event-{index:02}', 100, src=src, dst=dst)
        first = self.store.recent_activity(scope='lab', lookahead=True)
        self.assertEqual(len(first), 51)
        self.assertEqual([row['event_id'] for row in first[:50]],
                         [f'event-{index:02}' for index in range(52, 2, -1)])
        self.add_event('newer', 101, src=kali)
        last = first[49]
        cursor = (last['event_time'], last['event_id'])
        second = self.store.recent_activity(scope='lab', before=cursor, lookahead=True)
        self.assertEqual([row['event_id'] for row in second], ['event-02', 'event-01', 'event-00'])

    def test_completed_ssh_links_authentication_after_its_start_window(self):
        model = FakeSensorModel()
        for flow_id, start, duration, sport in [('finished', 19.8, 0.6, 46032), ('other', 20.8, 0.4, 46033)]:
            run = self.store.root / flow_id
            run.mkdir()
            (run / 'flows.csv').write_text(flow_id, encoding='utf8')
            model.flow = {'flow_id': flow_id, 'start': start, 'duration_s': duration,
                          'src_ip': '192.0.2.50', 'dst_ip': '198.51.100.10',
                          'src_port': sport, 'dst_port': 22, 'protocol': 6, 'score': 0.2,
                          'public_positive': False, 'pcap_sha256': 'capture', 'source_row': 2}
            self.store.import_sensor_batch(run, model, {}, {}, windows_for_flows)
        self.add_event('auth', 21.5, source='alerts', kind='sshd', src='192.0.2.50', dst='198.51.100.10',
                       message='Accepted password for labuser from 192.0.2.50 port 46032 ssh2')
        row, = self.store.recent_activity()
        self.assertEqual(row['unit_id'], 'sensor-stateful-0-10')
        rows = evidence(self.store, row['unit_id'], 'ssh')['rows']
        self.assertEqual([(r['event_id'], r['auth_result']) for r in rows], [('auth', 'Thành công')])


class FakeSensorModel:
    hash = 'test'
    features = []

    def csv(self, path, digest, *, capture_hashes):
        return [self.flow]
