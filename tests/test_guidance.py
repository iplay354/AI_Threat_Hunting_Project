import json
import tempfile
import unittest
from pathlib import Path

from framework import guidance
from framework.store import Store


class GuidanceTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.store = Store(folder.name, Path.cwd())
        self.unit = {
            'unit_id': 'observation', 'start': 10, 'end': 30,
            'actor_ip': '10.1.0.2', 'target_ip': '10.2.0.3',
            'label': 0, 'scenario': 'benchmark_only',
            'ai': {'flow_ids': [], 'score': None, 'observed_flows': 0},
        }
        with self.store.connection() as db:
            db.execute("INSERT INTO metadata VALUES ('priority_policy', ?)",
                       (json.dumps({'threshold': 0.12251}),))

    def save_unit(self):
        unit = self.unit
        with self.store.connection() as db:
            db.execute('INSERT OR REPLACE INTO units VALUES (?,?,?,?,?,?,?,?,?,?,?)', (
                unit['unit_id'], 'archive', unit['start'], unit['end'], unit['actor_ip'],
                unit['target_ip'], unit['ai']['score'], len(unit['ai']['flow_ids']), unit['label'],
                unit['scenario'], json.dumps(unit),
            ))

    def add_flow(self, flow_id, port, score, *, at=12, listed=True, forward=True):
        endpoints = (self.unit['actor_ip'], self.unit['target_ip'])
        source, target = endpoints if forward else endpoints[::-1]
        flow = {'flow_id': flow_id, 'score': score, 'explanations': [{'feature': 'Destination Port'}]}
        with self.store.connection() as db:
            db.execute('INSERT INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?,?)', (
                flow_id, 'archive', at, source, target, 50000, port, score, 0, 'pcap', 2, json.dumps(flow),
            ))
        if listed:
            self.unit['ai']['flow_ids'].append(flow_id)

    def add_event(self, event_id, typ, at, *, source='archives', src=None, dst=None, host='lab',
                  pid='', guid='', event=None):
        with self.store.connection() as db:
            db.execute('INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', (
                event_id, source, at, at, typ, host, src, dst, '', 0, guid, pid, '', '', 0,
                json.dumps({'event': event or {}}),
            ))

    def test_uses_peak_and_evidence_instead_of_label_and_limits_scope(self):
        for index in range(8):
            self.add_flow(str(index), 20 + index, 0.19 if index == 7 else 0.01)
        self.add_flow('outside', 50, 0.99, at=30)
        self.add_flow('unlisted', 51, 0.98, listed=False)
        self.add_flow('reverse', 55000, 0.03, forward=False)
        self.unit['ai']['score'] = 0.19
        self.save_unit()
        result = guidance.summarize(self.store, 'observation')
        self.assertEqual(result['peak_flow']['flow_id'], '7')
        self.assertEqual(result['priority_threshold'], 0.12251)
        self.assertEqual(result['suggestions'][0]['checks'][0]['key'], 'ports')
        self.assertIn('8 cổng đích', result['suggestions'][0]['basis'])
        self.assertEqual(len(guidance.evidence(self.store, 'observation', 'ports')['rows']), 8)
        with self.assertRaises(KeyError):
            guidance.evidence(self.store, 'observation', 'SELECT * FROM metadata')

    def test_low_scoring_ssh_uses_matched_hosts_and_deduplicates_sources(self):
        self.add_flow('ssh', 22, 0.025)
        self.unit['ai']['score'] = 0.025
        self.save_unit()
        actor, target = self.unit['actor_ip'], self.unit['target_ip']
        failed = {'data': {'dstuser': 'user'}, 'agent': {'ip': target},
                  'full_log': 'sshd: Failed password for user'}
        success = {'data': {'dstuser': 'user'}, 'agent': {'ip': target},
                   'full_log': 'sshd: Accepted publickey for user'}
        self.add_event('failed', 'sshd', 12, src=actor, event=failed)
        self.add_event('duplicate', 'sshd', 12, source='alerts', src=actor, event=failed)
        self.add_event('success', 'sshd', 13, src=actor, event=success)
        self.add_event('other', 'sshd', 14, src='10.1.0.9', event=success)
        result = guidance.summarize(self.store, 'observation')
        self.assertIn('sau', result['suggestions'][0]['title'])
        self.assertIn('1 lần thất bại và 1 lần thành công', result['suggestions'][0]['basis'])
        evidence = guidance.evidence(self.store, 'observation', 'ssh')
        self.assertEqual([row['event_id'] for row in evidence['rows']], ['failed', 'success'])

    def test_windows_pid_fallback_and_http_stay_with_current_pair(self):
        self.save_unit()
        actor, target = self.unit['actor_ip'], self.unit['target_ip']
        self.add_event('network', 'Sysmon 3', 18, src=target, dst=actor, pid='22',
                       guid='{00000000-0000-0000-0000-000000000000}')
        self.add_event('other-host', 'Sysmon 1', 17.5, host='other', pid='22', guid='other-guid')
        self.add_event('creation', 'Sysmon 1', 17, pid='22', guid='process-guid')
        self.add_event('http', 'http', 18, source='eve', src=actor, dst=target,
                       event={'http': {'http_method': 'GET', 'status': 200}})
        self.add_event('other-http', 'http', 18, source='eve', src=actor, dst='10.2.0.4')
        result = guidance.summarize(self.store, 'observation')
        self.assertIsNone(result['peak_flow'])
        self.assertEqual([item['checks'][0]['key'] for item in result['suggestions']], ['windows', 'network'])
        windows = guidance.evidence(self.store, 'observation', 'windows')['rows']
        self.assertEqual(windows[0]['process_event_id'], 'creation')
        self.assertIn('ứng viên', windows[0]['match_basis'])
        network = guidance.evidence(self.store, 'observation', 'network')['rows']
        self.assertEqual([(row['event_id'], row['http_status']) for row in network], [('http', 200)])

    def test_fallback_for_missing_policy_and_empty_evidence(self):
        self.save_unit()
        with self.store.connection() as db:
            db.execute('DELETE FROM metadata')
        result = guidance.summarize(self.store, 'observation')
        self.assertIsNone(result['priority_threshold'])
        self.assertIsNone(result['peak_flow'])
        self.assertEqual(result['suggestions'][0]['checks'][0]['key'], 'flows')
        self.assertEqual(guidance.evidence(self.store, 'observation', 'flows')['rows'], [])
