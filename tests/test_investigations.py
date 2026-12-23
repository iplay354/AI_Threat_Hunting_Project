import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from framework import guidance
from framework.store import Store


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.store = Store(self.root, Path.cwd())

    def unit(self, uid, phase, start=10, score=0.2):
        body = {'unit_id': uid, 'phase': phase, 'start': start, 'end': start + 20,
                'actor_ip': '10.1.0.2', 'target_ip': '10.2.0.3',
                'ai': {'flow_ids': [], 'observed_flows': 0, 'score': score}}
        with self.store.connection() as conn:
            conn.execute('INSERT INTO units VALUES (?,?,?,?,?,?,?,?,?,?,?)', (
                uid, 'archive', start, start + 20, body['actor_ip'], body['target_ip'],
                score, 0, 1, 'evaluation-name', json.dumps(body),
            ))

    def test_observations_share_queue_and_priority_independent_of_phase(self):
        self.unit('calibration', 'calibration', 10)
        self.unit('assessed', 'test', 20)
        self.unit('observed', 'live', 30)
        with self.store.connection() as conn:
            conn.execute("INSERT INTO metadata VALUES ('priority_policy', ?)", ('{"threshold":0.1}',))
        first = self.store.investigation_list(limit=2)
        self.assertTrue(first['has_more'])
        self.assertEqual([r['unit_id'] for r in first['rows']], ['observed', 'assessed'])
        self.assertEqual(self.store.investigation_list(offset=2)['rows'][0]['unit_id'], 'calibration')
        self.assertEqual(len(self.store.investigation_list('10.2.0.3', 'priority')['rows']), 3)
        self.assertNotIn('scenario', first['rows'][0])
        self.assertNotIn('phase', first['rows'][0])
        self.store.feedback('assessed', 'Reviewer', 'benign', 'Confirmed by logs', 'Check authorization')
        self.assertEqual(self.store.reviews('assessed')[0]['hypothesis'], 'Check authorization')
        self.assertEqual([r['unit_id'] for r in self.store.investigation_list(status='reviewed')['rows']], ['assessed'])
        self.assertEqual(len(self.store.investigation_list(status='priority')['rows']), 2)

    def test_score_order_applies_before_pagination_and_respects_priority(self):
        self.unit('top', 'live', start=10, score=0.9)
        self.unit('tie-older', 'live', start=20, score=0.5)
        self.unit('tie-newer', 'live', start=30, score=0.5)
        self.unit('below-threshold', 'live', start=40, score=0.1)
        self.unit('reviewed', 'live', start=50, score=0.95)
        with self.store.connection() as conn:
            conn.execute("INSERT INTO metadata VALUES ('priority_policy', ?)", ('{"threshold":0.1}',))
        self.store.feedback('reviewed', 'Reviewer', 'benign', 'Confirmed by logs')

        first = self.store.investigation_list(status='priority', limit=2, sort='score')
        second = self.store.investigation_list(status='priority', offset=2, limit=2, sort='score')
        self.assertTrue(first['has_more'])
        self.assertEqual([row['unit_id'] for row in first['rows']], ['top', 'tie-newer'])
        self.assertEqual([row['unit_id'] for row in second['rows']], ['tie-older'])
        self.assertFalse(second['has_more'])
        self.assertEqual(self.store.investigation_list(sort='score')['rows'][0]['unit_id'], 'reviewed')

    def test_migrates_existing_review_history_without_changing_verdict(self):
        path = self.root / 'legacy'
        path.mkdir()
        with closing(sqlite3.connect(path / 'evidence.sqlite')) as conn, conn:
            conn.executescript('''
                CREATE TABLE feedback(id INTEGER PRIMARY KEY,unit_id TEXT,at TEXT,analyst TEXT,verdict TEXT,notes TEXT);
                INSERT INTO feedback VALUES (1,'old','2026-12-12T10:00:00Z','Reviewer','controlled_scenario','Prior findings');
            ''')
        store = Store(path, Path.cwd())
        self.assertEqual(store.reviews('old')[0]['hypothesis'], '')
        self.assertEqual(store.reviews('old')[0]['verdict'], 'controlled_scenario')

    def test_endpoint_evidence_uses_observed_pairs_and_hosts(self):
        self.unit('ubuntu', 'live')
        with self.store.connection() as conn:
            for eid, host, ip, at in [('in', 'ubuntu', '10.2.0.3', 12),
                                     ('out', 'other', '10.2.0.4', 12),
                                     ('late', 'ubuntu', '10.2.0.3', 30)]:
                conn.execute('INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)', (
                    eid, 'archives', at, at, 'log', host, '', '', '', 0, '', '', '', '', 0,
                    json.dumps({'event': {'agent': {'ip': ip}, 'full_log': eid}}),
                ))
        rows = guidance.evidence(self.store, 'ubuntu', 'endpoint')['rows']
        self.assertEqual([row['event_id'] for row in rows], ['in'])
