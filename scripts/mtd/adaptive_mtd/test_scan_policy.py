"""Offline policy/forwarding checks. Never imports Ryu or creates a network."""
import ast
import itertools
import unittest
from pathlib import Path
from scan_policy import ScanPolicy
EDGES = [(41, 2), (41, 3), (41, 4), (42, 3), (42, 4), (43, 2), (43, 3), (43, 4)]

def make(mode='adaptive', **kwargs):
    policy = ScanPolicy(mode, edges=EDGES, **kwargs)
    policy.start(0)
    return policy

def burst(policy, edge=(41, 2), start=6, count=12, step=0.02):
    alerts = []
    for i in range(count):
        alert = policy.observe(edge, '10.0.0.%d' % (100 + i), start + i * step)
        if alert:
            alerts.append(alert)
    return alerts

class PolicyTests(unittest.TestCase):

    def test_legitimate_small_destination_set(self):
        policy = make()
        for i in range(100):
            policy.observe((41, 2), '10.0.0.%d' % (103 + i % 3), i * 0.05)
        self.assertEqual(policy.alerts, 0)
        self.assertIsNone(policy.due(10))

    def test_syn_retransmissions_do_not_inflate_unique_count(self):
        policy = make()
        for i in range(100):
            policy.observe((41, 2), '10.0.0.103', 6 + i * 0.001)
        self.assertEqual(policy.peak_unique, 1)
        self.assertIsNone(policy.due(7))

    def test_arp_scanning_detected_without_tcp_delivery(self):
        policy = make()
        for i in range(12):
            policy.observe((43, 4), '10.0.0.%d' % (100 + i), 6 + i * 0.01, kind='arp_request')
        self.assertEqual(policy.syn_seen, 0)
        self.assertEqual(policy.arp_seen, 12)
        self.assertEqual(policy.due(6.5)[0], 'scan')

    def test_same_destination_across_arp_and_syn_not_double_counted(self):
        policy = make()
        for i in range(6):
            policy.observe((41, 2), '10.0.0.%d' % (100 + i), 6 + i * 0.02, kind='arp_request')
            policy.observe((41, 2), '10.0.0.%d' % (100 + i), 6 + i * 0.02 + 0.001, kind='tcp_syn')
        self.assertEqual(policy.peak_unique, 6)
        self.assertEqual(policy.alerts, 0)

    def test_same_detection_on_every_edge(self):
        for edge in EDGES:
            policy = make()
            alerts = burst(policy, edge)
            self.assertEqual(len(alerts), 1)
            self.assertEqual(policy.due(6.5)[0], 'scan')

    def test_exact_threshold_and_cooldown(self):
        policy = make(cooldown=5)
        burst(policy, start=4, count=11)
        self.assertIsNone(policy.due(4.3))
        policy.observe((41, 2), '10.0.0.199', 4.4)
        self.assertIsNone(policy.due(4.5))
        self.assertEqual(policy.due(5)[0], 'scan')

    def test_stale_burst_not_used_after_quiet_period(self):
        policy = make(cooldown=10)
        burst(policy, start=1)
        self.assertIsNone(policy.due(10))

    def test_sustained_scan_refreshes_pending_during_cooldown(self):
        policy = make(cooldown=10)
        burst(policy, start=1)
        for i in range(12, 100):
            policy.observe((41, 2), '10.0.0.%d' % (100 + i), 1 + i * 0.095)
        self.assertEqual(policy.due(10.5)[0], 'scan')

    def test_commit_clears_old_evidence(self):
        policy = make()
        burst(policy)
        policy.committed(7)
        self.assertIsNone(policy.due(13))
        self.assertEqual(policy.alerts, 1)
        burst(policy, start=14)
        self.assertEqual(policy.due(14.5)[0], 'scan')

    def test_expired_destinations_do_not_accumulate(self):
        policy = make(window=2)
        burst(policy, start=1, step=1)
        self.assertEqual(policy.alerts, 0)

    def test_timer_fallback_without_any_scan(self):
        policy = make(interval=60)
        self.assertIsNone(policy.due(59.9))
        self.assertEqual(policy.due(60)[0], 'maximum_interval')

    def test_observe_records_detection_without_early_mutation(self):
        policy = make('observe', interval=60)
        burst(policy)
        self.assertEqual(policy.alerts, 1)
        self.assertIsNone(policy.due(7))
        self.assertEqual(policy.due(60)[0], 'periodic')

    def test_static_never_mutates(self):
        policy = make('static')
        burst(policy)
        self.assertIsNone(policy.due(1000))

    def test_unknown_ingress_and_outside_pool_ignored(self):
        policy = make()
        for i in range(20):
            policy.observe((99, 1), '10.0.0.%d' % (100 + i), i * 0.01)
            policy.observe((41, 2), '192.0.2.%d' % (1 + i), i * 0.01 + 0.001)
        self.assertEqual(policy.syn_seen, 0)

    def test_invalid_parameters_and_clock(self):
        for config in ({'interval': float('nan')}, {'threshold': 2.5}, {'threshold': 101}, {'window': 0}, {'cooldown': 61}, {'telemetry': False}):
            with self.assertRaises(ValueError):
                make(**config)
        policy = make()
        policy.due(1)
        with self.assertRaises(ValueError):
            policy.due(0.5)

    def test_state_is_bounded_by_pool_and_ingress_set(self):
        policy = make()
        for i in range(10000):
            policy.observe(EDGES[i % 8], '10.0.0.%d' % (100 + i % 100), 6 + i * 0.001)
        self.assertEqual(len(policy.observations), 8)
        self.assertTrue(all((len(value) <= 100 for value in policy.observations.values())))

class ForwardingTests(unittest.TestCase):

    def setUp(self):
        self.tree = ast.parse((Path(__file__).parent / 'phase2_forwarding.py').read_text())
        self.namespace = {}
        for node in self.tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in ('SERVERS', 'CLIENTS', 'ADJ', 'INITIAL'):
                        self.namespace[target.id] = ast.literal_eval(node.value)
            if isinstance(node, ast.FunctionDef) and node.name == 'route':
                exec(compile(ast.Module(body=[node], type_ignores=[]), 'route', 'exec'), self.namespace)
            if isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, ast.FunctionDef) and item.name == 'flows':
                        exec(compile(ast.Module(body=[item], type_ignores=[]), 'flows', 'exec'), self.namespace)

    def test_only_new_datapaths_and_forwarding_table(self):
        values = list(self.namespace['SERVERS'].values()) + list(self.namespace['CLIENTS'].values())
        self.assertEqual({value['dpid'] for value in values}, {41, 42, 43})
        for call in ast.walk(self.tree):
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and (call.func.attr == 'OFPFlowMod'):
                table = next((k.value for k in call.keywords if k.arg == 'table_id'))
                self.assertEqual(ast.literal_eval(table), 1)

    def test_routes_and_all_62_forwarding_rules(self):
        route = self.namespace['route']
        for a, b in itertools.product((41, 42, 43), repeat=2):
            expected = list(range(a, b + (1 if b >= a else -1), 1 if b >= a else -1))
            self.assertEqual(route(a, b), expected)
        dummy = type('Forwarder', (), {})()
        rules = self.namespace['flows'](dummy, self.namespace['INITIAL'], 200)
        self.assertEqual(len(rules), 62)
        reused = {'h3': '10.0.0.134', 'h4': '10.0.0.108', 'h8': '10.0.0.173'}
        rules = self.namespace['flows'](dummy, reused, 201)
        owning_rules = [r for r in rules if r[2]['ipv4_dst'] == '10.0.0.108' and ('dst_ip', '10.0.0.4') in r[3]]
        self.assertEqual(len(owning_rules), 5)
        self.assertTrue(all((('dst_mac', '00:00:00:00:00:04') in r[3] for r in owning_rules)))
if __name__ == '__main__':
    suite = unittest.defaultTestLoader.loadTestsFromModule(__import__(__name__))
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
    print('PASS: %d offline detector, scheduler and forwarding checks; no network started.' % result.testsRun)
