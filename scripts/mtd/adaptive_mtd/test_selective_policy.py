"""Offline policy and cutover tests; no controller/network is started."""
import ast
import copy
from pathlib import Path
import time
import unittest
from selective_policy import SelectivePolicy
from test_scan_policy import ForwardingTests, PolicyTests
EDGES = [(41, 2), (41, 3), (41, 4), (42, 3), (42, 4), (43, 2), (43, 3), (43, 4)]
INITIAL = {'h3': '10.0.0.103', 'h4': '10.0.0.104', 'h8': '10.0.0.108'}

def make(**config):
    policy = SelectivePolicy(INITIAL, edges=EDGES, **config)
    policy.start(0)
    return policy

def scan(policy, hosts=('h4',), start=6, edge=(43, 4)):
    targets = [policy.mapping[host] for host in hosts]
    inactive = ['10.0.0.%s' % i for i in range(100, 200) if '10.0.0.%s' % i not in policy.mapping.values()]
    addresses = targets + inactive[:12 - len(targets)]
    updates = []
    for index, address in enumerate(addresses):
        _, records = policy.observe(edge, address, start + 0.01 * index, kind='arp_request')
        updates.extend(records)
    return updates

def mapping_after(policy, selected, offset=150):
    mapping = dict(policy.mapping)
    available = ['10.0.0.%s' % i for i in range(offset, 200) if '10.0.0.%s' % i not in mapping.values()]
    mapping.update(zip(sorted(selected), available))
    return mapping

class SelectiveTests(unittest.TestCase):

    def test_only_probed_protected_host_selected(self):
        policy = make()
        updates = scan(policy)
        self.assertEqual({r['host'] for r in updates}, {'h4'})
        self.assertEqual(policy.due(6.5)['hosts'], ('h4',))

    def test_inactive_scan_detected_without_inventing_target(self):
        policy = make()
        scan(policy, hosts=())
        self.assertEqual(policy.detector.alerts, 1)
        self.assertIsNone(policy.due(6.5))

    def test_target_hit_before_classification_is_attributed(self):
        policy = make()
        scan(policy, hosts=('h3',))
        self.assertEqual(policy.evidence['h3']['last_hit_monotonic'], 6)
        self.assertEqual(policy.due(6.5)['hosts'], ('h3',))

    def test_ordinary_requests_do_not_create_target_evidence(self):
        policy = make()
        for index in range(100):
            policy.observe((41, 2), INITIAL['h3'], 6 + index * 0.01)
        self.assertFalse(policy.evidence)
        self.assertIsNone(policy.due(8))

    def test_broad_scan_can_select_every_probed_host(self):
        policy = make()
        scan(policy, hosts=('h3', 'h4', 'h8'))
        self.assertEqual(set(policy.due(6.5)['hosts']), set(INITIAL))

    def test_budget_measured_in_host_changes(self):
        policy = make(budget=1)
        scan(policy, hosts=('h3', 'h4', 'h8'))
        decision = policy.due(6.5)
        self.assertEqual(len(decision['hosts']), 1)
        policy.committed(decision, mapping_after(policy, decision['hosts']), 6.6)
        self.assertEqual(policy.scan_host_changes, 1)
        self.assertIsNone(policy.due(6.7))
        self.assertEqual(len(policy.budget_deferred_hosts), 2)

    def test_budget_blocks_second_host_and_records_deferral(self):
        policy = make(budget=1, cooldown=1)
        scan(policy)
        decision = policy.due(6.5)
        policy.committed(decision, mapping_after(policy, decision['hosts']), 6.6)
        scan(policy, hosts=('h3',), start=8)
        self.assertIsNone(policy.due(8.5))
        self.assertIn('h3', policy.budget_deferred_hosts)

    def test_budget_refill_does_not_resurrect_expired_evidence(self):
        policy = make(budget=1, cooldown=1)
        scan(policy)
        decision = policy.due(6.5)
        policy.committed(decision, mapping_after(policy, decision['hosts']), 6.6)
        scan(policy, hosts=('h3',), start=8)
        self.assertIsNone(policy.due(37))
        scan(policy, hosts=('h3',), start=38)
        self.assertEqual(policy.due(38.5)['hosts'], ('h3',))

    def test_cooldown_is_independent_for_each_host(self):
        policy = make(cooldown=10)
        scan(policy, start=11)
        decision = policy.due(11.5)
        policy.committed(decision, mapping_after(policy, decision['hosts']), 11.6)
        scan(policy, hosts=('h3',), start=13)
        self.assertEqual(policy.due(13.5)['hosts'], ('h3',))

    def test_selected_host_cooldown_blocks_repeat(self):
        policy = make(cooldown=10)
        scan(policy, start=11)
        decision = policy.due(11.5)
        policy.committed(decision, mapping_after(policy, decision['hosts']), 11.6)
        scan(policy, start=13)
        self.assertIsNone(policy.due(13.5))
        self.assertIn('h4', policy.cooldown_deferred_hosts)

    def test_fallback_tracks_each_hosts_age_separately(self):
        policy = make()
        scan(policy)
        decision = policy.due(6.5)
        policy.committed(decision, mapping_after(policy, decision['hosts']), 6.6)
        fallback = policy.due(60)
        self.assertEqual(fallback['hosts'], ('h3', 'h8'))
        self.assertEqual(fallback['reason'], 'maximum_interval')

    def test_fallback_bypasses_exhausted_scan_budget(self):
        policy = make(interval=10, budget=1)
        scan(policy)
        decision = policy.due(6.5)
        policy.committed(decision, mapping_after(policy, decision['hosts']), 6.6)
        fallback = policy.due(10)
        policy.committed(fallback, mapping_after(policy, fallback['hosts'], 160), 10.1)
        self.assertEqual(policy.scan_host_changes, 1)
        self.assertEqual(policy.fallback_host_changes, 2)
        self.assertEqual(len(policy.charges), 1)

    def test_old_vip_cannot_supply_new_target_evidence_after_cutover(self):
        policy = make()
        scan(policy)
        decision = policy.due(6.5)
        old = policy.mapping['h4']
        policy.committed(decision, mapping_after(policy, decision['hosts']), 6.6)
        policy.observe((43, 4), old, 6.7, kind='tcp_syn')
        self.assertNotIn('h4', policy.evidence)
        self.assertTrue(all((old not in value or value[old] == 6.7 for value in policy.detector.observations.values())))

    def test_commit_requires_exact_selected_host_changes(self):
        policy = make()
        scan(policy)
        decision = policy.due(6.5)
        bad = mapping_after(policy, ('h3', 'h4'))
        with self.assertRaises(ValueError):
            policy.committed(decision, bad, 6.6)
        self.assertEqual(policy.mapping, INITIAL)
        self.assertFalse(policy.charges)

    def test_no_budget_charge_for_uncommitted_plan(self):
        policy = make(budget=1)
        scan(policy)
        for now in (6.4, 6.5, 6.6):
            self.assertEqual(len(policy.due(now)['hosts']), 1)
        self.assertFalse(policy.charges)

    def test_observe_only_and_static_controls(self):
        observe = make(mode='observe')
        scan(observe)
        self.assertEqual(observe.detector.alerts, 1)
        self.assertIsNone(observe.due(6.5))
        self.assertEqual(observe.due(60)['reason'], 'periodic')
        static = make(mode='static')
        scan(static)
        self.assertIsNone(static.due(1000))

    def test_adaptive_all_is_a_distinct_comparator(self):
        policy = make(mode='adaptive_all')
        scan(policy, hosts=())
        self.assertEqual(set(policy.due(6.5)['hosts']), set(INITIAL))
        self.assertEqual(policy.due(6.6)['reason'], 'scan_all')

    def test_slow_scan_and_other_ingress_do_not_share_evidence(self):
        policy = make()
        for i in range(24):
            policy.observe(EDGES[i % 8], '10.0.0.%s' % (100 + i), 6 + i * 0.01)
        self.assertFalse(policy.evidence)
        self.assertIsNone(policy.due(7))

    def test_configuration_validation(self):
        for values in ({'budget': 0}, {'budget': 1.5}, {'budget_window': float('nan')}, {'cooldown': 61}):
            with self.assertRaises(ValueError):
                make(**values)
        with self.assertRaises(ValueError):
            SelectivePolicy({'h3': '10.0.0.3'})

class SelectiveForwardingTests(ForwardingTests):

    def test_partial_forwarding_is_an_exact_partition_of_full_rules(self):
        dummy = object()
        method = self.namespace['flows']
        mapping = INITIAL
        full = method(dummy, mapping, 200)
        parts = [method(dummy, mapping, 200, names={host}) for host in INITIAL]
        key = lambda row: repr(row)
        self.assertEqual(sorted(map(key, full)), sorted(map(key, sum(parts, []))))
        self.assertTrue(all((0 < len(part) < len(full) for part in parts)))

    def controller(self):
        namespace = {'time': time, 'SelectivePolicy': SelectivePolicy, 'DPIDS': (41, 42, 43)}
        tree = ast.parse((Path(__file__).parent / 'phase2_controller.py').read_text())
        methods = []
        for cls in tree.body:
            if isinstance(cls, ast.ClassDef):
                methods = [node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == 'change']
        self.assertEqual(len(methods), 1)
        exec(compile(ast.Module(body=methods, type_ignores=[]), 'cutover', 'exec'), namespace)
        dummy = type('Dummy', (), {})()
        dummy.dp = dict.fromkeys((41, 42, 43))
        dummy.vip = dict(INITIAL)
        dummy.host_priority = dict.fromkeys(INITIAL, 200)
        dummy.generation = 0
        dummy.last_error = None
        dummy.calls = []
        dummy.flows = lambda mapping, priority, delete=False, names=None: [(copy.deepcopy(mapping), priority, delete, set(names))]
        dummy.send_flows = lambda entries: dummy.calls.extend(entries)
        dummy.barriers = lambda: True
        dummy.change = lambda new: namespace['change'](dummy, new)
        return dummy

    def test_cutover_modifies_selected_host_only(self):
        controller = self.controller()
        new = dict(INITIAL, h4='10.0.0.150')
        controller.change(new)
        self.assertEqual(controller.vip, new)
        self.assertEqual(controller.host_priority, {'h3': 200, 'h4': 201, 'h8': 200})
        self.assertEqual(controller.generation, 1)
        self.assertEqual(len(controller.calls), 2)
        self.assertTrue(all((row[3] == {'h4'} for row in controller.calls)))
        self.assertFalse(controller.calls[0][2])
        self.assertTrue(controller.calls[1][2])

    def test_failed_cutover_rolls_back_selected_host(self):
        controller = self.controller()
        counter = []

        def barrier():
            counter.append(1)
            if len(counter) == 2:
                raise RuntimeError('injected barrier failure')
        controller.barriers = barrier
        with self.assertRaises(RuntimeError):
            controller.change(dict(INITIAL, h4='10.0.0.150'))
        self.assertEqual(controller.vip, INITIAL)
        self.assertEqual(controller.host_priority, dict.fromkeys(INITIAL, 200))
        self.assertEqual(controller.generation, 0)
        self.assertEqual(len(controller.calls), 4)
        self.assertTrue(all((row[3] == {'h4'} for row in controller.calls)))

    def test_vip_reassignment_uses_priority_above_all_live_rules(self):
        controller = self.controller()
        controller.vip = {'h3': '10.0.0.104', 'h4': '10.0.0.150', 'h8': '10.0.0.108'}
        controller.host_priority = {'h3': 205, 'h4': 200, 'h8': 202}
        controller.change(INITIAL)
        additions = [row for row in controller.calls if not row[2]]
        self.assertTrue(all((row[1] > 205 for row in additions)))
        self.assertEqual(controller.host_priority, {'h3': 206, 'h4': 206, 'h8': 202})
        self.assertEqual(controller.vip, INITIAL)
if __name__ == '__main__':
    suite = unittest.defaultTestLoader.loadTestsFromModule(__import__(__name__))
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
    print('PASS: %s offline detector, selective-budget policy and cutover checks; no network started.' % result.testsRun)
