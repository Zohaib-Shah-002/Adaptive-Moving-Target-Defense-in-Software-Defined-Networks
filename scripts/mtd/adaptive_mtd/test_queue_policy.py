"""Offline behavioral/invariant tests. Fixtures are not experimental results."""
import ast
from collections import deque
import json
from pathlib import Path
import random
import socket
import struct
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from selective_policy import SelectivePolicy
from queued_policy import QueuedSelectivePolicy
import probe_fixture
import run_response_queue as runner

INITIAL={'h3':'10.0.0.103','h4':'10.0.0.104','h8':'10.0.0.108'}
EDGE=(43,4)


def make(cls=QueuedSelectivePolicy,**kwargs):
    values=dict(mode='selective',interval=60,window=2,threshold=12,cooldown=5,
                budget=1,budget_window=20,edges=[EDGE,(41,2)])
    values.update(kwargs)
    obj=cls(INITIAL,**values);obj.start(0)
    return obj


def expose(policy,host,now,edge=EDGE):
    # Inactive destinations first; classified live target last.
    inactive=['10.0.0.%s'%number for number in range(110,200)
              if '10.0.0.%s'%number not in policy.mapping.values()][:12]
    for destination in inactive+[policy.mapping[host]]:
        policy.observe(edge,destination,now,'arp_request')


def commit(policy,decision,now):
    mapping=dict(policy.mapping)
    unused=['10.0.0.%s'%number for number in range(100,200)
            if '10.0.0.%s'%number not in mapping.values()]
    mapping.update(zip(decision['hosts'],unused))
    policy.committed(decision,mapping,now)


class QueueTests(unittest.TestCase):
    def test_legacy_loses_budget_deferred_evidence(self):
        policy=make(SelectivePolicy);expose(policy,'h4',6)
        commit(policy,policy.due(6),6)
        expose(policy,'h3',12);self.assertIsNone(policy.due(12))
        self.assertIsNone(policy.due(26));self.assertEqual(policy.scan_host_changes,1)

    def test_queue_services_same_exposure_after_budget_refill(self):
        policy=make();expose(policy,'h4',6);commit(policy,policy.due(6),6)
        expose(policy,'h3',12);self.assertIsNone(policy.due(12))
        self.assertIsNone(policy.due(25.99))
        decision=policy.due(26);self.assertEqual(decision['hosts'],('h3',))
        commit(policy,decision,26)
        self.assertEqual(policy.scan_host_changes,2);self.assertEqual(policy.pending_exposures,{})
        self.assertEqual(policy.max_serviced_wait,14)

    def test_evidence_survives_cooldown(self):
        for cls,expected in ((SelectivePolicy,False),(QueuedSelectivePolicy,True)):
            policy=make(cls);expose(policy,'h3',1)
            self.assertIsNone(policy.due(1));self.assertEqual(bool(policy.due(5)),expected)

    def test_one_legitimate_client_three_destinations_does_not_queue(self):
        policy=make()
        for second in range(20):
            for vip in INITIAL.values():policy.observe((41,2),vip,second,'tcp_syn')
            self.assertIsNone(policy.due(second))
        self.assertEqual(policy.pending_exposures,{})

    def test_retransmissions_do_not_reach_diversity_threshold(self):
        policy=make()
        for index in range(100):policy.observe(EDGE,INITIAL['h3'],index/100,'tcp_syn')
        self.assertEqual(policy.pending_exposures,{})

    def test_slow_single_destination_sequence_remains_a_detector_limitation(self):
        policy=make()
        for number in range(100):
            now=number*.6
            policy.observe(EDGE,'10.0.0.%s'%(100+number),now,'arp_request')
        self.assertEqual(policy.detector.alerts,0)
        self.assertEqual(policy.pending_exposures,{})

    def test_unregistered_edge_cannot_queue(self):
        policy=make();expose(policy,'h3',6,(99,99));self.assertIsNone(policy.due(6))

    def test_non_pool_addresses_do_not_queue(self):
        policy=make()
        for index in range(1,100):policy.observe(EDGE,'192.168.0.%s'%index,6)
        self.assertEqual(policy.pending_exposures,{})

    def test_current_target_hit_without_classification_is_not_enough(self):
        policy=make();policy.observe(EDGE,INITIAL['h4'],6,'arp_request')
        self.assertEqual(policy.pending_exposures,{})

    def test_old_vip_hit_does_not_queue_new_mapping(self):
        policy=make();old=policy.mapping['h4'];expose(policy,'h4',6)
        commit(policy,policy.due(6),6)
        for index in range(110,122):policy.observe(EDGE,'10.0.0.%s'%index,7)
        policy.observe(EDGE,old,7)
        self.assertNotIn('h4',policy.pending_exposures)

    def test_repeated_hits_do_not_extend_response_target(self):
        policy=make();expose(policy,'h3',1)
        target=policy.pending_exposures['h3']['target_monotonic']
        expose(policy,'h3',2);self.assertEqual(policy.pending_exposures['h3']['target_monotonic'],target)

    def test_priority_matches_legacy_most_recent_hit_ordering(self):
        decisions=[]
        for cls in (SelectivePolicy,QueuedSelectivePolicy):
            policy=make(cls);expose(policy,'h8',6);expose(policy,'h3',7)
            decisions.append(policy.due(7)['hosts'])
        self.assertEqual(decisions,[('h3',),('h3',)])

    def test_budget_zero_remaining_does_not_mutate(self):
        policy=make();expose(policy,'h4',6);commit(policy,policy.due(6),6)
        expose(policy,'h8',7);self.assertIsNone(policy.due(25.999))

    def test_budget_boundary_is_inclusive(self):
        policy=make();policy.charges=deque([6.0])
        self.assertEqual(policy.remaining_budget(25.999),0)
        self.assertEqual(policy.remaining_budget(26.0),1)

    def test_due_alone_consumes_no_budget_or_queue(self):
        policy=make();expose(policy,'h4',6)
        one=policy.due(6);two=policy.due(6.1)
        self.assertEqual(one['hosts'],two['hosts']);self.assertEqual(policy.scan_host_changes,0)
        self.assertEqual(policy.remaining_budget(6.1),1)

    def test_wrong_changed_hosts_rejected_without_charge(self):
        policy=make();expose(policy,'h4',6);decision=policy.due(6)
        with self.assertRaises(ValueError):policy.committed(decision,INITIAL,6)
        self.assertEqual(policy.remaining_budget(6),1);self.assertIn('h4',policy.pending_exposures)

    def test_multiple_hosts_obey_cap(self):
        policy=make(budget=2)
        for host in INITIAL:expose(policy,host,6)
        decision=policy.due(6);self.assertEqual(len(decision['hosts']),2)
        commit(policy,decision,6);self.assertIsNone(policy.due(7))
        self.assertEqual(len(policy.pending_exposures),1)

    def test_fallback_bypasses_only_scan_budget(self):
        policy=make(interval=10);expose(policy,'h4',6);commit(policy,policy.due(6),6)
        decision=policy.due(10)
        self.assertEqual(decision['reason'],'maximum_interval')
        self.assertEqual(decision['hosts'],('h3','h8'))
        commit(policy,decision,10);self.assertEqual(policy.fallback_host_changes,2)
        self.assertEqual(policy.scan_host_changes,1)

    def test_maximum_age_remains_per_host(self):
        policy=make(interval=10);expose(policy,'h4',6);commit(policy,policy.due(6),6)
        commit(policy,policy.due(10),10)
        self.assertEqual(policy.due(16)['hosts'],('h4',))

    def test_pending_entry_removed_by_fallback(self):
        policy=make(interval=10);expose(policy,'h4',6);commit(policy,policy.due(6),6)
        expose(policy,'h3',7);commit(policy,policy.due(10),10)
        self.assertNotIn('h3',policy.pending_exposures)

    def test_queue_bounded_to_three_current_hosts(self):
        policy=make()
        for second in range(1,30):
            for host in INITIAL:expose(policy,host,second)
        self.assertEqual(len(policy.pending_exposures),3);self.assertEqual(policy.queued_total,3)

    def test_response_target_miss_is_reported_not_hidden(self):
        policy=make(response_target=1);expose(policy,'h3',1)
        policy.due(2.1);policy.due(3)
        self.assertEqual(policy.target_misses,1)
        self.assertTrue(any(row['event']=='response_target_missed' for row in policy.drain_events()))

    def test_commit_crossing_target_records_miss(self):
        policy=make(response_target=1);expose(policy,'h3',6)
        commit(policy,policy.due(6),7.1);self.assertEqual(policy.target_misses,1)

    def test_mapping_invalidation_removes_stale_entry(self):
        policy=make();expose(policy,'h3',1);policy.mapping['h3']='10.0.0.190'
        policy.due(2);self.assertEqual(policy.pending_exposures,{})

    def test_event_drain_is_exactly_once(self):
        policy=make();expose(policy,'h3',1)
        self.assertEqual(len(policy.drain_events()),1);self.assertEqual(policy.drain_events(),[])

    def test_log_backpressure_is_visible(self):
        policy=make();expose(policy,'h3',1);record=policy.pending_exposures['h3']
        for i in range(300):policy._event('fixture',1,record)
        self.assertEqual(len(policy.queue_events),256);self.assertGreater(policy.queue_events_dropped,0)

    def test_start_clears_old_pending_state(self):
        policy=make();expose(policy,'h3',1);policy.start(2)
        self.assertEqual(policy.pending_exposures,{});self.assertEqual(policy.queue_events,deque())

    def test_backwards_and_nonfinite_clock_rejected(self):
        policy=make();policy.due(5)
        for invalid in (4,float('nan'),float('inf')):
            with self.assertRaises(ValueError):policy.due(invalid)

    def test_invalid_parameters_rejected(self):
        for values in ({'response_target':0},{'response_target':float('nan')},
                       {'budget':1.5},{'mode':'static'},{'cooldown':61}):
            with self.assertRaises(ValueError):make(**values)

    def test_sustained_scan_respects_rolling_cap_and_unique_mapping(self):
        policy=make(budget=3,budget_window=30)
        rng=random.Random(17);charges=[]
        for tick in range(1,3601):
            now=tick*.05
            if tick%7==0:expose(policy,rng.choice(list(INITIAL)),now)
            decision=policy.due(now)
            if decision:
                if decision['reason']=='scan_selective':
                    recent=sum(count for when,count in charges if now-when<30-1e-9)
                    self.assertLessEqual(recent+len(decision['hosts']),3)
                    charges.append((now,len(decision['hosts'])))
                commit(policy,decision,now)
                self.assertEqual(len(set(policy.mapping.values())),3)
            self.assertLessEqual(len(policy.pending_exposures),3)
            policy.drain_events()


class ProtocolTests(unittest.TestCase):
    def test_default_comparison_is_three_policies_nine_trials(self):
        policies=runner.selected_policies(runner.DEFAULT_POLICIES)
        rows=runner.trial_plan(31,3,('fast',),policies,(5,10,20,30))
        self.assertEqual(len(rows),9);self.assertEqual(sum(row['duration'] for row in rows),1620)

    def test_full_matrix_keeps_static_periodic_and_adaptive(self):
        self.assertEqual(len(runner.selected_policies('all')),8)

    def test_legacy_and_queue_parameters_identical_except_engine(self):
        specs=runner.selected_policies('selective_budget_legacy,selective_budget_queue')
        rows=runner.trial_plan(7,1,('fast',),specs,(5,10,20,30))
        for key in ('interval','window','threshold','cooldown','budget','budget_window','telemetry','public_plan'):
            self.assertEqual(rows[0][key],rows[1][key])

    def test_common_workloads_and_heldout_seed(self):
        policies=runner.selected_policies('all')
        rows=runner.trial_plan(20261105,3,('fast','paced'),policies,(5,10,20,30))
        for repeat in range(1,4):
            for profile in ('fast','paced'):
                plans=[row['public_plan'] for row in rows if row['repeat']==repeat and row['public_plan']['profile']==profile]
                self.assertTrue(all(plan==plans[0] for plan in plans))
        self.assertNotEqual(rows[0]['public_plan'],runner.protocol.public_schedule(20261104,rows[0]['repeat'],rows[0]['public_plan']['profile']))

    def test_control_request_has_no_attacker_ground_truth(self):
        config=runner.trial_plan(7,1,('fast',),runner.selected_policies('all'),(5,10,20,30))[0]
        config.update(scanner_identity='hidden',discovery_success=True)
        request=runner.control_request(config)
        for key in ('public_plan','scanner_identity','discovery_success','repeat','configuration'):
            self.assertNotIn(key,request)

    def test_instrumentation_and_campaign_explicitly_separated(self):
        rows=runner.instrumentation_plan()
        self.assertEqual(sum(row['duration'] for row in rows),102)
        self.assertTrue(all('not a security comparison' in row['purpose'] for row in rows))

    def test_policy_selection_rejects_unknown_and_duplicates(self):
        for text in ('','unknown','static,static'):
            with self.assertRaises(ValueError):runner.selected_policies(text)

    def test_probe_fixture_has_correct_arp_encoding(self):
        frame=list(probe_fixture.frames(['10.0.0.103'],'10.0.0.5','00:00:00:00:00:05'))[0]
        self.assertEqual(len(frame),60);self.assertEqual(frame[:6],b'\xff'*6)
        self.assertEqual(struct.unpack('!H',frame[12:14])[0],0x0806)
        self.assertEqual(struct.unpack('!HHBBH',frame[14:22]),(1,0x0800,6,4,1))
        self.assertEqual(socket.inet_ntoa(frame[38:42]),'10.0.0.103')

    def test_probe_fixture_rejects_outside_targets(self):
        with self.assertRaises(ValueError):list(probe_fixture.frames(['8.8.8.8'],'10.0.0.5','00:00:00:00:00:05'))

    def test_inherited_forwarding_and_loop_are_not_overridden(self):
        tree=ast.parse((Path(__file__).parent/'queue_controller.py').read_text())
        cls=next(node for node in tree.body if isinstance(node,ast.ClassDef))
        self.assertEqual({node.name for node in cls.body if isinstance(node,ast.FunctionDef)},
                         {'__init__','flush_queue_events','configure','write_state'})


class ControllerAdapterTests(unittest.TestCase):
    def adapter(self):
        class FakeParent:
            def configure(self,config):
                self.received=config
                self.policy=make(SelectivePolicy)
            def write_state(self):return self.policy.summary()
        namespace={'lifecycle':SimpleNamespace(Phase2CController=FakeParent,
                     original=SimpleNamespace(EDGES=[EDGE])),
                   'forwarding':SimpleNamespace(INITIAL=INITIAL),
                   'QueuedSelectivePolicy':QueuedSelectivePolicy,'time':SimpleNamespace(monotonic=lambda:0)}
        cls=next(node for node in ast.parse((Path(__file__).parent/'queue_controller.py').read_text()).body
                 if isinstance(node,ast.ClassDef))
        exec(compile(ast.Module(body=[cls],type_ignores=[]),'adapter_fixture','exec'),namespace)
        obj=namespace['QueueController'].__new__(namespace['QueueController'])
        obj.policy=make(SelectivePolicy)
        obj.flush_queue_events=lambda:None
        return obj

    def test_engine_selects_new_policy(self):
        obj=self.adapter();obj.configure({'run_id':'x','mode':'selective','policy_engine':'persistent_queue_v1'})
        self.assertIsInstance(obj.policy,QueuedSelectivePolicy)

    def test_legacy_baseline_stays_exact_parent_policy(self):
        obj=self.adapter();obj.configure({'run_id':'x','mode':'selective','policy_engine':'legacy'})
        self.assertIs(type(obj.policy),SelectivePolicy)

    def test_unknown_engine_does_not_reconfigure(self):
        obj=self.adapter();policy=obj.policy
        with self.assertRaises(ValueError):obj.configure({'mode':'selective','policy_engine':'unknown'})
        self.assertIs(obj.policy,policy)

    def test_shutdown_delegates(self):
        obj=self.adapter();config={'action':'shutdown','run_id':'stop'}
        obj.configure(config);self.assertEqual(obj.received,config)


if __name__=='__main__':
    result=unittest.TextTestRunner(verbosity=1).run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    if not result.wasSuccessful():raise SystemExit(1)
    print('PASS: %s offline queue/integration/protocol tests; no network started.'%result.testsRun)
