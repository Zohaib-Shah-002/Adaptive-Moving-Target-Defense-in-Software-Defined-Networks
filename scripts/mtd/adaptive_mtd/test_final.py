#!/usr/bin/env python3
"""Offline fixtures for the final candidate. No Mininet or live sockets."""
import ast
import json
from pathlib import Path
from types import SimpleNamespace
import time
import unittest
import sys
import tempfile
import analyze_final
import evaluation_metrics
from multiscale_detector import MultiscaleDetector
from multiscale_policy import MultiscaleSelectivePolicy
from multiscale_queue import MultiscaleQueuedPolicy
import run_final as final
import test_evaluation

INITIAL={'h3':'10.0.0.103','h4':'10.0.0.104','h8':'10.0.0.108'}
EDGE=(43,4)


def make(cls=MultiscaleQueuedPolicy,**kw):
    opts=dict(mode='selective',interval=60,window=2,threshold=12,cooldown=5,
              budget=3,budget_window=30,edges=[EDGE,(41,2),(41,4)])
    opts.update(kw);obj=cls(INITIAL,**opts);obj.start(0);return obj


def vertical(policy,host,now):
    for n in range(20):policy.observe(EDGE,policy.mapping[host],now+n*.001,'tcp_syn',7900+n)
    return now+.019


def commit(policy,decision,now):
    mapping=dict(policy.mapping)
    free=['10.0.0.%s'%n for n in range(100,200) if '10.0.0.%s'%n not in mapping.values()]
    mapping.update(zip(decision['hosts'],free))
    policy.committed(decision,mapping,now)


class DetectorTests(unittest.TestCase):
    def make(self,**kw):
        d=MultiscaleDetector(edges=[EDGE],**kw);d.start(0);return d

    def test_fast_horizontal(self):
        d=self.make();alerts=[]
        for n in range(12):alerts.append(d.observe(EDGE,'10.0.0.%s'%(110+n),n*.005,'arp_request'))
        self.assertEqual(alerts[-1]['signal'],'fast_horizontal')

    def test_paced_scan_detected_by_long_window(self):
        d=self.make();alerts=[]
        for n in range(20):
            alert=d.observe(EDGE,'10.0.0.%s'%(100+n),n*.6,'arp_request')
            if alert:alerts.append(alert)
        self.assertEqual(len(alerts),1);self.assertEqual(alerts[0]['signal'],'slow_horizontal')
        self.assertAlmostEqual(alerts[0]['time_monotonic'],11.4)

    def test_vertical_ports_detected(self):
        d=self.make();alerts=[]
        for n in range(20):alerts.append(d.observe(EDGE,'10.0.0.104',n*.01,'tcp_syn',8000+n))
        self.assertEqual(alerts[-1]['signal'],'vertical_ports')
        self.assertEqual(alerts[-1]['unique_ports'],20)

    def test_repeated_single_port_does_not_trigger(self):
        d=self.make()
        for n in range(200):d.observe(EDGE,'10.0.0.104',n*.01,'tcp_syn',8004)
        self.assertEqual(d.alerts,0)

    def test_legitimate_three_service_traffic(self):
        d=self.make()
        for n in range(70):
            for ip,port in zip(INITIAL.values(),[8003,8004,8008]):d.observe(EDGE,ip,n,'tcp_syn',port)
        self.assertEqual(d.alerts,0)

    def test_inventory_and_attacker_same_pattern_both_alert(self):
        results=[]
        for _ in range(2):
            d=self.make()
            for n in range(30):d.observe(EDGE,'10.0.0.%s'%(100+n),n*.005,'arp_request')
            results.append(d.alerts)
        self.assertEqual(results[0],results[1]);self.assertGreater(results[0],0)

    def test_unknown_edge_and_nonpool_are_ignored(self):
        d=self.make()
        for n in range(30):
            d.observe((99,1),'10.0.0.%s'%(100+n),n*.01,'arp_request')
            d.observe(EDGE,'192.0.2.%s'%(100+n),n*.01,'arp_request')
        self.assertEqual(d.alerts,0);self.assertEqual(d.arp_seen,0)

    def test_slow_observations_expire(self):
        d=self.make()
        for n in range(10):d.observe(EDGE,'10.0.0.%s'%(100+n),n*.1,'arp_request')
        d.observe(EDGE,'10.0.0.150',40,'arp_request')
        self.assertEqual(len(d.observations[EDGE]),1)

    def test_vertical_observations_expire(self):
        d=self.make()
        for n in range(15):d.observe(EDGE,'10.0.0.104',n*.01,'tcp_syn',8000+n)
        d.observe(EDGE,'10.0.0.104',15,'tcp_syn',9000)
        self.assertEqual(len(d.ports[EDGE]['10.0.0.104']),1);self.assertEqual(d.alerts,0)

    def test_port_storage_bounded(self):
        d=self.make()
        for n in range(1000):d.observe(EDGE,'10.0.0.104',n*.0001,'tcp_syn',10000+n)
        self.assertEqual(len(d.ports[EDGE]['10.0.0.104']),256)

    def test_edge_state_is_separate(self):
        d=MultiscaleDetector(edges=[EDGE,(41,2)]);d.start(0)
        for n in range(10):
            d.observe(EDGE,'10.0.0.%s'%(100+n),n*.01,'arp_request')
            d.observe((41,2),'10.0.0.%s'%(130+n),n*.01,'arp_request')
        self.assertEqual(d.alerts,0)

    def test_invalid_parameters(self):
        for opts in [dict(slow_window=1),dict(slow_threshold=101),dict(port_threshold=257),dict(port_window=0)]:
            with self.assertRaises(ValueError):self.make(**opts)

    def test_port_type_and_range_validated(self):
        for port in [0,65536,True,'80']:
            d=self.make()
            with self.assertRaises(ValueError):d.observe(EDGE,'10.0.0.104',1,'tcp_syn',port)

    def test_monotonic_clock(self):
        d=self.make();d.observe(EDGE,'10.0.0.104',2,'arp_request')
        with self.assertRaises(ValueError):d.observe(EDGE,'10.0.0.104',1,'arp_request')

    def test_telemetry_disabled(self):
        d=self.make(telemetry=False)
        for n in range(25):d.observe(EDGE,'10.0.0.%s'%(100+n),n*.01,'arp_request')
        self.assertEqual(d.alerts,0)

    def test_invalidation_drops_destination_and_ports(self):
        d=self.make();d.observe(EDGE,'10.0.0.104',1,'tcp_syn',8004)
        d.invalidate({'10.0.0.104'})
        self.assertNotIn('10.0.0.104',d.observations[EDGE]);self.assertNotIn('10.0.0.104',d.ports[EDGE])

    def test_below_threshold_slow_scan_remains_a_limitation(self):
        d=self.make()
        for n in range(50):d.observe(EDGE,'10.0.0.%s'%(100+n),n*4,'arp_request')
        self.assertEqual(d.alerts,0)


class PolicyTests(unittest.TestCase):
    def test_vertical_selects_only_target(self):
        p=make();now=vertical(p,'h4',6)
        decision=p.due(now)
        self.assertEqual(decision['hosts'],('h4',))
        self.assertEqual(decision['reason'],'scan_selective')

    def test_adaptive_all_selects_all(self):
        p=make(MultiscaleSelectivePolicy,mode='adaptive_all');now=vertical(p,'h4',6)
        self.assertEqual(set(p.due(now)['hosts']),set(INITIAL))

    def test_static_never_mutates_on_alert(self):
        p=make(MultiscaleSelectivePolicy,mode='static');now=vertical(p,'h4',6)
        self.assertGreater(p.detector.alerts,0);self.assertIsNone(p.due(now))

    def test_observe_fixture_has_no_fallback(self):
        p=make(MultiscaleSelectivePolicy,mode='observe',interval=3600);vertical(p,'h4',6)
        self.assertIsNone(p.due(72))

    def test_budget_and_queue_still_enforced(self):
        p=make(budget=1)
        now=vertical(p,'h4',6);commit(p,p.due(now),now)
        now2=vertical(p,'h3',12);self.assertIsNone(p.due(now2))
        self.assertIn('h3',p.pending_exposures)
        self.assertIsNone(p.due(now+29.99))
        due=p.due(now+30);self.assertEqual(due['hosts'],('h3',))
        commit(p,due,now+30);self.assertEqual(p.scan_host_changes,2)

    def test_preassignment_probe_is_not_exposure(self):
        p=make(MultiscaleSelectivePolicy)
        for n in range(20):p.observe(EDGE,'10.0.0.%s'%(130+n),6+n*.001,'arp_request')
        # New h4 VIP was probed only while it was unused.
        decision=dict(reason='maximum_interval',hosts=('h4',),evidence={})
        mapping={**p.mapping,'h4':'10.0.0.135'}
        p.committed(decision,mapping,7)
        p.observe(EDGE,'10.0.0.180',8,'arp_request')
        self.assertNotIn('h4',p.evidence)

    def test_probe_after_assignment_can_classify(self):
        p=make(MultiscaleSelectivePolicy)
        mapping={**p.mapping,'h4':'10.0.0.135'}
        p.committed(dict(reason='maximum_interval',hosts=('h4',),evidence={}),mapping,1)
        for n in range(20):p.observe(EDGE,'10.0.0.135',6+n*.001,'tcp_syn',8000+n)
        self.assertIn('h4',p.evidence)

    def test_fallback_unchanged(self):
        p=make();self.assertEqual(set(p.due(60)['hosts']),set(INITIAL))

    def test_slow_target_evidence_uses_long_window(self):
        p=make(MultiscaleSelectivePolicy)
        for n in range(20):p.observe(EDGE,'10.0.0.%s'%(100+n),n*.6,'arp_request')
        self.assertEqual(set(p.due(11.4)['hosts']),set(INITIAL))

    def test_queue_scheduler_methods_identical_to_baseline(self):
        root=Path(__file__).parent
        def methods(name):
            cls=next(n for n in ast.parse((root/name).read_text()).body if isinstance(n,ast.ClassDef))
            return {n.name:ast.dump(n,include_attributes=False) for n in cls.body if isinstance(n,ast.FunctionDef)}
        old,new=methods('queued_policy.py'),methods('multiscale_queue.py')
        for name in ['due','committed','start','_synchronize','_event','_waiting','summary','drain_events']:
            self.assertEqual(old[name],new[name],name)


class IntegrationTests(unittest.TestCase):
    def args(self,**kw):
        values=dict(detector=False,validate=False,repeats=3,seed=7,profiles=('fast',),
            policies='all',reuse_delays=(5,10,20,30),window=2,threshold=12,
            detector_profile='multiscale_v1',slow_window=30,slow_threshold=20,
            port_window=10,port_threshold=20)
        values.update(kw);return SimpleNamespace(**values)

    def test_all_policies_same_detector(self):
        rows=final.prepare_trials(self.args());self.assertEqual(len(rows),24)
        self.assertTrue(all(r['detector_profile']=='multiscale_v1' for r in rows))
        self.assertEqual(sum(r['duration'] for r in rows),4320)

    def test_original_and_revised_fixture_pairing(self):
        rows=final.prepare_trials(self.args(detector=True,detector_profile='both',repeats=1))
        self.assertEqual(len(rows),10);self.assertEqual(sum(r['duration'] for r in rows),252)
        self.assertEqual(len({r['run_id'] for r in rows}),10)
        self.assertEqual({r['detector_profile'] for r in rows},{'legacy','multiscale_v1'})
        self.assertTrue(all(r['mode']=='observe' and r['interval']==3600 for r in rows))

    def test_labels_not_in_control_request(self):
        row=final.prepare_trials(self.args(detector=True,repeats=1))[0]
        request=final.final_control_request(row)
        self.assertIn('port_threshold',request);self.assertIn('detector_profile',request)
        self.assertNotIn('label_attack',request);self.assertNotIn('stimulus_host',request)

    def test_validation_uses_same_public_plan(self):
        rows=final.prepare_trials(self.args(validate=True))
        self.assertEqual(rows[0]['public_plan'],rows[1]['public_plan'])

    def test_actual_controller_passes_tcp_destination_port(self):
        source=ast.parse((Path(__file__).parent/'final_controller.py').read_text())
        method=next(n for c in source.body if isinstance(c,ast.ClassDef) for n in c.body if isinstance(n,ast.FunctionDef) and n.name=='observe_probe')
        method.name='probe'
        module=ast.Module(body=[method],type_ignores=[]);ast.fix_missing_locations(module)
        captured={}
        def observe(*args):captured['args']=args;return None,[]
        namespace=dict(packet=SimpleNamespace(Packet=lambda _:SimpleNamespace(get_protocol=lambda _:SimpleNamespace(dst_port=8042))),tcp=SimpleNamespace(tcp=object()),time=time)
        exec(compile(module,'controller_probe','exec'),namespace)
        instance=SimpleNamespace(detector_profile='multiscale_v1',active=True,policy=SimpleNamespace(telemetry=True,observe=observe))
        ev=SimpleNamespace(msg=SimpleNamespace(data=b'fixture',datapath=SimpleNamespace(id=43),match={'in_port':4}))
        namespace['probe'](instance,ev,'10.0.0.104','tcp_syn')
        self.assertEqual(captured['args'][-1],8042)

    def test_actual_controller_constructs_candidate_and_keeps_legacy_available(self):
        from selective_policy import SelectivePolicy
        class DummyBase:
            def configure(self,config):
                self.mode=config['mode'];self.run_id=config['run_id']
                self.policy=SelectivePolicy(INITIAL,mode=config['mode'],edges=[EDGE])
            def measurement_event(self,*args,**kwargs):pass
        tree=ast.parse((Path(__file__).parent/'final_controller.py').read_text())
        node=next(n for n in tree.body if isinstance(n,ast.ClassDef))
        module=ast.Module(body=[node],type_ignores=[]);ast.fix_missing_locations(module)
        ns=dict(__name__='controller_fixture',
            baseline=SimpleNamespace(EvaluationController=DummyBase,
                frozen=SimpleNamespace(forwarding=SimpleNamespace(INITIAL=INITIAL))),
            original=SimpleNamespace(EDGES=[EDGE]),
            MultiscaleSelectivePolicy=MultiscaleSelectivePolicy,
            MultiscaleQueuedPolicy=MultiscaleQueuedPolicy,time=time)
        exec(compile(module,'controller_class','exec'),ns)
        controller=ns['FinalController']()
        cfg=dict(run_id='fixture',mode='selective',policy_engine='persistent_queue_v1',detector_profile='multiscale_v1')
        controller.configure(cfg)
        self.assertIsInstance(controller.policy,MultiscaleQueuedPolicy)
        self.assertEqual(controller.policy.detector.port_threshold,20)
        controller.configure({**cfg,'detector_profile':'legacy'})
        self.assertEqual(controller.policy.detector.__class__.__name__,'ScanPolicy')

    def test_final_analysis_does_not_pool_detector_engines(self):
        with tempfile.TemporaryDirectory() as td:
            session=Path(td);(session/'runtime').mkdir();plans=[];summary=[];trace=[]
            for engine,detected in [('legacy',0),('multiscale_v1',1)]:
                config=dict(run_id=engine+'__fast',configuration=engine+'__fast',repeat=1,
                    fixture='fast_horizontal',label_attack=1,stimulus_host=5,duration=16,
                    threshold=12,window=2,detector_profile=engine)
                plans.append(config);folder=session/config['run_id'];folder.mkdir()
                (folder/'configuration.json').write_text('{"measurement_start_monotonic":0}')
                (folder/'stimulus.json').write_text('{"errors":[],"records":[{"started_monotonic":2}]}')
                (folder/'window.json').write_text('{"before":{"generation":0},"after":{"generation":0}}')
                evaluation_metrics.csv_write(folder/'fixture_http.csv',[dict(success=1)])
                if detected:trace.append(dict(run_id=config['run_id'],event='detector_alert',dpid=43,in_port=4,monotonic=2.1))
                summary.append(dict(run_id=config['run_id'],alert_count=detected))
            (session/'metadata.json').write_text(json.dumps(dict(protocol='phase2-final-v1',status='completed',trials=plans)))
            (session/'runtime/measurement_events.jsonl').write_text('\n'.join(json.dumps(r) for r in trace)+'\n')
            evaluation_metrics.csv_write(session/'summary.csv',summary)
            analyze_final.verify_and_analyze(session,plots=False)
            totals=json.loads((session/'analysis/detector_statistics.json').read_text())
            self.assertEqual(totals['legacy']['fn'],1)
            self.assertEqual(totals['multiscale_v1']['tp'],1)
            self.assertEqual(set(totals),{'legacy','multiscale_v1'})

    def test_sidecar_repair_preserved(self):
        import evaluation_metrics as metrics
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td);d=folder/'host_discovery';d.mkdir()
            probe=dict(target_ip='10.0.0.104',sent_monotonic=1,deadline_monotonic=1.3,
                first_reply_monotonic=1.01,reply_macs=['00:00:00:00:00:04'])
            (d/'arp_s00_b000.json').write_text(json.dumps(dict(protocol='raw-arp-inventory-v1',rows=[probe])))
            (d/'arp_s00_b000.json.meta.json').write_text('{"returncode":0}')
            result=metrics.discovery_summary(folder,'fixture',INITIAL,[])
            self.assertEqual(result['arp_probes'],1)


if __name__=='__main__':
    suite=unittest.TestSuite()
    for module in [test_evaluation.test_selective_policy,test_evaluation.test_phase2c,
                   test_evaluation.test_queue_policy,test_evaluation,sys.modules[__name__]]:
        suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(module))
    result=unittest.TextTestRunner(verbosity=1).run(suite)
    if not result.wasSuccessful():raise SystemExit(1)
    print('PASS: %s offline baseline, multiscale, port, timing, queue and measurement tests. No network started.'%result.testsRun)
