#!/usr/bin/env python3
"""Offline unit/integration fixtures only. No sockets, Mininet or real results."""
import ast
import io
import json
from pathlib import Path
from types import SimpleNamespace
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import arp_discovery as arp
import evaluation_metrics as metrics
import run_evaluation as runner
from live_measurements import Measurements,tcp_slots
import test_selective_policy
import test_phase2c
import test_queue_policy
import analyze_evaluation as analysis

INITIAL={'h3':'10.0.0.103','h4':'10.0.0.104','h8':'10.0.0.108'}


class ParserTests(unittest.TestCase):
    def test_ping_success_rtt(self):
        self.assertEqual(metrics.ping_parse('1 packets transmitted, 1 received, 0% packet loss\nrtt min/avg/max/mdev = 9.1/9.2/9.3/0.1 ms'),(1,1,9.2))

    def test_ping_loss_is_defined_without_rtt(self):
        self.assertEqual(metrics.ping_parse('1 packets transmitted, 0 received, 100% packet loss'),(1,0,None))

    def test_unparseable_ping_is_missing_not_zero(self):
        self.assertEqual(metrics.ping_parse('permission denied'),(None,None,None))

    def test_iperf_receiver_conversion(self):
        self.assertEqual(metrics.iperf_parse(json.dumps({'end':{'sum_received':{'bits_per_second':94e6}}})),(94.0,''))

    def test_iperf_busy_is_failure_not_zero_throughput(self):
        value,error=metrics.iperf_parse('{"error":"server is busy"}')
        self.assertIsNone(value);self.assertIn('busy',error)

    def test_iperf_partial_is_missing(self):
        self.assertIsNone(metrics.iperf_parse('{"start":{}}')[0])

    def test_iperf_invalid_rate_rejected(self):
        for value in [-1,float('inf'),float('nan')]:
            self.assertIsNone(metrics.iperf_parse(json.dumps({'end':{'sum_received':{'bits_per_second':value}}}))[0])

    def test_zero_denominator_is_missing(self):
        self.assertEqual(metrics.ratio(0,0),'')
        self.assertEqual(metrics.ratio(0,3),0)


class ArpTests(unittest.TestCase):
    def setUp(self):
        self.local=bytes.fromhex('000000000005');self.peer=bytes.fromhex('000000000004')
        self.ip='10.0.0.5'

    def reply(self,op=2,target_ip='10.0.0.5',target_mac=None):
        return self.local+self.peer+b'\x08\x06'+struct.pack('!HHBBH6s4s6s4s',
            1,0x0800,6,4,op,self.peer,socket.inet_aton('10.0.0.104'),
            target_mac or self.local,socket.inet_aton(target_ip))

    def test_request_ethernet_and_opcode(self):
        frame=arp.request_frame(self.local,self.ip,'10.0.0.104')
        self.assertEqual(len(frame),42);self.assertEqual(frame[:6],b'\xff'*6)
        self.assertEqual(struct.unpack('!H',frame[20:22])[0],1)

    def test_valid_reply(self):
        self.assertEqual(arp.decode_reply(self.reply(),self.local,self.ip),('10.0.0.104','00:00:00:00:00:04'))

    def test_request_is_not_reply(self):
        self.assertIsNone(arp.decode_reply(self.reply(op=1),self.local,self.ip))

    def test_other_receiver_is_not_our_reply(self):
        self.assertIsNone(arp.decode_reply(self.reply(target_ip='10.0.0.7'),self.local,self.ip))
        self.assertIsNone(arp.decode_reply(self.reply(target_mac=self.peer),self.local,self.ip))

    def test_truncation_rejected(self):
        self.assertIsNone(arp.decode_reply(self.reply()[:30],self.local,self.ip))


class GroundTruthTests(unittest.TestCase):
    def probe(self,ip,replied=False,start=1,end=1.3):
        return dict(target_ip=ip,sent_monotonic=start,deadline_monotonic=end,
                    reply_macs=['00:00:00:00:00:04'] if replied else [])

    def test_all_four_confusion_outcomes(self):
        for ip,response,outcome in [('10.0.0.104',True,'tp'),('10.0.0.104',False,'fn'),
                                    ('10.0.0.150',True,'fp'),('10.0.0.150',False,'tn')]:
            self.assertEqual(metrics.classify_arp(self.probe(ip,response),INITIAL,[])['outcome'],outcome)

    def test_change_before_probe_uses_new_mapping(self):
        change=dict(start=.1,end=.2,old=INITIAL,new={**INITIAL,'h4':'10.0.0.130'})
        self.assertEqual(metrics.classify_arp(self.probe('10.0.0.104'),INITIAL,[change])['outcome'],'tn')
        self.assertEqual(metrics.classify_arp(self.probe('10.0.0.130',True),INITIAL,[change])['outcome'],'tp')

    def test_cutover_overlap_is_censored_not_failure(self):
        change=dict(start=1.1,end=1.2,old=INITIAL,new={**INITIAL,'h4':'10.0.0.130'})
        for ip in ['10.0.0.104','10.0.0.130']:
            self.assertEqual(metrics.classify_arp(self.probe(ip),INITIAL,[change])['outcome'],'ambiguous_cutover')

    def test_unaffected_host_still_classifies_during_cutover(self):
        change=dict(start=1.1,end=1.2,old=INITIAL,new={**INITIAL,'h4':'10.0.0.130'})
        self.assertEqual(metrics.classify_arp(self.probe('10.0.0.103',True),INITIAL,[change])['outcome'],'tp')

    def test_future_change_does_not_change_present_truth(self):
        change=dict(start=5,end=5.1,old=INITIAL,new={**INITIAL,'h4':'10.0.0.130'})
        self.assertEqual(metrics.classify_arp(self.probe('10.0.0.104',True),INITIAL,[change])['expected_host'],'h4')

    def test_unclosed_trace_rejected(self):
        with self.assertRaises(ValueError):
            metrics.mapping_changes([dict(run_id='a',event='change_begin',change_id=1)],'a')

    def test_trace_separates_trials_and_rejects_failed_changes(self):
        trace=[dict(run_id='a',event='change_begin',change_id=1,monotonic=1,old_vips=INITIAL,new_vips=INITIAL),
               dict(run_id='a',event='change_end',change_id=1,monotonic=2,status='failed',vip=INITIAL)]
        self.assertEqual(metrics.mapping_changes(trace,'b'),[])
        with self.assertRaises(ValueError):metrics.mapping_changes(trace,'a')

    def test_discovery_denominators_and_identity_are_distinct(self):
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td);(folder/'host_discovery').mkdir()
            rows=[dict(self.probe('10.0.0.104',True),first_reply_monotonic=1.01),
                  dict(self.probe('10.0.0.150',False),first_reply_monotonic=None)]
            (folder/'host_discovery/arp_s00_b000.json').write_text(json.dumps(dict(protocol='raw-arp-inventory-v1',rows=rows)))
            result=metrics.discovery_summary(folder,'a',INITIAL,[])
            self.assertEqual(result['host_discovery_accuracy_percent'],100)
            self.assertEqual(result['host_discovery_recall_percent'],100)
            self.assertAlmostEqual(result['mean_protected_mac_identity_recall_percent'],100/3)


class ProtocolTests(unittest.TestCase):
    def args(self,**extra):
        values=dict(detector=False,validate=False,seed=11,repeats=3,profiles=('fast',),
                    policies='all',reuse_delays=(5,10,20,30),threshold=12,window=2)
        values.update(extra);return SimpleNamespace(**values)

    def test_eight_policy_campaign(self):
        plan=runner.prepare_trials(self.args())
        self.assertEqual(len(plan),24);self.assertEqual(sum(r['duration'] for r in plan),4320)
        self.assertEqual(len({r['run_id'] for r in plan}),24)

    def test_matched_validation_schedule(self):
        plan=runner.prepare_trials(self.args(validate=True))
        self.assertEqual(len(plan),2)
        self.assertEqual(plan[0]['public_plan'],plan[1]['public_plan'])
        self.assertEqual(sum(r['duration'] for r in plan),230)

    def test_policies_share_scan_schedule_within_repetition(self):
        plan=runner.prepare_trials(self.args(profiles=('fast','paced')))
        for repeat in range(1,4):
            for profile in ('fast','paced'):
                values=[r['public_plan'] for r in plan if r['repeat']==repeat and r['public_plan']['profile']==profile]
                self.assertEqual(len(values),8);self.assertTrue(all(v==values[0] for v in values))

    def test_detector_fixtures_include_confusable_benign_and_missed_types(self):
        fixtures=runner.fixture_plan(1,12,2)
        self.assertEqual(len(fixtures),5)
        self.assertEqual(sum(r['label_attack'] for r in fixtures),3)
        self.assertTrue(all(r['mode']=='observe' and r['interval']>r['duration'] for r in fixtures))

    def test_ground_truth_labels_not_sent_to_controller(self):
        row=runner.fixture_plan(1,12,2)[0]
        request=runner.frozen.control_request(row)
        self.assertNotIn('label_attack',request);self.assertNotIn('fixture',request)
        self.assertNotIn('stimulus_host',request)

    def test_tcp_schedule_has_drain_and_fixed_spacing(self):
        values=tcp_slots(180)
        self.assertEqual(len(values),21)
        self.assertTrue(all(b-a==8 for a,b in zip(values,values[1:])))
        self.assertLessEqual(values[-1]+8,180)

    def test_no_global_cleanup_commands(self):
        for name in ['run_evaluation.py','live_measurements.py']:
            text=(Path(__file__).parent/name).read_text()
            self.assertNotIn("['mn', '-c']",text)
            self.assertNotIn("['pkill'",text)
            self.assertNotIn("['killall'",text)

    def test_detector_outcomes_include_false_alarms_and_misses(self):
        rows=[dict(label_attack=1,alert_count=1,detection_delay_seconds=.2),
              dict(label_attack=1,alert_count=0,detection_delay_seconds=''),
              dict(label_attack=0,alert_count=1,detection_delay_seconds=.1),
              dict(label_attack=0,alert_count=0,detection_delay_seconds='')]
        result=metrics.detector_summary(rows)
        self.assertEqual([result[k] for k in ['tp','fp','tn','fn']],[1,1,1,1])
        self.assertEqual(result['precision_percent'],50)
        self.assertEqual(result['mean_detected_attack_delay_seconds'],.2)

    def test_benign_episode_includes_early_false_alarm(self):
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td)
            config=runner.fixture_plan(1,12,2)[0]
            (folder/'stimulus.json').write_text(json.dumps(dict(errors=[],records=[{'started_monotonic':2}])) )
            (folder/'configuration.json').write_text('{"measurement_start_monotonic":0}')
            (folder/'window.json').write_text('{"before":{"generation":0},"after":{"generation":0}}')
            metrics.csv_write(folder/'fixture_http.csv',[dict(success=1)])
            trace=[dict(run_id=config['run_id'],event='detector_alert',dpid=41,in_port=2,monotonic=.5)]
            row=metrics.detector_episode_from_raw(folder,config,trace)
            self.assertEqual(row['alert_count'],1)
            self.assertEqual(row['detection_delay_seconds'],'')

    def test_performance_denominators_not_success_only(self):
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td)
            metrics.csv_write(folder/'ping_samples.csv',[
                dict(parse_valid=1,harness_timeout=0,transmitted=1,received=1,rtt_ms=12),
                dict(parse_valid=1,harness_timeout=0,transmitted=1,received=0,rtt_ms='')])
            metrics.csv_write(folder/'tcp_samples.csv',[
                dict(completed=1,receiver_mbps=94,error='',launch_delay_seconds=0),
                dict(completed=0,receiver_mbps='',error='timeout',launch_delay_seconds=.1)])
            # Timing is an input even when a probe was lost.
            rows=metrics.csv_read(folder/'ping_samples.csv')
            for row in rows:row['launch_delay_seconds']=0
            metrics.csv_write(folder/'ping_samples.csv',rows)
            result=metrics.performance_summary(folder)
            self.assertEqual(result['icmp_packet_loss_percent'],50)
            self.assertEqual(result['tcp_completion_percent'],50)
            self.assertEqual(result['mean_completed_tcp_receiver_mbps'],94)


class LifecycleTests(unittest.TestCase):
    def tcp_fixture(self,success):
        class Child:
            pid=12345
            def __init__(self):self.returncode=None;self.terminated=False
            def poll(self):return self.returncode
            def terminate(self):self.terminated=True;self.returncode=-15
            def wait(self,timeout):
                if self.returncode is None:self.returncode=0
            def kill(self):self.returncode=-9
        class Inspector:
            def communicate(self,timeout):
                return b'LISTEN 0 4096 10.0.0.3:5201 users:(("iperf3",pid=12345,fd=3))\n',b''
        child=Child()
        good=json.dumps({'end':{'sum_received':{'bits_per_second':94e6}}})
        class Host:
            def popen(self,argv,**kwargs):
                if argv[0]=='iperf3':
                    kwargs['stdout'].write(good);kwargs['stdout'].flush();return child
                return Inspector()
        host=Host()
        base=SimpleNamespace(state=lambda _:dict(vip=INITIAL,generation=0),
            execute=lambda *args:(0,good,'') if success else (-9,'','harness timeout'))
        with tempfile.TemporaryDirectory() as td:
            m=Measurements(base,SimpleNamespace(get=lambda _:host),Path(td),Path(td),0,30,threading.Event())
            row=m.tcp_one(0,5,'h3')
            self.assertEqual(row['server_listener_verified'],1)
            self.assertIsNotNone(row['server_stopped_monotonic'])
            self.assertEqual(row['completed'],int(success))
            self.assertEqual(row['receiver_mbps'],94 if success else '')
            self.assertEqual(child.poll(),0 if success else -15)

    def test_fresh_server_listener_pid_and_receiver_record(self):
        self.tcp_fixture(True)

    def test_failed_transfer_closes_its_server_and_keeps_missing_rate(self):
        self.tcp_fixture(False)

    def test_only_owned_live_process_is_terminated(self):
        class Child:
            def __init__(self):self.returncode=None;self.calls=[]
            def poll(self):return self.returncode
            def terminate(self):self.calls.append('terminate')
            def wait(self,timeout):self.calls.append('wait');self.returncode=-15
        child=Child();Measurements.finish(child)
        self.assertEqual(child.calls,['terminate','wait'])
        Measurements.finish(child);self.assertEqual(child.calls,['terminate','wait'])

    def test_timeout_escalates_only_owned_child(self):
        class Child:
            def __init__(self):self.returncode=None;self.calls=[]
            def poll(self):return self.returncode
            def terminate(self):self.calls.append('terminate')
            def kill(self):self.calls.append('kill');self.returncode=-9
            def wait(self,timeout):
                if self.returncode is None:raise subprocess.TimeoutExpired('owned',timeout)
        child=Child();Measurements.finish(child)
        self.assertEqual(child.calls,['terminate','kill'])

    def test_cli_plan_import_does_not_import_mininet_or_ryu(self):
        self.assertNotIn('mininet.net',sys.modules)
        self.assertNotIn('ryu.base',sys.modules)

    def test_controller_adapter_has_no_policy_overrides(self):
        tree=ast.parse((Path(__file__).parent/'evaluation_controller.py').read_text())
        cls=next(n for n in tree.body if isinstance(n,ast.ClassDef))
        self.assertEqual({n.name for n in cls.body if isinstance(n,ast.FunctionDef)},
            {'__init__','measurement_event','configure','change','observe_probe'})

    def test_analysis_checks_raw_denominators_and_keeps_missing_metrics(self):
        with tempfile.TemporaryDirectory() as td:
            session=Path(td);folder=session/'a';folder.mkdir()
            (folder/'host_discovery').mkdir();(session/'runtime').mkdir()
            (session/'runtime/measurement_events.jsonl').write_text('')
            (folder/'window.json').write_text(json.dumps({'before':{'vip':INITIAL}}))
            (folder/'host_discovery/arp_s00_b000.json').write_text(json.dumps({
                'protocol':'raw-arp-inventory-v1','rows':[{
                    'target_ip':'10.0.0.104','sent_monotonic':1,'deadline_monotonic':1.3,
                    'first_reply_monotonic':1.01,'reply_macs':['00:00:00:00:00:04']}]}))
            (folder/'raw_ping').mkdir();(folder/'raw_tcp').mkdir()
            ping=folder/'raw_ping/ping_0000.txt'
            ping.write_text('1 packets transmitted, 0 received, 100% packet loss')
            ping.with_suffix('.txt.meta.json').write_text(json.dumps(dict(
                command=['ping','-n','-c','1','-W','1','10.0.0.104'],returncode=1,harness_timeout=False)))
            metrics.csv_write(folder/'ping_samples.csv',[dict(probe_id=0,vip='10.0.0.104',returncode=1,
                parse_valid=1,harness_timeout=0,transmitted=1,received=0,rtt_ms='',launch_delay_seconds=0)])
            prefix=folder/'raw_tcp/tcp_000'
            prefix.with_suffix('.client.json').write_text('{"error":"timeout"}')
            prefix.with_suffix('.client.json.meta.json').write_text(json.dumps(dict(returncode=1,
                command=['iperf3','-c','10.0.0.104','-p','5201','-t','3','-J','--connect-timeout','1000'])))
            prefix.with_suffix('.server.json').write_text('{}')
            prefix.with_suffix('.server.meta.json').write_text(json.dumps(dict(pid=123,returncode=-15,
                listener_verified=1,command=['iperf3','-s','-1','-J','-B','10.0.0.4','-p','5201'])))
            prefix.with_suffix('.listener.txt').write_text('LISTEN 10.0.0.4:5201 users:(("iperf3",pid=123,fd=3))')
            metrics.csv_write(folder/'tcp_samples.csv',[dict(test_id=0,server='h4',vip='10.0.0.104',
                server_pid=123,completed=0,receiver_mbps='',error='timeout',launch_delay_seconds=0)])
            metrics.csv_write(folder/'http_samples.csv',[{'success':1}])
            row=dict(run_id='a',configuration='static',scan_profile='fast',http_requests=1,http_successes=1,
                **metrics.performance_summary(folder),
                **metrics.discovery_summary(folder,'a',INITIAL,[]))
            metrics.csv_write(session/'summary.csv',[row])
            metadata=dict(protocol='phase2-full-evaluation-v1',status='completed',
                trials=[dict(run_id='a',public_plan={'reuse_delays_seconds':[5,10,20,30]})])
            (session/'metadata.json').write_text(json.dumps(metadata))
            result=analysis.verify_and_analyze(session,plots=False)
            self.assertTrue(result['passed'])
            stat=metrics.csv_read(session/'analysis/configuration_statistics.csv')
            missing=next(r for r in stat if r['metric']=='mean_completed_tcp_receiver_mbps')
            self.assertEqual(missing['mean'],'');self.assertEqual(missing['sample_sd'],'')
            row['icmp_received']=1
            metrics.csv_write(session/'summary.csv',[row])
            with self.assertRaises(ValueError):analysis.verify_and_analyze(session,plots=False)


if __name__=='__main__':
    suite=unittest.TestSuite()
    for module in [test_selective_policy,test_phase2c,test_queue_policy,sys.modules[__name__]]:
        suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(module))
    result=unittest.TextTestRunner(stream=sys.stderr,verbosity=1).run(suite)
    if not result.wasSuccessful():raise SystemExit(1)
    print('PASS: %s offline inherited-policy, protocol, parsing, ground-truth and cleanup tests. No network started.'%result.testsRun)
