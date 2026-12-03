#!/usr/bin/env python3
"""Offline Phase 2C scheduling/lifecycle tests; never starts Mininet or a socket."""
import ast
from concurrent.futures import Future
import json
from pathlib import Path
from types import SimpleNamespace
import threading
import time
import unittest
from unittest.mock import patch
import run_phase2c as protocol


class ProtocolTests(unittest.TestCase):
    def test_seven_policies_three_repeats_both_profiles(self):
        plan=protocol.trial_plan(7,3,('fast','paced'))
        self.assertEqual(len(plan),42)
        self.assertEqual(len({row['run_id'] for row in plan}),42)
        self.assertTrue(all(row['duration']==180 for row in plan))

    def test_paired_plan_identical_across_policies_in_each_repetition(self):
        rows=protocol.trial_plan(7,3,('fast','paced'))
        for repeat in range(1,4):
            for profile in ('fast','paced'):
                plans=[row['public_plan'] for row in rows if row['repeat']==repeat and row['public_plan']['profile']==profile]
                self.assertEqual(len(plans),7)
                self.assertTrue(all(value==plans[0] for value in plans))

    def test_three_repeats_stratify_a_full_sixty_second_phase_cycle(self):
        for repeat in range(1,4):
            first=protocol.public_schedule(7,repeat,'fast')['sweeps'][0]['start_offset_seconds']
            self.assertGreaterEqual(first,8+20*(repeat-1))
            self.assertLess(first,8+20*repeat)

    def test_targets_cover_public_pool_without_mapping_input(self):
        plan=protocol.public_schedule(7,1,'fast')
        expected={'10.0.0.%s'%value for value in range(100,200)}
        for sweep in plan['sweeps']:
            self.assertEqual(set(sweep['targets']),expected)
            self.assertEqual(len(sweep['targets']),100)
            self.assertNotEqual(sweep['targets'],sorted(sweep['targets']))

    def test_seed_reproduces_workload_and_order(self):
        self.assertEqual(protocol.trial_plan(7,3,('fast',)),protocol.trial_plan(7,3,('fast',)))
        self.assertNotEqual(protocol.trial_plan(7,3,('fast',)),protocol.trial_plan(8,3,('fast',)))

    def test_validation_is_two_distinct_instrumentation_trials(self):
        plan=protocol.trial_plan(7,3,('fast',),validation=True)
        self.assertEqual(len(plan),2)
        self.assertEqual(sum(row['duration'] for row in plan),230)
        self.assertEqual({row['public_plan']['profile'] for row in plan},{'fast','paced'})
        self.assertTrue(all('not a policy comparison' in row['purpose'] for row in plan))

    def test_paced_destination_launches_are_separated(self):
        rows=protocol.scan_batches(protocol.public_schedule(7,1,'paced'))
        self.assertEqual(len(rows),100)
        self.assertTrue(all(len(row['targets'])==1 for row in rows))
        self.assertTrue(all(abs(b['offset']-a['offset']-.6)<1e-10 for a,b in zip(rows,rows[1:])))

    def test_fast_profile_has_three_full_pool_batches(self):
        rows=protocol.scan_batches(protocol.public_schedule(7,1,'fast'))
        self.assertEqual(len(rows),3)
        self.assertTrue(all(len(row['targets'])==100 for row in rows))

    def test_four_reuse_ages_are_prespecified(self):
        self.assertEqual(protocol.REUSE_DELAYS,(5,10,20,30))
        self.assertTrue(all(row['public_plan']['reuse_delays_seconds']==[5,10,20,30]
                            for row in protocol.trial_plan(7,1,('fast',))))

    def test_custom_reuse_ages_are_validated_and_recorded(self):
        self.assertEqual(protocol.parse_delays('3,7,15'),(3,7,15))
        for value in ('','5,5','10,5','0,5','5,31','x'):
            with self.assertRaises(Exception):protocol.parse_delays(value)
        plan=protocol.trial_plan(7,1,('fast',),delays=(3,7,15))
        self.assertTrue(all(row['public_plan']['reuse_delays_seconds']==[3,7,15] for row in plan))

    def test_controller_request_excludes_scanner_schedule(self):
        config=protocol.trial_plan(7,1,('fast',))[0]
        request=protocol.control_request(config)
        self.assertNotIn('public_plan',request)
        self.assertNotIn('purpose',request)
        self.assertEqual(request['budget'],config['budget'])
        self.assertEqual(request['run_id'],config['run_id'])

    def test_attacker_has_no_controller_state_reads(self):
        tree=ast.parse(Path(protocol.__file__).read_text())
        functions=[node for node in tree.body if isinstance(node,ast.FunctionDef)
                   and node.name in ('attacker_worker','perform_scan','scan_batches')]
        for function in functions:
            for node in ast.walk(function):
                if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute):
                    self.assertNotIn(node.func.attr,('state','wait_state','read_text'))

    def test_summary_separates_ages_and_censoring(self):
        before={'generation':0,'managed_flowmods_sent':0}
        after={'generation':0,'managed_flowmods_sent':0,'policy':{
            'alerts':0,'scan_host_changes':0,'fallback_host_changes':0,'budget_deferred_hosts':[]}}
        config={'run_id':'x','configuration':'x','repeat':1,'duration':115,'public_plan':{'profile':'fast'}}
        attack={'scans':[],'discoveries':[],'reuse':[
            {'completed':1,'success':1,'actual_age_seconds':5.02,'probe_launch_delay_seconds':.02,'requested_delay_seconds':5},
            {'completed':0,'success':'','requested_delay_seconds':30}]}
        row=protocol.summarize_window(config,[],attack,before,after)
        self.assertEqual(row['reuse_5s_percent'],100)
        self.assertEqual(row['reuse_30s_attempts'],0)
        self.assertEqual(row['reuse_30s_censored'],1)
        self.assertEqual(row['reuse_30s_percent'],'')
        self.assertNotIn('delayed_reuse_same_identity_percent',row)


class WorkerTests(unittest.TestCase):
    def fake_probe(self,host,vip,port,prefix,expected=None):
        started=protocol.time.monotonic()
        return {'started_utc':'fixture','ended_utc':'fixture','started_monotonic':started,
            'ended_monotonic':protocol.time.monotonic(),'vip':vip,'port':port,'identity':'h4',
            'expected_identity':expected or '','http_code':'200','returncode':0,
            'success':1,'latency_ms':1,'error':''}

    def fake_scan(self,host,folder,start,batch):
        if batch['scan_id']==1:time.sleep(.2)
        now=protocol.time.monotonic()
        row={'scan_id':batch['scan_id'],'batch_id':batch['batch_id'],'profile':'fast',
            'completed':1,'open_service_endpoints':1,'started_monotonic':now,'ended_monotonic':now}
        return row,[('10.0.0.104',8004)]

    def test_long_scan_does_not_block_age_probes(self):
        plan={'profile':'fast','reuse_delays_seconds':[.03,.04,.05,.06],
            'sweeps':[{'scan_id':0,'start_offset_seconds':0,'targets':['10.0.0.104']},
                      {'scan_id':1,'start_offset_seconds':.02,'targets':['10.0.0.104']}]}
        output={};start=time.monotonic()
        with patch.object(protocol,'perform_scan',side_effect=self.fake_scan),patch.object(protocol,'endpoint_probe',side_effect=self.fake_probe):
            protocol.attacker_worker(object(),Path('unused'),start,threading.Event(),output,plan,5)
        self.assertNotIn('worker_error',output)
        self.assertEqual(len(output['reuse']),8)
        last_scan=next(row for row in output['scan_batches'] if row['scan_id']==1)
        self.assertTrue(any(row['scan_id']==0 and row['started_monotonic']<last_scan['ended_monotonic'] for row in output['reuse']))
        self.assertTrue(all(row['actual_age_seconds']>=row['requested_delay_seconds'] for row in output['reuse']))

    def test_all_ages_follow_one_discovery_even_if_earlier_probe_fails(self):
        counter=[]
        def probe(*args,**kwargs):
            row=self.fake_probe(*args,**kwargs)
            if args[-1]=='h4':
                counter.append(1);row['success']=int(len(counter)>1)
            return row
        plan={'profile':'fast','reuse_delays_seconds':[.01,.02,.03,.04],
              'sweeps':[{'scan_id':0,'start_offset_seconds':0,'targets':['10.0.0.104']}]}
        output={}
        with patch.object(protocol,'perform_scan',side_effect=self.fake_scan),patch.object(protocol,'endpoint_probe',side_effect=probe):
            protocol.attacker_worker(object(),Path('unused'),time.monotonic(),threading.Event(),output,plan,5)
        self.assertEqual(len(output['reuse']),4)
        self.assertEqual(sum(row['success'] for row in output['reuse']),3)

    def test_unperformed_future_probes_are_censored_not_failures(self):
        clock=[0.0]
        class Stop:
            def is_set(self):return clock[0]>=1
            def wait(self,delay):clock[0]+=delay
        class Immediate:
            def __init__(self,**kwargs):pass
            def submit(self,function,*args):
                result=Future()
                try:result.set_result(function(*args))
                except Exception as exc:result.set_exception(exc)
                return result
            def shutdown(self,**kwargs):pass
        plan={'profile':'fast','reuse_delays_seconds':[5,10,20,30],
              'sweeps':[{'scan_id':0,'start_offset_seconds':0,'targets':['10.0.0.104']}]}
        output={}
        with patch.object(protocol.time,'monotonic',side_effect=lambda:clock[0]),patch.object(protocol,'ThreadPoolExecutor',Immediate),patch.object(protocol,'perform_scan',side_effect=self.fake_scan),patch.object(protocol,'endpoint_probe',side_effect=self.fake_probe):
            protocol.attacker_worker(object(),Path('unused'),0,Stop(),output,plan,1)
        self.assertEqual(len(output['reuse']),4)
        self.assertTrue(all(not row['completed'] and row['success']=='' for row in output['reuse']))


class ShutdownTests(unittest.TestCase):
    def adapter(self):
        class FakeParent:
            def configure(self,config):self.forwarded=config;return 'normal'
        class StopLoop(BaseException):pass
        writes=[];logs=[];telemetry=[]
        def stop(delay):raise StopLoop()
        namespace={'__name__':'offline_adapter','original':SimpleNamespace(ScanAwarePhase2=FakeParent),
            'time':time,'json':json,'hub':SimpleNamespace(sleep=stop),'DPIDS':(41,42,43),
            'DECISIONS':None,'forwarding':SimpleNamespace(STATE='fixture',
                atomic_json=lambda path,data:writes.append(data),CONTROL=SimpleNamespace(exists=lambda:False))}
        tree=ast.parse((Path(__file__).parent/'phase2c_controller.py').read_text())
        cls=next(node for node in tree.body if isinstance(node,ast.ClassDef))
        exec(compile(ast.Module(body=[cls],type_ignores=[]),'offline_adapter','exec'),namespace)
        obj=namespace['Phase2CController'].__new__(namespace['Phase2CController'])
        for name,value in {'shutdown_requested':False,'dp':{41:None,42:None,43:None},'ready':True,
            'ever_ready':True,'active':True,'run_id':'trial','mode':'selective','interval':60,'generation':0,
            'vip':{},'last_error':None,'managed_flowmods_sent':0,'barrier_requests_sent':0,
            'observer_flowmods':0,'packet_ins':0,'host_priority':{},'of_errors':[],
            'policy':SimpleNamespace(summary=lambda:{}),'logger':SimpleNamespace(info=lambda *a:logs.append(a),
            exception=lambda *a:logs.append(a)),'telemetry_rules':lambda enabled:telemetry.append(enabled)}.items():setattr(obj,name,value)
        return obj,writes,logs,telemetry,StopLoop

    def test_normal_configuration_delegates_unchanged(self):
        obj,*_=self.adapter();config={'run_id':'x','mode':'selective','budget':3}
        self.assertEqual(obj.configure(config),'normal');self.assertIs(obj.forwarded,config)

    def test_shutdown_requires_barrier_success_then_acknowledges(self):
        obj,writes,logs,telemetry,_=self.adapter()
        obj.configure({'run_id':'stop','action':'shutdown'});obj.write_state()
        self.assertEqual(telemetry,[False]);self.assertTrue(writes[-1]['shutdown_acknowledged'])
        self.assertFalse(writes[-1]['ready']);self.assertFalse(obj.active)
        self.assertEqual(obj.mode,'stopped')

    def test_failed_shutdown_barrier_does_not_acknowledge(self):
        obj,*_=self.adapter()
        obj.telemetry_rules=lambda enabled:(_ for _ in ()).throw(RuntimeError('barrier failed'))
        with self.assertRaises(RuntimeError):obj.configure({'run_id':'stop','action':'shutdown'})
        self.assertFalse(obj.shutdown_requested)

    def test_expected_disconnect_does_not_halt(self):
        obj,writes,logs,telemetry,StopLoop=self.adapter()
        obj.configure({'run_id':'stop','action':'shutdown'});obj.dp={};obj.ready=False
        with self.assertRaises(StopLoop):obj.loop()
        self.assertIsNone(obj.last_error)
        self.assertEqual(writes[-1]['switches'],[])
        self.assertNotIn(('PHASE2 HALTED',),logs)

    def test_unexpected_disconnect_still_halts(self):
        obj,writes,logs,telemetry,StopLoop=self.adapter();obj.dp={};obj.ready=False
        with self.assertRaises(StopLoop):obj.loop()
        self.assertEqual(obj.last_error,'A dedicated Phase 2 switch disconnected')
        self.assertIn(('PHASE2 HALTED',),logs)

    def test_mutation_loop_identical_except_expected_shutdown_branch(self):
        root=Path(__file__).parent
        def loop(path):
            tree=ast.parse(path.read_text());cls=next(node for node in tree.body if isinstance(node,ast.ClassDef))
            return next(node for node in cls.body if isinstance(node,ast.FunctionDef) and node.name=='loop')
        old=loop(root/'phase2_controller.py');new=loop(root/'phase2c_controller.py')
        first_try=new.body[0].body[0]
        self.assertEqual(ast.unparse(first_try.body[0].test),'self.shutdown_requested')
        first_try.body.pop(0)
        self.assertEqual(ast.dump(old,include_attributes=False),ast.dump(new,include_attributes=False))


if __name__=='__main__':
    result=unittest.TextTestRunner(verbosity=1).run(unittest.defaultTestLoader.loadTestsFromModule(__import__(__name__)))
    if not result.wasSuccessful():raise SystemExit(1)
    print('PASS: %s offline Phase 2C protocol/lifecycle checks; no network started.'%result.testsRun)
