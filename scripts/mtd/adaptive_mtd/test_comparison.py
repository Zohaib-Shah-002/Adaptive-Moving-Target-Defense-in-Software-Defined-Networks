#!/usr/bin/env python3
"""Comparison protocol checks with synthetic fixtures, never Mininet or sockets."""
import ast
import collections
from pathlib import Path
import unittest
from unittest.mock import patch
import run_comparison as comparison


class ProtocolTests(unittest.TestCase):
    def test_trial_plan_includes_seven_policies_per_repetition(self):
        rows=comparison.plan(20261103,3,90)
        self.assertEqual(len(rows),21)
        self.assertEqual(len({row['run_id'] for row in rows}),21)
        self.assertTrue(all(value==3 for value in collections.Counter(row['configuration'] for row in rows).values()))
        self.assertTrue(all(row['duration']==90 and row['telemetry'] for row in rows))

    def test_order_is_reproducible_but_seed_does_not_claim_vip_control(self):
        self.assertEqual(comparison.plan(1,2,90),comparison.plan(1,2,90))
        self.assertNotEqual(comparison.plan(1,2,90),comparison.plan(2,2,90))

    def test_offered_load_is_identical_for_all_three_servers(self):
        slots=comparison.rate_slots(90)
        self.assertEqual(len(slots),261)
        self.assertEqual(collections.Counter(row[1] for row in slots),{'h3':87,'h4':87,'h8':87})
        self.assertEqual(min(row[0] for row in slots),0)
        self.assertEqual(max(row[0] for row in slots),86)

    def test_budget_ablation_changes_only_budget_parameter(self):
        rows={row['configuration']:dict(row) for row in comparison.plan(1,1,90)}
        limited=rows['selective_budget'];unlimited=rows['selective_no_budget']
        self.assertEqual(limited['budget'],3);self.assertEqual(unlimited['budget'],1000)
        for key in ('configuration','run_id','budget'):
            limited.pop(key);unlimited.pop(key)
        self.assertEqual(limited,unlimited)

    def test_nmap_pn_up_status_is_not_host_discovery_evidence(self):
        xml='''<nmaprun><host><status state="up" reason="user-set"/><address addr="10.0.0.103" addrtype="ipv4"/>
          <ports><port protocol="tcp" portid="8003"><state state="open"/></port>
          <port protocol="tcp" portid="8004"><state state="closed"/></port></ports></host>
          <host><status state="up" reason="user-set"/><address addr="10.0.0.199" addrtype="ipv4"/></host>
          <runstats><finished exit="success"/></runstats></nmaprun>'''
        self.assertEqual(comparison.sweep_endpoints(xml),[('10.0.0.103',8003)])

    def test_incomplete_nmap_output_is_not_a_completed_empty_scan(self):
        for xml in ('<nmaprun/>','<nmaprun><runstats><finished exit="error"/></runstats></nmaprun>'):
            with self.assertRaises(ValueError):comparison.sweep_endpoints(xml)

    def test_delayed_reuse_requires_same_server_identity(self):
        with patch.object(comparison.base,'execute',return_value=(0,'{"server":"h8"}\n\n200 0.030','')):
            row=comparison.endpoint_probe(object(),'10.0.0.104',8004,Path('unused'),'h4')
        self.assertEqual(row['http_code'],'200')
        self.assertEqual(row['identity'],'h8')
        self.assertEqual(row['success'],0)

    def test_successful_identity_probe_retains_measured_latency(self):
        with patch.object(comparison.base,'execute',return_value=(0,'{"server":"h4"}\n\n200 0.030','')):
            row=comparison.endpoint_probe(object(),'10.0.0.104',8004,Path('unused'),'h4')
        self.assertEqual(row['success'],1)
        self.assertEqual(row['latency_ms'],30)

    def test_failed_identity_probe_is_not_a_success(self):
        with patch.object(comparison.base,'execute',return_value=(28,'\n000 1.001','timeout')):
            row=comparison.endpoint_probe(object(),'10.0.0.104',8004,Path('unused'),'h4')
        self.assertEqual(row['success'],0)
        self.assertEqual(row['returncode'],28)

    def test_attacker_does_not_access_controller_mapping(self):
        tree=ast.parse(Path(comparison.__file__).read_text())
        attacker=next(node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name=='attacker_worker')
        self.assertEqual([arg.arg for arg in attacker.args.args],['host','folder','start','stop','output'])
        for call in ast.walk(attacker):
            if isinstance(call,ast.Call) and isinstance(call.func,ast.Attribute):
                self.assertNotIn(call.func.attr,('state','wait_state','read_text'))

    def test_no_discovery_does_not_invent_zero_percent_reuse(self):
        before={'generation':0,'managed_flowmods_sent':100}
        after={'generation':1,'managed_flowmods_sent':140,'policy':{
            'alerts':1,'scan_host_changes':1,'fallback_host_changes':0,'budget_deferred_hosts':[]}}
        config={'run_id':'x','configuration':'selective_budget','repeat':1,'duration':90}
        result=comparison.summarize_window(config,[],{'scans':[],'reuse':[],'discoveries':[]},before,after)
        self.assertEqual(result['delayed_reuse_attempts'],0)
        self.assertEqual(result['delayed_reuse_same_identity_percent'],'')
        self.assertEqual(result['http_availability_percent'],'')
        self.assertEqual(result['managed_flowmods_sent'],40)

    def simulate_attacker(self,nmap_returncode=0):
        clock=[0.0]
        class Stop:
            def is_set(self):
                if clock[0]>100:raise AssertionError('Attacker fixture failed to terminate')
                return False
            def wait(self,delay):clock[0]+=delay;return False
        xml='''<nmaprun><host><address addr="10.0.0.104" addrtype="ipv4"/>
          <ports><port protocol="tcp" portid="8004"><state state="open"/></port></ports>
          </host><runstats><finished exit="success"/></runstats></nmaprun>'''
        def execute(host,argv,prefix,timeout):
            clock[0]+=.01
            if argv[0]=='nmap':return nmap_returncode,xml,'scanner error' if nmap_returncode else ''
            return 0,'{"server":"h4"}\n\n200 0.030',''
        output={}
        with patch.object(comparison.time,'monotonic',side_effect=lambda:clock[0]),patch.object(comparison.base,'execute',side_effect=execute):
            comparison.attacker_worker(object(),Path('unused'),0,Stop(),output)
        return output

    def test_attacker_pipeline_schedules_three_scans_and_identity_checked_aging(self):
        output=self.simulate_attacker()
        self.assertNotIn('worker_error',output)
        self.assertEqual(len(output['scans']),3)
        self.assertTrue(all(row['completed'] for row in output['scans']))
        self.assertEqual(len(output['discoveries']),3)
        self.assertEqual(len(output['reuse']),3)
        self.assertTrue(all(row['success'] and row['actual_age_seconds']>=5 for row in output['reuse']))
        self.assertEqual(output['unperformed_reuse_jobs'],0)

    def test_scanner_failures_are_retained_without_fabricated_discoveries(self):
        output=self.simulate_attacker(nmap_returncode=1)
        self.assertEqual(len(output['scans']),3)
        self.assertTrue(all(not row['completed'] and row['error'] for row in output['scans']))
        self.assertEqual(output['discoveries'],[])
        self.assertEqual(output['reuse'],[])


if __name__=='__main__':
    result=unittest.TextTestRunner(verbosity=1).run(unittest.defaultTestLoader.loadTestsFromModule(__import__(__name__)))
    if not result.wasSuccessful():raise SystemExit(1)
    print('PASS: %s offline comparison-protocol checks; no network started.'%result.testsRun)
