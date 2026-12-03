#!/usr/bin/env python3
"""Persistent-evidence ablation alongside frozen Phase 2C worker/forwarding code.

--validate: about two minutes of targeted instrumentation, not security ranking.
--campaign: paired repeated trials; defaults to P30, legacy budget, queued budget.
--offline: stdlib-only tests; --check also verifies laptop network dependencies.
"""
import argparse
import ast
import csv
import json
import os
from pathlib import Path
import platform
import random
import subprocess
import sys
import threading
import time
import traceback
import run_phase2c as protocol

base=protocol.base
legacy=protocol.legacy
endpoint_probe=protocol.endpoint_probe
HERE=Path(__file__).resolve().parent
base.OUT=base.ROOT/'results/phase2_response_queue_v1'
POLICIES=(('static','static',60,3,'legacy'),
          ('periodic_10s','periodic',10,3,'legacy'),
          ('periodic_30s','periodic',30,3,'legacy'),
          ('periodic_60s','periodic',60,3,'legacy'),
          ('adaptive_all','adaptive_all',60,3,'legacy'),
          ('selective_no_budget','selective',60,1000,'legacy'),
          ('selective_budget_legacy','selective',60,3,'legacy'),
          ('selective_budget_queue','selective',60,3,'persistent_queue_v1'))
DEFAULT_POLICIES='periodic_30s,selective_budget_legacy,selective_budget_queue'


def verify_sources():
    protocol.verify_sources()
    manifest=json.loads((HERE/'queue_manifest.json').read_text())
    for name,digest in manifest['package_sha256'].items():
        if base.sha(HERE/name)!=digest:
            raise RuntimeError('Frozen response-queue source changed: '+name)


def control_request(config):
    fields=('run_id','mode','interval','window','threshold','cooldown','budget',
            'budget_window','telemetry','policy_engine','response_target')
    return {key:config[key] for key in fields if key in config}


def selected_policies(value):
    names=tuple(row[0] for row in POLICIES) if value=='all' else tuple(value.split(','))
    known={row[0]:row for row in POLICIES}
    if not names or len(set(names))!=len(names) or any(name not in known for name in names):
        raise ValueError('Invalid/duplicate policies. Use all, or comma-separated names: '+','.join(known))
    return [known[name] for name in names]


def trial_plan(seed,repeats,profiles,policies,delays):
    rng=random.Random('%s:queue-v1:order'%seed)
    result=[]
    for repeat in range(1,repeats+1):
        block=[(profile,spec) for profile in profiles for spec in policies]
        rng.shuffle(block)
        for profile,(label,mode,interval,budget,engine) in block:
            result.append({'run_id':'%s_%s_r%s'%(label,profile,repeat),
                'configuration':label,'repeat':repeat,'mode':mode,'interval':interval,
                'window':2,'threshold':12,'cooldown':5,'budget':budget,'budget_window':30,
                'telemetry':True,'duration':180,'policy_engine':engine,'response_target':30,
                'public_plan':protocol.public_schedule(seed,repeat,profile,delays=delays),
                'purpose':'paired evidence-retention ablation; no policy superiority assumed'})
    return result


def instrumentation_plan():
    result=[]
    for name,engine,duration,interval,budget,scans in (
        ('queued_benign','persistent_queue_v1',12,60,3,()),
        ('legacy_deferred','legacy',38,60,1,((6,'h4'),(12,'h3'))),
        ('queued_deferred','persistent_queue_v1',38,60,1,((6,'h4'),(12,'h3'))),
        ('queued_fallback','persistent_queue_v1',14,10,3,())):
        result.append({'run_id':name,'configuration':name,'repeat':1,'mode':'selective',
            'interval':interval,'window':2,'threshold':12,'cooldown':5,'budget':budget,
            'budget_window':20,'telemetry':True,'duration':duration,'policy_engine':engine,
            'response_target':30,'scripted_scans':list(scans),
            'purpose':'known-VIP instrumentation stimulus only; not a security comparison'})
    return result


def read_rows(path):
    with path.open(newline='') as stream:return list(csv.DictReader(stream))


def instrumentation_window(net,controller,runtime,session,config):
    folder=session/config['run_id'];folder.mkdir()
    protocol.clear_vip_neighbors(net,folder/'neighbor_reset')
    base.save_json(runtime/'control.json',control_request(config))
    before=base.wait_state(runtime/'state.json',controller,
        lambda state:state.get('ready') and state.get('run_id')==config['run_id'])
    start=time.monotonic();deadline=start+config['duration'];stop=threading.Event()
    base.save_json(folder/'configuration.json',{**config,'measurement_start_monotonic':start,
        'measurement_start_utc':base.utc(),'attacker_mapping_oracle':True,
        'scope':'artificial instrumentation only; campaign attacker has no mapping oracle'})
    errors=[];samples=[]
    print('RUN %s: %ss; targeted instrumentation only'%(config['run_id'],config['duration']),flush=True)
    def stimulus():
        try:
            for number,(offset,host) in enumerate(config['scripted_scans']):
                if stop.wait(max(0,start+offset-time.monotonic())):return
                current=base.state(runtime/'state.json')
                target=current['vip'][host]
                inactive=['10.0.0.%s'%n for n in range(100,200)
                          if '10.0.0.%s'%n not in current['vip'].values()][:12]
                targets=inactive+[target]
                base.save_json(folder/('stimulus_%s.json'%number),{
                    'purpose':'known-VIP instrumentation only','host':host,'vip':target,
                    'targets':targets,'actual_offset_seconds':time.monotonic()-start})
                rc,_,error=base.execute(net.get('p2ch5'),['/usr/bin/python3',str(HERE/'probe_fixture.py'),
                    '--interface','p2ch5-eth0','--targets',','.join(targets)],
                    folder/('stimulus_%s.txt'%number),4)
                if rc:raise RuntimeError('Scripted ARP stimulus failed: '+error)
        except BaseException as exc:errors.append(repr(exc))
    thread=threading.Thread(target=stimulus);thread.start()
    try:
        number=0
        while time.monotonic()<deadline-2.2:
            current=base.state(runtime/'state.json')
            host,_,port=base.SERVERS[number%3]
            row=protocol.endpoint_probe(net.get('p2ch1'),current['vip'][host],port,
                folder/'legitimate'/('http_%04d.txt'%number),host)
            row.update(request_id=number,server=host,generation=current['generation'])
            samples.append(row);number+=1
            stop.wait(.25)
        stop.wait(max(0,deadline-time.monotonic()))
    finally:
        stop.set();thread.join(timeout=8)
        if samples:legacy.write_csv(folder/'http_samples.csv',samples,list(samples[0]))
        base.save_json(folder/'worker_status.json',{'errors':errors,'stimulus_stopped':not thread.is_alive()})
    after=base.state(runtime/'state.json')
    base.save_json(folder/'window.json',{'before':before,'after':after,'configuration':config,
        'elapsed_seconds':time.monotonic()-start,'scope':'instrumentation only'})
    if errors or thread.is_alive():raise RuntimeError('Instrumentation failed; see worker_status.json')
    for switch in base.SWITCHES:
        result=base.command(['ovs-ofctl','-O','OpenFlow13','dump-flows',switch])
        (folder/(switch+'_flows.txt')).write_text(result.stdout+result.stderr)
        if result.returncode:raise RuntimeError('Flow snapshot failed')
    policy=after['policy']
    result={'run_id':config['run_id'],'http_requests':len(samples),
        'http_successes':sum(row['success'] for row in samples),
        'generation_changes':after['generation']-before['generation'],
        'alerts':policy['alerts'],'scan_host_changes':policy['scan_host_changes'],
        'fallback_host_changes':policy['fallback_host_changes'],
        'budget_deferred_hosts':policy['budget_deferred_hosts'],
        'pending_hosts':sorted(policy.get('pending_exposures',{})),
        'queue_serviced':policy.get('serviced_total',0),
        'max_serviced_wait_seconds':policy.get('max_serviced_wait_seconds',0)}
    print('DONE:',result,flush=True)
    return result


def validate_instrumentation(session,summary):
    runtime=session/'runtime';decisions=read_rows(runtime/'mutation_decisions.csv')
    events=read_rows(runtime/'queue_events.csv')
    windows={row['run_id']:row for row in summary}
    def committed(name):return [row for row in decisions if row['run_id']==name and row['status']=='COMMITTED']
    old=committed('legacy_deferred');new=committed('queued_deferred')
    serviced=[row for row in events if row['run_id']=='queued_deferred'
              and row['event']=='serviced' and row['host']=='h3']
    checks={
        'benign_no_alert_or_mutation':windows['queued_benign']['alerts']==0 and windows['queued_benign']['generation_changes']==0,
        'legacy_first_target_only':len(old)==1 and json.loads(old[0]['selected_hosts'])==['h4'],
        'legacy_second_target_budget_deferred':'h3' in windows['legacy_deferred']['budget_deferred_hosts'],
        'queued_both_targets_serviced':len(new)==2 and [json.loads(row['selected_hosts']) for row in new]==[['h4'],['h3']],
        'queue_did_not_bypass_budget':len(new)==2 and float(new[1]['timestamp'])-float(new[0]['timestamp'])>=19.8,
        'deferred_evidence_outlived_detector_window':bool(serviced) and all(float(row['monotonic'])-float(row['last_hit_monotonic'])>2 for row in serviced),
        'queue_recorded_budget_deferral':any(row['run_id']=='queued_deferred' and row['event']=='deferred_budget' and row['host']=='h3' for row in events),
        'queue_drained':windows['queued_deferred']['pending_hosts']==[],
        'fallback_changed_all_hosts':any(json.loads(row['selected_hosts'])==['h3','h4','h8'] and row['reason']=='maximum_interval' for row in committed('queued_fallback')),
        'exact_partial_update_counts':all(int(row['flowmods_sent'])==sum({'h3':40,'h4':40,'h8':44}[host] for host in json.loads(row['selected_hosts'])) for row in decisions),
        'all_servers_have_http_success':all(all(any(row['server']==host and row['success']=='1' for row in read_rows(session/name/'http_samples.csv')) for host in base.INITIAL) for name in windows),
        'no_failed_mutations':all(row['status']=='COMMITTED' for row in decisions),
    }
    base.save_json(session/'queue_validation.json',{'passed':all(checks.values()),'checks':checks,
        'scope':'scripted mechanism validation, not evidence of improved reconnaissance resistance'})
    if not all(checks.values()):raise RuntimeError('Queue validation failed: '+json.dumps(checks))


def run_window(net,controller,runtime,session,config):
    if 'scripted_scans' in config:
        return instrumentation_window(net,controller,runtime,session,config)
    # Explicitly inject only the whitelisted control serializer into the frozen
    # worker module. No source file is edited; attacker functions are unchanged.
    protocol.control_request=control_request
    result=protocol.run_window(net,controller,runtime,session,config)
    after=json.loads((session/config['run_id']/'window.json').read_text())['after']['policy']
    result.update(policy_engine=config['policy_engine'],
        queue_pending_at_end=len(after.get('pending_exposures',{})),
        queue_serviced=after.get('serviced_total',0),
        queue_response_target_misses=after.get('response_target_misses',0),
        queue_max_serviced_wait_seconds=after.get('max_serviced_wait_seconds',0))
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--check',action='store_true')
    group.add_argument('--offline',action='store_true')
    group.add_argument('--validate',action='store_true')
    group.add_argument('--campaign',action='store_true')
    parser.add_argument('--policies',default=DEFAULT_POLICIES)
    parser.add_argument('--profiles',default='fast',help='campaign profiles: fast, paced, or fast,paced')
    parser.add_argument('--repeats',type=int,default=3)
    parser.add_argument('--seed',type=int,default=20261105)
    parser.add_argument('--reuse-delays',type=protocol.parse_delays,default=protocol.REUSE_DELAYS,
                        help='increasing integer seconds, maximum 30; default 5,10,20,30')
    args=parser.parse_args()
    profiles=tuple(args.profiles.split(','))
    if not profiles or len(set(profiles))!=len(profiles) or any(value not in ('fast','paced') for value in profiles):
        parser.error('profiles must be fast, paced, or fast,paced')
    if not 1<=args.repeats<=5:parser.error('repeats must be 1–5')
    verify_sources()
    offline=base.command([sys.executable,str(HERE/'test_queue_policy.py')],30)
    if offline.returncode:raise RuntimeError(offline.stdout+offline.stderr)
    print(offline.stdout.strip(),flush=True)
    if args.offline:return
    base.dependencies()
    test=base.command([sys.executable,str(HERE/'test_phase2c.py')],30)
    if test.returncode:raise RuntimeError(test.stdout+test.stderr)
    print(test.stdout.strip(),flush=True)
    if args.check:return
    if os.environ.get('PHASE1_VIP_REUSE_TEST'):raise RuntimeError('Unset PHASE1_VIP_REUSE_TEST')
    base.preflight()
    from mininet.net import Mininet
    from mininet.node import RemoteController,OVSSwitch
    from mininet.link import TCLink
    from mininet.log import setLogLevel
    setLogLevel('warning')
    try: policies=selected_policies(args.policies)
    except ValueError as exc:parser.error(str(exc))
    trials=instrumentation_plan() if args.validate else trial_plan(args.seed,args.repeats,profiles,policies,args.reuse_delays)
    label='validate' if args.validate else 'campaign'
    session=base.OUT/('queue_'+label+'_'+base.utc().replace(':','').replace('-','').replace('+0000','Z'))
    session.mkdir(parents=True,exist_ok=False);runtime=session/'runtime';runtime.mkdir()
    metadata={'protocol':'phase2-response-queue-v1','started_utc':base.utc(),'status':'running',
        'platform':platform.platform(),'python':sys.version,'seed':args.seed,'trials':trials,
        'policy_algorithm':'frozen legacy versus persistent classified-exposure queue; identical detector, budget and forwarding',
        'source_sha256':{p.name:base.sha(p) for p in HERE.glob('*.py')},
        'purpose':'scripted mechanism validation; known-VIP stimulus, not a security comparison' if args.validate else 'paired phase-varied security/HTTP comparison',
        'reuse_delays_seconds':list(args.reuse_delays),'reuse_probe_feedback':'active probes are observed by the defender',
        'vip_randomness':'SystemRandom; actual mappings retained; scheduling seed does not seed VIP choices',
        'metrics_scope':'security reuse, HTTP and controller/flow overhead; throughput/loss/TCP continuity remain separate'}
    base.save_json(session/'metadata.json',metadata)
    print('SESSION:',session,flush=True)
    print('PLANNED:',len(trials),'trials;',sum(row['duration'] for row in trials)/60,'measurement minutes',flush=True)
    net=None;controller=None;children=[];handles=[];summary=[];errors=[];shutdown=False
    log=(session/'controller.log').open('w')
    try:
        environment={**os.environ,'PHASE2_STATE_DIR':str(runtime),
                     'PYTHONPATH':str(HERE)+os.pathsep+os.environ.get('PYTHONPATH','')}
        controller=subprocess.Popen([str(base.RYU),'--ofp-listen-host','127.0.0.1',
            '--ofp-tcp-listen-port',str(base.PORT),str(HERE/'queue_controller.py')],
            env=environment,cwd=base.ROOT,stdout=log,stderr=subprocess.STDOUT)
        legacy.wait_listener(controller)
        net=Mininet(topo=base.topology(),controller=None,switch=OVSSwitch,link=TCLink,autoSetMacs=False,autoStaticArp=False)
        net.addController('p2cc0',controller=RemoteController,ip='127.0.0.1',port=base.PORT);net.start()
        for index in range(1,9):
            for peer in range(1,9):
                if peer==index:continue
                rc,_,error=base.execute(net.get('p2ch%s'%index),['ip','neigh','replace','10.0.0.%s'%peer,
                    'lladdr','00:00:00:00:00:%02x'%peer,'dev','p2ch%s-eth0'%index,'nud','permanent'],
                    session/'preflight'/('neighbor_%s_%s.txt'%(index,peer)),3)
                if rc:raise RuntimeError('Real neighbor setup failed: '+error)
        for server,index,port in base.SERVERS:
            handle=(session/(server+'_http.log')).open('w');handles.append(handle)
            children.append(net.get('p2ch%s'%index).popen(['/usr/bin/python3',str(HERE/'identity_http.py'),
                '--server',server,'--bind','10.0.0.%s'%index,'--port',str(port)],stdout=handle,stderr=subprocess.STDOUT))
        base.wait_state(runtime/'state.json',controller,lambda state:state.get('ready'))
        time.sleep(.3)
        for client in (1,2,5,6,7):
            for server,index,port in base.SERVERS:
                row=endpoint_probe(net.get('p2ch%s'%client),base.INITIAL[server],port,
                    session/'preflight'/('h%s_%s.txt'%(client,server)),server)
                if not row['success']:raise RuntimeError('Identity preflight failed: '+json.dumps(row))
        for config in trials:
            summary.append(run_window(net,controller,runtime,session,config))
            legacy.write_csv(session/'summary.csv',summary,list(summary[0]))
        if args.validate:validate_instrumentation(session,summary)
        if args.campaign:protocol.write_statistics(session,summary,args.reuse_delays)
        metadata['status']='validation_completed' if args.validate else 'campaign_completed'
    except BaseException as exc:
        metadata['status']='failed';metadata['error']=repr(exc)
        (session/'failure.txt').write_text(traceback.format_exc());raise
    finally:
        if controller is not None and controller.poll() is None and (runtime/'state.json').is_file():
            try:
                current=json.loads((runtime/'state.json').read_text())
                if current.get('ready') and not current.get('last_error'):
                    shutdown=protocol.request_shutdown(runtime,controller,session)
            except Exception as exc:errors.append('Shutdown acknowledgement: '+repr(exc))
        # If startup already failed, stop Ryu first rather than generating a
        # second disconnect diagnostic while destroying partial topology.
        if controller is not None and controller.poll() is None and not shutdown:
            controller.terminate()
            try:controller.wait(timeout=5)
            except subprocess.TimeoutExpired:controller.kill();controller.wait()
        for child in reversed(children):
            try:
                if child.poll() is None:
                    child.terminate()
                    try:child.wait(timeout=3)
                    except subprocess.TimeoutExpired:child.kill();child.wait()
            except Exception as exc:errors.append(repr(exc))
        if net is not None:
            try:net.stop()
            except Exception as exc:errors.append(repr(exc))
        if shutdown and controller is not None and controller.poll() is None:
            try:
                final=base.wait_state(runtime/'state.json',controller,
                    lambda state:state.get('shutdown_acknowledged') and not state.get('switches'),seconds=3)
                base.save_json(session/'shutdown_final_state.json',final)
            except Exception as exc:errors.append('Final shutdown state: '+repr(exc))
        if controller is not None and controller.poll() is None:
            controller.terminate()
            try:controller.wait(timeout=5)
            except subprocess.TimeoutExpired:controller.kill();controller.wait()
        for handle in handles:handle.close()
        log.close();metadata['ended_utc']=base.utc();metadata['cleanup_errors']=errors
        metadata['intentional_shutdown_acknowledged']=shutdown
        if metadata['status'] in ('validation_completed','campaign_completed'):
            if not shutdown:errors.append('Healthy-run shutdown was not acknowledged')
            if 'PHASE2 HALTED' in (session/'controller.log').read_text():errors.append('Unexpected HALTED entry; inspect controller.log')
            if errors:metadata['status']='failed_cleanup'
        base.save_json(session/'metadata.json',metadata)
        print('Stopped owned response-queue resources. Evidence:',session,flush=True)
    if errors:raise RuntimeError('Cleanup verification needs review: '+str(errors))
    print('PASS: Response-queue '+label+' completed. No policy-superiority assertion.',flush=True)


if __name__=='__main__':main()
