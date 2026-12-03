#!/usr/bin/env python3
"""Phase 2C evaluation alongside the frozen comparison-v1 sources.

--validate runs two instrumentation trials; --campaign runs paired repeated trials.
The attacker receives only a public target plan. Policies and forwarding are inherited.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import heapq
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
import statistics
import xml.etree.ElementTree as ET
import run_comparison as legacy

base=legacy.base
HERE=Path(__file__).resolve().parent
PORTS=legacy.PORTS
REUSE_DELAYS=(5,10,20,30)
endpoint_probe=legacy.endpoint_probe
write_csv=legacy.write_csv
rate_slots=legacy.rate_slots
clear_vip_neighbors=legacy.clear_vip_neighbors


def verify_sources():
    manifest=json.loads((HERE/'phase2c_manifest.json').read_text())
    for name,digest in {**manifest['parent_source_sha256'],**manifest['new_file_sha256']}.items():
        if base.sha(HERE/name)!=digest:raise RuntimeError('Source changed since Phase 2C freeze: '+name)


def control_request(config):
    # Evaluation schedules/target permutations stay out of the controller request.
    fields=('run_id','mode','interval','window','threshold','cooldown','budget','budget_window','telemetry')
    return {field:config[field] for field in fields}


def parse_delays(value):
    try:ages=tuple(int(part) for part in value.split(','))
    except ValueError:raise argparse.ArgumentTypeError('reuse delays must be comma-separated integer seconds')
    if not ages or tuple(sorted(set(ages)))!=ages or min(ages)<1 or max(ages)>30:
        raise argparse.ArgumentTypeError('reuse delays must be unique increasing integers between 1 and 30')
    return ages


def public_schedule(seed,repeat,profile,validation=False,delays=REUSE_DELAYS):
    rng=random.Random('%s:phase2c:schedule:%s:%s'%(seed,repeat,profile))
    if validation:
        first=rng.uniform(3,8);offsets=[first,first+18,first+36] if profile=='fast' else [first]
    else:
        # Three repetitions stratify first-scan phase over a full 60-second cycle.
        first=8+20*((repeat-1)%3)+rng.uniform(0,20)
        offsets=[first,first+20+rng.uniform(-3,3),first+40+rng.uniform(-3,3)] if profile=='fast' else [first]
    sweeps=[]
    for scan_id,offset in enumerate(offsets):
        targets=['10.0.0.%s'%number for number in range(100,200)];rng.shuffle(targets)
        sweeps.append({'scan_id':scan_id,'start_offset_seconds':offset,'targets':targets,
                       'target_gap_seconds':0 if profile=='fast' else .6})
    return {'profile':profile,'reuse_delays_seconds':list(delays),'sweeps':sweeps,
            'target_order_and_phase_seed':'%s:phase2c:schedule:%s:%s'%(seed,repeat,profile)}


def trial_plan(seed,repeats,profiles,validation=False,delays=REUSE_DELAYS):
    if validation:
        configs=[('static_paced_validation','static',60,3,'paced'),
                 ('selective_fast_validation','selective',60,3,'fast')]
        return [{'run_id':label,'configuration':label,'repeat':1,'mode':mode,'interval':interval,
                 'window':2,'threshold':12,'cooldown':5,'budget':budget,'budget_window':30,
                 'telemetry':True,'duration':115,'public_plan':public_schedule(seed,1,profile,True,delays),
                 'purpose':'instrumentation validation; different profiles, not a policy comparison'}
                for label,mode,interval,budget,profile in configs]
    trials=[];rng=random.Random('%s:phase2c:trial-order'%seed)
    for repeat in range(1,repeats+1):
        block=[(profile,policy) for profile in profiles for policy in legacy.POLICIES];rng.shuffle(block)
        for profile,(label,mode,interval,budget) in block:
            trials.append({'run_id':'%s_%s_r%s'%(label,profile,repeat),'configuration':label,'repeat':repeat,
                'mode':mode,'interval':interval,'window':2,'threshold':12,'cooldown':5,'budget':budget,
                'budget_window':30,'telemetry':True,'duration':180,
                'public_plan':public_schedule(seed,repeat,profile,delays=delays),
                'purpose':'paired Phase 2C comparison within profile/repetition'})
    return trials


def scan_batches(plan):
    result=[]
    for sweep in plan['sweeps']:
        if plan['profile']=='fast':
            result.append({'scan_id':sweep['scan_id'],'batch_id':0,'targets':list(sweep['targets']),
                           'offset':sweep['start_offset_seconds'],'profile':'fast'})
        else:
            for index,target in enumerate(sweep['targets']):
                result.append({'scan_id':sweep['scan_id'],'batch_id':index,'targets':[target],
                    'offset':sweep['start_offset_seconds']+index*sweep['target_gap_seconds'],'profile':'paced'})
    return sorted(result,key=lambda row:(row['offset'],row['scan_id'],row['batch_id']))


def perform_scan(host,folder,start,batch):
    key='s%02d_b%03d'%(batch['scan_id'],batch['batch_id']);before=time.monotonic();stamp=base.utc()
    command=['nmap','-n','--unprivileged','-Pn','-sT','-p','8003,8004,8008','--max-retries','0',
             '--initial-rtt-timeout','200ms','--max-rtt-timeout','500ms',
             '--host-timeout','2s' if batch['profile']=='paced' else '4s']
    if batch['profile']=='fast':command+=['--min-hostgroup','100','--max-parallelism','100']
    command+=['-oX','-']+batch['targets']
    rc,text,error=base.execute(host,command,folder/'attacker'/('scan_'+key+'.xml'),
                               5 if batch['profile']=='paced' else 12)
    endpoints=[];failure='';timed_out_hosts=0
    try:
        if rc:raise ValueError('Nmap return code %s: %s'%(rc,error))
        endpoints=legacy.sweep_endpoints(text)
        xml=ET.fromstring(text)
        timed_out_hosts=sum(host.get('timedout')=='true' for host in xml.findall('host'))
    except (ValueError,ET.ParseError) as exc:failure=str(exc)
    return {'scan_id':batch['scan_id'],'batch_id':batch['batch_id'],'profile':batch['profile'],
            'scheduled_offset_seconds':batch['offset'],'actual_start_offset_seconds':before-start,
            'launch_delay_seconds':before-start-batch['offset'],'started_utc':stamp,'ended_utc':base.utc(),
            'started_monotonic':before,'ended_monotonic':time.monotonic(),'completed':int(not failure),
            'target_count':len(batch['targets']),'open_service_endpoints':len(endpoints),
            'timed_out_hosts_reported':timed_out_hosts,'error':failure},endpoints


def attacker_worker(host,folder,start,stop,output,plan,duration):
    """Independent public-plan scheduler; no controller state/mapping parameter."""
    batches=scan_batches(plan);position=0;scan_rows=[];discoveries=[];reuse=[];pending=[]
    scans={};identities={};probes={};counter=0;deadline=start+duration
    scan_pool=ThreadPoolExecutor(max_workers=8)
    identity_pool=ThreadPoolExecutor(max_workers=6)
    reuse_pool=ThreadPoolExecutor(max_workers=12)
    def queue_ages(record):
        nonlocal counter
        if not record['success']:return
        for delay in plan['reuse_delays_seconds']:
            heapq.heappush(pending,(record['ended_monotonic']+delay,counter,record,delay));counter+=1
    def take_scans(allow_followups):
        for future,batch in list(scans.items()):
            if not future.done():continue
            del scans[future]
            if future.cancelled():
                output.setdefault('cancelled_scan_batches',[]).append(batch);continue
            record,endpoints=future.result();scan_rows.append(record)
            if allow_followups:
                for number,(vip,port) in enumerate(endpoints):
                    key='s%02d_b%03d_e%02d'%(batch['scan_id'],batch['batch_id'],number)
                    identities[identity_pool.submit(endpoint_probe,host,vip,port,
                        folder/'attacker'/('discover_'+key+'.txt'))]=(key,batch['scan_id'],batch['batch_id'])
            elif endpoints:output['unverified_open_endpoints_on_stop']=output.get('unverified_open_endpoints_on_stop',0)+len(endpoints)
    def take_identities():
        for future,description in list(identities.items()):
            if not future.done():continue
            del identities[future]
            if future.cancelled():continue
            record=future.result();key,scan_id,batch_id=description
            record.update({'discovery_id':key,'scan_id':scan_id,'batch_id':batch_id})
            discoveries.append(record);queue_ages(record)
    def take_probes():
        for future,description in list(probes.items()):
            if not future.done():continue
            del probes[future]
            if future.cancelled():
                heapq.heappush(pending,description);continue
            record=future.result();due,number,original,delay=description
            record.update({'discovery_id':original['discovery_id'],'scan_id':original['scan_id'],
                'requested_delay_seconds':delay,'actual_age_seconds':record['started_monotonic']-original['ended_monotonic'],
                'probe_launch_delay_seconds':record['started_monotonic']-due,
                'discovered_identity':original['identity'],'completed':1,'censor_reason':''})
            reuse.append(record)
    try:
        while position<len(batches) or scans or identities or pending or probes:
            if stop.is_set():break
            now=time.monotonic()
            while position<len(batches) and now>=start+batches[position]['offset']:
                batch=batches[position];position+=1
                scans[scan_pool.submit(perform_scan,host,folder,start,batch)]=batch
            take_scans(True);take_identities();take_probes()
            while pending and pending[0][0]<=now:
                description=heapq.heappop(pending);due,number,original,delay=description
                if due+3>deadline:
                    record={'discovery_id':original['discovery_id'],'scan_id':original['scan_id'],
                        'discovered_identity':original['identity'],'vip':original['vip'],'port':original['port'],
                        'expected_identity':original['identity'],'requested_delay_seconds':delay,
                        'completed':0,'success':'','censor_reason':'probe cannot fit within observation window'}
                    reuse.append(record);continue
                key='%s_age%02d'%(original['discovery_id'],delay)
                probes[reuse_pool.submit(endpoint_probe,host,original['vip'],original['port'],
                    folder/'attacker'/('reuse_'+key+'.txt'),original['identity'])]=description
            stop.wait(.02)
    except BaseException as exc:output['worker_error']=repr(exc)
    finally:
        # Retain completed work on interrupts. Unperformed reuse is censored, never a false failure.
        scan_pool.shutdown(wait=True,cancel_futures=True)
        try:take_scans(False)
        except Exception as exc:output['worker_error']=repr(exc)
        identity_pool.shutdown(wait=True,cancel_futures=True)
        try:take_identities()
        except Exception as exc:output['worker_error']=repr(exc)
        reuse_pool.shutdown(wait=True,cancel_futures=True)
        try:take_probes()
        except Exception as exc:output['worker_error']=repr(exc)
        for due,number,original,delay in pending:
            reuse.append({'discovery_id':original['discovery_id'],'scan_id':original['scan_id'],
                'discovered_identity':original['identity'],'vip':original['vip'],'port':original['port'],
                'expected_identity':original['identity'],'requested_delay_seconds':delay,
                'completed':0,'success':'','censor_reason':'runner stopped before scheduled probe'})
        sweeps=[]
        for sweep in plan['sweeps']:
            values=[row for row in scan_rows if row['scan_id']==sweep['scan_id']]
            expected=1 if plan['profile']=='fast' else 100
            sweeps.append({'scan_id':sweep['scan_id'],'profile':plan['profile'],
                'scheduled_offset_seconds':sweep['start_offset_seconds'],'expected_batches':expected,
                'batches_started':len(values),'batches_completed':sum(row['completed'] for row in values),
                'completed':int(len(values)==expected and all(row['completed'] for row in values)),
                'open_service_endpoints':sum(row['open_service_endpoints'] for row in values)})
        output.update({'scans':sweeps,'scan_batches':scan_rows,'discoveries':discoveries,'reuse':reuse,
            'unlaunched_scan_batches':len(batches)-position,
            'censored_reuse_jobs':sum(not row['completed'] for row in reuse)})


def summarize_window(config,rows,attack,before,after):
    valid=[row for row in attack.get('reuse',[]) if row['completed']]
    result=legacy.summarize_window(config,rows,{**attack,'reuse':valid},before,after)
    for key in ('delayed_reuse_attempts','delayed_reuse_same_identity_successes',
                'delayed_reuse_same_identity_percent','mean_actual_reuse_age_seconds'):
        result.pop(key,None)
    result['scan_profile']=config['public_plan']['profile']
    batches=attack.get('scan_batches',[])
    result['scanner_batches_started']=len(batches)
    result['scanner_batches_completed']=sum(row['completed'] for row in batches)
    result['scanner_max_launch_delay_seconds']=max((row['launch_delay_seconds'] for row in batches),default='')
    starts=sorted(row['started_monotonic'] for row in batches)
    result['paced_min_actual_launch_gap_seconds']=min((right-left for left,right in zip(starts,starts[1:])),default='') if config['public_plan']['profile']=='paced' else ''
    for age in config['public_plan'].get('reuse_delays_seconds',REUSE_DELAYS):
        cohort=[row for row in valid if row['requested_delay_seconds']==age]
        prefix='reuse_%ss_'%age
        result[prefix+'attempts']=len(cohort)
        result[prefix+'successes']=sum(row['success'] for row in cohort)
        result[prefix+'percent']=100*sum(row['success'] for row in cohort)/len(cohort) if cohort else ''
        result[prefix+'mean_actual_age_seconds']=statistics.mean(row['actual_age_seconds'] for row in cohort) if cohort else ''
        result[prefix+'max_launch_delay_seconds']=max((row['probe_launch_delay_seconds'] for row in cohort),default='')
        result[prefix+'censored']=sum(not row['completed'] and row['requested_delay_seconds']==age for row in attack.get('reuse',[]))
    return result


def run_window(net,controller,runtime,session,config):
    folder=session/config['run_id'];folder.mkdir()
    clear_vip_neighbors(net,folder/'neighbor_reset')
    base.save_json(runtime/'control.json',control_request(config))
    before=base.wait_state(runtime/'state.json',controller,
        lambda state:state.get('ready') and state.get('run_id')==config['run_id'])
    duration=config['duration'];start=time.monotonic();deadline=start+duration
    base.save_json(folder/'configuration.json',{**config,'measurement_start_monotonic':start,
        'measurement_start_utc':base.utc(),'http_offers_per_server_per_second':1,
        'public_scan_plan':config['public_plan'],'delayed_reuse_seconds':list(config['public_plan']['reuse_delays_seconds']),
        'attacker_mapping_oracle':False,'legitimate_mapping_oracle':True})
    print('RUN %s: %ss; phase-varied scans; 3 scheduled HTTP requests/s'%
          (config['run_id'],duration),flush=True)
    stop=threading.Event();attack={};futures=[];rows=[];load=[];worker_errors=[]
    attacker=threading.Thread(target=attacker_worker,args=(net.get('p2ch5'),folder,start,stop,attack,config['public_plan'],duration))
    attacker.start();pool=ThreadPoolExecutor(max_workers=9)
    last_sample=0;last_ticks=None;last_cpu=None;index=0;heartbeat=30
    slots=rate_slots(duration)
    def legitimate(number,offset,server,port):
        current=base.state(runtime/'state.json')
        row=endpoint_probe(net.get('p2ch1'),current['vip'][server],port,
                           folder/'legitimate'/('http_%04d.txt'%number),server)
        row.update({'request_id':number,'server':server,'generation':current['generation'],
                    'scheduled_offset_seconds':offset,
                    'launch_delay_ms':1000*(row['started_monotonic']-(start+offset))})
        return row
    try:
        while time.monotonic()<deadline:
            if controller.poll() is not None:raise RuntimeError('Controller exited during a trial')
            now=time.monotonic()
            if now-start>=heartbeat:
                print('PROGRESS %s: %ss/%ss; HTTP offers=%s'%(config['run_id'],heartbeat,duration,index),flush=True)
                heartbeat+=30
            while index<len(slots) and now>=start+slots[index][0]:
                offset,server,port=slots[index]
                futures.append(pool.submit(legitimate,index,offset,server,port))
                index+=1
            if now-last_sample>=.5:
                base.state(runtime/'state.json')
                raw=(Path('/proc')/str(controller.pid)/'stat').read_text().rsplit(')',1)[1].split()
                ticks=int(raw[11])+int(raw[12])
                rss=int((Path('/proc')/str(controller.pid)/'statm').read_text().split()[1])*os.sysconf('SC_PAGE_SIZE')/1024**2
                cpu=100*(ticks-last_ticks)/os.sysconf('SC_CLK_TCK')/(now-last_cpu) if last_cpu is not None else ''
                load.append({'timestamp_utc':base.utc(),'offset_seconds':now-start,
                             'cpu_percent_one_core':cpu,'rss_mib':rss})
                last_ticks,last_cpu,last_sample=ticks,now,now
            time.sleep(.02)
    finally:
        stop.set();attacker.join(timeout=30)
        pool.shutdown(wait=True)
        for future in futures:
            try:rows.append(future.result())
            except Exception as exc:worker_errors.append(repr(exc))
        # Persist partial evidence before propagating an instrumentation failure.
        for filename,values,fields in (
            ('http_samples.csv',rows,['request_id','server','scheduled_offset_seconds','launch_delay_ms',
                'generation','started_utc','ended_utc','started_monotonic','ended_monotonic','vip','port',
                'identity','expected_identity','http_code','returncode','success','latency_ms','error']),
            ('controller_load.csv',load,['timestamp_utc','offset_seconds','cpu_percent_one_core','rss_mib']),
            ('scanner_runs.csv',attack.get('scans',[]),['scan_id','profile','scheduled_offset_seconds','expected_batches',
                'batches_started','batches_completed','completed','open_service_endpoints']),
            ('scanner_batches.csv',attack.get('scan_batches',[]),['scan_id','batch_id','profile','scheduled_offset_seconds',
                'actual_start_offset_seconds','launch_delay_seconds','started_utc','ended_utc','started_monotonic','ended_monotonic',
                'completed','target_count','open_service_endpoints','timed_out_hosts_reported','error']),
            ('discovered_endpoints.csv',attack.get('discoveries',[]),['scan_id','batch_id','discovery_id','started_utc','ended_utc',
                'started_monotonic','ended_monotonic','vip','port','identity','expected_identity','http_code','returncode','success','latency_ms','error']),
            ('delayed_reuse.csv',attack.get('reuse',[]),['scan_id','discovery_id','discovered_identity',
                'requested_delay_seconds','actual_age_seconds','probe_launch_delay_seconds','completed','censor_reason',
                'started_utc','ended_utc','started_monotonic',
                'ended_monotonic','vip','port','identity','expected_identity','http_code','returncode','success','latency_ms','error'])):
            write_csv(folder/filename,values,fields)
        base.save_json(folder/'worker_status.json',{'legitimate_errors':worker_errors,
            'attacker_error':attack.get('worker_error'),'attacker_stopped':not attacker.is_alive(),
            'censored_reuse_jobs':attack.get('censored_reuse_jobs',0),
            'unlaunched_scan_batches':attack.get('unlaunched_scan_batches',0),
            'cancelled_scan_batches':attack.get('cancelled_scan_batches',[]),
            'unverified_open_endpoints_on_stop':attack.get('unverified_open_endpoints_on_stop',0)})
    after=base.state(runtime/'state.json')
    base.save_json(folder/'window.json',{'before':before,'after':after,
        'measurement_seconds':duration,'elapsed_with_drain_seconds':time.monotonic()-start})
    for switch in base.SWITCHES:
        result=base.command(['ovs-ofctl','-O','OpenFlow13','dump-flows',switch])
        (folder/(switch+'_flows.txt')).write_text(result.stdout+result.stderr)
        if result.returncode:raise RuntimeError('Flow snapshot failed')
    if attacker.is_alive() or worker_errors or attack.get('worker_error'):
        raise RuntimeError('Workload instrumentation failed; inspect worker_status.json')
    result=summarize_window(config,rows,attack,before,after)
    cpu=[row['cpu_percent_one_core'] for row in load if row['cpu_percent_one_core']!='']
    result['mean_controller_cpu_percent_one_core']=statistics.mean(cpu) if cpu else ''
    result['mean_controller_rss_mib']=statistics.mean(row['rss_mib'] for row in load) if load else ''
    result['expected_http_offers']=len(slots)
    checks={'http_offer_count_matches':len(rows)==len(slots),
        'planned_sweeps_recorded':len(attack.get('scans',[]))==len(config['public_plan']['sweeps']),
        'all_scanner_sweeps_completed':all(row['completed'] for row in attack.get('scans',[])),
        'no_unlaunched_scan_batches':attack.get('unlaunched_scan_batches',0)==0,
        'at_least_one_scanner_process_completed':any(row['completed'] for row in attack.get('scans',[])),
        'no_censored_reuse_jobs':attack.get('censored_reuse_jobs',0)==0,
        'all_age_jobs_per_verified_discovery':len(attack.get('reuse',[]))==len(config['public_plan']['reuse_delays_seconds'])*sum(row['success'] for row in attack.get('discoveries',[])),
        'reuse_launch_delay_below_one_second':all(row.get('probe_launch_delay_seconds',0)<=1 for row in attack.get('reuse',[]) if row['completed']),
        'reuse_age_at_least_requested_delay':all(row['actual_age_seconds']>=row['requested_delay_seconds'] for row in attack.get('reuse',[]) if row['completed']),
        'every_server_has_a_legitimate_http_success':all(any(row['server']==host and row['success'] for row in rows) for host in base.INITIAL),
        'no_controller_error':not after.get('last_error') and not after.get('of_errors')}
    if config['public_plan']['profile']=='paced':
        checks['paced_target_launches_not_bunched']=result['paced_min_actual_launch_gap_seconds']!='' and result['paced_min_actual_launch_gap_seconds']>=.4
    base.save_json(folder/'validation.json',{'checks':checks,'passed':all(checks.values()),
        'note':'No assertion requires a policy to improve security. Incomplete scans and HTTP failures remain observations.'})
    print('DONE:',result,flush=True)
    base.save_json(runtime/'control.json',{'run_id':config['run_id']+'_stopped','mode':'static','telemetry':False})
    base.wait_state(runtime/'state.json',controller,lambda state:state.get('run_id')==config['run_id']+'_stopped')
    if not all(checks.values()):raise RuntimeError('Phase 2C instrumentation validation failed')
    return result


def request_shutdown(runtime,controller,session):
    run_id='phase2c_shutdown'
    base.save_json(runtime/'control.json',{'run_id':run_id,'action':'shutdown'})
    acknowledged=base.wait_state(runtime/'state.json',controller,
        lambda state:state.get('run_id')==run_id and state.get('shutdown_acknowledged'),seconds=10)
    base.save_json(session/'shutdown_acknowledgement.json',acknowledged)
    return True


def write_statistics(session,summary,delays=REUSE_DELAYS):
    """Trial-level means/SD, retaining defined denominators; never fills NA with zero."""
    fields=['http_availability_percent','mean_success_http_ms','managed_flowmods_sent',
            'mean_verified_service_identities_per_completed_scan','scan_host_changes','fallback_host_changes',
            'mean_controller_cpu_percent_one_core','mean_controller_rss_mib']
    fields+=['reuse_%ss_percent'%age for age in delays]
    output=[]
    groups=sorted({(row['scan_profile'],row['configuration']) for row in summary})
    for profile,configuration in groups:
        trials=[row for row in summary if row['scan_profile']==profile and row['configuration']==configuration]
        for field in fields:
            values=[float(row[field]) for row in trials if row[field]!='']
            output.append({'scan_profile':profile,'configuration':configuration,'metric':field,
                'trials_total':len(trials),'trials_defined':len(values),
                'mean':statistics.mean(values) if values else '',
                'sample_sd':statistics.stdev(values) if len(values)>1 else ''})
    write_csv(session/'configuration_statistics.csv',output,
              ['scan_profile','configuration','metric','trials_total','trials_defined','mean','sample_sd'])


def main():
    parser=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--check',action='store_true')
    group.add_argument('--validate',action='store_true')
    group.add_argument('--campaign',action='store_true')
    parser.add_argument('--profiles',default='fast',help='campaign profiles: fast, paced, or fast,paced')
    parser.add_argument('--repeats',type=int,default=3)
    parser.add_argument('--seed',type=int,default=20261103)
    parser.add_argument('--reuse-delays',type=parse_delays,default=REUSE_DELAYS,
                        help='increasing integer seconds, maximum 30; default 5,10,20,30')
    args=parser.parse_args()
    profiles=tuple(args.profiles.split(','))
    if not profiles or len(set(profiles))!=len(profiles) or any(value not in ('fast','paced') for value in profiles):
        parser.error('profiles must be fast, paced, or fast,paced')
    if not 1<=args.repeats<=5:parser.error('repeats must be 1–5')
    verify_sources();base.dependencies()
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
    trials=trial_plan(args.seed,args.repeats,profiles,validation=args.validate,delays=args.reuse_delays)
    label='validate' if args.validate else 'campaign'
    session=base.OUT/('phase2c_'+label+'_'+time.strftime('%Y%m%dT%H%M%SZ',time.gmtime()))
    session.mkdir(parents=True,exist_ok=False);runtime=session/'runtime';runtime.mkdir()
    metadata={'protocol':'phase2c-v1','started_utc':base.utc(),'status':'running',
        'platform':platform.platform(),'python':sys.version,'seed':args.seed,'trials':trials,
        'policy_algorithm':'unchanged audited phase2_comparison_v1, guarded by source hashes',
        'source_sha256':{p.name:base.sha(p) for p in HERE.glob('*.py')},
        'purpose':'instrumentation validation; not a comparative result' if args.validate else 'paired phase-varied security/HTTP comparison',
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
            '--ofp-tcp-listen-port',str(base.PORT),str(HERE/'phase2c_controller.py')],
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
            write_csv(session/'summary.csv',summary,list(summary[0]))
        if args.campaign:write_statistics(session,summary,args.reuse_delays)
        metadata['status']='validation_completed' if args.validate else 'campaign_completed'
    except BaseException as exc:
        metadata['status']='failed';metadata['error']=repr(exc)
        (session/'failure.txt').write_text(traceback.format_exc());raise
    finally:
        if controller is not None and controller.poll() is None and (runtime/'state.json').is_file():
            try:
                current=json.loads((runtime/'state.json').read_text())
                if current.get('ready') and not current.get('last_error'):
                    shutdown=request_shutdown(runtime,controller,session)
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
        print('Stopped owned Phase 2C resources. Evidence:',session,flush=True)
    if errors:raise RuntimeError('Cleanup verification needs review: '+str(errors))
    print('PASS: Phase 2C '+label+' completed. No policy-superiority assertion.',flush=True)


if __name__=='__main__':main()
