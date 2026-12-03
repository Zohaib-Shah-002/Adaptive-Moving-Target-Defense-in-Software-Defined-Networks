#!/usr/bin/env python3
"""Seven-policy security/HTTP comparison pilot, not a complete performance campaign.

The attacker gets only the public VIP pool and service port list. It never reads
controller state. The legitimate client uses the same mapping oracle as Phase 1.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import socket
import statistics
import subprocess
import sys
import threading
import time
import traceback
import xml.etree.ElementTree as ET
import run_phase2 as base

HERE=Path(__file__).resolve().parent
PORTS={8003:'h3',8004:'h4',8008:'h8'}
SCAN_OFFSETS=(20,35,50)
REUSE_DELAY=5.0
POLICIES=(('static','static',60,3),('periodic_10s','periodic',10,3),
          ('periodic_30s','periodic',30,3),('periodic_60s','periodic',60,3),
          ('adaptive_all','adaptive_all',60,3),('selective_no_budget','selective',60,1000),
          ('selective_budget','selective',60,3))


def write_csv(path,rows,fields):
    with path.open('w',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=fields)
        writer.writeheader();writer.writerows(rows)


def sweep_endpoints(text):
    root=ET.fromstring(text)
    if root.tag!='nmaprun' or root.find('runstats/finished') is None:
        raise ValueError('Nmap XML lacks completed-run evidence')
    finished=root.find('runstats/finished')
    if finished.get('exit')!='success':raise ValueError('Nmap reported an incomplete scan')
    endpoints=[]
    for host in root.findall('host'):
        address=host.find("address[@addrtype='ipv4']")
        if address is None:continue
        for port in host.findall('ports/port'):
            state=port.find('state')
            if state is not None and state.get('state')=='open' and port.get('protocol')=='tcp':
                number=int(port.get('portid'))
                if number in PORTS:endpoints.append((address.get('addr'),number))
    return sorted(set(endpoints))


def rate_slots(duration):
    # Stop offers 3 seconds before trial end so bounded requests can drain.
    # One request per server per second, identical independently of responses.
    return [(float(second),host,port) for second in range(int(duration)-3)
            for port,host in sorted(PORTS.items())]


def plan(seed,repeats,duration):
    rng=random.Random(seed); trials=[]
    for repeat in range(1,repeats+1):
        order=list(POLICIES);rng.shuffle(order)
        for label,mode,interval,budget in order:
            trials.append({'run_id':'%s_r%s'%(label,repeat),'configuration':label,'repeat':repeat,
                'mode':mode,'interval':interval,'window':2,'threshold':12,'cooldown':5,
                'budget':budget,'budget_window':30,'telemetry':True,'duration':duration})
    return trials


def endpoint_probe(host,vip,port,prefix,expected=None):
    """No controller/path/state input: the attacker can also use this function."""
    start_mono=time.monotonic();start_utc=base.utc()
    rc,text,error=base.execute(host,['curl','-sS','--connect-timeout','1','--max-time','2',
        '-w','\n%{http_code} %{time_total}','http://%s:%s/'%(vip,port)],prefix,3)
    finish=time.monotonic();identity='';code='000';latency=''
    try:
        body,metrics=text.rstrip().rsplit('\n',1)
        code,seconds=metrics.split()
        latency=float(seconds)*1000
        identity=json.loads(body).get('server','')
    except (ValueError,TypeError,AttributeError):pass
    success=rc==0 and code=='200' and identity in PORTS.values()
    match=success and (expected is None or identity==expected)
    return {'started_utc':start_utc,'ended_utc':base.utc(),'started_monotonic':start_mono,
        'ended_monotonic':finish,'vip':vip,'port':port,'identity':identity,
        'expected_identity':expected or '','http_code':code,'returncode':rc,
        'success':int(match),'latency_ms':latency,'error':error}


def attacker_worker(host,folder,start,stop,output):
    """Independent scanner. Workload labels are never sent to the controller."""
    scans=[];discoveries=[];reuse=[];pending=[];sequence=0
    try:
        while sequence<len(SCAN_OFFSETS) or pending:
            if stop.is_set():break
            now=time.monotonic()
            due=next((item for item in pending if item['due']<=now),None)
            if due is not None:
                pending.remove(due)
                original=due['discovery']
                row=endpoint_probe(host,original['vip'],original['port'],
                    folder/'attacker'/('reuse_%03d.txt'%original['discovery_id']),original['identity'])
                row.update({'scan_id':original['scan_id'],'discovery_id':original['discovery_id'],
                    'discovered_identity':original['identity'],
                    'requested_delay_seconds':REUSE_DELAY,
                    'actual_age_seconds':row['started_monotonic']-original['ended_monotonic']})
                reuse.append(row)
                continue
            if sequence<len(SCAN_OFFSETS) and now>=start+SCAN_OFFSETS[sequence]:
                index=sequence;sequence+=1;scan_start=time.monotonic();stamp=base.utc()
                rc,text,error=base.execute(host,['nmap','-n','--unprivileged','-Pn','-sT',
                    '-p','8003,8004,8008','--max-retries','0','--initial-rtt-timeout','200ms',
                    '--max-rtt-timeout','500ms','--host-timeout','4s',
                    '--min-hostgroup','100','--max-parallelism','100','-oX','-',
                    '10.0.0.100-199'],folder/'attacker'/('scan_%02d.xml'%index),12)
                scan_end=time.monotonic();endpoints=[];parse_error=''
                try:
                    if rc:raise ValueError('Nmap return code '+str(rc)+': '+error)
                    endpoints=sweep_endpoints(text)
                except (ValueError,ET.ParseError) as exc:parse_error=str(exc)
                scans.append({'scan_id':index,'scheduled_offset_seconds':SCAN_OFFSETS[index],
                    'started_utc':stamp,'ended_utc':base.utc(),'started_monotonic':scan_start,
                    'ended_monotonic':scan_end,'actual_start_offset_seconds':scan_start-start,
                    'completed':int(not parse_error),'open_service_endpoints':len(endpoints),
                    'error':parse_error})
                for vip,port in endpoints:
                    record=endpoint_probe(host,vip,port,folder/'attacker'/('discover_%03d.txt'%len(discoveries)))
                    record.update({'scan_id':index,'discovery_id':len(discoveries)})
                    discoveries.append(record)
                    if record['success']:
                        pending.append({'due':record['ended_monotonic']+REUSE_DELAY,'discovery':record})
                continue
            stop.wait(.05)
    except BaseException as exc:
        output['worker_error']=repr(exc)
    finally:
        output.update({'scans':scans,'discoveries':discoveries,'reuse':reuse,
                       'unperformed_reuse_jobs':len(pending)})


def clear_vip_neighbors(net,folder):
    """Only delete pool neighbors in owned namespaces; retain real static entries."""
    for index in range(1,9):
        host=net.get('p2ch%s'%index);dev='p2ch%s-eth0'%index
        rc,text,error=base.execute(host,['ip','-j','neigh','show','dev',dev],
                                  folder/('neighbors_h%s.json'%index),3)
        if rc:raise RuntimeError('Neighbor inspection failed: '+error)
        for entry in json.loads(text):
            address=entry.get('dst','')
            parts=address.split('.')
            if len(parts)!=4 or parts[:3]!=['10','0','0'] or not 100<=int(parts[3])<=199:continue
            result=base.execute(host,['ip','neigh','del',address,'dev',dev],
                    folder/('deleted_h%s_%s.txt'%(index,parts[3])),3)
            if result[0]:
                # A failed/stale neighbor can disappear between list and delete.
                rc,remaining,error=base.execute(host,['ip','-j','neigh','show','to',address,'dev',dev],
                    folder/('recheck_h%s_%s.json'%(index,parts[3])),3)
                if rc or json.loads(remaining):
                    raise RuntimeError('VIP neighbor deletion failed: '+result[2]+error)


def run_window(net,controller,runtime,session,config):
    folder=session/config['run_id'];folder.mkdir()
    clear_vip_neighbors(net,folder/'neighbor_reset')
    base.save_json(runtime/'control.json',config)
    before=base.wait_state(runtime/'state.json',controller,
        lambda state:state.get('ready') and state.get('run_id')==config['run_id'])
    duration=config['duration'];start=time.monotonic();deadline=start+duration
    base.save_json(folder/'configuration.json',{**config,'measurement_start_monotonic':start,
        'measurement_start_utc':base.utc(),'http_offers_per_server_per_second':1,
        'scan_offsets_seconds':SCAN_OFFSETS,'delayed_reuse_seconds':REUSE_DELAY,
        'attacker_mapping_oracle':False,'legitimate_mapping_oracle':True})
    print('RUN %s: %ss; unknown-VIP scans; 3 scheduled HTTP requests/s'%
          (config['run_id'],duration),flush=True)
    stop=threading.Event();attack={};futures=[];rows=[];load=[];worker_errors=[]
    attacker=threading.Thread(target=attacker_worker,args=(net.get('p2ch5'),folder,start,stop,attack))
    attacker.start();pool=ThreadPoolExecutor(max_workers=9)
    last_sample=0;last_ticks=None;last_cpu=None;index=0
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
        stop.set();attacker.join(timeout=20)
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
            ('scanner_runs.csv',attack.get('scans',[]),['scan_id','scheduled_offset_seconds','started_utc','ended_utc',
                'started_monotonic','ended_monotonic','actual_start_offset_seconds','completed','open_service_endpoints','error']),
            ('discovered_endpoints.csv',attack.get('discoveries',[]),['scan_id','discovery_id','started_utc','ended_utc',
                'started_monotonic','ended_monotonic','vip','port','identity','expected_identity','http_code','returncode','success','latency_ms','error']),
            ('delayed_reuse.csv',attack.get('reuse',[]),['scan_id','discovery_id','discovered_identity',
                'requested_delay_seconds','actual_age_seconds','started_utc','ended_utc','started_monotonic',
                'ended_monotonic','vip','port','identity','expected_identity','http_code','returncode','success','latency_ms','error'])):
            write_csv(folder/filename,values,fields)
        base.save_json(folder/'worker_status.json',{'legitimate_errors':worker_errors,
            'attacker_error':attack.get('worker_error'),'attacker_stopped':not attacker.is_alive(),
            'unperformed_reuse_jobs':attack.get('unperformed_reuse_jobs',0)})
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
        'three_scans_started':len(attack.get('scans',[]))==3,
        'at_least_one_scanner_process_completed':any(row['completed'] for row in attack.get('scans',[])),
        'no_unperformed_reuse_jobs':attack.get('unperformed_reuse_jobs',0)==0,
        'reuse_age_at_least_five_seconds':all(row['actual_age_seconds']>=REUSE_DELAY for row in attack.get('reuse',[])),
        'every_server_has_a_legitimate_http_success':all(any(row['server']==host and row['success'] for row in rows) for host in base.INITIAL),
        'no_controller_error':not after.get('last_error') and not after.get('of_errors')}
    base.save_json(folder/'validation.json',{'checks':checks,'passed':all(checks.values()),
        'note':'No assertion requires a policy to improve security. Incomplete scans and HTTP failures remain observations.'})
    print('DONE:',result,flush=True)
    base.save_json(runtime/'control.json',{'run_id':config['run_id']+'_stopped','mode':'static','telemetry':False})
    base.wait_state(runtime/'state.json',controller,lambda state:state.get('run_id')==config['run_id']+'_stopped')
    if not all(checks.values()):raise RuntimeError('Trial instrumentation validation failed')
    return result


def summarize_window(config,rows,attack,before,after):
    good=[row for row in rows if row['success']]
    reuse=attack.get('reuse',[]);scans=attack.get('scans',[])
    completed=[row for row in scans if row['completed']]
    discovered=attack.get('discoveries',[])
    identities_per_scan=[len({row['identity'] for row in discovered
        if row['success'] and row['scan_id']==scan['scan_id']}) for scan in completed]
    return {'run_id':config['run_id'],'configuration':config['configuration'],'repeat':config['repeat'],
        'duration_seconds':config['duration'],'http_requests':len(rows),'http_successes':len(good),
        'http_availability_percent':100*len(good)/len(rows) if rows else '',
        'mean_success_http_ms':statistics.mean(row['latency_ms'] for row in good) if good else '',
        'max_http_launch_delay_ms':max((row['launch_delay_ms'] for row in rows),default=''),
        'scans_started':len(scans),'scans_completed':sum(row['completed'] for row in scans),
        'mean_tcp_open_endpoints_per_completed_scan':statistics.mean(row['open_service_endpoints'] for row in completed) if completed else '',
        'mean_verified_service_identities_per_completed_scan':statistics.mean(identities_per_scan) if identities_per_scan else '',
        'verified_discoveries':sum(row['success'] for row in attack.get('discoveries',[])),
        'delayed_reuse_attempts':len(reuse),'delayed_reuse_same_identity_successes':sum(row['success'] for row in reuse),
        'delayed_reuse_same_identity_percent':100*sum(row['success'] for row in reuse)/len(reuse) if reuse else '',
        'mean_actual_reuse_age_seconds':statistics.mean(row['actual_age_seconds'] for row in reuse) if reuse else '',
        'generation_changes':after['generation']-before['generation'],
        'managed_flowmods_sent':after['managed_flowmods_sent']-before['managed_flowmods_sent'],
        'alerts':after['policy']['alerts'],'scan_host_changes':after['policy']['scan_host_changes'],
        'fallback_host_changes':after['policy']['fallback_host_changes'],
        'budget_deferred_hosts':json.dumps(after['policy']['budget_deferred_hosts'])}


def wait_listener(process,seconds=20):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        if process.poll() is not None:raise RuntimeError('Controller exited before listening; inspect controller.log')
        with socket.socket() as client:
            client.settimeout(.2)
            if client.connect_ex(('127.0.0.1',base.PORT))==0:return
        time.sleep(.1)
    raise RuntimeError('Controller listener did not become ready')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true')
    parser.add_argument('--pilot',action='store_true')
    parser.add_argument('--duration',type=int,default=90)
    parser.add_argument('--repeats',type=int,default=1)
    parser.add_argument('--seed',type=int,default=20261103)
    args=parser.parse_args()
    if args.check==args.pilot:parser.error('select exactly one of --check or --pilot')
    if not 85<=args.duration<=180 or not 1<=args.repeats<=5:
        parser.error('duration must be 85–180 s; repeats 1–5')
    base.dependencies()
    test=base.command([sys.executable,str(HERE/'test_comparison.py')],20)
    if test.returncode:raise RuntimeError(test.stdout+test.stderr)
    print(test.stdout.strip(),flush=True)
    if args.check:return
    if os.environ.get('PHASE1_VIP_REUSE_TEST'):raise RuntimeError('Unset PHASE1_VIP_REUSE_TEST')
    base.preflight()
    from mininet.net import Mininet
    from mininet.node import RemoteController, OVSSwitch
    from mininet.link import TCLink
    from mininet.log import setLogLevel
    setLogLevel('warning')
    session=base.OUT/time.strftime('pilot_%Y%m%dT%H%M%SZ',time.gmtime())
    session.mkdir(parents=True,exist_ok=False);runtime=session/'runtime';runtime.mkdir()
    trials=plan(args.seed,args.repeats,args.duration)
    metadata={'protocol':'phase2-comparison-pilot-v1','started_utc':base.utc(),'status':'running',
        'platform':platform.platform(),'python':sys.version,'seed_for_trial_order':args.seed,
        'vip_randomness':'SystemRandom; actual mappings saved, not seeded by trial-order seed',
        'trials':trials,'source_sha256':{p.name:base.sha(p) for p in HERE.glob('*.py')},
        'metrics_scope':'security reuse, HTTP, controller counters/load; not a complete throughput/loss campaign',
        'attacker_controller_mapping_access':False,'legitimate_mapping_oracle':True}
    base.save_json(session/'metadata.json',metadata)
    print('SESSION:',session,flush=True)
    net=None;controller=None;children=[];handles=[];summary=[];errors=[]
    log=(session/'controller.log').open('w')
    try:
        environment={**os.environ,'PHASE2_STATE_DIR':str(runtime),
                     'PYTHONPATH':str(HERE)+os.pathsep+os.environ.get('PYTHONPATH','')}
        controller=subprocess.Popen([str(base.RYU),'--ofp-listen-host','127.0.0.1',
            '--ofp-tcp-listen-port',str(base.PORT),str(HERE/'phase2_controller.py')],
            env=environment,cwd=base.ROOT,stdout=log,stderr=subprocess.STDOUT)
        wait_listener(controller)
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
        metadata['status']='pilot_completed'
    except BaseException as exc:
        metadata['status']='failed';metadata['error']=repr(exc)
        (session/'failure.txt').write_text(traceback.format_exc());raise
    finally:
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
        if controller is not None and controller.poll() is None:
            controller.terminate()
            try:controller.wait(timeout=5)
            except subprocess.TimeoutExpired:controller.kill();controller.wait()
        for handle in handles:handle.close()
        log.close();metadata['ended_utc']=base.utc();metadata['cleanup_errors']=errors
        base.save_json(session/'metadata.json',metadata)
        print('Stopped owned comparison resources. Evidence:',session,flush=True)
    if errors:raise RuntimeError('Cleanup needs review: '+str(errors))
    print('PASS: comparison pilot completed; inspect raw results before any improvement claim.',flush=True)


if __name__=='__main__':main()
