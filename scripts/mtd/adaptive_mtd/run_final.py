#!/usr/bin/env python3
"""Final candidate: multiscale and port-diversity detection with matched metrics.

--offline: standard-library tests only. --check: laptop dependencies, no network.
--validate: static and queued 115-second trials with identical fast-scan schedules.
--detector: labelled observe-only fixtures; no policy ranking or threshold tuning.
--campaign: all eight policies, three repetitions by default (72 min/profile).
"""
import argparse
import ast
import importlib.util
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import random
import shutil
import subprocess
import sys
import threading
import time
import traceback
import run_response_queue as frozen
import run_evaluation as baseline
from evaluation_metrics import (csv_write,csv_read,discovery_summary,
                                performance_summary,detector_summary,detector_episode_from_raw)
from live_measurements import Measurements,tcp_slots

HERE=Path(__file__).resolve().parent
base=frozen.base
protocol=frozen.protocol
base.OUT=base.ROOT/'results/phase2_final_v1'
_original_scan=protocol.perform_scan
_original_attacker=protocol.attacker_worker
_context=None


def verify_sources():
    manifest=json.loads((HERE/'final_manifest.json').read_text())
    for name,digest in manifest['files_sha256'].items():
        if base.sha(HERE/name)!=digest:raise RuntimeError('Final-candidate source changed: '+name)
    baseline.verify_sources()


_original_control_request=frozen.control_request

def final_control_request(config):
    value=_original_control_request(config)
    for key in ('detector_profile','slow_window','slow_threshold','port_window','port_threshold'):
        if key in config:value[key]=config[key]
    return value


def arp_inventory(host,folder,key,targets,gap=.005):
    prefix=folder/'host_discovery'/('arp_'+key+'.json')
    rc,text,error=base.execute(host,[sys.executable,str(HERE/'arp_discovery.py'),
        '--interface',host.name+'-eth0','--source-ip','10.0.0.'+host.name.split('h')[-1],
        '--targets',','.join(targets),'--gap',str(gap)],prefix,3+gap*len(targets))
    if rc:
        raise RuntimeError('ARP inventory failed: '+error)
    value=json.loads(text)
    if [row['target_ip'] for row in value['rows']]!=targets:
        raise RuntimeError('ARP probe target records do not match the public schedule')
    return value


def measured_scan(host,folder,start,batch):
    key='s%02d_b%03d'%(batch['scan_id'],batch['batch_id'])
    arp_inventory(host,folder,key,list(batch['targets']))
    return _original_scan(host,folder,start,batch)


def measured_attacker(host,folder,start,stop,output,plan,duration):
    context=_context
    if context is None or folder!=context['folder']:
        output['worker_error']='Missing measurement context'
        return
    monitor=Measurements(base,context['net'],context['runtime'],folder,start,duration,stop)
    context['monitor']=monitor
    threads=[threading.Thread(target=monitor.ping_worker,name='evaluation-ping'),
             threading.Thread(target=monitor.tcp_worker,name='evaluation-tcp')]
    for thread in threads:
        thread.start()
    try:
        _original_attacker(host,folder,start,stop,output,plan,duration)
        stop.wait(max(0,start+duration-time.monotonic()))
    finally:
        for thread in threads:
            thread.join(timeout=16)
        monitor.cleanup()
        if any(thread.is_alive() for thread in threads):
            monitor.errors.append('Measurement worker did not stop')
        if monitor.errors:
            output['worker_error']='; '.join(monitor.errors)


def events(runtime):
    return [json.loads(line) for line in (runtime/'measurement_events.jsonl').read_text().splitlines() if line]


def run_window(net,controller,runtime,session,config):
    global _context
    folder=session/config['run_id']
    _context=dict(net=net,runtime=runtime,folder=folder)
    try:
        result=frozen.run_window(net,controller,runtime,session,config)
        perf=performance_summary(folder)
        window=json.loads((folder/'window.json').read_text())
        discovery=discovery_summary(folder,config['run_id'],window['before']['vip'],events(runtime))
        result.update(perf,**discovery)
        ping_rows=csv_read(folder/'ping_samples.csv')
        tcp_rows=csv_read(folder/'tcp_samples.csv')
        expected_arp=sum(len(sweep['targets']) for sweep in config['public_plan']['sweeps'])
        checks=dict(
            ping_offer_count_matches=len(ping_rows)==3*(config['duration']-3),
            every_ping_has_counts=all(r['parse_valid']=='1' and r['harness_timeout']=='0' for r in ping_rows),
            tcp_offer_count_matches=len(tcp_rows)==len(tcp_slots(config['duration'])),
            fresh_tcp_listeners_verified=all(r['server_listener_verified']=='1' for r in tcp_rows),
            no_server_busy_errors=perf['tcp_busy_errors']==0,
            arp_offer_count_matches=discovery['arp_probes']==expected_arp,
            host_discovery_has_classified_observations=discovery['host_discovery_classified_coverage_percent']!='' and discovery['host_discovery_classified_coverage_percent']>0,
            workers_stopped=not _context['monitor'].errors,
        )
        if config['configuration']=='static_validation':
            checks['static_tcp_path_verified_for_every_server']=all(
                any(r['server']==host and r['completed']=='1' for r in tcp_rows)
                for host in ('h3','h4','h8'))
            checks['static_icmp_path_verified_for_every_server']=all(
                any(r['server']==host and r['received']!='' and int(r['received'])>0 for r in ping_rows)
                for host in ('h3','h4','h8'))
            identities=set()
            for row in csv_read(folder/'host_identity_recall.csv'):
                identities.update(json.loads(row['discovered_protected_identities']))
            checks['static_arp_worker_reached_all_three_protected_macs']=identities=={'h3','h4','h8'}
            service_rows=csv_read(folder/'discovered_endpoints.csv')
            checks['static_service_scanner_verified_all_three_servers']={
                row['identity'] for row in service_rows if row['success']=='1'}=={'h3','h4','h8'}
        base.save_json(folder/'full_measurement_validation.json',{'passed':all(checks.values()),'checks':checks,
            'note':'HTTP/ICMP/TCP/discovery failures and missed detector alerts are measurements, not reasons to require a better policy result.'})
        base.save_json(folder/'full_summary.json',result)
        if not all(checks.values()):
            raise RuntimeError('Full measurement instrumentation failed: '+str(checks))
        print('FULL METRICS:',{k:result[k] for k in ('run_id','icmp_packet_loss_percent',
            'tcp_completed','tcp_tests','mean_completed_tcp_receiver_mbps',
            'host_discovery_precision_percent','host_discovery_recall_percent',
            'host_discovery_ambiguous')},flush=True)
        return result
    finally:
        if _context and _context.get('monitor'):
            _context['monitor'].cleanup()
        _context=None


def fixture_plan(repeats,threshold,window):
    fixtures=(('benign_services',0,12,1),('benign_inventory',0,12,7),
              ('fast_horizontal',1,16,5),('paced_horizontal',1,72,5),
              ('vertical_ports',1,14,5))
    return [dict(run_id='%s_r%s'%(name,repeat),configuration=name,repeat=repeat,
            fixture=name,label_attack=label,stimulus_host=host,duration=duration,
            mode='observe',interval=3600,window=window,threshold=threshold,
            cooldown=5,budget=3,budget_window=30,telemetry=True,policy_engine='legacy')
            for repeat in range(1,repeats+1) for name,label,duration,host in fixtures]


def detector_window(net,controller,runtime,session,config):
    folder=session/config['run_id'];folder.mkdir()
    protocol.clear_vip_neighbors(net,folder/'neighbor_reset')
    base.save_json(runtime/'control.json',frozen.control_request(config))
    before=base.wait_state(runtime/'state.json',controller,
        lambda state:state.get('ready') and state.get('run_id')==config['run_id'])
    start=time.monotonic();stop=threading.Event();failures=[];stimulus=[];http=[]
    base.save_json(folder/'configuration.json',{**config,'measurement_start_monotonic':start,
        'ground_truth_labels_sent_to_controller':False,
        'purpose':'labelled detector fixture; no mutation and no security ranking'})
    print('DETECTOR %s: %ss; labelled_attack=%s'%(config['run_id'],config['duration'],config['label_attack']),flush=True)
    def traffic():
        if stop.wait(max(0,start+2-time.monotonic())):
            return
        host=net.get('p2ch%s'%config['stimulus_host'])
        try:
            if config['fixture']=='benign_services':
                stimulus.append(dict(started_monotonic=time.monotonic(),description='Normal three-service HTTP workload'))
            elif config['fixture'] in ('benign_inventory','fast_horizontal','paced_horizontal'):
                value=arp_inventory(host,folder,'s00_b000',
                    ['10.0.0.%s'%n for n in range(100,200)],
                    .6 if config['fixture']=='paced_horizontal' else .005)
                stimulus.append(dict(started_monotonic=value['rows'][0]['sent_monotonic'],
                    ended_monotonic=value['ended_monotonic'],description=config['fixture']))
            else:
                # Instrumentation-only known initial VIP; never a classifier feature.
                began=time.monotonic()
                rc,text,error=base.execute(host,['nmap','-n','--unprivileged','-Pn','-sT',
                    '-p','7900-8099','--max-retries','0','--host-timeout','6s',
                    '-oX','-',base.INITIAL['h4']],folder/'vertical_scan.xml',9)
                if rc:
                    raise RuntimeError('Vertical fixture failed: '+error)
                protocol.legacy.sweep_endpoints(text)
                stimulus.append(dict(started_monotonic=began,ended_monotonic=time.monotonic(),description='200 ports on one IP'))
        except BaseException as exc:
            failures.append(repr(exc))
    worker=threading.Thread(target=traffic);worker.start()
    try:
        for second in range(config['duration']-3):
            if controller.poll() is not None:
                raise RuntimeError('Controller exited during detector fixture')
            time.sleep(max(0,start+second-time.monotonic()))
            current=base.state(runtime/'state.json')
            for server,_,port in base.SERVERS:
                row=protocol.endpoint_probe(net.get('p2ch1'),current['vip'][server],port,
                    folder/'legitimate'/('http_%03d_%s.txt'%(second,server)),server)
                http.append(row)
        stop.wait(max(0,start+config['duration']-time.monotonic()))
    finally:
        stop.set();worker.join(timeout=12)
        base.save_json(folder/'stimulus.json',{'records':stimulus,'errors':failures})
        csv_write(folder/'fixture_http.csv',http)
    if worker.is_alive() or failures or not stimulus:
        raise RuntimeError('Detector stimulus incomplete: '+str(failures))
    after=base.state(runtime/'state.json')
    if after['generation']!=before['generation']:
        raise RuntimeError('Observe-only detector fixture unexpectedly mutated')
    base.save_json(folder/'window.json',dict(before=before,after=after,
                                           measurement_seconds=config['duration']))
    row=detector_episode_from_raw(folder,config,events(runtime))
    base.save_json(folder/'detector_summary.json',row)
    base.save_json(runtime/'control.json',{'run_id':config['run_id']+'_stopped','mode':'static','telemetry':False})
    base.wait_state(runtime/'state.json',controller,lambda s:s.get('run_id')==config['run_id']+'_stopped')
    print('DONE DETECTOR:',row,flush=True)
    return row


def prepare_trials(args):
    if args.detector:
        engines=('legacy','multiscale_v1') if args.detector_profile=='both' else (args.detector_profile,)
        trials=[]
        for engine in engines:
            for row in fixture_plan(args.repeats,args.threshold,args.window):
                row['run_id']=engine+'__'+row['run_id']
                row['configuration']=engine+'__'+row['configuration']
                row['detector_profile']=engine
                trials.append(row)
        random.Random(str(args.seed)+':detector-fixture-order').shuffle(trials)
    elif args.validate:
        plan=protocol.public_schedule(args.seed,1,'fast',True,args.reuse_delays)
        trials=[dict(run_id=name,configuration=name,repeat=1,mode=mode,interval=60,
            window=args.window,threshold=args.threshold,cooldown=5,budget=3,budget_window=30,
            telemetry=True,duration=115,policy_engine=engine,response_target=30,
            public_plan=plan,detector_profile=args.detector_profile,
            purpose='Matched final-candidate full-metric instrumentation validation')
            for name,mode,engine in [('static_validation','static','legacy'),
                ('queued_validation','selective','persistent_queue_v1')]]
    else:
        trials=frozen.trial_plan(args.seed,args.repeats,args.profiles,
                                frozen.selected_policies(args.policies),args.reuse_delays)
        for row in trials:
            row.update(window=args.window,threshold=args.threshold,detector_profile=args.detector_profile)
    for row in trials:
        row.update(slow_window=args.slow_window,slow_threshold=args.slow_threshold,
                   port_window=args.port_window,port_threshold=args.port_threshold)
    return trials


def laptop_checks():
    base.dependencies()
    for tool in ('ping','iperf3','ss'):
        executable=shutil.which(tool)
        if not executable:
            raise RuntimeError('Missing executable: '+tool)
        print(tool+': '+executable,flush=True)
    help_result=base.command(['iperf3','--help'])
    if '--connect-timeout' not in help_result.stdout+help_result.stderr:
        raise RuntimeError('Installed iperf3 lacks --connect-timeout')
    for module in ('matplotlib','numpy'):
        if importlib.util.find_spec(module) is None:
            raise RuntimeError('Missing plotting dependency in system Python: '+module)
    plot_check=base.command([sys.executable,'-c','import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot; import numpy'],30)
    if plot_check.returncode:
        raise RuntimeError('Plotting imports failed: '+plot_check.stderr)


def return_results_to_user(session,own_parent=False):
    """Limit ownership changes to this newly created session and new suite root."""
    if os.geteuid()!=0 or 'SUDO_UID' not in os.environ:
        return
    uid,gid=int(os.environ['SUDO_UID']),int(os.environ['SUDO_GID'])
    if uid<=0:
        return
    for path in session.rglob('*'):
        if not path.is_symlink():os.chown(path,uid,gid)
    os.chown(session,uid,gid)
    if own_parent:os.chown(session.parent,uid,gid)


def main():
    parser=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    group=parser.add_mutually_exclusive_group(required=True)
    for mode in ('offline','check','plan','validate','detector','campaign'):
        group.add_argument('--'+mode,action='store_true')
    parser.add_argument('--policies',default='all')
    parser.add_argument('--profiles',default='fast')
    parser.add_argument('--repeats',type=int,default=3)
    parser.add_argument('--seed',type=int,default=20261104)
    parser.add_argument('--reuse-delays',type=protocol.parse_delays,default=protocol.REUSE_DELAYS)
    parser.add_argument('--threshold',type=int,default=12)
    parser.add_argument('--window',type=float,default=2)
    parser.add_argument('--detector-profile',choices=('legacy','multiscale_v1','both'),default='multiscale_v1')
    parser.add_argument('--slow-window',type=float,default=30)
    parser.add_argument('--slow-threshold',type=int,default=20)
    parser.add_argument('--port-window',type=float,default=10)
    parser.add_argument('--port-threshold',type=int,default=20)
    args=parser.parse_args()
    if args.detector_profile=='both' and not args.detector:
        parser.error('--detector-profile both is only for --detector')
    if not args.window<=args.slow_window<=120 or not 2<=args.slow_threshold<=100:
        parser.error('slow-window must be >= fast window and <=120; slow-threshold must be 2-100')
    if not .1<=args.port_window<=120 or not 2<=args.port_threshold<=256:
        parser.error('port-window must be .1-120; port-threshold must be 2-256')
    args.profiles=tuple(args.profiles.split(','))
    if not 1<=args.repeats<=5 or not 2<=args.threshold<=100 or not .1<=args.window<=60:
        parser.error('repeats: 1-5, threshold: 2-100, window: .1-60 seconds')
    if not args.profiles or len(set(args.profiles))!=len(args.profiles) or any(p not in ('fast','paced') for p in args.profiles):
        parser.error('profiles must be fast, paced, or fast,paced')
    verify_sources()
    if args.plan:
        trials=prepare_trials(args)
        print(json.dumps({'trials':trials,'measurement_minutes':sum(r['duration'] for r in trials)/60},indent=2))
        return
    for path in HERE.glob('*.py'):
        ast.parse(path.read_text(),filename=str(path))
    tests=base.command([sys.executable,'-B',str(HERE/'test_final.py')],30)
    if tests.returncode:
        raise RuntimeError(tests.stdout+tests.stderr)
    print(tests.stdout.strip(),flush=True)
    if args.offline:
        return
    laptop_checks()
    if args.check:
        print('PASS: full-evaluation checks; no network started.',flush=True)
        return
    if os.environ.get('PHASE1_VIP_REUSE_TEST'):
        raise RuntimeError('Unset PHASE1_VIP_REUSE_TEST')
    base.preflight()
    from mininet.net import Mininet
    from mininet.node import RemoteController,OVSSwitch
    from mininet.link import TCLink
    from mininet.log import setLogLevel
    setLogLevel('warning')
    trials=prepare_trials(args)
    label='detector' if args.detector else 'validate' if args.validate else 'campaign'
    stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    new_suite_parent=not base.OUT.exists()
    session=base.OUT/('final_'+label+'_'+stamp)
    session.mkdir(parents=True,exist_ok=False);runtime=session/'runtime';runtime.mkdir()
    metadata=dict(protocol='phase2-final-v1',status='running',started_utc=base.utc(),
        analysis_status='not_started',
        platform=platform.platform(),python=sys.version,seed=args.seed,trials=trials,
        source_sha256={p.name:base.sha(p) for p in HERE.glob('*.py')},
        policies='Original mutation budget/cooldown/forwarding and queue retention. Revised detector and mapping-valid evidence.',
        detector_profile=args.detector_profile,
        detector_settings=dict(fast_window=args.window,fast_threshold=args.threshold,
            slow_window=args.slow_window,slow_threshold=args.slow_threshold,
            port_window=args.port_window,port_threshold=args.port_threshold),
        metrics='HTTP, ICMP, fresh-process TCP, ARP host discovery, same-identity reuse, CPU/RSS and managed FlowMods',
        workload_change='Each public scan batch sends raw ARP inventory before its original TCP scan. Added ping and TCP traffic. Do not pool with historical campaigns.',
        threat_model='h5 public-pool scanner has no mapping oracle. Legitimate HTTP, ping and TCP clients use current mappings.',
        budget_scope='Original budget limits scan-triggered host changes; maximum-interval fallback is not charged to that budget.',
        icmp_client='h6',tcp_client='h2',http_client='h1',scanner='h5',
        icmp_rate='one echo per protected server per second',
        tcp_schedule='3-second single-stream tests every 8 seconds, rotating h3/h4/h8; each receiver is new and PID-verified',
        host_discovery_scope='ARP responsiveness of the 100-address VIP pool, not concealment of all eight physical-host identities',
        reuse_probe_feedback='Active ARP, TCP scans and delayed reuse can trigger detector responses',
        threshold_tuning='No automatic tuning. Fixed threshold/window recorded in every trial.')
    base.save_json(session/'metadata.json',metadata)
    for tool,argv in [('iperf3',['iperf3','--version']),('ping',['ping','-V']),
                      ('nmap',['nmap','--version']),('ovs',['ovs-vsctl','--version'])]:
        result=base.command(argv)
        (session/(tool+'_version.txt')).write_text(result.stdout+result.stderr)
    print('SESSION:',session,flush=True)
    print('PLANNED:',len(trials),'trials;',sum(r['duration'] for r in trials)/60,'measurement minutes',flush=True)
    net=None;controller=None;children=[];handles=[];summary=[];errors=[];shutdown=False
    log=(session/'controller.log').open('w')
    frozen.control_request=final_control_request
    protocol.perform_scan=measured_scan
    protocol.attacker_worker=measured_attacker
    try:
        env={**os.environ,'PHASE2_STATE_DIR':str(runtime),
             'PYTHONPATH':str(HERE)+os.pathsep+os.environ.get('PYTHONPATH','')}
        controller=subprocess.Popen([str(base.RYU),'--ofp-listen-host','127.0.0.1',
            '--ofp-tcp-listen-port',str(base.PORT),str(HERE/'final_controller.py')],
            env=env,cwd=base.ROOT,stdout=log,stderr=subprocess.STDOUT)
        frozen.legacy.wait_listener(controller)
        net=Mininet(topo=base.topology(),controller=None,switch=OVSSwitch,link=TCLink,
                    autoSetMacs=False,autoStaticArp=False)
        net.addController('p2cc0',controller=RemoteController,ip='127.0.0.1',port=base.PORT)
        net.start()
        for index in range(1,9):
            for peer in range(1,9):
                if peer==index:continue
                rc,_,error=base.execute(net.get('p2ch%s'%index),['ip','neigh','replace',
                    '10.0.0.%s'%peer,'lladdr','00:00:00:00:00:%02x'%peer,
                    'dev','p2ch%s-eth0'%index,'nud','permanent'],
                    session/'preflight'/('neighbor_%s_%s.txt'%(index,peer)),3)
                if rc:raise RuntimeError('Real-IP neighbor setup failed: '+error)
        for server,index,port in base.SERVERS:
            handle=(session/(server+'_http.log')).open('w');handles.append(handle)
            children.append(net.get('p2ch%s'%index).popen(['/usr/bin/python3',
                str(HERE/'identity_http.py'),'--server',server,'--bind','10.0.0.%s'%index,
                '--port',str(port)],stdout=handle,stderr=subprocess.STDOUT))
        base.wait_state(runtime/'state.json',controller,lambda s:s.get('ready'))
        time.sleep(.3)
        for client in (1,2,5,6,7):
            for server,index,port in base.SERVERS:
                row=protocol.endpoint_probe(net.get('p2ch%s'%client),base.INITIAL[server],port,
                    session/'preflight'/('h%s_%s.txt'%(client,server)),server)
                if not row['success']:
                    raise RuntimeError('HTTP identity preflight failed: '+json.dumps(row))
        for config in trials:
            row=detector_window(net,controller,runtime,session,config) if args.detector else run_window(net,controller,runtime,session,config)
            row['detector_profile']=config['detector_profile']
            summary.append(row)
            csv_write(session/'summary.csv',summary)
        if args.detector:
            engines={row['detector_profile'] for row in trials}
            engine_for={row['run_id']:row['detector_profile'] for row in trials}
            for row in summary:row['detector_profile']=engine_for[row['run_id']]
            by_engine={engine:detector_summary([row for row in summary if row['detector_profile']==engine])
                       for engine in sorted(engines)}
            base.save_json(session/'detector_statistics.json',by_engine)
            csv_write(session/'detector_episodes.csv',summary)
        metadata['status']='completed'
    except BaseException as exc:
        metadata.update(status='failed',error=repr(exc))
        (session/'failure.txt').write_text(traceback.format_exc())
        raise
    finally:
        if controller is not None and controller.poll() is None and (runtime/'state.json').is_file():
            try:
                current=base.state(runtime/'state.json')
                if current.get('ready'):
                    shutdown=protocol.request_shutdown(runtime,controller,session)
            except Exception as exc:errors.append('Shutdown: '+repr(exc))
        if controller is not None and controller.poll() is None and not shutdown:
            Measurements.finish(controller)
        for child in reversed(children):
            try:Measurements.finish(child)
            except Exception as exc:errors.append(repr(exc))
        if net is not None:
            try:net.stop()
            except Exception as exc:errors.append(repr(exc))
        if shutdown and controller is not None and controller.poll() is None:
            try:
                final=base.wait_state(runtime/'state.json',controller,
                    lambda s:s.get('shutdown_acknowledged') and not s.get('switches'),seconds=3)
                base.save_json(session/'shutdown_final_state.json',final)
            except Exception as exc:errors.append('Final shutdown: '+repr(exc))
        if controller is not None:
            try:Measurements.finish(controller)
            except Exception as exc:errors.append(repr(exc))
        for handle in handles:handle.close()
        log.close()
        metadata.update(ended_utc=base.utc(),cleanup_errors=errors,
                        intentional_shutdown_acknowledged=shutdown)
        if metadata['status']=='completed' and (errors or not shutdown):
            metadata['status']='failed_cleanup'
        base.save_json(session/'metadata.json',metadata)
        return_results_to_user(session,new_suite_parent)
        print('Stopped owned evaluation resources. Evidence:',session,flush=True)
    if metadata['status']!='completed':
        raise RuntimeError('Evaluation failed cleanup: '+str(errors))
    try:
        result=base.command([sys.executable,str(HERE/'analyze_final.py'),str(session)],120)
        metadata['analysis_status']='completed' if result.returncode==0 else 'failed'
        base.save_json(session/'metadata.json',metadata)
    finally:
        return_results_to_user(session,new_suite_parent)
    print(result.stdout,flush=True)
    if result.returncode:
        raise RuntimeError('Analysis failed; raw data preserved: '+result.stderr)
    print('PASS: final-candidate '+label+' completed. No superiority assertion.',flush=True)


if __name__=='__main__':
    main()
