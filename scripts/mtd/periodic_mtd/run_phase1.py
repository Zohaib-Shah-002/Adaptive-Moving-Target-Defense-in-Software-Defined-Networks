#!/usr/bin/env python3
"""Phase 1 static/periodic evaluation. Owns only ps11/ps12/ps13 and port 6657.

Use --check before --smoke. No psutil dependency; measurements are real outputs.
"""
import argparse
import csv
import hashlib
import importlib.util
import json
import os
import platform
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import traceback
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
OUT = ROOT / 'results/professor_phase1'
STATE_DIR = OUT / 'runtime'
STATE = STATE_DIR / 'state.json'
CONTROL = STATE_DIR / 'control.json'
RYU = ROOT / '.venv-ryu310/bin/ryu-manager'
INITIAL = {'h3': '10.0.0.103', 'h4': '10.0.0.104', 'h8': '10.0.0.108'}
SERVERS = [('h3', 3, 8003, 5203), ('h4', 4, 8004, 5204), ('h8', 8, 8008, 5208)]
VERSION = 'phase1-all-metrics-v1'
TOOLS = ('curl', 'ping', 'nmap', 'iperf3', 'tcpdump', 'ovs-vsctl', 'ovs-ofctl', 'tc')

def utc():
    return datetime.now(timezone.utc).isoformat()

def save_json(path, value):
    temp = path.with_suffix('.tmp')
    temp.write_text(json.dumps(value, indent=2))
    os.replace(temp, path)

def state():
    value = json.loads(STATE.read_text())
    if value.get('last_error') or value.get('of_errors'):
        raise RuntimeError('Controller error: ' + (value.get('last_error') or value['of_errors'][-1]))
    return value

def wait_state(predicate, seconds=25):
    end = time.monotonic() + seconds
    last = None
    while time.monotonic() < end:
        if STATE.exists():
            last = state()
            if predicate(last):
                return last
        time.sleep(.1)
    raise RuntimeError('Controller state timeout: ' + str(last))

def dependency_check():
    missing = []
    for name in TOOLS:
        found = shutil.which(name)
        print(name + ': ' + (found or 'MISSING'), flush=True)
        if not found:
            missing.append(name)
    for module in ('mininet', 'matplotlib'):
        found = importlib.util.find_spec(module) is not None
        print(module + ': ' + ('AVAILABLE' if found else 'MISSING'))
        if not found:
            missing.append(module)
    if not RYU.is_file():
        missing.append(str(RYU))
    if missing:
        raise SystemExit('STOP: missing dependencies: ' + ', '.join(missing))
    print('PASS: dependencies available; psutil is not required.', flush=True)

def preflight():
    if os.geteuid() != 0:
        raise SystemExit('Run the experiment with sudo /usr/bin/python3')
    with socket.socket() as sock:
        if sock.connect_ex(('127.0.0.1', 6657)) == 0:
            raise SystemExit('STOP: port 6657 is already in use')
    for sw in ('ps11', 'ps12', 'ps13'):
        result = subprocess.run(['ovs-vsctl', 'br-exists', sw], capture_output=True)
        if result.returncode == 0:
            raise SystemExit('STOP: existing bridge ' + sw)
        if result.returncode != 2:
            raise SystemExit('STOP: cannot inspect OVS: ' + result.stderr.decode(errors='replace'))
    if STATE_DIR.exists():
        raise SystemExit('STOP: existing runtime; inspect/archive it, do not overwrite: ' + str(STATE_DIR))
    for i in range(1, 9):
        if Path(f'/sys/class/net/pih{i}-eth0').exists():
            raise SystemExit('STOP: existing Phase 1 interface')

def topology():
    from mininet.topo import Topo
    class Phase1Topology(Topo):
        def build(self):
            cfg = dict(bw=100, delay='2ms', loss=0, use_htb=True)
            for dpid in (11, 12, 13):
                self.addSwitch(f'ps{dpid}', dpid=f'{dpid:016x}',
                               protocols='OpenFlow13', failMode='secure')
            for i in range(1, 9):
                self.addHost(f'pih{i}', ip=f'10.0.0.{i}/24',
                             mac=f'00:00:00:00:00:{i:02x}')
            for a, b in [('ps11','ps12'), ('ps12','ps13'),
                         ('pih1','ps11'), ('pih2','ps11'), ('pih6','ps13'),
                         ('pih7','ps11'), ('pih3','ps12'), ('pih4','ps12'),
                         ('pih8','ps13'), ('pih5','ps13')]:
                self.addLink(a, b, **cfg)
    return Phase1Topology()

def execute(host, command, deadline, timeout, raw):
    """Bound a child to the measurement window and preserve stdout/stderr."""
    remaining = deadline - time.monotonic()
    if remaining <= .1:
        return -1, '', 'window ended', True
    popen = host.popen if host is not None else subprocess.Popen
    started = utc()
    proc = popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                 env={**os.environ, 'LC_ALL': 'C'})
    censored = False
    try:
        out, err = proc.communicate(timeout=min(timeout, remaining))
    except subprocess.TimeoutExpired:
        censored = time.monotonic() >= deadline - .05
        proc.kill()
        out, err = proc.communicate()
        err += b'\nHarness timeout' + (b' at measurement boundary' if censored else b'')
    except BaseException:
        proc.kill()
        proc.communicate()
        raise
    stdout, stderr = out.decode(errors='replace'), err.decode(errors='replace')
    raw.parent.mkdir(parents=True, exist_ok=True)
    raw.write_text(stdout)
    raw.with_suffix(raw.suffix + '.meta.json').write_text(json.dumps({
        'command': command, 'started_utc': started, 'ended_utc': utc(),
        'returncode': proc.returncode, 'stderr': stderr, 'censored': censored
    }, indent=2))
    return proc.returncode, stdout, stderr, censored

def ping_values(text):
    counts = re.search(r'(\d+) packets transmitted,\s*(\d+) (?:packets )?received', text)
    rtt = re.search(r'time[=<]([\d.]+)\s*ms', text)
    return ((int(counts[1]), int(counts[2]), float(rtt[1]) if rtt else '')
            if counts else (None, None, ''))

def nmap_values(text):
    root = ET.fromstring(text)
    finished = root.find('runstats/finished')
    if finished is None or finished.get('exit') != 'success':
        raise ValueError('Nmap did not report successful completion')
    hosts, services = [], []
    for host in root.findall('host'):
        addr = host.find("address[@addrtype='ipv4']")
        status = host.find('status')
        if addr is None or status is None or status.get('state') != 'up':
            continue
        ip = addr.get('addr')
        hosts.append(ip)
        for port in host.findall('ports/port'):
            portstate = port.find('state')
            if portstate is not None and portstate.get('state') == 'open':
                services.append((ip, int(port.get('portid'))))
    return sorted(set(hosts)), sorted(set(services))

def proc_sample(pid):
    # /proc stat fields 14+15 are CPU ticks; statm field 2 is resident pages.
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    ticks = int(fields[11]) + int(fields[12])
    rss = int(Path(f'/proc/{pid}/statm').read_text().split()[1]) * os.sysconf('SC_PAGE_SIZE')
    return time.monotonic(), ticks / os.sysconf('SC_CLK_TCK'), rss

def csv_open(path, columns):
    handle = path.open('w', newline='', buffering=1)
    writer = csv.DictWriter(handle, fieldnames=columns)
    writer.writeheader()
    return handle, writer

def measure(net, pid, session, run_id, mode, interval, duration, http):
    started = time.monotonic()
    deadline = started + duration
    stop = threading.Event()
    mode_dir = session / 'raw' / run_id
    mode_dir.mkdir(parents=True)
    common = dict(run_id=run_id, mode=mode, interval_seconds=interval)
    columns = list(common) + ['start_utc','end_utc','client','server','vip','generation',
                             'generation_after','censored','returncode']

    def pause(seconds):
        return stop.wait(max(0, min(seconds, deadline - time.monotonic())))

    def ping_worker():
        f, writer = csv_open(mode_dir/'ping.csv', columns + ['transmitted','received','rtt_ms','error'])
        try:
            n = 0
            while time.monotonic() < deadline - 2.2 and not stop.is_set():
                client = (1, 2, 6, 7)[(n // 3) % 4]
                server = SERVERS[n % 3][0]
                before = state()
                vip = before['vip'][server]
                begin = utc()
                rc, text, err, censored = execute(net.get(f'pih{client}'),
                    ['ping','-n','-c','1','-W','1',vip], deadline, 2,
                    mode_dir/f'ping_{n:04}.txt')
                tx, rx, rtt = ping_values(text)
                after = state()
                writer.writerow({**common, 'start_utc':begin, 'end_utc':utc(),
                    'client':f'h{client}', 'server':server, 'vip':vip,
                    'generation':before['generation'], 'generation_after':after['generation'],
                    'censored':int(censored), 'returncode':rc,
                    'transmitted':tx, 'received':rx, 'rtt_ms':rtt,
                    'error':err if tx is None else ''})
                f.flush()
                n += 1
                if pause(.2): break
        finally:
            f.close()

    def throughput_worker():
        f, writer = csv_open(mode_dir/'throughput.csv', columns + ['receiver_mbps','error'])
        try:
            n = 0
            while time.monotonic() < deadline - 7 and not stop.is_set():
                due = started + n * 17
                if pause(due - time.monotonic()): break
                if time.monotonic() >= deadline - 7: break
                server, _, _, port = SERVERS[n % 3]
                client = (1, 2, 6, 7)[n % 4]
                before = state(); vip = before['vip'][server]; begin = utc()
                rc, text, err, censored = execute(net.get(f'pih{client}'),
                    ['iperf3','-c',vip,'-p',str(port),'-t','3','-J','--connect-timeout','1000'],
                    deadline, 7, mode_dir/f'iperf_{n:04}.json')
                mbps = ''; error = err
                try:
                    value = json.loads(text)
                    if rc != 0 or value.get('error'):
                        raise ValueError(value.get('error') or f'iperf exit {rc}')
                    mbps = float(value['end']['sum_received']['bits_per_second']) / 1e6
                except (ValueError, KeyError, TypeError) as exc:
                    error = (str(exc) + '; ' + err)[:500]
                after = state()
                writer.writerow({**common, 'start_utc':begin, 'end_utc':utc(),
                    'client':f'h{client}', 'server':server, 'vip':vip,
                    'generation':before['generation'], 'generation_after':after['generation'],
                    'censored':int(censored), 'returncode':rc, 'receiver_mbps':mbps, 'error':error})
                f.flush(); n += 1
        finally:
            f.close()

    def scan_worker():
        f, writer = csv_open(mode_dir/'scans.csv', list(common) + [
            'scan_id','kind','start_utc','end_utc','elapsed_seconds',
            'generation_start','generation_end','hosts','open_endpoints',
            'valid_at_end','returncode','censored','error'])
        af, aging = csv_open(mode_dir/'scan_aging.csv', list(common) + [
            'scan_id','start_utc','end_utc','age_seconds','vip','port','http_code',
            'success','censored','error'])
        try:
            n = 0
            while time.monotonic() < deadline - 8 and not stop.is_set():
                if pause(started + n * 23 - time.monotonic()): break
                if time.monotonic() >= deadline - 8: break
                found = []
                for kind in ('arp_discovery', 'tcp_service_scan'):
                    if stop.is_set() or time.monotonic() >= deadline - 3: break
                    before = state(); begin = utc(); tick = time.monotonic()
                    command = ['nmap','-n','-oX','-']
                    if kind == 'arp_discovery':
                        command += ['-sn','-PR','-e','pih5-eth0']
                    else:
                        command += ['--unprivileged','-Pn','-sT','-p','8003,8004,8008',
                            '--max-retries','0','--initial-rtt-timeout','200ms',
                            '--max-rtt-timeout','500ms','--host-timeout','4s',
                            '--min-hostgroup','100','--max-parallelism','100']
                    command += ['10.0.0.100-199']
                    rc, text, err, censored = execute(net.get('pih5'), command,
                        deadline, 12, mode_dir/f'nmap_{n:03}_{kind}.xml')
                    hosts, services, valid = [], [], []
                    error = ''
                    after = state()
                    try:
                        if rc != 0 or censored: raise ValueError(f'scan exit={rc}; censored={censored}')
                        hosts, services = nmap_values(text)
                        current = {(after['vip'][s], p) for s, _, p, _ in SERVERS}
                        valid = [pair for pair in services if pair in current]
                    except (ET.ParseError, ValueError) as exc:
                        error = str(exc) + '; ' + err
                    writer.writerow({**common, 'scan_id':n, 'kind':kind,
                        'start_utc':begin, 'end_utc':utc(),
                        'elapsed_seconds':round(time.monotonic()-tick,4),
                        'generation_start':before['generation'], 'generation_end':after['generation'],
                        'hosts':json.dumps(hosts), 'open_endpoints':json.dumps(services),
                        'valid_at_end':json.dumps(valid), 'returncode':rc,
                        'censored':int(censored), 'error':error})
                    f.flush()
                    if kind == 'tcp_service_scan' and not error:
                        found = services
                discovered_at = time.monotonic()
                if found and not pause(5):
                    for vip, port in found:
                        if stop.is_set() or time.monotonic() >= deadline - 3: break
                        begin = utc(); age = time.monotonic() - discovered_at
                        rc, text, err, censored = execute(net.get('pih5'),
                            ['curl','-sS','-o','/dev/null','-w','%{http_code}',
                             '--connect-timeout','1','--max-time','2',f'http://{vip}:{port}/'],
                            deadline, 3, mode_dir/f'aging_{n:03}_{vip}_{port}.txt')
                        code = text.strip()
                        aging.writerow({**common, 'scan_id':n, 'start_utc':begin,
                            'end_utc':utc(), 'age_seconds':round(age,4), 'vip':vip,
                            'port':port, 'http_code':code, 'success':int(rc==0 and code=='200'),
                            'censored':int(censored), 'error':err})
                        af.flush()
                n += 1
        finally:
            f.close(); af.close()

    def load_worker():
        f, writer = csv_open(mode_dir/'controller_load.csv', list(common) + [
            'timestamp_utc','controller_pid','cpu_percent_one_core','rss_mib',
            'managed_flowmods_sent','barrier_requests_sent'])
        ff, flows = csv_open(mode_dir/'flow_tables.csv', list(common) + [
            'timestamp_utc','switch','flow_count','returncode','censored','error'])
        try:
            previous = proc_sample(pid); n = 0
            while not pause(1) and time.monotonic() < deadline:
                current = proc_sample(pid)
                cpu = 100*(current[1]-previous[1])/(current[0]-previous[0])
                snapshot = state()
                writer.writerow({**common, 'timestamp_utc':utc(), 'controller_pid':pid,
                    'cpu_percent_one_core':round(cpu,4), 'rss_mib':round(current[2]/2**20,4),
                    'managed_flowmods_sent':snapshot.get('managed_flowmods_sent',''),
                    'barrier_requests_sent':snapshot.get('barrier_requests_sent','')})
                f.flush(); previous = current
                if n % 10 == 0 and time.monotonic() < deadline - 3:
                    for switch in ('ps11','ps12','ps13'):
                        rc, text, err, censored = execute(None,
                            ['ovs-ofctl','-O','OpenFlow13','dump-flows',switch], deadline, 2,
                            mode_dir/f'flows_{n:04}_{switch}.txt')
                        count = sum('cookie=' in line for line in text.splitlines()) if rc == 0 else ''
                        flows.writerow({**common, 'timestamp_utc':utc(), 'switch':switch,
                            'flow_count':count, 'returncode':rc, 'censored':int(censored), 'error':err})
                        ff.flush()
                n += 1
        finally:
            f.close(); ff.close()

    counters_start = state()
    window = dict(**common, start_utc=utc(), duration_seconds=duration,
                  counters_start={k:counters_start.get(k) for k in
                    ('managed_flowmods_sent','barrier_requests_sent')})
    pool = ThreadPoolExecutor(max_workers=4)
    futures = [pool.submit(job) for job in (ping_worker, throughput_worker, scan_worker, load_worker)]
    count = 0
    try:
        while time.monotonic() < deadline - 3:
            for future in futures:
                if future.done(): future.result()
            before = state()
            client = (1, 2, 6, 7)[(count // 3) % 4]
            server, _, port, _ = SERVERS[count % 3]
            vip = before['vip'][server]; begin = utc()
            rc, text, err, censored = execute(net.get(f'pih{client}'),
                ['curl','-sS','-o','/dev/null','-w','%{http_code} %{time_total}',
                 '--connect-timeout','1','--max-time','2',f'http://{vip}:{port}/'],
                deadline, 3, mode_dir/f'http_{count:05}.txt')
            fields = text.strip().split()
            code = fields[0] if fields else '000'
            latency = float(fields[1])*1000 if len(fields)>1 else ''
            after = state()
            http.writerow({'timestamp_utc':utc(), **common, 'generation':before['generation'],
                'server':server,'vip':vip,'http_code':code,'latency_ms':latency,
                'success':int(rc==0 and code=='200'),'error':err,'client':f'h{client}',
                'request_start_utc':begin,'generation_after':after['generation'],
                'censored':int(censored),'returncode':rc})
            count += 1
            if count % 3 == 0: pause(.35)
        pause(deadline - time.monotonic())
    finally:
        stop.set()
        pool.shutdown(wait=True)
        window['end_utc'] = utc()
        try:
            counters_end = state()
            window['counters_end'] = {k:counters_end.get(k) for k in
                ('managed_flowmods_sent','barrier_requests_sent')}
        except Exception:
            pass
        save_json(mode_dir/'window.json', window)
    for future in futures:
        future.result()
    return count

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--check', action='store_true', help='Check dependencies only; no network changes')
    ap.add_argument('--smoke', action='store_true', help='35s static + 35s periodic instrumentation check')
    ap.add_argument('--duration', type=int, default=180, help='Equal seconds per mode; minimum 130')
    ap.add_argument('--repeats', type=int, default=3)
    ap.add_argument('--seed', type=int, default=20261102)
    args = ap.parse_args()
    dependency_check()
    if args.check: return
    if args.duration < 130 or args.repeats < 1:
        ap.error('--duration must be >=130 and --repeats >=1')
    if os.environ.get('PHASE1_VIP_REUSE_TEST') and not args.smoke:
        ap.error('Unset PHASE1_VIP_REUSE_TEST for research experiments')
    preflight()
    from mininet.net import Mininet
    from mininet.node import RemoteController, OVSSwitch
    from mininet.link import TCLink
    from mininet.log import setLogLevel
    setLogLevel('warning')
    OUT.mkdir(parents=True, exist_ok=True)
    session = OUT / datetime.now(timezone.utc).strftime('session_%Y%m%dT%H%M%S%fZ')
    session.mkdir(); STATE_DIR.mkdir()
    configs = [('static','static',0),('periodic_10s','periodic',10),
               ('periodic_30s','periodic',30),('periodic_60s','periodic',60)]
    modes = []
    rng = random.Random(args.seed)
    if args.smoke:
        modes = [('smoke_static','static',0,35),('smoke_10s','periodic',10,35)]
    else:
        for repeat in range(1,args.repeats+1):
            ordered = list(configs); rng.shuffle(ordered)
            modes.extend((f'{name}_r{repeat}', mode, interval, args.duration)
                         for name, mode, interval in ordered)
    metadata = {'version':VERSION,'started_utc':utc(),'arguments':vars(args),
        'platform':platform.platform(),'python':sys.version,'seed':args.seed,'schedule':modes,
        'logical_cpus':os.cpu_count(),'host_loadavg_start':list(os.getloadavg()),
        'host_mem_total_kib':int(re.search(r'MemTotal:\s+(\d+)',Path('/proc/meminfo').read_text())[1]),
        'client_mapping':'latest controller state per probe; discovery/distribution delay excluded',
        'load':'HTTP+ICMP+3s iperf every 17s+Nmap sweeps every 23s concurrently',
        'scanner_policy':'h5 can reach VIPs in both static and periodic modes',
        'vip_pool':'10.0.0.100-199; 100 candidates; three live VIPs',
        'cpu_convention':'100% is one CPU core; measured controller process only',
        'censoring':'Harness boundary-censored samples excluded from success/loss denominators',
        'capture':'Two dedicated Phase 1 interfaces; each capped at 10000 packets, snaplen 128',
        'source_sha256':{p.name:hashlib.sha256(p.read_bytes()).hexdigest()
            for p in (HERE/'run_phase1.py',HERE/'phase1_controller.py',HERE/'analyze_results.py')},
        'status':'running'}
    save_json(session/'metadata.json',metadata)
    for argv in (['nmap','--version'],['iperf3','--version'],['ovs-vsctl','--version'],['tc','-V']):
        try:
            result = subprocess.run(argv, capture_output=True, text=True, timeout=5)
            version_text = result.stdout + result.stderr
        except subprocess.TimeoutExpired:
            version_text = 'Version command timed out; dependency executable was found.'
        (session/(argv[0]+'_version.txt')).write_text(version_text)
    log = (session/'controller.log').open('w')
    env = {**os.environ, 'PHASE1_STATE_DIR':str(STATE_DIR),
           'PYTHONPATH':str(ROOT)+os.pathsep+os.environ.get('PYTHONPATH','')}
    controller = None; net = None; children = []; handles = []
    print('SESSION:',session,flush=True)
    try:
        controller = subprocess.Popen([str(RYU),'--ofp-listen-host','127.0.0.1',
            '--ofp-tcp-listen-port','6657',str(HERE/'phase1_controller.py')],
            cwd=ROOT,env=env,stdout=log,stderr=subprocess.STDOUT)
        time.sleep(1)
        if controller.poll() is not None: raise RuntimeError('Ryu startup failed')
        net = Mininet(topo=topology(),controller=None,switch=OVSSwitch,link=TCLink,
                      autoSetMacs=False,autoStaticArp=False)
        net.addController('pc0',controller=RemoteController,ip='127.0.0.1',port=6657)
        net.start()
        for i in range(1,9):
            host = net.get(f'pih{i}')
            for j in range(1,9):
                if i != j:
                    host.cmd(f'ip neigh replace 10.0.0.{j} lladdr 00:00:00:00:00:{j:02x} dev pih{i}-eth0 nud permanent')
        for server,i,http_port,iperf_port in SERVERS:
            for label, command in [('http',['python3','-m','http.server',str(http_port),'--bind',f'10.0.0.{i}']),
                                   ('iperf',['iperf3','-s','-B',f'10.0.0.{i}','-p',str(iperf_port)])]:
                handle = (session/f'{server}_{label}.log').open('w'); handles.append(handle)
                children.append(net.get(f'pih{i}').popen(command,stdout=handle,stderr=subprocess.STDOUT))
        wait_state(lambda s:s.get('ready') is True,30)
        time.sleep(.3)
        if any(child.poll() is not None for child in children):
            raise RuntimeError('An HTTP or iperf server exited; see server logs')
        for interface in ('ps11-eth1','ps12-eth3'):
            handle = (session/f'{interface}_tcpdump.log').open('w'); handles.append(handle)
            child = subprocess.Popen(['tcpdump','-i',interface,'-nn','-s','128','-U','-c','10000',
                '-w',str(session/f'{interface}.pcap'),
                'arp or icmp or (tcp and (port 8003 or port 8004 or port 8008))'],
                stdout=handle,stderr=subprocess.STDOUT)
            children.append(child)
        time.sleep(.3)
        if any(child.poll() is not None for child in children):
            raise RuntimeError('Server or tcpdump startup failed; see session logs')
        # Warmup validates all twelve legitimate HTTP paths and scanner access.
        save_json(CONTROL,{'run_id':'preflight','mode':'static','interval':0})
        wait_state(lambda s:s.get('run_id')=='preflight')
        checks = []
        for client in (1,2,6,7,5):
            for server,_,port,_ in SERVERS:
                rc,text,err,censored = execute(net.get(f'pih{client}'),
                    ['curl','-sS','-o','/dev/null','-w','%{http_code}',
                     '--connect-timeout','1','--max-time','2',f'http://{INITIAL[server]}:{port}/'],
                    time.monotonic()+4,3,session/'preflight'/f'h{client}_{server}.txt')
                checks.append({'client':client,'server':server,'success':rc==0 and text.strip()=='200'})
        save_json(session/'preflight.json',checks)
        if not all(c['success'] for c in checks):
            raise RuntimeError('Preflight HTTP/scanner access failed; no formal measurements started')
        print('PASS: 12 legitimate client/server paths and 3 scanner paths.',flush=True)
        columns = ['timestamp_utc','run_id','mode','interval_seconds','generation','server','vip',
                   'http_code','latency_ms','success','error','client','request_start_utc',
                   'generation_after','censored','returncode']
        f,http = csv_open(session/'http_samples.csv',columns)
        try:
            for run_id,mode,interval,duration in modes:
                save_json(CONTROL,{'run_id':run_id,'mode':mode,'interval':interval})
                wait_state(lambda s:s.get('run_id')==run_id and s.get('ready') and s.get('mode')==mode)
                print(f'RUN {run_id}: {duration}s, interval={interval}; all metrics active',flush=True)
                count = measure(net,controller.pid,session,run_id,mode,interval,duration,http)
                f.flush()
                print(f'DONE {run_id}: {count} HTTP requests',flush=True)
        finally:
            f.close()
        save_json(CONTROL,{'run_id':'stopped','mode':'static','interval':0})
        wait_state(lambda s:s.get('run_id')=='stopped' and s.get('mode')=='static')
        metadata['status'] = 'measurements_complete'
    except BaseException as exc:
        metadata['status'] = 'failed'; metadata['error'] = repr(exc)
        (session/'failure.txt').write_text(traceback.format_exc())
        raise
    finally:
        # Stop only processes and topology objects created by this runner.
        cleanup_errors = []
        for child in reversed(children):
            try:
                if child.poll() is None:
                    child.send_signal(signal.SIGINT)
                    try: child.wait(timeout=3)
                    except subprocess.TimeoutExpired: child.kill(); child.wait()
            except Exception as exc: cleanup_errors.append(repr(exc))
        if net is not None:
            try: net.stop()
            except Exception as exc: cleanup_errors.append(repr(exc))
        if controller is not None and controller.poll() is None:
            controller.terminate()
            try: controller.wait(timeout=5)
            except subprocess.TimeoutExpired: controller.kill(); controller.wait()
        log.close()
        for handle in handles: handle.close()
        if STATE_DIR.exists():
            for name,target in [('state.json','final_state.json'),('mutation_events.csv','mutation_events.csv')]:
                if (STATE_DIR/name).exists(): shutil.copy2(STATE_DIR/name,session/target)
            shutil.move(str(STATE_DIR),str(session/'runtime'))
        metadata['ended_utc'] = utc(); metadata['cleanup_errors'] = cleanup_errors
        metadata['host_loadavg_end'] = list(os.getloadavg())
        save_json(session/'metadata.json',metadata)
        print('Phase1 owned resources stopped; existing controllers/topologies untouched.',flush=True)
    subprocess.run([sys.executable,str(HERE/'analyze_results.py'),str(session)],check=True)
    if args.smoke:
        validation = json.loads((session/'validation.json').read_text())
        problems = []
        for run_id in ('smoke_static','smoke_10s'):
            value = validation['runs'].get(run_id,{})
            for field in ('ping_observations','completed_throughput_tests','controller_load_samples'):
                if not value.get(field): problems.append(run_id + ': missing ' + field)
        baseline = validation['runs'].get('smoke_static',{})
        if baseline.get('static_scanner_services_observed') != 3:
            problems.append('static scanner did not discover all three HTTP services')
        if not baseline.get('aged_endpoint_probes'):
            problems.append('static discovery-aging probes produced no completed observations')
        for interface, value in validation.get('captures',{}).items():
            if value.get('bytes',0) <= 24 or value.get('decode_returncode') != 0:
                problems.append('missing or unreadable capture: ' + interface)
        if problems:
            raise SystemExit('MEASUREMENTS SAVED; instrumentation needs attention: ' + '; '.join(problems))
        print('PASS: combined-metric smoke validation.',flush=True)
    print('SUCCESS: measurements and analysis saved to',session,flush=True)

if __name__ == '__main__':
    main()
