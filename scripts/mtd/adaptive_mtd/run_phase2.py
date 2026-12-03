"""Independent Phase 2A instrumentation smoke test; no historical results changed.

--check is read-only and does not require sudo. --smoke creates only p2cs41/32/33,
p2ch1..8, controller port 6660 and a new results/phase2_comparison_v1 session.
This is a correctness test, not a publication comparison or proof of improvement.
"""
import argparse
import ast
import csv
import hashlib
import importlib.util
import json
import os
import platform
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUT = ROOT / 'results/phase2_comparison_v1'
RYU = ROOT / '.venv-ryu310/bin/ryu-manager'
RYU_PYTHON = ROOT / '.venv-ryu310/bin/python'
PORT = 6660
SWITCHES = ('p2cs41', 'p2cs42', 'p2cs43')
SERVERS = (('h3', 3, 8003), ('h4', 4, 8004), ('h8', 8, 8008))
INITIAL = {'h3': '10.0.0.103', 'h4': '10.0.0.104', 'h8': '10.0.0.108'}

def utc():
    return datetime.now(timezone.utc).isoformat()

def save_json(path, data):
    temp = path.with_suffix('.tmp')
    temp.write_text(json.dumps(data, indent=2) + '\n')
    os.replace(temp, path)

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def command(argv, timeout=10):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)

def dependencies():
    for tool in ('ovs-vsctl', 'ovs-ofctl', 'curl', 'nmap', 'tc', 'ip'):
        path = shutil.which(tool)
        if not path:
            raise RuntimeError('Missing executable: ' + tool)
        print(tool + ': ' + path, flush=True)
    if importlib.util.find_spec('mininet') is None:
        raise RuntimeError('System-Python Mininet module missing')
    if not RYU.is_file() or not RYU_PYTHON.is_file():
        raise RuntimeError('Known working .venv-ryu310 environment not found under project root')
    for path in HERE.glob('*.py'):
        ast.parse(path.read_text(), filename=str(path))
    code = "from ryu.ofproto import ofproto_v1_3_parser as p; b=bytearray(); p.OFPMatch(eth_type=0x800,ip_proto=6,tcp_flags=(2,18)).serialize(b,0); print('PASS: Ryu SYN flag-match serialization')"
    result = command([str(RYU_PYTHON), '-c', code], timeout=20)
    if result.returncode:
        raise RuntimeError('Ryu flag-match check failed: ' + result.stderr[-1800:])
    print(result.stdout.strip())
    result = command([sys.executable, str(HERE / 'test_selective_policy.py')])
    if result.returncode:
        raise RuntimeError('Offline policy tests failed: ' + result.stdout + result.stderr)
    print(result.stdout.strip())
    print('PASS: dependencies, syntax and offline checks; no network changes.', flush=True)

def preflight():
    if os.geteuid() != 0:
        raise RuntimeError('Use sudo /usr/bin/python3 for --smoke')
    with socket.socket() as sock:
        if sock.connect_ex(('127.0.0.1', PORT)) == 0:
            raise RuntimeError('Dedicated controller port 6660 is already in use')
    for switch in SWITCHES:
        result = command(['ovs-vsctl', 'br-exists', switch])
        if result.returncode != 2:
            raise RuntimeError('Cannot claim unused bridge ' + switch + ': ' + result.stderr)
    for index in range(1, 9):
        if Path('/sys/class/net/p2ch%d-eth0' % index).exists():
            raise RuntimeError('Existing Phase 2 host interface; inspect the active run')
    bridges = command(['ovs-vsctl', '--format=json', '--columns=name,datapath_id', 'list', 'Bridge'])
    if bridges.returncode:
        raise RuntimeError('Cannot inspect existing OVS datapath identities')
    value = json.loads(bridges.stdout)
    for row in value['data']:
        for item in row:
            candidates = item[1] if isinstance(item, list) and item and (item[0] == 'set') else [item]
            if any((isinstance(dpid, str) and dpid.lower() in ('0000000000000029', '000000000000002a', '000000000000002b') for dpid in candidates)):
                raise RuntimeError('An existing bridge already uses a Phase 2 datapath ID')

def topology():
    from mininet.topo import Topo

    class Phase2Topology(Topo):

        def build(self):
            cfg = dict(bw=100, delay='2ms', loss=0, use_htb=True)
            for dpid in (41, 42, 43):
                self.addSwitch('p2cs%d' % dpid, dpid='%016x' % dpid, protocols='OpenFlow13', failMode='secure')
            for index in range(1, 9):
                self.addHost('p2ch%d' % index, ip='10.0.0.%d/24' % index, mac='00:00:00:00:00:%02x' % index)
            for a, b in [('p2cs41', 'p2cs42'), ('p2cs42', 'p2cs43'), ('p2ch1', 'p2cs41'), ('p2ch2', 'p2cs41'), ('p2ch6', 'p2cs43'), ('p2ch7', 'p2cs41'), ('p2ch3', 'p2cs42'), ('p2ch4', 'p2cs42'), ('p2ch8', 'p2cs43'), ('p2ch5', 'p2cs43')]:
                self.addLink(a, b, **cfg)
    return Phase2Topology()

def state(path):
    value = json.loads(path.read_text())
    if value.get('last_error') or value.get('of_errors'):
        raise RuntimeError('Controller halted: ' + str(value.get('last_error') or value['of_errors']))
    return value

def wait_state(path, process, predicate, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError('Ryu exited; inspect controller.log')
        if path.is_file():
            value = state(path)
            if predicate(value):
                return value
        time.sleep(0.1)
    raise RuntimeError('Controller-state timeout')

def execute(host, argv, prefix, timeout):
    started = utc()
    process = host.popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env={**os.environ, 'LC_ALL': 'C'})
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        process.kill()
        stdout, stderr = process.communicate()
    except BaseException:
        process.kill()
        process.communicate()
        raise
    text, error = (stdout.decode(errors='replace'), stderr.decode(errors='replace'))
    prefix.parent.mkdir(parents=True, exist_ok=True)
    prefix.write_text(text)
    save_json(prefix.with_suffix(prefix.suffix + '.meta.json'), {'command': argv, 'started_utc': started, 'ended_utc': utc(), 'returncode': process.returncode, 'stderr': error, 'harness_timeout': timed_out})
    return (process.returncode, text, error)

def smoke_window(net, process, runtime, session, config, seconds, scans=()):
    save_json(runtime / 'control.json', config)
    before = wait_state(runtime / 'state.json', process, lambda s: s.get('ready') and s.get('run_id') == config['run_id'])
    folder = session / config['run_id']
    folder.mkdir()
    stop = threading.Event()
    failures = []
    samples = []
    started, deadline = (time.monotonic(), time.monotonic() + seconds)
    last_ticks, last_cpu, load = (None, None, [])
    print('RUN %s: %ss; scripted_target_scans=%s' % (config['run_id'], seconds, len(scans)), flush=True)

    def scanning():
        try:
            for index, (scan_at, host) in enumerate(scans):
                if stop.wait(max(0, started + scan_at - time.monotonic())):
                    return
                current = state(runtime / 'state.json')
                vip = current['vip'][host]
                inactive = ['10.0.0.%s' % number for number in range(100, 200) if '10.0.0.%s' % number not in current['vip'].values()][:12]
                save_json(folder / ('scripted_scan_%s.json' % index), {'purpose': 'ground-truth instrumentation stimulus, not security-effect measurement', 'target_host': host, 'target_vip': vip, 'inactive_destinations': inactive, 'scheduled_offset_seconds': scan_at, 'actual_offset_seconds': time.monotonic() - started})
                rc, text, error = execute(net.get('p2ch5'), ['nmap', '-n', '--unprivileged', '-Pn', '-sT', '-p', '8003,8004,8008', '--max-retries', '0', '--initial-rtt-timeout', '200ms', '--max-rtt-timeout', '500ms', '--host-timeout', '4s', '--min-hostgroup', '100', '--max-parallelism', '100', '-oX', '-', vip] + inactive, folder / ('nmap_%s.xml' % index), 12)
                if rc:
                    raise RuntimeError('Smoke scanner failed: ' + error)
                import xml.etree.ElementTree as ET
                ET.fromstring(text)
        except Exception as exc:
            failures.append(str(exc))
    thread = threading.Thread(target=scanning)
    thread.start()
    try:
        number = 0
        while time.monotonic() < deadline - 2.2:
            current = state(runtime / 'state.json')
            server, _, port = SERVERS[number % 3]
            vip = current['vip'][server]
            rc, text, error = execute(net.get('p2ch1'), ['curl', '-sS', '-o', '/dev/null', '-w', '%{http_code} %{time_total}', '--connect-timeout', '1', '--max-time', '2', 'http://%s:%s/' % (vip, port)], folder / ('http_%04d.txt' % number), 3)
            parts = text.strip().split()
            samples.append({'run_id': config['run_id'], 'timestamp_utc': utc(), 'server': server, 'vip': vip, 'generation': current['generation'], 'returncode': rc, 'http_code': parts[0] if parts else '000', 'success': int(rc == 0 and bool(parts) and (parts[0] == '200')), 'successful_latency_ms': float(parts[1]) * 1000 if rc == 0 and len(parts) == 2 and (parts[0] == '200') else '', 'error': error})
            number += 1
            now = time.monotonic()
            proc = Path('/proc/%s' % process.pid)
            raw = (proc / 'stat').read_text().rsplit(')', 1)[1].split()
            ticks = int(raw[11]) + int(raw[12])
            rss = int((proc / 'statm').read_text().split()[1]) * os.sysconf('SC_PAGE_SIZE') / 1024 ** 2
            cpu = 100 * (ticks - last_ticks) / os.sysconf('SC_CLK_TCK') / (now - last_cpu) if last_cpu is not None else ''
            load.append({'timestamp_utc': utc(), 'cpu_percent_one_core': cpu, 'rss_mib': rss})
            last_ticks, last_cpu = (ticks, now)
            stop.wait(0.25)
        stop.wait(max(0, deadline - time.monotonic()))
    finally:
        stop.set()
        thread.join(timeout=15)
        if thread.is_alive():
            raise RuntimeError('Scanner thread did not stop')
    if failures:
        raise RuntimeError('; '.join(failures))
    after = state(runtime / 'state.json')
    for filename, rows in (('http_samples.csv', samples), ('controller_load.csv', load)):
        with (folder / filename).open('w', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
    save_json(folder / 'window.json', {'configuration': config, 'before': before, 'after': after, 'elapsed_seconds': time.monotonic() - started, 'scope': 'instrumentation smoke, not a formal comparison'})
    for switch in SWITCHES:
        result = command(['ovs-ofctl', '-O', 'OpenFlow13', 'dump-flows', switch])
        (folder / (switch + '_flows.txt')).write_text(result.stdout + result.stderr)
        if result.returncode:
            raise RuntimeError('Flow snapshot failed')
    result = {'run_id': config['run_id'], 'requests': len(samples), 'http_successes': sum((r['success'] for r in samples)), 'generation_changes': after['generation'] - before['generation'], 'alerts': after['policy']['alerts'], 'syn_seen': after['policy']['syn_seen']}
    result['arp_seen'] = after['policy']['arp_requests_seen']
    result['changed_hosts'] = sorted((host for host in INITIAL if before['vip'][host] != after['vip'][host]))
    result['scan_host_changes'] = after['policy']['scan_host_changes']
    result['budget_deferred_hosts'] = after['policy']['budget_deferred_hosts']
    print('DONE:', result, flush=True)
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--check', action='store_true')
    choice.add_argument('--smoke', action='store_true')
    args = parser.parse_args()
    dependencies()
    if args.check:
        return
    if os.environ.get('PHASE1_VIP_REUSE_TEST'):
        raise RuntimeError('Unset PHASE1_VIP_REUSE_TEST before a Phase 2 smoke run')
    preflight()
    from mininet.net import Mininet
    from mininet.node import RemoteController, OVSSwitch
    from mininet.link import TCLink
    from mininet.log import setLogLevel
    setLogLevel('warning')
    OUT.mkdir(parents=True, exist_ok=True)
    session = OUT / datetime.now(timezone.utc).strftime('smoke_%Y%m%dT%H%M%S%fZ')
    runtime = session / 'runtime'
    runtime.mkdir(parents=True)
    metadata = {'version': 'phase2-comparison-v1', 'started_utc': utc(), 'platform': platform.platform(), 'python': sys.version, 'purpose': 'instrumentation validation, not proof of superiority', 'port': PORT, 'switches': SWITCHES, 'source_sha256': {p.name: sha(p) for p in HERE.glob('*.py')}, 'status': 'running', 'historical_phase1_results_unchanged': True}
    save_json(session / 'metadata.json', metadata)
    print('SESSION:', session, flush=True)
    net, controller, children, handles, result_rows = (None, None, [], [], [])
    log = (session / 'controller.log').open('w')
    try:
        environment = {**os.environ, 'PHASE2_STATE_DIR': str(runtime), 'PYTHONPATH': str(HERE) + os.pathsep + os.environ.get('PYTHONPATH', '')}
        controller = subprocess.Popen([str(RYU), '--ofp-listen-host', '127.0.0.1', '--ofp-tcp-listen-port', str(PORT), str(HERE / 'phase2_controller.py')], env=environment, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
        net = Mininet(topo=topology(), controller=None, switch=OVSSwitch, link=TCLink, autoSetMacs=False, autoStaticArp=False)
        net.addController('p2cc0', controller=RemoteController, ip='127.0.0.1', port=PORT)
        net.start()
        for index in range(1, 9):
            host = net.get('p2ch%d' % index)
            for peer in range(1, 9):
                if peer == index:
                    continue
                rc, text, error = execute(host, ['ip', 'neigh', 'replace', '10.0.0.%d' % peer, 'lladdr', '00:00:00:00:00:%02x' % peer, 'dev', 'p2ch%d-eth0' % index, 'nud', 'permanent'], session / 'preflight' / ('neighbour_%s_%s.txt' % (index, peer)), 3)
                if rc:
                    raise RuntimeError('Real-neighbour setup failed: ' + error)
        for server, index, port in SERVERS:
            handle = (session / (server + '_http.log')).open('w')
            handles.append(handle)
            children.append(net.get('p2ch%d' % index).popen(['/usr/bin/python3', '-m', 'http.server', str(port), '--bind', '10.0.0.%d' % index], stdout=handle, stderr=subprocess.STDOUT))
        wait_state(runtime / 'state.json', controller, lambda s: s.get('ready'), 30)
        time.sleep(0.3)
        if any((child.poll() is not None for child in children)):
            raise RuntimeError('An HTTP service exited; inspect server logs')
        for client in (1, 2, 5, 6, 7):
            for server, index, port in SERVERS:
                rc, text, error = execute(net.get('p2ch%d' % client), ['curl', '-sS', '-o', '/dev/null', '-w', '%{http_code}', '--connect-timeout', '1', '--max-time', '2', 'http://%s:%s/' % (INITIAL[server], port)], session / 'preflight' / ('h%s_%s.txt' % (client, server)), 3)
                if rc or text.strip() != '200':
                    raise RuntimeError('Preflight path failed h%s -> %s: %s' % (client, server, error))
        configs = [({'run_id': 'benign_detector', 'mode': 'selective', 'interval': 60, 'cooldown': 5, 'telemetry': True}, 16, ()), ({'run_id': 'scan_observe_only', 'mode': 'observe', 'interval': 60, 'cooldown': 5, 'telemetry': True}, 22, ((7, 'h4'),)), ({'run_id': 'scan_selective_budget', 'mode': 'selective', 'interval': 60, 'cooldown': 5, 'budget': 1, 'budget_window': 30, 'telemetry': True}, 30, ((7, 'h4'), (16, 'h3'))), ({'run_id': 'timer_fallback', 'mode': 'selective', 'interval': 10, 'cooldown': 2, 'telemetry': True}, 14, ())]
        for config, seconds, scans in configs:
            result_rows.append(smoke_window(net, controller, runtime, session, config, seconds, scans))
        detections = list(csv.DictReader((runtime / 'detection_events.csv').open()))
        decisions = list(csv.DictReader((runtime / 'mutation_decisions.csv').open()))
        evidence = list(csv.DictReader((runtime / 'target_evidence.csv').open()))
        selective_decisions = [row for row in decisions if row['run_id'] == 'scan_selective_budget']
        expected_host_rules = {}
        for server, dpid in (('h3', 42), ('h4', 42), ('h8', 43)):
            expected_host_rules[server] = sum((2 * (abs(client - dpid) + 1) for client in (43, 41, 41, 43, 41)))
        checks = {'benign_no_alerts': result_rows[0]['alerts'] == 0, 'benign_no_early_mutation': result_rows[0]['generation_changes'] == 0, 'observe_detected_scanning': result_rows[1]['alerts'] >= 1, 'observe_did_not_mutate': result_rows[1]['generation_changes'] == 0, 'selective_scan_trigger_committed': any((r['reason'] == 'scan_selective' and r['status'] == 'COMMITTED' for r in selective_decisions)), 'selective_alert_at_real_scanner_edge': any((r['run_id'] == 'scan_selective_budget' and r['dpid'] == '43' and (r['in_port'] == '4') for r in detections)), 'only_h4_changed_in_selective_window': result_rows[2]['changed_hosts'] == ['h4'], 'one_scan_host_change_with_budget_one': result_rows[2]['scan_host_changes'] == 1 and len(selective_decisions) == 1, 'later_h3_scan_evidence_recorded': any((r['run_id'] == 'scan_selective_budget' and r['server'] == 'h3' for r in evidence)), 'later_h3_change_deferred_by_budget': 'h3' in result_rows[2]['budget_deferred_hosts'], 'selective_flowmods_match_selected_hosts': all((int(r['flowmods_sent']) == 2 * sum((expected_host_rules[h] for h in json.loads(r['selected_hosts']))) for r in decisions)), 'timer_fallback_committed': any((r['run_id'] == 'timer_fallback' and r['reason'] == 'maximum_interval' and (r['status'] == 'COMMITTED') for r in decisions)), 'fallback_refreshed_all_three_hosts': result_rows[3]['changed_hosts'] == sorted(INITIAL), 'every_server_reached_in_each_window': all((any((r['server'] == server and r['success'] == '1' for r in csv.DictReader((session / config['run_id'] / 'http_samples.csv').open()))) for config, _, _ in configs for server, _, _ in SERVERS)), 'no_failed_mutations': all((r['status'] == 'COMMITTED' for r in decisions))}
        save_json(session / 'smoke_validation.json', {'checks': checks, 'passed': all(checks.values()), 'windows': result_rows, 'note': 'Known target VIPs are used only for scripted instrumentation assertions. This is not a security-effectiveness trial; the policy does not receive workload labels or scanner identity.'})
        if not all(checks.values()):
            raise RuntimeError('Smoke validation failed: ' + json.dumps(checks))
        save_json(runtime / 'control.json', {'run_id': 'stopped', 'mode': 'static', 'telemetry': False})
        wait_state(runtime / 'state.json', controller, lambda s: s.get('run_id') == 'stopped')
        metadata['status'] = 'smoke_passed'
    except BaseException as exc:
        metadata['status'] = 'failed'
        metadata['error'] = repr(exc)
        (session / 'failure.txt').write_text(traceback.format_exc())
        raise
    finally:
        errors = []
        for child in reversed(children):
            try:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
            except Exception as exc:
                errors.append(repr(exc))
        if net is not None:
            try:
                net.stop()
            except Exception as exc:
                errors.append(repr(exc))
        if controller is not None and controller.poll() is None:
            controller.terminate()
            try:
                controller.wait(timeout=5)
            except subprocess.TimeoutExpired:
                controller.kill()
                controller.wait()
        for handle in handles:
            handle.close()
        log.close()
        metadata['cleanup_errors'] = errors
        metadata['ended_utc'] = utc()
        save_json(session / 'metadata.json', metadata)
        print("Stopped only this runner's Phase 2 resources; saved evidence:", session, flush=True)
    if errors:
        raise RuntimeError('Cleanup needs review: ' + str(errors))
    print('PASS: Phase 2A instrumentation smoke. No claim of measured improvement yet.', flush=True)
if __name__ == '__main__':
    main()
