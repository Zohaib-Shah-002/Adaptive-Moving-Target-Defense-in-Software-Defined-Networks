"""Measurement parsing and ground-truth joins. Standard library only."""
import csv
import json
import math
from pathlib import Path
import re
import statistics

MACS = {'00:00:00:00:00:03':'h3', '00:00:00:00:00:04':'h4',
        '00:00:00:00:00:08':'h8'}


def csv_write(path, rows, fields=None):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if fields is None:
        fields = list(dict.fromkeys(key for row in rows for key in row))
    with path.open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def csv_read(path):
    with Path(path).open(newline='') as stream:
        return list(csv.DictReader(stream))


def mean(values):
    values = [float(v) for v in values if v is not None and v != '']
    return statistics.mean(values) if values else ''


def ratio(n, d):
    return 100*n/d if d else ''


def ping_parse(text):
    counts = re.search(r'(\d+) packets transmitted,\s*(\d+) (?:packets )?received', text)
    rtt = re.search(r'(?:rtt|round-trip) [^=]+ = ([\d.]+)/([\d.]+)/', text)
    return (int(counts[1]), int(counts[2]), float(rtt[2]) if rtt else None) if counts else (None, None, None)


def iperf_parse(text):
    try:
        obj = json.loads(text)
        if obj.get('error'):
            return None, str(obj['error'])
        received = obj['end']['sum_received']
        rate = float(received['bits_per_second'])/1e6
        if not math.isfinite(rate) or rate < 0:
            raise ValueError('Invalid receiver rate')
        return rate, ''
    except (ValueError, KeyError, TypeError) as exc:
        return None, 'Incomplete iperf3 JSON: '+str(exc)


def mapping_changes(events, run_id):
    begins = {}
    changes = []
    for event in events:
        if event.get('run_id') != run_id:
            continue
        if event['event'] == 'change_begin':
            begins[event['change_id']] = event
        elif event['event'] == 'change_end' and event['change_id'] in begins:
            begin = begins.pop(event['change_id'])
            if event['status'] != 'committed':
                raise ValueError('Failed mapping change in observed run')
            changes.append(dict(start=begin['monotonic'], end=event['monotonic'],
                                old=begin['old_vips'], new=event['vip']))
    if begins:
        raise ValueError('Unclosed mapping-change trace')
    return sorted(changes, key=lambda row: row['start'])


def classify_arp(probe, initial, changes):
    start = probe['sent_monotonic']
    end = probe['deadline_monotonic']
    target = probe['target_ip']
    mapping = dict(initial)
    for change in changes:
        affected = {value for host in mapping for value in
                    (change['old'][host], change['new'][host])
                    if change['old'][host] != change['new'][host]}
        if change['start'] <= end and change['end'] >= start and target in affected:
            return dict(classified=0, outcome='ambiguous_cutover', expected_host='',
                        replied=int(bool(probe['reply_macs'])))
        if change['end'] < start:
            mapping = dict(change['new'])
    host = next((h for h, vip in mapping.items() if vip == target), '')
    responded = bool(probe['reply_macs'])
    outcome = ('tp' if responded else 'fn') if host else ('fp' if responded else 'tn')
    return dict(classified=1, outcome=outcome, expected_host=host,
                replied=int(responded))


def discovery_summary(folder, run_id, initial, events):
    changes = mapping_changes(events, run_id)
    observations, by_sweep = [], {}
    for path in sorted((folder/'host_discovery').glob('arp_s*_b*.json')):
        if not re.fullmatch(r'arp_s[0-9]+_b[0-9]+\.json', path.name):
            continue
        raw = json.loads(path.read_text())
        if raw.get('protocol') != 'raw-arp-inventory-v1':
            raise ValueError('ARP raw worker format mismatch')
        # File stem is a stable public sweep/batch identifier.
        sweep = path.stem.split('_')[1]
        seen = by_sweep.setdefault(sweep, set())
        for probe in raw['rows']:
            for mac in probe['reply_macs']:
                if mac.lower() in MACS:
                    seen.add(MACS[mac.lower()])
            classification = classify_arp(probe, initial, changes)
            observations.append(dict(scan_id=sweep, target_ip=probe['target_ip'],
                sent_monotonic=probe['sent_monotonic'],
                deadline_monotonic=probe['deadline_monotonic'],
                first_reply_monotonic=probe['first_reply_monotonic'],
                reply_macs=json.dumps(probe['reply_macs']), **classification))
    counts = {key:sum(row['outcome'] == key for row in observations)
              for key in ('tp','fp','tn','fn','ambiguous_cutover')}
    classified = sum(counts[key] for key in ('tp','fp','tn','fn'))
    csv_write(folder/'host_discovery_observations.csv', observations)
    identities = [dict(scan_id=sweep, discovered_protected_identities=json.dumps(sorted(seen)),
                       discovered_count=len(seen), protected_count=3,
                       identity_recall_percent=100*len(seen)/3)
                  for sweep, seen in sorted(by_sweep.items())]
    csv_write(folder/'host_identity_recall.csv', identities)
    return dict(arp_probes=len(observations), host_discovery_tp=counts['tp'],
        host_discovery_fp=counts['fp'], host_discovery_tn=counts['tn'],
        host_discovery_fn=counts['fn'],
        host_discovery_ambiguous=counts['ambiguous_cutover'],
        host_discovery_precision_percent=ratio(counts['tp'], counts['tp']+counts['fp']),
        host_discovery_recall_percent=ratio(counts['tp'], counts['tp']+counts['fn']),
        host_discovery_accuracy_percent=ratio(counts['tp']+counts['tn'], classified),
        host_discovery_classified_coverage_percent=ratio(classified,len(observations)),
        mean_protected_mac_identity_recall_percent=mean(r['identity_recall_percent'] for r in identities))


def performance_summary(folder):
    pings, transfers = csv_read(folder/'ping_samples.csv'), csv_read(folder/'tcp_samples.csv')
    valid = [r for r in pings if r['parse_valid']=='1' and r['harness_timeout']=='0']
    tx = sum(int(r['transmitted']) for r in valid)
    rx = sum(int(r['received']) for r in valid)
    completed = [r for r in transfers if r['completed']=='1']
    return dict(icmp_probe_offers=len(pings), icmp_parsed_probes=len(valid),
        icmp_transmitted=tx, icmp_received=rx,
        icmp_packet_loss_percent=ratio(tx-rx,tx),
        mean_icmp_rtt_ms=mean(r['rtt_ms'] for r in valid),
        tcp_tests=len(transfers), tcp_completed=len(completed),
        tcp_completion_percent=ratio(len(completed),len(transfers)),
        mean_completed_tcp_receiver_mbps=mean(r['receiver_mbps'] for r in completed),
        tcp_busy_errors=sum('busy' in r['error'].lower() for r in transfers),
        max_ping_launch_delay_seconds=max((float(r['launch_delay_seconds']) for r in pings),default=0),
        max_tcp_launch_delay_seconds=max((float(r['launch_delay_seconds']) for r in transfers),default=0))


def audit_raw_performance(folder):
    """Reconcile parsed ping/TCP rows with original command output and metadata."""
    checks=0
    for row in csv_read(folder/'ping_samples.csv'):
        path=folder/'raw_ping'/('ping_%04d.txt'%int(row['probe_id']))
        meta=json.loads(path.with_suffix('.txt.meta.json').read_text())
        tx,rx,rtt=ping_parse(path.read_text())
        expected=dict(transmitted=tx,received=rx,rtt_ms=rtt,
                      returncode=meta['returncode'],harness_timeout=int(meta['harness_timeout']))
        if meta['command']!=['ping','-n','-c','1','-W','1',row['vip']]:
            raise ValueError('Ping command/target disagreement')
        for key,value in expected.items():
            valid=(row[key]=='') if value is None else row[key]!='' and abs(float(row[key])-value)<1e-7
            if not valid:raise ValueError('Raw ping disagreement: '+key)
            checks+=1
    pids=set()
    for row in csv_read(folder/'tcp_samples.csv'):
        prefix=folder/'raw_tcp'/('tcp_%03d'%int(row['test_id']))
        client=prefix.with_suffix('.client.json')
        client_meta=json.loads(client.with_suffix('.json.meta.json').read_text())
        server_meta=json.loads(prefix.with_suffix('.server.meta.json').read_text())
        client_rate,_=iperf_parse(client.read_text())
        server_rate,_=iperf_parse(prefix.with_suffix('.server.json').read_text())
        completed=int(client_meta['returncode']==0 and client_rate is not None and
                      server_meta['returncode']==0 and server_rate is not None)
        if completed!=int(row['completed']):
            raise ValueError('Raw TCP completion disagreement')
        if completed and abs(server_rate-float(row['receiver_mbps']))>1e-7:
            raise ValueError('Raw server receiver rate disagreement')
        if not completed and row['receiver_mbps']!='':
            raise ValueError('Failed transfer has an invented throughput value')
        if client_meta['command']!=['iperf3','-c',row['vip'],'-p','5201','-t','3','-J','--connect-timeout','1000']:
            raise ValueError('TCP client command/target disagreement')
        expected_server=['iperf3','-s','-1','-J','-B','10.0.0.'+row['server'][1:],'-p','5201']
        if server_meta['command']!=expected_server or int(row['server_pid'])!=server_meta['pid']:
            raise ValueError('Server command/PID disagreement')
        listener=prefix.with_suffix('.listener.txt').read_text()
        pid=server_meta['pid']
        if (':5201' not in listener or
            not ('pid=%s,'%pid in listener or 'pid=%s)'%pid in listener) or
            not server_meta['listener_verified']):
            raise ValueError('Owned receiver listener evidence missing')
        if pid in pids:raise ValueError('Receiver process was reused within one trial')
        pids.add(pid)
        checks+=6
    return checks


def detector_summary(episodes):
    counts = dict(tp=0, fp=0, tn=0, fn=0)
    for row in episodes:
        positive, detected = bool(row['label_attack']), bool(row['alert_count'])
        key = ('tp' if detected else 'fn') if positive else ('fp' if detected else 'tn')
        row['outcome'] = key
        counts[key] += 1
    counts.update(precision_percent=ratio(counts['tp'],counts['tp']+counts['fp']),
                  recall_percent=ratio(counts['tp'],counts['tp']+counts['fn']),
                  false_positive_rate_percent=ratio(counts['fp'],counts['fp']+counts['tn']),
                  accuracy_percent=ratio(counts['tp']+counts['tn'],len(episodes)),
                  mean_detected_attack_delay_seconds=mean(r['detection_delay_seconds']
                    for r in episodes if r['label_attack'] and r['alert_count']))
    return counts


def detector_episode_from_raw(folder,config,trace):
    """Episode-level ground truth is kept in evaluator metadata, never policy input."""
    stimulus=json.loads((folder/'stimulus.json').read_text())
    if stimulus['errors'] or not stimulus['records']:
        raise ValueError('Detector stimulus did not complete')
    recorded=json.loads((folder/'configuration.json').read_text())
    window=json.loads((folder/'window.json').read_text())
    start=recorded['measurement_start_monotonic']
    onset=stimulus['records'][0]['started_monotonic']
    ingress={1:(41,2),5:(43,4),7:(41,4)}[config['stimulus_host']]
    lower=onset if config['label_attack'] else start
    alerts=[e for e in trace if e.get('run_id')==config['run_id'] and
        e['event']=='detector_alert' and (e['dpid'],e['in_port'])==ingress and
        lower<=e['monotonic']<=start+config['duration']]
    http=csv_read(folder/'fixture_http.csv')
    return dict(run_id=config['run_id'],configuration=config['configuration'],repeat=config['repeat'],
        label_attack=config['label_attack'],stimulus_host=config['stimulus_host'],
        threshold=config['threshold'],window_seconds=config['window'],alert_count=len(alerts),
        detection_delay_seconds=alerts[0]['monotonic']-onset if alerts and config['label_attack'] else '',
        http_requests=len(http),http_successes=sum(r['success']=='1' for r in http),
        generation_changes=window['after']['generation']-window['before']['generation'])
