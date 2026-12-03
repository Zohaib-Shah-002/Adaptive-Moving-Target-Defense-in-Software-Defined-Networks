#!/usr/bin/env python3
"""Analyze Phase 1 measurements without synthesizing missing observations."""
import argparse
import csv
import json
import math
import statistics
from collections import defaultdict
from datetime import datetime
from pathlib import Path

VERSION = 'phase1-all-metrics-v1'

def rows(path):
    if not path.is_file(): return []
    with path.open(newline='') as f: return list(csv.DictReader(f))

def valid(row):
    return row.get('censored','0') == '0'

def mean(values):
    values = list(values)
    return round(statistics.mean(values),5) if values else ''

def percent(a,b):
    return round(100*a/b,5) if b else ''

def write_csv(path, data, empty_header=('run_id',)):
    with path.open('w',newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(data[0]) if data else empty_header)
        writer.writeheader(); writer.writerows(data)

def summarize(folder):
    http = rows(folder/'http_samples.csv')
    events = rows(folder/'mutation_events.csv')
    grouped = defaultdict(list)
    for row in http: grouped[row['run_id']].append(row)
    results = []; per_server = []; validation = {'version':VERSION,'runs':{},'limitations':[
        'Latest-state lookup models a legitimate-client mapping oracle; distribution delay is excluded.',
        'Ping loss measures single-echo probes directed to the latest published VIP, not a persistent old target.',
        'Throughput means use completed iperf JSON results; failed/timeout tests are separately counted.',
        'Nmap discovery and five-second aging are separate metrics; rapid scans may still discover all live VIPs.',
        'Concurrent offered traffic and probe schedule are held consistent across configurations.',
        'Captures are bounded diagnostic samples, not complete traffic histories.',
        'A COMMITTED event alone does not establish successful service delivery.'
    ]}
    for run_id, all_http in grouped.items():
        sample = all_http[0]; mode_dir = folder/'raw'/run_id
        window_file = mode_dir/'window.json'
        window = json.loads(window_file.read_text()) if window_file.exists() else {}
        begin = datetime.fromisoformat(window['start_utc']).timestamp() if window else -math.inf
        end = datetime.fromisoformat(window['end_utc']).timestamp() if window else math.inf
        committed_all = [e for e in events if e['run_id']==run_id and e['status']=='COMMITTED']
        committed = [e for e in committed_all if begin <= float(e['timestamp']) <= end]
        failed_mutations = [e for e in events if e['run_id']==run_id and e['status']=='FAILED']
        samples = [r for r in all_http if valid(r)]
        success = [r for r in samples if r['success']=='1']
        ping_all = rows(mode_dir/'ping.csv')
        ping = [r for r in ping_all if valid(r) and r['transmitted']!='']
        tx = sum(int(r['transmitted']) for r in ping)
        rx = sum(int(r['received']) for r in ping)
        iperf_all = rows(mode_dir/'throughput.csv')
        iperf = [r for r in iperf_all if valid(r)]
        iperf_good = [r for r in iperf if r['receiver_mbps']!='']
        scans_all = rows(mode_dir/'scans.csv')
        scans = [r for r in scans_all if valid(r) and r['returncode']=='0' and not r['error']]
        arp = [r for r in scans if r['kind']=='arp_discovery']
        tcp = [r for r in scans if r['kind']=='tcp_service_scan']
        aged = [r for r in rows(mode_dir/'scan_aging.csv') if valid(r)]
        aged_good = sum(r['success']=='1' for r in aged)
        load = rows(mode_dir/'controller_load.csv')
        flow = [r for r in rows(mode_dir/'flow_tables.csv') if valid(r) and r['flow_count']!='']
        flow_counts = defaultdict(list)
        for r in flow: flow_counts[r['switch']].append(float(r['flow_count']))
        row = {'run_id':run_id,'mode':sample['mode'],'interval_seconds':sample['interval_seconds'],
            'duration_seconds':window.get('duration_seconds',''),
            'requests':len(samples),'successes':len(success),
            'http_censored':len(all_http)-len(samples),
            'availability_percent':percent(len(success),len(samples)),
            'mean_success_latency_ms':mean(float(r['latency_ms']) for r in success if r['latency_ms']),
            'mutation_count':len(committed), 'mutation_failures':len(failed_mutations),
            'mean_observed_inter_mutation_seconds':mean(
                float(b['timestamp'])-float(a['timestamp'])
                for a,b in zip(committed,committed[1:])),
            'commits_outside_recorded_window':len(committed_all)-len(committed),
            'mean_mutation_ms':mean(float(e['duration_ms']) for e in committed),
            'ping_transmitted':tx,'ping_received':rx,'packet_loss_percent':percent(tx-rx,tx),
            'mean_ping_rtt_ms':mean(float(r['rtt_ms']) for r in ping if r['rtt_ms']),
            'ping_unparsed_or_censored':len(ping_all)-len(ping),
            'throughput_tests':len(iperf),'throughput_completed':len(iperf_good),
            'throughput_failed':len(iperf)-len(iperf_good),
            'throughput_censored':len(iperf_all)-len(iperf),
            'mean_completed_tcp_receiver_mbps':mean(float(r['receiver_mbps']) for r in iperf_good),
            'arp_scans_completed':len(arp),
            'mean_arp_hosts_found':mean(len(json.loads(r['hosts'])) for r in arp),
            'tcp_scans_completed':len(tcp),
            'scan_errors_or_censored':len(scans_all)-len(scans),
            'mean_services_found':mean(len(json.loads(r['open_endpoints'])) for r in tcp),
            'mean_tcp_scan_seconds':mean(float(r['elapsed_seconds']) for r in tcp),
            'mean_service_results_valid_at_scan_end':mean(len(json.loads(r['valid_at_end'])) for r in tcp),
            'aged_endpoint_probes':len(aged),'aged_endpoint_successes':aged_good,
            'aged_endpoint_reachability_percent':percent(aged_good,len(aged)),
            'mean_actual_probe_age_seconds':mean(float(r['age_seconds']) for r in aged),
            'mean_controller_cpu_percent_one_core':mean(float(r['cpu_percent_one_core']) for r in load),
            'mean_controller_rss_mib':mean(float(r['rss_mib']) for r in load),
            'mean_total_flow_entries':sum(statistics.mean(v) for v in flow_counts.values()) if flow_counts else '',
            'managed_flowmod_counter_delta':window['counters_end']['managed_flowmods_sent']-window['counters_start']['managed_flowmods_sent']
                if window.get('counters_end',{}).get('managed_flowmods_sent') is not None else '',
            'barrier_request_counter_delta':window['counters_end']['barrier_requests_sent']-window['counters_start']['barrier_requests_sent']
                if window.get('counters_end',{}).get('barrier_requests_sent') is not None else ''}
        results.append(row)
        coverage = []
        for event in committed:
            mapping = json.loads(event['new_vips'])
            reached = [server for server,vip in mapping.items() if any(
                r['generation']==event['generation'] and r['server']==server
                and r['vip']==vip and r['success']=='1' for r in samples)]
            coverage.append({'generation':event['generation'],'new_vips':mapping,
                             'servers_with_successful_http':reached})
        validation['runs'][run_id] = {
            'generation_connectivity':coverage,'mutation_failures':len(failed_mutations),
            'static_scanner_services_observed':max((len(json.loads(r['open_endpoints'])) for r in tcp),default=None),
            'ping_observations':len(ping),'completed_throughput_tests':len(iperf_good),
            'aged_endpoint_probes':len(aged),
            'controller_load_samples':len(load),
            'missing_data_is_not_zero':True}
        for client in ('h1','h2','h6','h7'):
            for server in ('h3','h4','h8'):
                selected = [r for r in samples if r.get('client','h1')==client and r['server']==server]
                if selected:
                    per_server.append({'run_id':run_id,'client':client,'server':server,
                        'requests':len(selected),'successes':sum(r['success']=='1' for r in selected)})
    write_csv(folder/'summary.csv',results)
    write_csv(folder/'http_by_client_server.csv',per_server)
    configs = defaultdict(list)
    for row in results: configs[(row['mode'],row['interval_seconds'])].append(row)
    repeated = []
    metrics = ('availability_percent','mean_success_latency_ms','mean_mutation_ms',
               'packet_loss_percent','mean_ping_rtt_ms','mean_completed_tcp_receiver_mbps',
               'mean_services_found','mean_tcp_scan_seconds','aged_endpoint_reachability_percent',
               'mean_controller_cpu_percent_one_core','mean_controller_rss_mib','mean_total_flow_entries')
    for (mode,interval), group in configs.items():
        for field in metrics:
            values = [float(r[field]) for r in group if r[field]!='']
            repeated.append({'mode':mode,'interval_seconds':interval,'metric':field,
                'valid_trials':len(values),'mean':mean(values),
                'sample_stddev':statistics.stdev(values) if len(values)>1 else ''})
    write_csv(folder/'configuration_summary.csv',repeated)
    capture = {}
    import subprocess
    for interface in ('ps11-eth1','ps12-eth3'):
        p = folder/(interface+'.pcap')
        capture[interface] = {'exists':p.exists(),'bytes':p.stat().st_size if p.exists() else 0}
        if p.is_file() and p.stat().st_size > 24:
            result = subprocess.run(['tcpdump','-nn','-r',str(p),'-c','60'],
                                    capture_output=True,text=True,timeout=8)
            (folder/(interface+'_capture_excerpt.txt')).write_text(result.stdout+result.stderr)
            capture[interface]['decode_returncode'] = result.returncode
    validation['captures'] = capture
    final_state = folder/'final_state.json'
    if final_state.exists():
        final = json.loads(final_state.read_text())
        validation['final_controller_state'] = final
        validation['controller_errors_recorded'] = final.get('of_errors',[])
    validation['claims'] = {
        'plots_are_measured_data_only':True,
        'captured_translation_requires_review_of_paired_capture_excerpts':True,
        'all_professor_objectives_complete':False}
    (folder/'validation.json').write_text(json.dumps(validation,indent=2))
    plot(folder,results)
    for row in results:
        print({k:row[k] for k in ('run_id','requests','availability_percent','packet_loss_percent',
            'mean_completed_tcp_receiver_mbps','tcp_scans_completed','mean_services_found',
            'aged_endpoint_reachability_percent','mutation_count')})
    print('Summary, configuration statistics, validation and plots:',folder)
    return results,validation

def plot(folder, results):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    fields = [
        ('availability_percent','HTTP availability (%)','availability.png'),
        ('mean_success_latency_ms','Mean successful HTTP latency (ms)','latency.png'),
        ('mutation_count','Completed mutations','mutations.png'),
        ('mean_mutation_ms','Mean mutation execution time (ms)','mutation_time.png'),
        ('packet_loss_percent','ICMP packet loss (%)','packet_loss.png'),
        ('mean_completed_tcp_receiver_mbps','Mean completed TCP receiver throughput (Mbps)','throughput.png'),
        ('mean_services_found','Mean HTTP services found per completed TCP sweep','reconnaissance.png'),
        ('aged_endpoint_reachability_percent','Discovered endpoint reachability after aging (%)','scan_aging.png'),
        ('mean_controller_cpu_percent_one_core','Controller CPU (% of one core)','controller_cpu.png'),
        ('mean_controller_rss_mib','Controller resident memory (MiB)','controller_memory.png'),
        ('mean_total_flow_entries','Mean total OpenFlow entries','flow_entries.png')]
    for field,label,name in fields:
        selected = [r for r in results if r[field]!='']
        if not selected: continue
        fig,ax = plt.subplots(figsize=(max(8,len(selected)*.75),4.5))
        ax.bar([r['run_id'] for r in selected],[float(r[field]) for r in selected])
        ax.set_ylabel(label); ax.tick_params(axis='x',labelrotation=35)
        ax.set_title(label); fig.tight_layout(); fig.savefig(folder/name,dpi=160); plt.close(fig)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('session',type=Path)
    args = p.parse_args()
    summarize(args.session)

if __name__ == '__main__':
    main()
