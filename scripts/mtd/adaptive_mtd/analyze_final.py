#!/usr/bin/env python3
"""Verify actual saved trial records, then generate CSV statistics and PNG/SVG."""
import argparse
import hashlib
import json
from pathlib import Path
import statistics
from evaluation_metrics import (csv_read,csv_write,discovery_summary,
                                performance_summary,detector_summary,audit_raw_performance,
                                detector_episode_from_raw)

METRICS=(
 ('http_availability_percent','HTTP availability (%)'),
 ('mean_success_http_ms','Mean successful HTTP response (ms)'),
 ('icmp_packet_loss_percent','ICMP packet loss (%)'),
 ('mean_icmp_rtt_ms','Mean successful ICMP RTT (ms)'),
 ('mean_completed_tcp_receiver_mbps','Completed TCP receiver throughput (Mbit/s)'),
 ('tcp_completion_percent','TCP test completion (%)'),
 ('mean_controller_cpu_percent_one_core','Controller CPU (% of one logical core)'),
 ('mean_controller_rss_mib','Controller RSS (MiB)'),
 ('managed_flowmods_sent','Managed FlowMods sent'),
 ('host_discovery_precision_percent','Current-VIP ARP discovery precision (%)'),
 ('host_discovery_recall_percent','Current-VIP ARP discovery recall (%)'),
 ('host_discovery_accuracy_percent','Current-VIP ARP discovery accuracy (%)'),
 ('host_discovery_classified_coverage_percent','ARP observations with stable ground truth (%)'),
 ('mean_protected_mac_identity_recall_percent','Protected MAC identity recall per sweep (%)'),
)
LABELS={'static':'Static','periodic_10s':'P10','periodic_30s':'P30','periodic_60s':'P60',
        'adaptive_all':'Adaptive all','selective_no_budget':'Selective\nunbudgeted',
        'selective_budget_legacy':'Selective\nlegacy budget',
        'selective_budget_queue':'Selective\nqueued budget',
        'static_validation':'Static validation','queued_validation':'Queued validation'}
ORDER=list(LABELS)


def numeric(value):
    return None if value is None or value=='' else float(value)


def configuration_statistics(rows,delays):
    output=[]
    fields=[k for k,_ in METRICS]+['reuse_%ss_percent'%age for age in delays]
    for profile,policy in sorted({(r['scan_profile'],r['configuration']) for r in rows}):
        trials=[r for r in rows if (r['scan_profile'],r['configuration'])==(profile,policy)]
        for field in fields:
            values=[numeric(r.get(field)) for r in trials if numeric(r.get(field)) is not None]
            output.append(dict(scan_profile=profile,configuration=policy,metric=field,
                trials_total=len(trials),trials_defined=len(values),
                mean=statistics.mean(values) if values else '',
                sample_sd=statistics.stdev(values) if len(values)>1 else ''))
    return output


def verify_and_analyze(session,plots=True):
    session=Path(session).resolve()
    metadata=json.loads((session/'metadata.json').read_text())
    if metadata.get('protocol')!='phase2-final-v1' or metadata.get('status')!='completed':
        raise ValueError('Analysis requires a completed full-evaluation session')
    analysis=session/'analysis';analysis.mkdir(exist_ok=True)
    rows=csv_read(session/'summary.csv')
    if not rows or len({r['run_id'] for r in rows})!=len(rows):
        raise ValueError('Missing or duplicate trial summaries')
    planned={r['run_id']:r for r in metadata['trials']}
    if set(planned)!={r['run_id'] for r in rows}:
        raise ValueError('Recorded trials do not match metadata plan')
    checks=0
    trace=[json.loads(line) for line in (session/'runtime/measurement_events.jsonl').read_text().splitlines() if line]
    if 'fixture' in next(iter(planned.values())):
        episodes=[]
        for row in rows:
            original=detector_episode_from_raw(session/row['run_id'],planned[row['run_id']],trace)
            episodes.append(original)
            if int(row['alert_count'])!=original['alert_count']:
                raise ValueError('Detector summary disagreement')
            checks+=1
        for row in episodes:
            row['detector_profile']=planned[row['run_id']]['detector_profile']
        totals={engine:detector_summary([row for row in episodes if row['detector_profile']==engine])
                for engine in sorted({row['detector_profile'] for row in episodes})}
        csv_write(analysis/'detector_episodes.csv',episodes)
        (analysis/'detector_statistics.json').write_text(json.dumps(totals,indent=2)+'\n')
        stats=[]
    else:
        for row in rows:
            folder=session/row['run_id']
            checks+=audit_raw_performance(folder)
            window=json.loads((folder/'window.json').read_text())
            expected={**performance_summary(folder),**discovery_summary(folder,row['run_id'],window['before']['vip'],trace)}
            http=csv_read(folder/'http_samples.csv')
            expected.update(http_requests=len(http),http_successes=sum(r['success']=='1' for r in http))
            for key,value in expected.items():
                if value=='':
                    good=row.get(key,'')==''
                else:
                    good=row.get(key,'')!='' and abs(float(row[key])-float(value))<1e-7
                if not good:
                    raise ValueError('Raw-summary disagreement: %s / %s'%(row['run_id'],key))
                checks+=1
        delays=planned[rows[0]['run_id']]['public_plan']['reuse_delays_seconds']
        stats=configuration_statistics(rows,delays)
        csv_write(analysis/'configuration_statistics.csv',stats)
        csv_write(analysis/'trial_values.csv',rows)
        totals=None
    counts={'trials':len(rows),'raw_summary_checks':checks,
            'source_summary_sha256':hashlib.sha256((session/'summary.csv').read_bytes()).hexdigest(),
            'aggregation':'unweighted trial means and sample SD within each profile/policy',
            'missing_values':'blank, never zero-filled','passed':True}
    (analysis/'verification.json').write_text(json.dumps(counts,indent=2)+'\n')
    if not plots:
        return counts
    try:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt
        import numpy as np
    except ImportError as exc:
        raise RuntimeError('CSV verification/statistics saved, but plotting dependencies failed to load. No figures generated.') from exc
    plt.rcParams.update({'font.size':10,'svg.fonttype':'none',
        'axes.spines.top':False,'axes.spines.right':False})
    figures=analysis/'figures';figures.mkdir(exist_ok=True)
    def save(fig,name):
        fig.savefig(figures/(name+'.png'),dpi=220,bbox_inches='tight')
        fig.savefig(figures/(name+'.svg'),bbox_inches='tight')
        plt.close(fig)
    captions=[]
    if totals is not None:
        fig,ax=plt.subplots(figsize=(8,4.8))
        labels=['True positive','False positive','True negative','False negative']
        engines=sorted(totals)
        for index,engine in enumerate(engines):
            positions=np.arange(4)+(index-(len(engines)-1)/2)*.32
            ax.bar(positions,[totals[engine][k] for k in ['tp','fp','tn','fn']],width=.3,label=engine)
        ax.set(xticks=range(4),xticklabels=labels,ylabel='Labelled fixture episodes',
               title='Original and revised detector outcomes')
        ax.legend();fig.autofmt_xdate(rotation=12);save(fig,'detector_episode_outcomes')
        captions.append('Detector counts are separated by engine and are episode-level descriptions of controlled fixtures, not estimates of deployment-wide accuracy. Benign broad inventory can trigger this detector. Missed slow/vertical scans remain recorded outcomes.')
    else:
        profiles=sorted({r['scan_profile'] for r in rows})
        for profile in profiles:
            policies=sorted({r['configuration'] for r in rows if r['scan_profile']==profile},key=lambda p:ORDER.index(p))
            for key,label in METRICS:
                groups=[[numeric(r.get(key)) for r in rows if r['scan_profile']==profile and r['configuration']==policy and numeric(r.get(key)) is not None] for policy in policies]
                if not any(groups):continue
                chosen=[(p,v) for p,v in zip(policies,groups) if v]
                fig,ax=plt.subplots(figsize=(max(7,len(chosen)*1.25),4.8))
                magnified=key=='http_availability_percent'
                limits=[]
                for index,(policy,values) in enumerate(chosen):
                    avg=statistics.mean(values)
                    sd=statistics.stdev(values) if len(values)>1 else None
                    if magnified:
                        ax.errorbar(index,avg,yerr=sd,fmt='o',color='#527C9F',
                                    markersize=8,capsize=4 if sd is not None else 0)
                        limits.extend([min(values),max(values),avg-(sd or 0),avg+(sd or 0)])
                    else:
                        ax.bar(index,avg,color='#527C9F',alpha=.8,
                            yerr=sd,capsize=4 if sd is not None else 0)
                    ax.scatter(np.linspace(-.08,.08,len(values))+index,values,color='#263D57',s=18,zorder=3)
                ax.set(xticks=range(len(chosen)),xticklabels=[LABELS[p] for p,_ in chosen],
                    ylabel=label,title='%s scanning: %s%s'%(profile,label,' (magnified axis)' if magnified else ''))
                ax.grid(axis='y',alpha=.18);ax.set_axisbelow(True)
                if magnified:
                    margin=max(.1,(max(limits)-min(limits))*.2)
                    ax.set_ylim(max(0,min(limits)-margin),max(limits)+margin)
                elif key in {'tcp_completion_percent','host_discovery_precision_percent',
                    'host_discovery_recall_percent','host_discovery_accuracy_percent',
                    'host_discovery_classified_coverage_percent',
                    'mean_protected_mac_identity_recall_percent'}:
                    ax.set_ylim(0,max(105,ax.get_ylim()[1]))
                else:
                    ax.set_ylim(bottom=0)
                fig.text(.5,-.04,'Points: trials. Error bars: sample SD when n > 1. No confidence intervals.',ha='center',fontsize=9)
                save(fig,profile+'_'+key)
                captions.append('%s_%s: %s. Unweighted trial means; sample SD when at least two defined trial values exist.'%(profile,key,label))
            delays=planned[rows[0]['run_id']]['public_plan']['reuse_delays_seconds']
            if not any(numeric(r.get('reuse_%ss_percent'%age)) is not None
                       for r in rows if r['scan_profile']==profile for age in delays):
                captions.append('%s delayed reuse: no defined eligible-discovery ratios. No reuse graph generated.'%profile)
                continue
            fig,ax=plt.subplots(figsize=(8.5,5))
            for policy in policies:
                trials=[r for r in rows if r['scan_profile']==profile and r['configuration']==policy]
                if not any(numeric(r.get('reuse_%ss_percent'%age)) is not None for r in trials for age in delays):
                    continue
                averages=[];errors=[]
                for age in delays:
                    values=[numeric(r.get('reuse_%ss_percent'%age)) for r in trials if numeric(r.get('reuse_%ss_percent'%age)) is not None]
                    averages.append(statistics.mean(values) if values else float('nan'))
                    errors.append(statistics.stdev(values) if len(values)>1 else 0)
                ax.errorbar(delays,averages,yerr=errors if len(trials)>1 else None,
                    marker='o',capsize=3,label=LABELS[policy].replace('\n',' '))
            ax.set(xlabel='Scheduled reuse delay (s)',ylabel='Same-identity endpoint reuse (%)',
                xticks=delays,title='%s scanning: conditional delayed reuse'%profile)
            ax.set_ylim(0,max(105,ax.get_ylim()[1]))
            ax.grid(alpha=.18);ax.legend(fontsize=8,bbox_to_anchor=(1.02,1),loc='upper left')
            fig.text(.5,-.03,'Eligible discovery counts differ. Report counts, actual ages and censoring with these ratios.',ha='center',fontsize=9)
            save(fig,profile+'_delayed_reuse')
    (analysis/'figure_captions.txt').write_text('\n\n'.join(captions)+
        '\n\nTCP throughput includes completed transfers only; evaluate TCP completion alongside it. ARP accuracy includes many unused addresses, so precision/recall and coverage are also required. ARP discovery targets the public VIP pool, not all permanent host addresses. Additional ARP, ping and TCP traffic makes this a new protocol; do not pool it with historical experiments.\n')
    manifest={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(figures.iterdir()) if p.is_file()}
    (analysis/'figure_sha256.json').write_text(json.dumps(manifest,indent=2)+'\n')
    counts.update(png_figures=len(list(figures.glob('*.png'))),svg_figures=len(list(figures.glob('*.svg'))))
    print('Saved verified analysis and actual-measurement figures:',analysis)
    return counts


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('session',type=Path)
    parser.add_argument('--no-plots',action='store_true')
    args=parser.parse_args()
    print(json.dumps(verify_and_analyze(args.session,not args.no_plots),indent=2))
