"""Bounded ping and fresh-process iperf measurements for the evaluation runner."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import threading
import time
from evaluation_metrics import csv_write, iperf_parse, ping_parse


class Measurements:
    def __init__(self, base, net, runtime, folder, start, duration, stop):
        self.base, self.net, self.runtime, self.folder = base, net, runtime, folder
        self.start, self.duration, self.stop = start, duration, stop
        self.errors, self.children = [], []
        self.lock = threading.Lock()

    def register(self, child):
        with self.lock:
            self.children.append(child)

    @staticmethod
    def finish(child):
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=2)

    def cleanup(self):
        with self.lock:
            children = list(self.children)
        for child in reversed(children):
            self.finish(child)

    def ping_one(self, number, offset, host):
        state = self.base.state(self.runtime/'state.json')
        vip = state['vip'][host]
        begin = time.monotonic()
        prefix = self.folder/'raw_ping'/('ping_%04d.txt'%number)
        rc, text, error = self.base.execute(self.net.get('p2ch6'),
            ['ping','-n','-c','1','-W','1',vip], prefix, 2)
        meta = json.loads(prefix.with_suffix('.txt.meta.json').read_text())
        tx, rx, rtt = ping_parse(text)
        return dict(probe_id=number, server=host, vip=vip,
            generation=state['generation'], scheduled_offset_seconds=offset,
            started_monotonic=begin, ended_monotonic=time.monotonic(),
            launch_delay_seconds=begin-self.start-offset,
            returncode=rc, transmitted=tx, received=rx, rtt_ms=rtt,
            parse_valid=int(tx is not None), harness_timeout=int(meta['harness_timeout']),
            error=error)

    def ping_worker(self):
        rows, futures = [], []
        try:
            with ThreadPoolExecutor(max_workers=6) as pool:
                number = 0
                for second in range(int(self.duration)-3):
                    if self.stop.wait(max(0,self.start+second-time.monotonic())):
                        break
                    for host in ('h3','h4','h8'):
                        futures.append(pool.submit(self.ping_one,number,float(second),host))
                        number += 1
                for future in futures:
                    try:
                        rows.append(future.result())
                    except BaseException as exc:
                        self.errors.append('Ping task: '+repr(exc))
        except BaseException as exc:
            self.errors.append('Ping instrumentation: '+repr(exc))
        finally:
            csv_write(self.folder/'ping_samples.csv',rows,
                ['probe_id','server','vip','generation','scheduled_offset_seconds',
                 'started_monotonic','ended_monotonic','launch_delay_seconds','returncode',
                 'transmitted','received','rtt_ms','parse_valid','harness_timeout','error'])

    def tcp_one(self, number, offset, host):
        """One new, PID-verified one-off receiver per attempted transfer."""
        server_host = self.net.get('p2ch'+host[1:])
        real = '10.0.0.'+host[1:]
        prefix = self.folder/'raw_tcp'/('tcp_%03d'%number)
        prefix.parent.mkdir(parents=True,exist_ok=True)
        server_out = prefix.with_suffix('.server.json')
        server_err = prefix.with_suffix('.server.stderr.txt')
        argv = ['iperf3','-s','-1','-J','-B',real,'-p','5201']
        child = None
        row = dict(test_id=number,server=host,scheduled_offset_seconds=offset,
                   server_listener_verified=0,completed=0,receiver_mbps='',error='')
        with server_out.open('w') as out, server_err.open('w') as err:
            try:
                child = server_host.popen(argv,stdout=out,stderr=err,
                    env={**os.environ,'LC_ALL':'C'})
                self.register(child)
                row['server_pid'] = child.pid
                row['server_started_monotonic'] = time.monotonic()
                ready_deadline = time.monotonic()+2
                while time.monotonic()<ready_deadline:
                    if child.poll() is not None:
                        break
                    result = server_host.popen(['ss','-H','-ltnp'],
                        stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                    try:
                        text, error = result.communicate(timeout=1)
                    except subprocess.TimeoutExpired:
                        result.kill();result.communicate()
                        raise RuntimeError('Listener inspection timed out')
                    text = text.decode(errors='replace')
                    if any(':5201' in line and ('pid=%s,'%child.pid in line or
                           'pid=%s)'%child.pid in line) for line in text.splitlines()):
                        row['server_listener_verified'] = 1
                        row['listener_evidence'] = text.strip()
                        prefix.with_suffix('.listener.txt').write_text(text)
                        break
                    time.sleep(.025)
                if not row['server_listener_verified']:
                    raise RuntimeError('Fresh owned iperf3 listener not verified')
                state = self.base.state(self.runtime/'state.json')
                begin = time.monotonic()
                row.update(vip=state['vip'][host],generation_before=state['generation'],
                           started_monotonic=begin,launch_delay_seconds=begin-self.start-offset)
                rc, text, error = self.base.execute(self.net.get('p2ch2'),
                    ['iperf3','-c',row['vip'],'-p','5201','-t','3','-J',
                     '--connect-timeout','1000'], prefix.with_suffix('.client.json'),6)
                row.update(client_returncode=rc,ended_monotonic=time.monotonic(),
                           generation_after=self.base.state(self.runtime/'state.json')['generation'])
                client_rate, client_error = iperf_parse(text)
                row['client_receiver_mbps'] = client_rate
                if rc == 0 and not client_error:
                    try:
                        child.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        pass
                row['client_error'] = error or client_error
            finally:
                if child is not None:
                    self.finish(child)
                    row['server_returncode'] = child.returncode
                    row['server_stopped_monotonic'] = time.monotonic()
        rate, server_error = iperf_parse(server_out.read_text())
        row['completed'] = int(row.get('client_returncode')==0 and
            row.get('client_receiver_mbps') is not None and
            row.get('server_returncode')==0 and rate is not None)
        row['receiver_mbps'] = rate if row['completed'] else ''
        row['error'] = '\n'.join(v for v in [row.get('client_error',''),
            server_error,server_err.read_text()] if v)
        prefix.with_suffix('.server.meta.json').write_text(json.dumps(dict(
            command=argv,pid=row['server_pid'],
            started_monotonic=row['server_started_monotonic'],
            stopped_monotonic=row['server_stopped_monotonic'],
            returncode=row['server_returncode'],
            listener_verified=row['server_listener_verified']),indent=2)+'\n')
        return row

    def tcp_worker(self):
        rows, futures = [], []
        try:
            with ThreadPoolExecutor(max_workers=3) as pool:
                for number,offset in enumerate(tcp_slots(self.duration)):
                    if self.stop.wait(max(0,self.start+offset-time.monotonic())):
                        break
                    host = ('h3','h4','h8')[number%3]
                    futures.append(pool.submit(self.tcp_one,number,float(offset),host))
                for future in futures:
                    try:
                        rows.append(future.result())
                    except BaseException as exc:
                        self.errors.append('TCP task: '+repr(exc))
        except BaseException as exc:
            self.errors.append('TCP instrumentation: '+repr(exc))
        finally:
            fields = ['test_id','server','scheduled_offset_seconds','server_listener_verified',
                'completed','receiver_mbps','error','server_pid','server_started_monotonic',
                'listener_evidence','vip','generation_before','started_monotonic',
                'launch_delay_seconds','client_returncode','ended_monotonic',
                'generation_after','client_receiver_mbps','client_error',
                'server_returncode','server_stopped_monotonic']
            csv_write(self.folder/'tcp_samples.csv',rows,fields)


def tcp_slots(duration):
    # 3-second transfers, 8-second launch spacing, >=8 seconds for final drain.
    return list(range(5,int(duration)-8,8))
