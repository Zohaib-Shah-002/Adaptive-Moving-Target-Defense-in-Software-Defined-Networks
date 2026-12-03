"""Bounded horizontal/vertical scan indicators. No attacker labels or identities."""
import ipaddress
from scan_policy import finite


class MultiscaleDetector:
    def __init__(self,mode='adaptive',window=2,threshold=12,cooldown=5,
                 telemetry=True,edges=(),slow_window=30,slow_threshold=20,
                 port_window=10,port_threshold=20):
        self.mode=mode
        self.window=finite(window,'window',.1,60)
        self.threshold=self.integer(threshold,'threshold',2,100)
        self.slow_window=finite(slow_window,'slow_window',self.window,120)
        self.slow_threshold=self.integer(slow_threshold,'slow_threshold',2,100)
        self.port_window=finite(port_window,'port_window',.1,120)
        self.port_threshold=self.integer(port_threshold,'port_threshold',2,256)
        self.cooldown=cooldown
        self.telemetry=telemetry
        self.edges=frozenset(edges)
        self.observations={edge:{} for edge in self.edges}
        self.ports={edge:{} for edge in self.edges}
        self.latched={edge:set() for edge in self.edges}
        self.last_clock=None
        self.pending=None
        self.alerts=self.syn_seen=self.arp_seen=self.peak_unique=0
        self.peak_ports=0

    @staticmethod
    def integer(value,name,low,high):
        number=finite(value,name,low,high)
        if not number.is_integer():raise ValueError(name+' must be an integer')
        return int(number)

    def clock(self,now):
        import math
        if not math.isfinite(now) or (self.last_clock is not None and now<self.last_clock):
            raise ValueError('Invalid or backwards monotonic clock')
        self.last_clock=now

    def start(self,now):
        self.clock(now);self.pending=None
        for edge in self.edges:
            self.observations[edge].clear();self.ports[edge].clear();self.latched[edge].clear()

    def prune(self,edge,now):
        for ip,seen in list(self.observations[edge].items()):
            if now-seen>self.slow_window:del self.observations[edge][ip]
        for ip,ports in list(self.ports[edge].items()):
            for port,seen in list(ports.items()):
                if now-seen>self.port_window:del ports[port]
            if not ports:del self.ports[edge][ip]

    def signals(self,edge,now):
        self.prune(edge,now)
        values=self.observations[edge]
        fast={ip:seen for ip,seen in values.items() if now-seen<=self.window}
        result=[]
        if len(fast)>=self.threshold:
            result.append(dict(signal='fast_horizontal',key='fast_horizontal',
                targets=fast,window_seconds=self.window,threshold=self.threshold,
                unique_destinations=len(fast),unique_ports=0))
        if len(values)>=self.slow_threshold:
            result.append(dict(signal='slow_horizontal',key='slow_horizontal',
                targets=dict(values),window_seconds=self.slow_window,
                threshold=self.slow_threshold,unique_destinations=len(values),unique_ports=0))
        for ip,ports in self.ports[edge].items():
            if len(ports)>=self.port_threshold:
                result.append(dict(signal='vertical_ports',key='vertical_ports:'+ip,
                    targets={ip:max(ports.values())},window_seconds=self.port_window,
                    threshold=self.port_threshold,unique_destinations=1,
                    unique_ports=len(ports)))
        return result

    def observe(self,edge,destination,now,kind='tcp_syn',destination_port=None):
        self.clock(now)
        if not self.telemetry or edge not in self.edges:return None
        try:address=ipaddress.IPv4Address(destination)
        except ipaddress.AddressValueError:return None
        if not int(ipaddress.IPv4Address('10.0.0.100'))<=int(address)<=int(ipaddress.IPv4Address('10.0.0.199')):
            return None
        if kind not in ('tcp_syn','arp_request'):raise ValueError('Unknown probe type')
        if destination_port is not None:
            if kind!='tcp_syn' or isinstance(destination_port,bool) or not isinstance(destination_port,int) or not 1<=destination_port<=65535:
                raise ValueError('Invalid TCP destination port')
        self.prune(edge,now)
        ip=str(address)
        self.observations[edge][ip]=now
        self.syn_seen+=int(kind=='tcp_syn');self.arp_seen+=int(kind=='arp_request')
        if destination_port is not None:
            ports=self.ports[edge].setdefault(ip,{})
            # At most 256 distinct ports/IP. Existing entries refresh without growth.
            if destination_port in ports or len(ports)<256:ports[destination_port]=now
            self.peak_ports=max(self.peak_ports,len(ports))
        self.peak_unique=max(self.peak_unique,len(self.observations[edge]))
        signals=self.signals(edge,now)
        active={r['key'] for r in signals}
        newly=[r for r in signals if r['key'] not in self.latched[edge]]
        self.latched[edge]=active
        if signals:
            chosen=signals[0]
            self.pending=dict(time_monotonic=now,edge=edge,probe_type=kind,
                unique_destinations=chosen['unique_destinations'],signal=chosen['signal'])
        if newly:
            self.alerts+=1
            return {**newly[0],'time_monotonic':now,'edge':edge,'probe_type':kind}
        return None

    def classified_targets(self,edge,now):
        result={}
        if edge not in self.edges:return result
        for signal in self.signals(edge,now):
            for ip,seen in signal['targets'].items():
                old=result.get(ip)
                if old is None or seen>old['last_hit_monotonic']:
                    result[ip]=dict(last_hit_monotonic=seen,
                        expires_monotonic=seen+signal['window_seconds'],
                        signal=signal['signal'],unique_destinations=signal['unique_destinations'])
        return result

    def invalidate(self,addresses):
        for edge in self.edges:
            for ip in addresses:
                self.observations[edge].pop(ip,None);self.ports[edge].pop(ip,None)

    def summary(self):
        return dict(detector_profile='multiscale_v1',mode=self.mode,window=self.window,
            threshold=self.threshold,cooldown=self.cooldown,telemetry=self.telemetry,
            slow_window=self.slow_window,slow_threshold=self.slow_threshold,
            port_window=self.port_window,port_threshold=self.port_threshold,
            syn_seen=self.syn_seen,arp_requests_seen=self.arp_seen,
            probe_observations_seen=self.syn_seen+self.arp_seen,alerts=self.alerts,
            peak_unique_destinations=self.peak_unique,peak_unique_ports=self.peak_ports,
            pending_alert=self.pending)
