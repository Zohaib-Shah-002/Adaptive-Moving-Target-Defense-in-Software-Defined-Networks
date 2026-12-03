"""New detector integration over the original host-change scheduler/budget."""
from selective_policy import SelectivePolicy
from multiscale_detector import MultiscaleDetector


class MultiscaleSelectivePolicy(SelectivePolicy):
    def __init__(self,mapping,slow_window=30,slow_threshold=20,port_window=10,
                 port_threshold=20,**kwargs):
        super().__init__(mapping,**kwargs)
        self.detector=MultiscaleDetector(mode=self.detector.mode,window=self.window,
            threshold=self.threshold,cooldown=self.cooldown,telemetry=self.telemetry,
            edges=self.detector.edges,slow_window=slow_window,slow_threshold=slow_threshold,
            port_window=port_window,port_threshold=port_threshold)

    def observe(self,edge,destination,now,kind='tcp_syn',destination_port=None):
        alert=self.detector.observe(edge,destination,now,kind,destination_port)
        updates=[]
        if not self.telemetry:return alert,updates
        targets=self.detector.classified_targets(edge,now)
        for host,vip in self.mapping.items():
            item=targets.get(vip)
            # A scan before this mapping was assigned is not evidence of exposure.
            if item is None or item['last_hit_monotonic']<self.last_mutation.get(host,now):continue
            record=dict(host=host,vip=vip,edge=edge,classified_monotonic=now,**item)
            previous=self.evidence.get(host)
            if previous is None or previous['vip']!=vip:updates.append(record.copy())
            if previous is None or record['last_hit_monotonic']>=previous['last_hit_monotonic']:
                self.evidence[host]=record
        return alert,updates

    def fresh_evidence(self,now):
        for host,record in list(self.evidence.items()):
            if (record['vip']!=self.mapping[host] or now>record['expires_monotonic']
                or record['last_hit_monotonic']<self.last_mutation[host]):
                del self.evidence[host]
        return self.evidence

    def committed(self,decision,new_mapping,now):
        old=dict(self.mapping)
        super().committed(decision,new_mapping,now)
        self.detector.invalidate({value for host in decision['hosts'] for value in (old[host],new_mapping[host])})
