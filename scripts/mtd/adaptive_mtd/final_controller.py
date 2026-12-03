"""Final-candidate adapter. Existing forwarding and measurement lifecycle reused."""
import csv
import json
import time
from ryu.lib.packet import packet, tcp
import evaluation_controller as baseline
import phase2_controller as original
from multiscale_policy import MultiscaleSelectivePolicy
from multiscale_queue import MultiscaleQueuedPolicy


class FinalController(baseline.EvaluationController):
    def configure(self,config):
        if config.get('action')=='shutdown':return super().configure(config)
        profile=config.get('detector_profile','multiscale_v1')
        if profile not in ('legacy','multiscale_v1'):raise ValueError('Unknown detector profile')
        candidate=None
        if profile=='multiscale_v1':
            cls=MultiscaleQueuedPolicy if config.get('policy_engine')=='persistent_queue_v1' else MultiscaleSelectivePolicy
            kwargs=dict(mode=config['mode'],interval=config.get('interval',60),
                window=config.get('window',2),threshold=config.get('threshold',12),
                cooldown=config.get('cooldown',5),budget=config.get('budget',3),
                budget_window=config.get('budget_window',30),telemetry=config.get('telemetry',True),
                edges=original.EDGES,slow_window=config.get('slow_window',30),
                slow_threshold=config.get('slow_threshold',20),port_window=config.get('port_window',10),
                port_threshold=config.get('port_threshold',20))
            if cls is MultiscaleQueuedPolicy:kwargs['response_target']=config.get('response_target',30)
            candidate=cls(baseline.frozen.forwarding.INITIAL,**kwargs)
        result=super().configure(config)
        self.detector_profile=profile
        if candidate is not None:
            candidate.start(time.monotonic());self.policy=candidate
        self.measurement_event('detector_configuration',detector_profile=profile,
                               detector_settings=self.policy.detector.summary())
        return result

    def observe_probe(self,ev,destination,kind):
        if getattr(self,'detector_profile','legacy')=='legacy':
            return super().observe_probe(ev,destination,kind)
        if not self.active or not self.policy.telemetry:return
        destination_port=None
        if kind=='tcp_syn':
            segment=packet.Packet(ev.msg.data).get_protocol(tcp.tcp)
            if segment is None:return
            destination_port=segment.dst_port
        edge=(ev.msg.datapath.id,ev.msg.match['in_port'])
        alert,evidence=self.policy.observe(edge,destination,time.monotonic(),kind,destination_port)
        for record in evidence:
            self.log_row(original.EVIDENCE,[time.time(),self.run_id,record['host'],record['vip'],
                edge[0],edge[1],record['last_hit_monotonic'],record['unique_destinations']])
        if alert:
            self.log_row(original.ALERTS,[time.time(),self.run_id,self.mode,edge[0],edge[1],
                alert['unique_destinations'],alert['window_seconds'],alert['threshold'],self.generation,kind])
            self.measurement_event('detector_alert',dpid=edge[0],in_port=edge[1],
                destination=destination,destination_port=destination_port,probe_type=kind,
                signal=alert['signal'],threshold=alert['threshold'],window_seconds=alert['window_seconds'],
                unique_destinations=alert['unique_destinations'],unique_ports=alert['unique_ports'],
                detector_profile='multiscale_v1')
