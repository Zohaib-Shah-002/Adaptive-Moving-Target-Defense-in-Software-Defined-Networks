"""Phase 2A prototype. Load only through run_phase2.py (port 6660).

Two-table observation pipeline: copies TCP SYN-without-ACK headers from every
host-facing edge, then continues forwarding in table 1. ARP alone is punted
from the forwarding table; unmatched IPv4 is dropped. No packet is replayed.
"""
import csv
import json
import time
from pathlib import Path
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib import hub
from ryu.lib.packet import packet, ipv4, tcp, arp
import phase2_forwarding as forwarding
from selective_policy import SelectivePolicy
DPIDS = (41, 42, 43)
EDGES = frozenset(((host['dpid'], host['port']) for host in list(forwarding.CLIENTS.values()) + list(forwarding.SERVERS.values())))
MONITOR_COOKIE = 1345470721
ALERTS = forwarding.BASE / 'detection_events.csv'
DECISIONS = forwarding.BASE / 'mutation_decisions.csv'
EVIDENCE = forwarding.BASE / 'target_evidence.csv'

class ScanAwarePhase2(forwarding.ProfessorPhase1):

    def __init__(self, *args, **kwargs):
        self.policy = SelectivePolicy(forwarding.INITIAL, mode='static', telemetry=False, edges=EDGES)
        self.host_priority = dict.fromkeys(forwarding.SERVERS, 200)
        self.observer_flowmods = 0
        self.packet_ins = 0
        self.ever_ready = False
        self.started_monotonic = time.monotonic()
        for path, columns in ((ALERTS, ['timestamp', 'run_id', 'mode', 'dpid', 'in_port', 'unique_destinations', 'window_seconds', 'threshold', 'generation', 'probe_type']), (DECISIONS, ['timestamp', 'run_id', 'mode', 'reason', 'selected_hosts', 'host_changes', 'old_vips', 'new_vips', 'flowmods_sent', 'generation_before', 'generation_after', 'duration_ms', 'status', 'error']), (EVIDENCE, ['timestamp', 'run_id', 'server', 'vip', 'dpid', 'in_port', 'last_hit_monotonic', 'unique_destinations'])):
            with path.open('x', newline='') as stream:
                csv.writer(stream).writerow(columns)
        super().__init__(*args, **kwargs)
        self.mode = 'idle'

    def log_row(self, path, values):
        with path.open('a', newline='') as stream:
            csv.writer(stream).writerow(values)

    def setup_rule(self, dp, **kwargs):
        dp.send_msg(dp.ofproto_parser.OFPFlowMod(datapath=dp, **kwargs))
        self.observer_flowmods += 1

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def features(self, ev):
        dp = ev.msg.datapath
        if dp.id not in DPIDS:
            return
        p, of = (dp.ofproto_parser, dp.ofproto)
        self.setup_rule(dp, table_id=of.OFPTT_ALL, command=of.OFPFC_DELETE, out_port=of.OFPP_ANY, out_group=of.OFPG_ANY, match=p.OFPMatch())
        self.setup_rule(dp, table_id=0, priority=0, match=p.OFPMatch(), instructions=[p.OFPInstructionGotoTable(1)])
        self.setup_rule(dp, table_id=1, priority=1, match=p.OFPMatch(eth_type=2054), instructions=[p.OFPInstructionActions(of.OFPIT_APPLY_ACTIONS, [p.OFPActionOutput(of.OFPP_CONTROLLER, of.OFPCML_NO_BUFFER)])])
        self.setup_rule(dp, table_id=1, priority=0, match=p.OFPMatch(), instructions=[])

    def telemetry_rules(self, enabled):
        for dpid, port in sorted(EDGES):
            dp = self.dp[dpid]
            p, of = (dp.ofproto_parser, dp.ofproto)
            match = p.OFPMatch(in_port=port, eth_type=2048, ip_proto=6, tcp_flags=(2, 18))
            if enabled:
                self.setup_rule(dp, cookie=MONITOR_COOKIE, table_id=0, priority=100, match=match, instructions=[p.OFPInstructionActions(of.OFPIT_APPLY_ACTIONS, [p.OFPActionOutput(of.OFPP_CONTROLLER, 128)]), p.OFPInstructionGotoTable(1)])
            else:
                self.setup_rule(dp, table_id=0, command=of.OFPFC_DELETE_STRICT, priority=100, match=match, out_port=of.OFPP_ANY, out_group=of.OFPG_ANY)
        self.barriers()

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in(self, ev):
        if ev.msg.datapath.id not in DPIDS:
            return
        self.packet_ins += 1
        if ev.msg.table_id == 0 and ev.msg.cookie == MONITOR_COOKIE:
            if not self.active or not self.policy.telemetry:
                return
            pkt = packet.Packet(ev.msg.data)
            ip, segment = (pkt.get_protocol(ipv4.ipv4), pkt.get_protocol(tcp.tcp))
            if ip is None or segment is None or segment.bits & 18 != 2:
                return
            self.observe_probe(ev, ip.dst, 'tcp_syn')
            return
        request = packet.Packet(ev.msg.data).get_protocol(arp.arp)
        if request is not None and request.opcode == arp.ARP_REQUEST:
            self.observe_probe(ev, request.dst_ip, 'arp_request')
        forwarding.ProfessorPhase1.packet_in(self, ev)

    def observe_probe(self, ev, destination, kind):
        if not self.active or not self.policy.telemetry:
            return
        edge = (ev.msg.datapath.id, ev.msg.match['in_port'])
        alert, evidence = self.policy.observe(edge, destination, time.monotonic(), kind=kind)
        for record in evidence:
            self.log_row(EVIDENCE, [time.time(), self.run_id, record['host'], record['vip'], edge[0], edge[1], record['last_hit_monotonic'], record['unique_destinations']])
        if alert:
            self.log_row(ALERTS, [time.time(), self.run_id, self.mode, edge[0], edge[1], alert['unique_destinations'], self.policy.window, self.policy.threshold, self.generation, kind])

    def configure(self, config):
        if not isinstance(config.get('run_id'), str) or not config['run_id']:
            raise ValueError('run_id must be a nonempty string')
        if type(config.get('telemetry', True)) is not bool:
            raise ValueError('telemetry must be a JSON boolean')
        policy = SelectivePolicy(forwarding.INITIAL, mode=config['mode'], interval=config.get('interval', 60), window=config.get('window', 2), threshold=config.get('threshold', 12), cooldown=config.get('cooldown', 5), budget=config.get('budget', 3), budget_window=config.get('budget_window', 30), telemetry=config.get('telemetry', True), edges=EDGES)
        self.active = False
        self.telemetry_rules(False)
        old = dict(self.vip)
        elapsed = self.change(dict(forwarding.INITIAL))
        if elapsed:
            self.log_event(old, self.vip, elapsed, 'RESET')
        self.run_id = config['run_id']
        self.mode = policy.mode
        self.interval = policy.interval
        self.policy = policy
        if policy.telemetry:
            self.telemetry_rules(True)
        self.policy.start(time.monotonic())
        self.active = True

    def write_state(self):
        forwarding.atomic_json(forwarding.STATE, {'version': 'phase2-comparison-v1', 'ready': self.ready, 'run_id': self.run_id, 'mode': self.mode, 'interval': self.interval, 'generation': self.generation, 'vip': self.vip, 'last_error': self.last_error, 'switches': sorted(self.dp), 'managed_flowmods_sent': self.managed_flowmods_sent, 'barrier_requests_sent': self.barrier_requests_sent, 'observer_flowmods_sent': self.observer_flowmods, 'packet_ins': self.packet_ins, 'host_priorities': self.host_priority, 'policy': self.policy.summary(), 'of_errors': self.of_errors})

    def change(self, new):
        """Install/delete only selected hosts, with per-host rule priorities."""
        if set(self.dp) != set(DPIDS):
            raise RuntimeError('Switches disconnected')
        new = SelectivePolicy.valid_mapping(new)
        old = dict(self.vip)
        selected = sorted((host for host in old if old[host] != new[host]))
        if not selected:
            return 0
        fresh = dict.fromkeys(selected, max(self.host_priority.values()) + 1)
        if any((value > 65000 for value in fresh.values())):
            raise RuntimeError('Rule priority limit reached; stop this session')
        started = time.monotonic()
        try:
            for host in selected:
                self.send_flows(self.flows(new, fresh[host], names={host}))
            self.barriers()
            for host in selected:
                self.send_flows(self.flows(old, self.host_priority[host], delete=True, names={host}))
            self.barriers()
        except Exception:
            try:
                for host in selected:
                    self.send_flows(self.flows(old, self.host_priority[host], names={host}))
                self.barriers()
                for host in selected:
                    self.send_flows(self.flows(new, fresh[host], delete=True, names={host}))
                self.barriers()
            except Exception as exc:
                self.last_error = 'Rollback uncertain: ' + str(exc)
            raise
        self.vip = dict(new)
        self.host_priority.update(fresh)
        self.generation += 1
        return round((time.monotonic() - started) * 1000, 3)

    def random_selected_vips(self, selected):
        import secrets
        pool = ['10.0.0.%s' % index for index in range(100, 200) if '10.0.0.%s' % index not in self.vip.values()]
        selected = sorted(selected)
        target = dict(self.vip)
        target.update(zip(selected, secrets.SystemRandom().sample(pool, len(selected))))
        return target

    def loop(self):
        while True:
            try:
                if self.last_error:
                    self.mode, self.active = ('halted', False)
                    self.write_state()
                    hub.sleep(0.1)
                    continue
                if self.ever_ready and set(self.dp) != set(DPIDS):
                    raise RuntimeError('A dedicated Phase 2 switch disconnected')
                if set(self.dp) == set(DPIDS) and (not self.ready):
                    self.send_flows(self.flows(self.vip, self.priority))
                    self.barriers()
                    self.ready, self.ever_ready = (True, True)
                    self.logger.info('PHASE2 READY: %s', self.vip)
                if self.ready and forwarding.CONTROL.exists():
                    config = json.loads(forwarding.CONTROL.read_text())
                    if config.get('run_id') != self.run_id:
                        self.configure(config)
                    due = self.policy.due(time.monotonic()) if self.active else None
                    if due:
                        reason = due['reason']
                        old, generation = (dict(self.vip), self.generation)
                        target = self.random_selected_vips(due['hosts'])
                        flowmods_before = self.managed_flowmods_sent
                        try:
                            elapsed = self.change(target)
                            self.log_event(old, target, elapsed, 'COMMITTED')
                            self.policy.committed(due, target, time.monotonic())
                            self.log_row(DECISIONS, [time.time(), self.run_id, self.mode, reason, json.dumps(sorted(due['hosts'])), len(due['hosts']), json.dumps(old, sort_keys=True), json.dumps(target, sort_keys=True), self.managed_flowmods_sent - flowmods_before, generation, self.generation, elapsed, 'COMMITTED', ''])
                        except Exception as exc:
                            self.log_event(old, target, 0, 'FAILED', str(exc))
                            self.log_row(DECISIONS, [time.time(), self.run_id, self.mode, reason, json.dumps(sorted(due['hosts'])), len(due['hosts']), json.dumps(old, sort_keys=True), json.dumps(target, sort_keys=True), self.managed_flowmods_sent - flowmods_before, generation, self.generation, 0, 'FAILED', str(exc)])
                            raise
                self.write_state()
            except Exception as exc:
                self.last_error = str(exc)
                self.mode, self.active = ('halted', False)
                self.logger.exception('PHASE2 HALTED')
                self.write_state()
            hub.sleep(0.1)
