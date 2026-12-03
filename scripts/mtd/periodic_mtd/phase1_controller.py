# phase1-all-metrics-v1
#!/usr/bin/env python3
"""Independent, minimal Ryu OpenFlow13 VIP mutation experiment (port 6657).
Not a replacement for the advanced transaction/recovery controller.
"""
import csv
import json
import os
import secrets
import time
from pathlib import Path
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
from ryu.lib import hub
from ryu.lib.packet import packet, ethernet, arp, ether_types

BASE = Path(os.environ.get('PHASE1_STATE_DIR', '/tmp/mtd-professor-phase1'))
BASE.mkdir(parents=True, exist_ok=True)
CONTROL = BASE / 'control.json'
STATE = BASE / 'state.json'
EVENTS = BASE / 'mutation_events.csv'
SERVERS = {
    'h3': {'real': '10.0.0.3', 'mac': '00:00:00:00:00:03', 'dpid': 12, 'port': 3, 'http': 8003},
    'h4': {'real': '10.0.0.4', 'mac': '00:00:00:00:00:04', 'dpid': 12, 'port': 4, 'http': 8004},
    'h8': {'real': '10.0.0.8', 'mac': '00:00:00:00:00:08', 'dpid': 13, 'port': 3, 'http': 8008},
}
CLIENTS = {
    # Scanner gets identical forwarding in static and periodic experiments.
    'h5': {'ip': '10.0.0.5', 'mac': '00:00:00:00:00:05', 'dpid': 13, 'port': 4},
    'h1': {'ip': '10.0.0.1', 'mac': '00:00:00:00:00:01', 'dpid': 11, 'port': 2},
    'h2': {'ip': '10.0.0.2', 'mac': '00:00:00:00:00:02', 'dpid': 11, 'port': 3},
    'h6': {'ip': '10.0.0.6', 'mac': '00:00:00:00:00:06', 'dpid': 13, 'port': 2},
    'h7': {'ip': '10.0.0.7', 'mac': '00:00:00:00:00:07', 'dpid': 11, 'port': 4},
}
ADJ = {11: {12: 1}, 12: {11: 1, 13: 2}, 13: {12: 1}}
INITIAL = {'h3': '10.0.0.103', 'h4': '10.0.0.104', 'h8': '10.0.0.108'}


def atomic_json(path, value):
    tmp = path.with_suffix('.tmp')
    with tmp.open('w') as f:
        json.dump(value, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def route(a, b):
    if a == b:
        return [a]
    if a == 11 or b == 11:
        return [11, 12, 13][:([11, 12, 13].index(b) + 1)] if a == 11 else list(reversed(route(b, a)))
    return [12, 13] if a == 12 else [13, 12]


class ProfessorPhase1(app_manager.RyuApp):
    OFP_VERSIONS = [0x04]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.dp = {}
        self.vip = dict(INITIAL)
        self.generation = 0
        self.priority = 200
        self.active = False
        self.ready = False
        self.run_id = None
        self.mode = 'static'
        self.interval = 0
        self.next_change = None
        self.last_error = None
        self.barrier_waiters = {}
        self.managed_flowmods_sent = 0
        self.barrier_requests_sent = 0
        self.of_errors = []
        if not EVENTS.exists():
            with EVENTS.open('w', newline='') as f:
                csv.writer(f).writerow(['timestamp', 'run_id', 'generation', 'duration_ms', 'old_vips', 'new_vips', 'status', 'error'])
        self.worker = hub.spawn(self.loop)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def features(self, ev):
        dp = ev.msg.datapath
        p, of = dp.ofproto_parser, dp.ofproto
        # This controller owns only the dedicated ps11/ps12/ps13 switches.
        if dp.id not in (11, 12, 13):
            return
        dp.send_msg(p.OFPFlowMod(datapath=dp, command=of.OFPFC_DELETE,
                                 out_port=of.OFPP_ANY, out_group=of.OFPG_ANY,
                                 match=p.OFPMatch()))
        dp.send_msg(p.OFPFlowMod(datapath=dp, priority=0,
                                 match=p.OFPMatch(),
                                 instructions=[p.OFPInstructionActions(of.OFPIT_APPLY_ACTIONS,
                                     [p.OFPActionOutput(of.OFPP_CONTROLLER, of.OFPCML_NO_BUFFER)])]))

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def state(self, ev):
        if ev.datapath.id not in (11, 12, 13):
            return
        if ev.state == MAIN_DISPATCHER:
            self.dp[ev.datapath.id] = ev.datapath
        else:
            self.dp.pop(ev.datapath.id, None)
            self.ready = False

    @set_ev_cls(ofp_event.EventOFPErrorMsg, [CONFIG_DISPATCHER, MAIN_DISPATCHER])
    def flow_error(self, ev):
        message = 'OpenFlow error dpid=%s type=%s code=%s xid=%s' % (
            ev.msg.datapath.id, ev.msg.type, ev.msg.code, ev.msg.xid)
        self.of_errors.append(message)
        self.last_error = message
        self.logger.error(message)

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def barrier_reply(self, ev):
        key = (ev.msg.datapath.id, ev.msg.xid)
        self.barrier_waiters.pop(key, None)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in(self, ev):
        dp = ev.msg.datapath
        pkt = packet.Packet(ev.msg.data)
        a = pkt.get_protocol(arp.arp)
        if a is None or a.opcode != arp.ARP_REQUEST:
            return
        server = next((SERVERS[k] for k, v in self.vip.items() if v == a.dst_ip), None)
        if server is None:
            return
        reply = packet.Packet()
        reply.add_protocol(ethernet.ethernet(dst=a.src_mac, src=server['mac'], ethertype=ether_types.ETH_TYPE_ARP))
        reply.add_protocol(arp.arp(opcode=arp.ARP_REPLY, src_mac=server['mac'], src_ip=a.dst_ip,
                                   dst_mac=a.src_mac, dst_ip=a.src_ip))
        reply.serialize()
        dp.send_msg(dp.ofproto_parser.OFPPacketOut(datapath=dp, buffer_id=dp.ofproto.OFP_NO_BUFFER,
                   in_port=dp.ofproto.OFPP_CONTROLLER,
                   actions=[dp.ofproto_parser.OFPActionOutput(ev.msg.match['in_port'])], data=reply.data))

    def flows(self, mapping, priority, delete=False):
        """Generate exact bidirectional flow mods for all 4 clients x 3 servers."""
        result = []
        for client in CLIENTS.values():
            for name, server in SERVERS.items():
                vip = mapping[name]
                path = route(client['dpid'], server['dpid'])
                for i, dpid in enumerate(path):
                    incoming = client['port'] if i == 0 else ADJ[dpid][path[i-1]]
                    outgoing = server['port'] if i == len(path)-1 else ADJ[dpid][path[i+1]]
                    match = {'in_port': incoming, 'eth_type': 0x0800,
                             'ipv4_src': client['ip'], 'ipv4_dst': vip}
                    actions = ([('dst_ip', server['real']), ('dst_mac', server['mac'])] if i == len(path)-1 else []) + [('out', outgoing)]
                    result.append((dpid, priority, match, actions, delete))
                rev = list(reversed(path))
                for i, dpid in enumerate(rev):
                    incoming = server['port'] if i == 0 else ADJ[dpid][rev[i-1]]
                    outgoing = client['port'] if i == len(rev)-1 else ADJ[dpid][rev[i+1]]
                    match = {'in_port': incoming, 'eth_type': 0x0800,
                             'ipv4_src': server['real'] if i == 0 else vip,
                             'ipv4_dst': client['ip']}
                    actions = ([('src_ip', vip)] if i == 0 else []) + [('out', outgoing)]
                    result.append((dpid, priority, match, actions, delete))
        identities = [(d, pr, tuple(sorted(m.items()))) for d, pr, m, _, _ in result]
        if len(set(identities)) != len(identities):
            raise RuntimeError('Duplicate flow identities')
        return result

    def send_flows(self, entries):
        for dpid, priority, match, acts, delete in entries:
            dp = self.dp[dpid]
            p, of = dp.ofproto_parser, dp.ofproto
            if delete:
                msg = p.OFPFlowMod(datapath=dp, command=of.OFPFC_DELETE_STRICT,
                    priority=priority, match=p.OFPMatch(**match), out_port=of.OFPP_ANY,
                    out_group=of.OFPG_ANY)
            else:
                actions = []
                for kind, value in acts:
                    if kind == 'dst_ip': actions.append(p.OFPActionSetField(ipv4_dst=value))
                    elif kind == 'dst_mac': actions.append(p.OFPActionSetField(eth_dst=value))
                    elif kind == 'src_ip': actions.append(p.OFPActionSetField(ipv4_src=value))
                    else: actions.append(p.OFPActionOutput(value))
                msg = p.OFPFlowMod(datapath=dp, priority=priority, match=p.OFPMatch(**match),
                    instructions=[p.OFPInstructionActions(of.OFPIT_APPLY_ACTIONS, actions)])
            dp.send_msg(msg)
            self.managed_flowmods_sent += 1

    def barriers(self, timeout=8):
        """Wait for acknowledgments from all three switches."""
        pending = set()

        for dpid in (11, 12, 13):
            dp = self.dp[dpid]
            req = dp.ofproto_parser.OFPBarrierRequest(dp)
            dp.set_xid(req)

            key = (dpid, req.xid)
            self.barrier_waiters[key] = True
            pending.add(key)

            dp.send_msg(req)
            self.barrier_requests_sent += 1

        deadline = time.monotonic() + timeout

        while time.monotonic() < deadline:
            if self.of_errors:
                raise RuntimeError(self.of_errors[-1])
            if all(
                key not in self.barrier_waiters
                for key in pending
            ):
                return True

            hub.sleep(0.05)

        raise TimeoutError(
            "OpenFlow barrier acknowledgement missing"
        )

    def change(self, new):
        if set(self.dp) != {11, 12, 13}:
            raise RuntimeError('Switches disconnected')
        old = dict(self.vip)
        if old == new:
            return 0
        if len(set(new.values())) != 3 or set(new.values()) & {v['real'] for v in SERVERS.values()}:
            raise ValueError('Invalid VIP mapping')
        started = time.monotonic()
        new_priority = self.priority + 1
        # Make-before-break: install the new generation, confirm barriers, then remove old.
        # Short interruptions are possible at the reverse rewrite boundary and are measured.
        try:
            self.send_flows(self.flows(new, new_priority))
            self.barriers()
            self.send_flows(self.flows(old, self.priority, delete=True))
            self.barriers()
        except Exception:
            # Preserve old rules if new generation installation fails; stop experiment.
            try:
                self.send_flows(self.flows(old, self.priority))
                self.barriers()
                self.send_flows(self.flows(new, new_priority, delete=True))
                self.barriers()
            except Exception as exc:
                self.last_error = 'Rollback uncertain: ' + str(exc)
            raise
        self.vip = dict(new)
        self.priority = new_priority
        self.generation += 1
        return round((time.monotonic()-started)*1000, 3)

    def random_vips(self):
        # Optional regression test; normal experiments retain random selection.
        if os.environ.get('PHASE1_VIP_REUSE_TEST') == '1':
            targets = [
                {'h3': '10.0.0.134', 'h4': '10.0.0.130', 'h8': '10.0.0.139'},
                {'h3': '10.0.0.171', 'h4': '10.0.0.108', 'h8': '10.0.0.173'},
            ]
            if self.generation < len(targets):
                self.logger.info('PHASE1 VIP reuse regression test')
                return dict(targets[self.generation])
        excluded = set(self.vip.values()) | {v['real'] for v in SERVERS.values()}
        pool = [f'10.0.0.{i}' for i in range(100, 200) if f'10.0.0.{i}' not in excluded]
        return dict(zip(sorted(SERVERS), secrets.SystemRandom().sample(pool, 3)))

    def log_event(self, old, new, elapsed, status, error=''):
        with EVENTS.open('a', newline='') as f:
            csv.writer(f).writerow([time.time(), self.run_id, self.generation, elapsed,
                                    json.dumps(old, sort_keys=True), json.dumps(new, sort_keys=True), status, error])

    def write_state(self):
        atomic_json(STATE, {'ready': self.ready, 'run_id': self.run_id, 'mode': self.mode,
            'interval': self.interval, 'generation': self.generation, 'vip': self.vip,
            'last_error': self.last_error, 'switches': sorted(self.dp),
            'managed_flowmods_sent': self.managed_flowmods_sent,
            'barrier_requests_sent': self.barrier_requests_sent, 'of_errors': self.of_errors})

    def loop(self):
        while True:
            try:
                if set(self.dp) == {11, 12, 13} and not self.ready:
                    self.send_flows(self.flows(self.vip, self.priority))
                    self.barriers()
                    self.ready = True
                    self.logger.info('PHASE1 READY: %s', self.vip)
                if self.ready and CONTROL.exists():
                    config = json.loads(CONTROL.read_text())
                    if config.get('run_id') != self.run_id:
                        self.run_id = config['run_id']
                        self.mode = config['mode']
                        self.interval = int(config.get('interval', 0))
                        self.last_error = None
                        old = dict(self.vip)
                        duration = self.change(dict(INITIAL))
                        if duration:
                            self.log_event(old, self.vip, duration, 'RESET')
                        self.next_change = time.monotonic() + self.interval if self.interval else None
                    if self.mode == 'periodic' and self.interval > 0 and self.next_change and time.monotonic() >= self.next_change:
                        old = dict(self.vip)
                        target = self.random_vips()
                        try:
                            duration = self.change(target)
                            self.log_event(old, target, duration, 'COMMITTED')
                        except Exception as exc:
                            self.last_error = str(exc)
                            self.log_event(old, target, 0, 'FAILED', str(exc))
                            self.mode = 'halted'
                        self.next_change = time.monotonic() + self.interval
                self.write_state()
            except Exception as exc:
                self.last_error = str(exc)
                self.logger.exception('PHASE1 CONTROLLER ERROR')
                self.write_state()
            hub.sleep(0.2)
