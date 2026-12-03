"""Pure-Python scan detector and scheduling policy; no network or file actions."""
import ipaddress
import math

def finite(value, name, low, high):
    value = float(value)
    if not math.isfinite(value) or not low <= value <= high:
        raise ValueError('%s must be in [%s, %s]' % (name, low, high))
    return value

class ScanPolicy:
    """Bounded destination-diversity detector keyed by physical ingress edge.

    IPs are limited to the testbed's public VIP pool. Retransmitted SYNs to one
    address do not increase diversity. MAC/IP identities and attacker labels
    are not classifier features. Old observations expire on a monotonic clock.
    """

    def __init__(self, mode, interval=60, window=2, threshold=12, cooldown=5, telemetry=True, edges=()):
        if mode not in ('static', 'periodic', 'observe', 'adaptive'):
            raise ValueError('Unknown policy mode')
        self.mode = mode
        self.interval = finite(interval, 'interval', 1, 3600) if mode != 'static' else 0
        self.window = finite(window, 'window', 0.1, 60)
        value = finite(threshold, 'threshold', 2, 100)
        if not value.is_integer():
            raise ValueError('threshold must be an integer')
        self.threshold = int(value)
        self.cooldown = finite(cooldown, 'cooldown', 0.1, 3600)
        if mode == 'adaptive' and self.cooldown > self.interval:
            raise ValueError('cooldown must not exceed the maximum interval')
        self.telemetry = bool(telemetry)
        if mode in ('observe', 'adaptive') and (not self.telemetry):
            raise ValueError('observe/adaptive require telemetry')
        self.edges = frozenset(edges)
        self.observations = {edge: {} for edge in self.edges}
        self.latched = {edge: False for edge in self.edges}
        self.pending = None
        self.last_commit = None
        self.last_clock = None
        self.syn_seen = 0
        self.arp_seen = 0
        self.alerts = 0
        self.peak_unique = 0

    def clock(self, now):
        if not math.isfinite(now):
            raise ValueError('Clock must be finite')
        if self.last_clock is not None and now < self.last_clock:
            raise ValueError('Monotonic clock moved backwards')
        self.last_clock = now

    def start(self, now):
        self.clock(now)
        self.last_commit = now
        self.pending = None
        for edge in self.edges:
            self.observations[edge].clear()
            self.latched[edge] = False

    def observe(self, edge, destination, now, kind='tcp_syn'):
        self.clock(now)
        if not self.telemetry or edge not in self.edges:
            return None
        try:
            address = ipaddress.IPv4Address(destination)
        except ipaddress.AddressValueError:
            return None
        base = int(ipaddress.IPv4Address('10.0.0.100'))
        if not base <= int(address) < base + 100:
            return None
        if kind not in ('tcp_syn', 'arp_request'):
            raise ValueError('Unsupported observation type')
        self.syn_seen += int(kind == 'tcp_syn')
        self.arp_seen += int(kind == 'arp_request')
        values = self.observations[edge]
        for key, seen in list(values.items()):
            if now - seen > self.window:
                del values[key]
        if len(values) < self.threshold:
            self.latched[edge] = False
        values[str(address)] = now
        count = len(values)
        self.peak_unique = max(self.peak_unique, count)
        if count >= self.threshold and self.mode == 'adaptive':
            self.pending = {'time_monotonic': now, 'edge': edge, 'unique_destinations': count, 'probe_type': kind}
        if count >= self.threshold and (not self.latched[edge]):
            self.latched[edge] = True
            self.alerts += 1
            alert = {'time_monotonic': now, 'edge': edge, 'unique_destinations': count, 'probe_type': kind}
            return alert
        return None

    def due(self, now):
        self.clock(now)
        if self.last_commit is None or self.mode == 'static':
            return None
        elapsed = now - self.last_commit
        if self.mode == 'adaptive':
            if self.pending and now - self.pending['time_monotonic'] > self.window:
                self.pending = None
            if self.pending and elapsed >= self.cooldown:
                return ('scan', dict(self.pending))
        if elapsed >= self.interval:
            return ('maximum_interval' if self.mode == 'adaptive' else 'periodic', None)
        return None

    def committed(self, now):
        self.start(now)

    def summary(self):
        return {'mode': self.mode, 'interval': self.interval, 'window': self.window, 'threshold': self.threshold, 'cooldown': self.cooldown, 'telemetry': self.telemetry, 'syn_seen': self.syn_seen, 'arp_requests_seen': self.arp_seen, 'probe_observations_seen': self.syn_seen + self.arp_seen, 'alerts': self.alerts, 'peak_unique_destinations': self.peak_unique, 'pending_alert': self.pending}
