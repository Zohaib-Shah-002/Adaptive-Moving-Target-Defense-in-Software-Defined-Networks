"""Retain classified current-VIP exposure until service or mapping change.

The detector, cooldown, host-change budget, maximum VIP age and forwarding
semantics are inherited. No attacker identity, discovery result or schedule is
an input. Response target is diagnostic: it is not a guaranteed deadline.
"""
from collections import deque
from multiscale_policy import MultiscaleSelectivePolicy as SelectivePolicy
from scan_policy import finite


class MultiscaleQueuedPolicy(SelectivePolicy):
    def __init__(self, mapping, response_target=30, **kwargs):
        if kwargs.get('mode', 'selective') != 'selective':
            raise ValueError('Queued policy requires selective mode')
        super().__init__(mapping, **kwargs)
        self.response_target = finite(response_target, 'response_target', .1, 3600)
        self.pending_exposures = {}
        self.queue_events = deque()
        self.queue_events_dropped = 0
        self.queued_total = 0
        self.serviced_total = 0
        self.target_misses = 0
        self.max_serviced_wait = 0.0

    def _event(self, event, now, record, **extra):
        if len(self.queue_events) >= 256:
            self.queue_events_dropped += 1
            return
        row = {'event': event, 'monotonic': now, 'host': record['host'],
               'vip': record['vip'], 'first_classified_monotonic': record['first_classified_monotonic'],
               'last_hit_monotonic': record['last_hit_monotonic'],
               'target_monotonic': record['target_monotonic'],
               'wait_seconds': max(0.0, now-record['first_classified_monotonic'])}
        row.update(extra)
        self.queue_events.append(row)

    def drain_events(self):
        events = list(self.queue_events)
        self.queue_events.clear()
        return events

    def start(self, now):
        super().start(now)
        self.pending_exposures.clear()
        self.queue_events.clear()
        self.queued_total = self.serviced_total = self.target_misses = 0
        self.queue_events_dropped = 0
        self.max_serviced_wait = 0.0

    def observe(self, edge, destination, now, kind='tcp_syn', destination_port=None):
        alert, updates = super().observe(edge, destination, now, kind, destination_port)
        # Only records classified by this observation are considered. An
        # unclassified edge cannot refresh an exposure on a classified edge.
        for host, item in self.evidence.items():
            if item['classified_monotonic'] != now or item['edge'] != edge:
                continue
            if item['vip'] != self.mapping[host]:
                continue
            record = self.pending_exposures.get(host)
            if record is None or record['vip'] != item['vip']:
                record = dict(item)
                record.update(first_classified_monotonic=now,
                              target_monotonic=now+self.response_target,
                              wait_reason='', target_missed=False)
                self.pending_exposures[host] = record
                self.queued_total += 1
                self._event('enqueued', now, record)
            else:
                record['last_hit_monotonic'] = max(record['last_hit_monotonic'], item['last_hit_monotonic'])
                record['unique_destinations'] = max(record['unique_destinations'], item['unique_destinations'])
                # Repeated hits never move the original response target.
        return alert, updates

    def _synchronize(self, now):
        for host, item in list(self.pending_exposures.items()):
            if item['vip'] != self.mapping[host]:
                self._event('mapping_invalidated', now, item)
                del self.pending_exposures[host]
                continue
            if now > item['target_monotonic'] and not item['target_missed']:
                item['target_missed'] = True
                self.target_misses += 1
                self._event('response_target_missed', now, item)

    def _waiting(self, item, reason, now):
        if item['wait_reason'] != reason:
            item['wait_reason'] = reason
            self._event('deferred_'+reason, now, item)

    def due(self, now):
        self.detector.clock(now)
        if not self.last_mutation:
            return None
        self._synchronize(now)
        overdue = tuple(sorted(host for host, when in self.last_mutation.items()
                               if now-when >= self.interval))
        if overdue:
            return {'reason': 'maximum_interval', 'hosts': overdue, 'evidence': {}}
        eligible = []
        for host, item in self.pending_exposures.items():
            if now-self.last_mutation[host] < self.cooldown:
                self.cooldown_deferred_hosts.add(host)
                self._waiting(item, 'cooldown', now)
            else:
                eligible.append(host)
        # Keep the parent policy's most-recent-hit ordering. Retention is the
        # experimental change; a new priority heuristic would confound it.
        eligible.sort(key=lambda host: (-self.pending_exposures[host]['last_hit_monotonic'], host))
        remaining = self.remaining_budget(now)
        selected = tuple(eligible[:remaining])
        for host in eligible[remaining:]:
            self.budget_deferred_hosts.add(host)
            self._waiting(self.pending_exposures[host], 'budget', now)
        if not selected:
            return None
        return {'reason': 'scan_selective', 'hosts': selected,
                'evidence': {host: dict(self.pending_exposures[host]) for host in selected}}

    def committed(self, decision, new_mapping, now):
        # Parent validates the exact changed hosts and the rolling budget
        # before consuming capacity. A due() call alone consumes nothing.
        before = {host: dict(self.pending_exposures[host]) for host in decision['hosts']
                  if host in self.pending_exposures}
        super().committed(decision, new_mapping, now)
        for host, item in before.items():
            if now > item['target_monotonic'] and not item['target_missed']:
                self.target_misses += 1
                self._event('response_target_missed', now, item)
            waited = max(0.0, now-item['first_classified_monotonic'])
            self.max_serviced_wait = max(self.max_serviced_wait, waited)
            self.serviced_total += 1
            self._event('serviced', now, item, reason=decision['reason'], new_vip=new_mapping[host])
            self.pending_exposures.pop(host, None)

    def summary(self):
        value = super().summary()
        value.update(policy_engine='persistent_queue_v1', response_target_seconds=self.response_target,
                     pending_exposures=self.pending_exposures, queued_total=self.queued_total,
                     serviced_total=self.serviced_total, response_target_misses=self.target_misses,
                     max_serviced_wait_seconds=self.max_serviced_wait,
                     queue_events_dropped=self.queue_events_dropped)
        return value
