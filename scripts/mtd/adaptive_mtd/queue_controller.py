"""Controller adapter: persistent evidence policy; inherited forwarding/lifecycle."""
import csv
import time
import phase2c_controller as lifecycle
from queued_policy import QueuedSelectivePolicy

forwarding = lifecycle.forwarding
FIELDS = ('timestamp','run_id','event','monotonic','host','vip',
          'first_classified_monotonic','last_hit_monotonic','target_monotonic',
          'wait_seconds','reason','new_vip')


class QueueController(lifecycle.Phase2CController):
    def __init__(self, *args, **kwargs):
        self.queue_path = forwarding.BASE/'queue_events.csv'
        with self.queue_path.open('x', newline='') as stream:
            csv.DictWriter(stream, fieldnames=FIELDS).writeheader()
        super().__init__(*args, **kwargs)

    def flush_queue_events(self):
        if not isinstance(self.policy, QueuedSelectivePolicy):
            return
        if self.policy.queue_events_dropped:
            raise RuntimeError('Queue journal overflow; results need review')
        events = self.policy.drain_events()
        if events:
            with self.queue_path.open('a', newline='') as stream:
                writer = csv.DictWriter(stream, fieldnames=FIELDS)
                for event in events:
                    writer.writerow(dict(timestamp=time.time(), run_id=self.run_id, **event))

    def configure(self, config):
        self.flush_queue_events()
        if config.get('action') == 'shutdown':
            return super().configure(config)
        engine = config.get('policy_engine', 'legacy')
        if engine not in ('legacy', 'persistent_queue_v1'):
            raise ValueError('Unknown policy_engine')
        queued = None
        if engine == 'persistent_queue_v1':
            queued = QueuedSelectivePolicy(forwarding.INITIAL,
                mode=config['mode'], interval=config.get('interval',60),
                window=config.get('window',2), threshold=config.get('threshold',12),
                cooldown=config.get('cooldown',5), budget=config.get('budget',3),
                budget_window=config.get('budget_window',30),
                telemetry=config.get('telemetry',True), edges=lifecycle.original.EDGES,
                response_target=config.get('response_target',30))
        super().configure(config)
        if queued is not None:
            queued.start(time.monotonic())
            self.policy = queued

    def write_state(self):
        self.flush_queue_events()
        return super().write_state()
