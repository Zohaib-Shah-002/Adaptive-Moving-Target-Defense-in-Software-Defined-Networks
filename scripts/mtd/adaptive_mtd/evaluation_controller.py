"""Passive measurement adapter over the frozen queue controller/policies."""
import json
import time
import queue_controller as frozen


class EvaluationController(frozen.QueueController):
    def __init__(self, *args, **kwargs):
        self.measurement_path = frozen.forwarding.BASE/'measurement_events.jsonl'
        self.measurement_path.open('x').close()
        self.measurement_sequence = 0
        super().__init__(*args, **kwargs)

    def measurement_event(self, event, **values):
        row = dict(event=event, monotonic=time.monotonic(),
                   timestamp=time.time(), run_id=getattr(self, 'run_id', None), **values)
        with self.measurement_path.open('a') as stream:
            stream.write(json.dumps(row, sort_keys=True)+'\n')

    def configure(self, config):
        result = super().configure(config)
        self.measurement_event('mapping_snapshot', vip=dict(self.vip),
                               generation=self.generation, mode=self.mode)
        return result

    def change(self, new):
        old = dict(self.vip)
        if old == new:
            return super().change(new)
        self.measurement_sequence += 1
        key = self.measurement_sequence
        self.measurement_event('change_begin', change_id=key, old_vips=old,
                               new_vips=dict(new))
        try:
            duration = super().change(new)
        except BaseException:
            self.measurement_event('change_end', change_id=key, status='failed',
                                   vip=dict(self.vip))
            raise
        self.measurement_event('change_end', change_id=key, status='committed',
                               vip=dict(self.vip), generation=self.generation)
        return duration

    def observe_probe(self, ev, destination, kind):
        before = self.policy.detector.alerts
        result = super().observe_probe(ev, destination, kind)
        if self.policy.detector.alerts > before:
            self.measurement_event('detector_alert', dpid=ev.msg.datapath.id,
                in_port=ev.msg.match['in_port'], destination=destination,
                probe_type=kind, threshold=self.policy.threshold,
                window_seconds=self.policy.window)
        return result
