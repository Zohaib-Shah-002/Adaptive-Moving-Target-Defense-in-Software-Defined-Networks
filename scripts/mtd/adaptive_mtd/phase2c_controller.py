"""Evaluation-only lifecycle adapter; the mutation policy remains inherited."""
import json
import time
import phase2_controller as original

forwarding=original.forwarding
hub=original.hub
DPIDS=original.DPIDS
DECISIONS=original.DECISIONS


class Phase2CController(original.ScanAwarePhase2):
    def __init__(self,*args,**kwargs):
        self.shutdown_requested=False
        super().__init__(*args,**kwargs)

    def configure(self,config):
        if config.get('action')!='shutdown':
            if self.shutdown_requested:raise RuntimeError('Controller already acknowledged shutdown')
            return super().configure(config)
        if not isinstance(config.get('run_id'),str) or not config['run_id']:
            raise ValueError('Shutdown requires a nonempty run_id')
        self.telemetry_rules(False)
        self.active=False
        self.mode='stopped'
        self.run_id=config['run_id']
        self.shutdown_requested=True
        self.logger.info('PHASE2C intentional shutdown acknowledged')

    def write_state(self):
        forwarding.atomic_json(forwarding.STATE,{
            'version':'phase2-comparison-v1','evaluation_protocol':'phase2c-v1',
            'ready':self.ready and not self.shutdown_requested,'run_id':self.run_id,
            'mode':self.mode,'interval':self.interval,'generation':self.generation,
            'vip':self.vip,'last_error':self.last_error,'switches':sorted(self.dp),
            'managed_flowmods_sent':self.managed_flowmods_sent,
            'barrier_requests_sent':self.barrier_requests_sent,
            'observer_flowmods_sent':self.observer_flowmods,'packet_ins':self.packet_ins,
            'host_priorities':self.host_priority,'policy':self.policy.summary(),
            'of_errors':self.of_errors,'shutdown_acknowledged':self.shutdown_requested})

    def loop(self):
        while True:
            try:
                if self.shutdown_requested:
                    self.write_state()
                    hub.sleep(0.1)
                    continue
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
