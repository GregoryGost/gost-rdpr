"""DNS evidence, cycle completeness, and conservative reconciliation."""

import asyncio
import dataclasses
import gc
import importlib
import json
import logging
import math
import os
import sys
from base64 import urlsafe_b64decode
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from hashlib import sha256
from itertools import pairwise
from types import SimpleNamespace
from unittest.mock import AsyncMock, mock_open
from weakref import ref

import dns.asyncresolver
import dns.exception
import dns.message
import dns.rdatatype
import dns.resolver
import dns.rrset
import httpx
import pytest
from prometheus_client import REGISTRY

pytestmark = pytest.mark.unit

ROS_RETRY_METHODS = frozenset({'GET', 'POST', 'PATCH', 'DELETE'})


@pytest.mark.parametrize('namespaced', [False, True])
async def test_memory_collector_reads_current_cgroup_and_omits_unavailable_files(app, tmp_path, namespaced):
  """Read a mounted cgroup subtree and distinguish unavailable data from an unlimited limit.

  app loads settings in isolation, tmp_path holds synthetic kernel files, and
  namespaced selects a membership path relative to the container's cgroup root.
  """
  # metrics provides the same collector used by the real Prometheus registry.
  metrics = importlib.import_module('metrics.metrics')
  # proc simulates /proc/self. mount contains a root value distinct from the child's usage.
  proc = tmp_path / 'proc'
  proc.mkdir()
  mount = tmp_path / 'cgroup mount'
  # child is the cgroup whose values belong to the Python process.
  child = mount / 'init'
  child.mkdir(parents=True)
  (mount / 'memory.current').write_text('999999\n', encoding='ascii')
  # mount_point is encoded as it would appear in mountinfo, with whitespace escaped.
  mount_point = mount.as_posix().replace(' ', r'\040')
  # mountinfo lists the real mount and, in the namespaced case, a competing path in another visible mount.
  mountinfo = f'31 30 0:27 /service {mount_point} rw - cgroup2 none rw\n'
  if namespaced:
    # other_mount is a visible hierarchy with an unrelated child whose path matches textually.
    other_mount = tmp_path / 'other'
    (other_mount / 'init').mkdir(parents=True)
    (other_mount / 'init' / 'memory.current').write_text('123456\n', encoding='ascii')
    mountinfo += f'32 30 0:27 / {other_mount.as_posix().replace(" ", r"\040")} rw - cgroup2 none rw\n'
  (proc / 'mountinfo').write_text(mountinfo, encoding='utf-8')
  (proc / 'cgroup').write_text('0::/init\n' if namespaced else '0::/service/init\n', encoding='ascii')
  (proc / 'status').write_text('VmHWM:\t20 kB\nRssAnon:\t7 kB\nThreads:\t3\n', encoding='ascii')
  (child / 'cgroup.procs').write_text(f'{os.getpid()}\n', encoding='ascii')
  (child / 'memory.current').write_text('8192\n', encoding='ascii')
  (child / 'memory.high').write_text('max\n', encoding='ascii')
  (child / 'memory.max').write_text('unknown\n', encoding='ascii')
  (child / 'memory.stat').write_text('anon 4096\nfile 1024\npgfault 9\n', encoding='ascii')
  (child / 'memory.events').write_text('high 2\noom_kill 0\nother 12\n', encoding='ascii')
  # pressure_file is readable on the first scrape and absent on the second.
  pressure_file = child / 'memory.pressure'
  pressure_file.write_text('\nsome avg10=2.50 avg60=0.00 total=9000\n', encoding='ascii')
  # collector reads the fixture tree. family and sample are the emitted Prometheus records.
  collector = metrics.LinuxMemoryCollector(proc)
  # samples keeps labels so absent, zero and unlimited readings remain distinguishable.
  samples = {
    (sample.name, tuple(sorted(sample.labels.items()))): sample.value
    for family in collector.collect()
    for sample in family.samples
  }
  assert samples['gost_process_memory_bytes', (('kind', 'peak_rss'),)] == 20 * 1024
  assert samples['gost_process_memory_bytes', (('kind', 'anonymous'),)] == 7 * 1024
  assert samples['gost_process_threads', ()] == 3
  assert samples['gost_cgroup_memory_bytes', (('kind', 'current'),)] == 8192
  assert samples['gost_cgroup_memory_bytes', (('kind', 'high'),)] == math.inf
  assert ('gost_cgroup_memory_bytes', (('kind', 'max'),)) not in samples
  assert ('gost_cgroup_memory_bytes', (('kind', 'pgfault'),)) not in samples
  assert samples['gost_cgroup_memory_events_total', (('event', 'oom_kill'),)] == 0
  assert samples['gost_cgroup_memory_pressure_ratio', (('stall', 'some'), ('window', '10s'))] == 0.025
  assert samples['gost_cgroup_memory_pressure_seconds_total', (('stall', 'some'),)] == 0.009
  pressure_file.unlink()
  assert 'gost_cgroup_memory_pressure_seconds' not in {family.name for family in collector.collect()}
  if namespaced:
    (child / 'cgroup.procs').write_text('', encoding='ascii')
    assert 'gost_cgroup_memory_bytes' not in {family.name for family in collector.collect()}


@pytest.mark.parametrize('configured', [None, '3', '17'])
async def test_resolution_progress_limit_uses_default_and_environment(app, monkeypatch, configured):
  """Read the intermediate-message budget from the environment, defaulting to ten.

  app blocks secret-file loading; monkeypatch restores the configured environment.
  configured selects an absent override or one of two valid integer budgets.
  """
  # settings_type constructs an isolated settings value without changing application globals.
  settings_type = type(app.settings)
  monkeypatch.delenv('RESOLVE_DOMAINS_LOG_EVERY', raising=False)
  if configured is not None:
    monkeypatch.setenv('RESOLVE_DOMAINS_LOG_EVERY', configured)
  assert settings_type(_env_file=None).resolve_domains_log_every == (10 if configured is None else int(configured))


@pytest.mark.parametrize('configured', ['-10', '-1', '0', '1', '2', '3.5', 'invalid'])
async def test_resolution_progress_limit_rejects_values_below_three_or_nonintegers(app, monkeypatch, configured):
  """Reject invalid configured budgets before starting any saving pass.

  app prevents .env reads, monkeypatch isolates RESOLVE_DOMAINS_LOG_EVERY, and
  configured covers the lower boundary and invalid integer representations.
  """
  from pydantic import ValidationError

  monkeypatch.setenv('RESOLVE_DOMAINS_LOG_EVERY', configured)
  with pytest.raises(ValidationError, match='resolve_domains_log_every'):
    type(app.settings)(_env_file=None)


@pytest.mark.parametrize('mode_name', ['DOMAINS_RESOLVE_NEW', 'DOMAINS_RESOLVE_STALE'])
async def test_empty_resolution_pass_logs_only_explicit_empty_message(app, saving_boundary, caplog, mode_name):
  """An empty NEW or STALE pass emits only the requested empty-pass message.

  app and saving_boundary isolate I/O; caplog captures INFO records, and
  mode_name chooses the automatic pass whose selected membership is empty.
  """
  # mode is the public coordinator scan kind; records holds INFO text; record is one captured log entry.
  mode = getattr(importlib.import_module('jobs.job_registry').Jobs, mode_name)
  caplog.set_level(logging.INFO)
  caplog.clear()
  await saving_boundary.resolver.domains_resolve(mode)
  records = [record.getMessage() for record in caplog.records if record.levelno == logging.INFO]
  assert records == ['Нет доменов для обработки']
  saving_boundary.repository.get_dns_servers_for_resolve.assert_not_awaited()


def resolution_log_records(caplog, kind, *, run_id=None, level=logging.INFO):
  """Return captured resolution records for kind, optional run_id, and level.

  caplog owns the captured records. Only the stable message prefix and origin
  identifier are selected; summary wording and elapsed values remain unconstrained.
  """
  # record is each emitted logging record examined for the requested event kind.
  return [
    record
    for record in caplog.records
    if record.levelno == level
    and str(record.msg).startswith(f'Resolution {kind} ')
    and (run_id is None or record.args[0] == run_id)
  ]


@pytest.mark.parametrize('mode_name', ['DOMAINS_RESOLVE_NEW', 'DOMAINS_RESOLVE_STALE'])
@pytest.mark.parametrize(('total', 'limit'), [(1, 10), (2, 10), (3, 3), (4, 3), (7, 3), (11, 3), (37, 10)])
async def test_resolution_progress_fairly_spans_completed_membership(
  app, saving_boundary, caplog, monkeypatch, mode_name, total, limit
):
  """Spread bounded intermediate INFO across the whole nonempty pass.

  total and limit cover short passes and uneven divisions; mode_name selects NEW
  or STALE. app/saving_boundary isolate I/O, monkeypatch sets the budget, and
  caplog observes logs independently of Prometheus snapshot fields.
  """
  # boundary provides the real coordinator with fake DNS and repository boundaries.
  boundary = saving_boundary
  # mode identifies the public automatic pass; getter selects its repository query.
  mode = getattr(importlib.import_module('jobs.job_registry').Jobs, mode_name)
  getter = (
    boundary.repository.get_new_domains_for_resolve
    if mode_name == 'DOMAINS_RESOLVE_NEW'
    else boundary.repository.get_stale_domains_for_resolve
  )
  # value assigns a distinct selected ID to each member.
  getter.return_value = [boundary.candidate(value) for value in range(1, total + 1)]
  monkeypatch.setattr(app.settings, 'resolve_domains_log_every', limit)
  caplog.set_level(logging.INFO)
  caplog.clear()
  await boundary.resolver.domains_resolve(mode)
  # run is the originating operation, even if a newer run later replaces the gauge.
  run = boundary.commands[0].observation.run
  # progress contains the emitted counts; record extracts each captured argument tuple.
  progress = [record.args[2] for record in resolution_log_records(caplog, 'progress', run_id=run.run_id)]
  assert len(progress) <= min(limit, total - 1)
  assert bool(progress) is (total > 1)
  assert progress == sorted(set(progress))
  assert all(0 < completed < total for completed in progress)  # completed is one intermediate count.
  # boundaries includes start and final completion; gaps measures fair spacing between reports.
  # left and right are consecutive reported boundaries, including the two endpoints.
  boundaries = [0, *progress, total]
  gaps = [right - left for left, right in pairwise(boundaries)]
  assert max(gaps) - min(gaps) <= 1
  assert len(resolution_log_records(caplog, 'selected', run_id=run.run_id)) == 1
  assert resolution_log_records(caplog, 'selected', run_id=run.run_id)[0].args[2] == total
  # record contains total and remaining beside each intermediate completed count.
  for record in resolution_log_records(caplog, 'progress', run_id=run.run_id):
    assert record.args[3] == total
    assert record.args[4] == total - record.args[2]
  assert len(resolution_log_records(caplog, 'processing', run_id=run.run_id)) == 1
  assert len(resolution_log_records(caplog, 'persistence', run_id=run.run_id)) == 1
  assert len([record for record in caplog.records if record.levelno == logging.INFO]) == len(progress) + 3
  assert run.snapshot()['selected'] == run.snapshot()['attempted'] == run.snapshot()['covered'] == total
  assert run.snapshot()['success'] == total
  assert run.snapshot()['active'] == 0


async def test_failed_dns_pass_confirms_marker_only_results(app, saving_boundary, caplog):
  """A failed DNS pass retains processing failures while confirming attempt markers.

  app/saving_boundary preserve the real DNS classifier behind synthetic SERVFAIL
  responses, and caplog observes separate processing and persistence summaries.
  """
  # boundary provides the real coordinator; jobs chooses the NEW scan.
  boundary = saving_boundary
  jobs = importlib.import_module('jobs.job_registry').Jobs
  # admit is the receipt-preserving repository fake; its wrapper adds the real observation contract.
  admit = boundary.repository.put_domain_after_resolve.side_effect

  async def observed_admission(domain):
    """Admit domain through the receipt fake and publish the repository's normal lifecycle events."""
    app.resolver.notify_observation(domain.observation, 'admission_started', app.resolver.perf_counter())
    await admit(domain)
    # event advances admission and confirmed persistence independently of processing failure.
    for event in ('admitted', 'confirmed'):
      app.resolver.notify_observation(domain.observation, event, app.resolver.perf_counter())

  boundary.repository.put_domain_after_resolve.side_effect = observed_admission
  # value identifies each domain whose A and CNAME evidence both fail.
  boundary.repository.get_new_domains_for_resolve.return_value = [boundary.candidate(value) for value in (1, 2, 3)]
  for value in (1, 2, 3):
    boundary.outcomes[f'domain-{value}.example.test'] = 'servfail'
  caplog.set_level(logging.INFO)
  caplog.clear()
  await boundary.resolver.domains_resolve(jobs.DOMAINS_RESOLVE_NEW)
  assert [command.id for command in boundary.commands] == [1, 2, 3]  # command is one finished failure.
  assert all(command.last_attempt_at is not None for command in boundary.commands)
  # processing and persistence are primitive aggregate snapshots at their distinct boundaries.
  processing = resolution_log_records(caplog, 'processing')[0].args[2]
  persistence = resolution_log_records(caplog, 'persistence')[0].args[2]
  assert len(resolution_log_records(caplog, 'processing')) == len(resolution_log_records(caplog, 'persistence')) == 1
  assert processing['failure'] == processing['completed_membership'] == 3
  assert persistence['not_required'] == 0
  assert persistence['admitted'] == persistence['confirmed'] == 3
  assert persistence['pending'] == persistence['unknown'] == 0


async def test_resolution_progress_waits_for_out_of_order_completions(app, saving_boundary, caplog, monkeypatch):
  """Starting or covering members cannot advance completed progress.

  app/saving_boundary block four real DNS classifications, monkeypatch permits
  four workers, and caplog records each deliberately released completion.
  """
  # boundary supplies isolated DNS gates; jobs names the public NEW scan entrypoint.
  boundary = saving_boundary
  jobs = importlib.import_module('jobs.job_registry').Jobs
  monkeypatch.setattr(app.settings, 'domains_resolve_worker_limit', 4)
  monkeypatch.setattr(app.settings, 'resolve_domains_log_every', 3)
  # value names each domain whose completion is controlled independently.
  boundary.repository.get_new_domains_for_resolve.return_value = [boundary.candidate(value) for value in (1, 2, 3, 4)]
  for value in (1, 2, 3, 4):
    boundary.gates[f'domain-{value}.example.test'] = asyncio.Event()
  caplog.set_level(logging.INFO)
  caplog.clear()
  await boundary.coordinator.submit_scan(jobs.DOMAINS_RESOLVE_NEW, resolver=boundary.resolver)
  # The predicate waits until all four workers have reached their blocked DNS queries.
  await await_condition(lambda: len(boundary.queries) == 4)
  assert resolution_log_records(caplog, 'progress') == []
  assert resolution_log_records(caplog, 'processing') == []
  # completed is the actual completion count; value deliberately differs from selection order.
  for completed, value in enumerate((3, 1, 4, 2), start=1):
    # before identifies the records already checked at an earlier completion boundary.
    before = len(resolution_log_records(caplog, 'progress'))
    boundary.gates[f'domain-{value}.example.test'].set()
    # The admission predicate freezes completed and waits for this result to reach the repository.
    await await_condition(lambda completed=completed: len(boundary.commands) == completed)
    # The active-work predicate waits for the same completion to retire its worker reservation.
    await await_condition(lambda completed=completed: len(boundary.coordinator._active) == 4 - completed)
    # record is each newly emitted progress update; it must reflect this actual completed count.
    for record in resolution_log_records(caplog, 'progress')[before:]:
      assert record.args[2] == completed < 4
      assert record.args[4] == 4 - completed
  await asyncio.wait_for(boundary.coordinator.wait_idle(), timeout=3)
  assert 1 <= len(resolution_log_records(caplog, 'progress')) <= 3
  assert [command.id for command in boundary.commands] == [3, 1, 4, 2]  # command is one admitted source result.


@pytest.fixture
def saving_operation_allocations(app, monkeypatch):
  """Record physical allocations without retaining their operations or replacing coordinator behavior.

  app provides the real operation class and monkeypatch restores its constructor after each test.
  """
  # allocated records IDs only. initialize is the original initializer with its slots and defaults intact.
  allocated = []
  initialize = app.resolver._SavingOperation.__init__

  def record_allocation(operation, *args, **kwargs):
    """Forward constructor arguments, then record the initialized operation's ID."""
    initialize(operation, *args, **kwargs)
    allocated.append(operation.domain_id)

  monkeypatch.setattr(app.resolver._SavingOperation, '__init__', record_allocation)
  return allocated


async def test_promoted_stale_member_completes_pass_without_becoming_its_attempt(
  app, saving_boundary, caplog, saving_operation_allocations
):
  """Drain an ordered STALE snapshot after promoting a domain beyond the ready window.

  app and saving_boundary isolate the real coordinator and its DNS and writer boundaries.
  caplog exposes logical membership totals, and saving_operation_allocations observes physical allocations.
  """
  # boundary controls DNS and repository results. jobs identifies the STALE scan.
  boundary = saving_boundary
  jobs = importlib.import_module('jobs.job_registry').Jobs
  # tail_id lies beyond the 1024 ready slots and the one active worker.
  # selected_ids fixes snapshot order, with 3 before 2 to catch a reorder by ID.
  tail_id = 1030
  selected_ids = [1, 3, 2, *range(4, tail_id + 1)]
  # value is the ID assigned to each detached descriptor in snapshot order.
  boundary.repository.get_stale_domains_for_resolve.return_value = [boundary.candidate(value) for value in selected_ids]
  boundary.repository.get_domain_candidate_for_resolve.side_effect = None
  boundary.repository.get_domain_candidate_for_resolve.return_value = app.dto.DomainCandidate(
    id=tail_id, name='fresh-manual.example.test'
  )
  # coordinator owns the workers, and release holds the first DNS call while the snapshot is adopted.
  coordinator = boundary.coordinator
  release = boundary.gates['domain-1.example.test'] = asyncio.Event()
  # empty_dict_size is the capacity of a new empty dict on this same interpreter.
  empty_dict_size = sys.getsizeof({})
  # empty_queue_sizes records both ready queues before their first reservation.
  empty_queue_sizes = (sys.getsizeof(coordinator._priority), sys.getsizeof(coordinator._stale))
  caplog.set_level(logging.INFO)
  caplog.clear()
  try:
    await coordinator.submit_scan(jobs.DOMAINS_RESOLVE_STALE, resolver=boundary.resolver)
    # Capture must have finished before the cap is measured or priority demand is introduced.
    await await_condition(lambda: len(boundary.queries) == 1 and coordinator._capturing is None)
    assert 1 <= len(saving_operation_allocations) <= 1025
    assert tail_id not in saving_operation_allocations

    # The ongoing pass uses the old DNS snapshot, while the manual attempt reads the new endpoint.
    boundary.repository.get_dns_servers_for_resolve.return_value = ([app.Server(server='192.0.2.54')], [])
    await coordinator.submit_stored(tail_id, resolver=boundary.resolver)
    assert resolution_log_records(caplog, 'progress') == []
    release.set()
    await asyncio.wait_for(coordinator.wait_idle(), timeout=10)

    # expected_dns excludes the replaced descriptor for tail_id. value maps each ordinary ID to its fixture name.
    expected_dns = [
      ('domain-1.example.test', '192.0.2.53', dns.rdatatype.A),
      ('fresh-manual.example.test', '192.0.2.54', dns.rdatatype.A),
      *((f'domain-{value}.example.test', '192.0.2.53', dns.rdatatype.A) for value in selected_ids[1:-1]),
    ]
    assert boundary.queries == expected_dns
    # command is one admitted result. The manual head covers the tail without a second automatic write.
    assert [command.id for command in boundary.commands] == [1, tail_id, *selected_ids[1:-1]]
    boundary.repository.get_stale_domains_for_resolve.assert_awaited_once()
    boundary.repository.get_domain_candidate_for_resolve.assert_awaited_once_with(tail_id)
    assert boundary.repository.get_dns_servers_for_resolve.await_count == 2

    # stale and stored are the distinct measurement runs for automatic and explicit processing.
    stale = boundary.commands[0].observation.run
    stored = boundary.commands[1].observation.run
    assert stale is not stored
    assert stale.snapshot()['selected'] == stale.snapshot()['covered'] == len(selected_ids)
    assert stale.snapshot()['attempted'] == len(selected_ids) - 1
    assert stored.snapshot()['selected'] == stored.snapshot()['attempted'] == 1
    # summary is the STALE processing log, whose membership counters include the promoted domain.
    summary = resolution_log_records(caplog, 'processing', run_id=stale.run_id)[0].args[2]
    assert summary['completed_membership'] == len(selected_ids)
    assert summary['remaining_membership'] == 0
    assert 'completed_membership' not in stale.snapshot()

    # Only inspect capacity after every known receipt has been reaped.
    await await_condition(lambda: not coordinator._owners and not coordinator._receipts)
    assert sys.getsizeof(coordinator._owners) == sys.getsizeof(coordinator._receipts) == empty_dict_size
    assert (sys.getsizeof(coordinator._priority), sys.getsizeof(coordinator._stale)) == empty_queue_sizes
  finally:
    release.set()


@pytest.mark.parametrize('terminal', ['confirmed', 'final-unknown', 'cancelled'])
async def test_new_priority_latent_head_keeps_manual_successor_separate(
  app, saving_boundary, saving_operation_allocations, terminal
):
  """Keep an independently cancellable manual successor behind a latent head promoted by NEW.

  app and saving_boundary expose the real coordinator with controlled DNS and receipt timing.
  saving_operation_allocations detects a forced allocation at manual acceptance. terminal chooses
  the head's confirmed or final unknown receipt, or cancellation of the still-queued manual waiter.
  """
  # boundary controls the I/O. coordinator owns priority, and jobs names the two automatic passes.
  boundary = saving_boundary
  coordinator = boundary.coordinator
  jobs = importlib.import_module('jobs.job_registry').Jobs
  # outcomes supplies the real receipt states for the controlled writer.
  outcomes = importlib.import_module('models.dto.queue_dto').WriteOutcome
  # tail_id remains outside the ready window while domain 1 is blocked, and value identifies each member.
  tail_id = 1030
  boundary.repository.get_stale_domains_for_resolve.return_value = [
    boundary.candidate(value) for value in range(1, tail_id + 1)
  ]
  boundary.repository.get_new_domains_for_resolve.return_value = [
    app.dto.DomainCandidate(id=tail_id, name='different-new-snapshot.example.test')
  ]
  boundary.repository.get_domain_candidate_for_resolve.side_effect = None
  boundary.repository.get_domain_candidate_for_resolve.return_value = app.dto.DomainCandidate(
    id=tail_id, name='fresh-manual.example.test'
  )
  # release holds the first attempt while both same-ID priority claims are registered.
  release = boundary.gates['domain-1.example.test'] = asyncio.Event()
  # manual is the caller-owned successor task and remains available for cancellation in cleanup.
  manual = None

  async def writer(domain):
    """Admit domain and withhold only the original tail attempt's receipt outcome."""
    boundary.commands.append(domain)
    domain.write_receipt.mark_admitted()
    if domain.name != 'domain-1030.example.test':
      domain.write_receipt.set_outcome(outcomes.CONFIRMED)

  boundary.repository.put_domain_after_resolve.side_effect = writer
  try:
    await coordinator.submit_scan(jobs.DOMAINS_RESOLVE_STALE, resolver=boundary.resolver)
    await await_condition(lambda: len(boundary.queries) == 1 and coordinator._capturing is None)
    await coordinator.submit_scan(jobs.DOMAINS_RESOLVE_NEW, resolver=boundary.resolver)
    # The completed NEW capture has added priority to the existing STALE reservation.
    await await_condition(
      lambda: boundary.repository.get_new_domains_for_resolve.await_count == 1 and coordinator._capturing is None
    )
    assert tail_id not in saving_operation_allocations

    manual = asyncio.create_task(boundary.resolver.resolve_stored_domain(tail_id))
    # The manual call has reserved capacity while the only worker is still blocked.
    await await_condition(lambda: coordinator._explicit_count == 1)
    assert saving_operation_allocations.count(tail_id) == 1
    if terminal == 'cancelled':
      manual.cancel()
      with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(manual, timeout=2)
    release.set()
    await await_condition(lambda: len(boundary.commands) >= 2)
    assert boundary.commands[1].name == 'domain-1030.example.test'
    assert boundary.commands[1].observation.run is boundary.commands[0].observation.run
    # receipt is the first tail attempt's independent evidence, which survives processing completion.
    receipt = boundary.commands[1].write_receipt
    assert receipt.admitted
    assert receipt.outcome == outcomes.PENDING
    # expected_priority is the expected DNS prefix, with the manual name only after confirmed commit.
    expected_priority = ['domain-1.example.test', 'domain-1030.example.test']
    if terminal != 'cancelled':
      await await_condition(lambda: not coordinator._active)
      # name is the DNS query name. The pending successor prevents ordinary STALE dispatch.
      assert [name for name, _, _ in boundary.queries] == expected_priority
      assert not manual.done()
      boundary.repository.get_domain_candidate_for_resolve.assert_not_awaited()
      if terminal == 'confirmed':
        receipt.set_outcome(outcomes.CONFIRMED)
        await asyncio.wait_for(manual, timeout=2)
        expected_priority.append('fresh-manual.example.test')
      else:
        receipt.set_outcome(outcomes.FINAL_UNKNOWN)
        receipt.set_outcome(outcomes.CONFIRMED)
        await scheduling_turn()
        assert receipt.outcome == outcomes.FINAL_UNKNOWN
        assert not manual.done()
        assert [name for name, _, _ in boundary.queries] == expected_priority
        manual.cancel()
        with pytest.raises(asyncio.CancelledError):
          await asyncio.wait_for(manual, timeout=2)

    await asyncio.wait_for(coordinator.wait_idle(), timeout=10)
    # name is the actual query name. value enumerates ordinary STALE IDs in snapshot order.
    assert [name for name, _, _ in boundary.queries] == [
      *expected_priority,
      *(f'domain-{value}.example.test' for value in range(2, tail_id)),
    ]
    # manual_ids contains a fresh same-ID write only when the previous receipt was confirmed.
    manual_ids = [tail_id] if terminal == 'confirmed' else []
    # command is one admitted result, including the independently accepted manual result when present.
    assert [command.id for command in boundary.commands] == [1, tail_id, *manual_ids, *range(2, tail_id)]
    if terminal == 'confirmed':
      boundary.repository.get_domain_candidate_for_resolve.assert_awaited_once_with(tail_id)
      assert boundary.commands[2].write_receipt is not receipt
    else:
      boundary.repository.get_domain_candidate_for_resolve.assert_not_awaited()
    if terminal == 'final-unknown':
      assert coordinator._receipts
  finally:
    release.set()
    if manual is not None:
      manual.cancel()
      await asyncio.gather(manual, return_exceptions=True)


@pytest.mark.parametrize('terminal', ['withdrawn-passes', 'writer-failed'])
async def test_latent_manual_successor_retires_after_automatic_interests_end(
  app, saving_boundary, saving_operation_allocations, terminal
):
  """Withdraw both automatic interests or fail the writer while the manual successor is queued.

  app and saving_boundary keep dispatch real and hold the first DNS operation until cleanup.
  saving_operation_allocations records whether the latent head ever became a physical operation.
  terminal chooses between surviving independent demand and a sticky failure that wakes every waiter.
  """
  # boundary controls DNS and writer events. coordinator owns pending reservations, and jobs names the scan modes.
  boundary = saving_boundary
  coordinator = boundary.coordinator
  jobs = importlib.import_module('jobs.job_registry').Jobs
  # tail_id lies outside the ready window. value is one ID in the automatic snapshots.
  tail_id = 1030
  boundary.repository.get_stale_domains_for_resolve.return_value = [
    boundary.candidate(value) for value in range(1, tail_id + 1)
  ]
  boundary.repository.get_new_domains_for_resolve.return_value = [boundary.candidate(tail_id)]
  boundary.repository.get_domain_candidate_for_resolve.side_effect = None
  boundary.repository.get_domain_candidate_for_resolve.return_value = app.dto.DomainCandidate(
    id=tail_id, name='fresh-manual.example.test'
  )
  # release holds the first worker in DNS so the automatic tail cannot start before the test withdraws demand.
  release = boundary.gates['domain-1.example.test'] = asyncio.Event()
  # stale and new own their respective passes. accepted tracks both manual waiters for teardown.
  stale = asyncio.create_task(boundary.resolver.domains_resolve(jobs.DOMAINS_RESOLVE_STALE))
  new = None
  accepted = []
  try:
    await await_condition(lambda: len(boundary.queries) == 1 and coordinator._capturing is None)
    new = asyncio.create_task(boundary.resolver.domains_resolve(jobs.DOMAINS_RESOLVE_NEW))
    # NEW has promoted the latent tail once its only selection returns and adoption ends.
    await await_condition(
      lambda: boundary.repository.get_new_domains_for_resolve.await_count == 1 and coordinator._capturing is None
    )
    assert tail_id not in saving_operation_allocations
    accepted.append(asyncio.create_task(boundary.resolver.resolve_stored_domain(tail_id)))
    accepted.append(asyncio.create_task(boundary.resolver.resolve_stored_domain(tail_id)))
    # Each accepted manual waiter owns a distinct capacity slot.
    await await_condition(lambda: coordinator._explicit_count == 2)
    accepted[0].cancel()
    with pytest.raises(asyncio.CancelledError):
      await asyncio.wait_for(accepted[0], timeout=2)
    assert coordinator._explicit_count == 1
    assert saving_operation_allocations.count(tail_id) == 2
    if terminal == 'withdrawn-passes':
      # Withdrawing NEW still leaves STALE's interest. Withdrawing STALE then releases the manual successor.
      new.cancel()
      with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(new, timeout=2)
      assert not accepted[1].done()
      stale.cancel()
      with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(stale, timeout=2)
      await asyncio.wait_for(accepted[1], timeout=2)
      await asyncio.wait_for(coordinator.wait_idle(), timeout=2)
      # Only the stored successor rereads the record and admits a result.
      boundary.repository.get_domain_candidate_for_resolve.assert_awaited_once_with(tail_id)
      # command is the admitted result, from the sole surviving manual demand.
      assert [command.id for command in boundary.commands] == [tail_id]
      assert boundary.queries == [
        ('domain-1.example.test', '192.0.2.53', dns.rdatatype.A),
        ('fresh-manual.example.test', '192.0.2.53', dns.rdatatype.A),
      ]
    else:
      boundary.repository.writer_failure = app.database.WriterFailedError('Synthetic terminal writer failure')
      # wakeup delivers failure to the coordinator without needing a new queue command.
      for wakeup in tuple(boundary.repository.writer_wakeups):
        wakeup.set()
      # waiter is each task that must receive sticky failure even though the manual tail never starts.
      for waiter in (stale, new, accepted[1]):
        with pytest.raises(app.database.DatabaseWriteError, match='Synthetic terminal writer failure'):
          await asyncio.wait_for(waiter, timeout=2)
      await await_condition(lambda: not coordinator._active)
      boundary.repository.get_domain_candidate_for_resolve.assert_not_awaited()
      assert boundary.commands == []
      assert boundary.queries == [('domain-1.example.test', '192.0.2.53', dns.rdatatype.A)]
    assert coordinator._explicit_count == 0
    assert saving_operation_allocations.count(tail_id) == 2
  finally:
    release.set()
    # task is one test-owned waiter. The new task is optional if setup failed early.
    for task in (stale, new, *accepted):
      if task is not None:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


async def test_shared_active_members_delay_logs_without_delaying_new_pass_return(
  app, saving_boundary, caplog, monkeypatch
):
  """Logical coverage preserves its boundary while logs await shared completion.

  app/saving_boundary isolate the coordinator; monkeypatch permits two workers,
  and caplog must not mislabel either running shared member as completed.
  """
  # boundary controls the two active stored operations; jobs supplies the NEW mode.
  boundary = saving_boundary
  jobs = importlib.import_module('jobs.job_registry').Jobs
  monkeypatch.setattr(app.settings, 'domains_resolve_worker_limit', 2)
  # value identifies membership; the callback reloads id and ignores unused query kwargs.
  boundary.repository.get_domain_candidate_for_resolve.side_effect = lambda id, **kwargs: boundary.candidate(id)
  boundary.repository.get_new_domains_for_resolve.return_value = [boundary.candidate(value) for value in (1, 2)]
  for value in (1, 2):
    boundary.gates[f'domain-{value}.example.test'] = asyncio.Event()
  await boundary.coordinator.submit_stored(1, resolver=boundary.resolver)
  await boundary.coordinator.submit_stored(2, resolver=boundary.resolver)
  # The predicate waits for both shared stored operations to enter DNS before NEW adopts them.
  await await_condition(lambda: len(boundary.queries) == 2)
  caplog.set_level(logging.INFO)
  caplog.clear()
  await asyncio.wait_for(boundary.resolver.domains_resolve(jobs.DOMAINS_RESOLVE_NEW), timeout=1)
  # run is the latest NEW metrics origin, whose existing coverage contract is already satisfied.
  run = importlib.import_module('metrics.metrics').ResolutionRun._latest['new']
  assert run.snapshot()['selected'] == run.snapshot()['covered'] == 2
  assert run.snapshot()['attempted'] == 0
  assert run.snapshot()['processing_complete'] is True
  assert resolution_log_records(caplog, 'progress', run_id=run.run_id) == []
  assert resolution_log_records(caplog, 'processing', run_id=run.run_id) == []
  boundary.gates['domain-2.example.test'].set()
  # The predicate waits for the first shared completion's progress record before inspecting its counts.
  await await_condition(lambda: len(resolution_log_records(caplog, 'progress', run_id=run.run_id)) == 1)
  assert resolution_log_records(caplog, 'progress', run_id=run.run_id)[0].args[2] == 1
  assert resolution_log_records(caplog, 'processing', run_id=run.run_id) == []
  boundary.gates['domain-1.example.test'].set()
  await asyncio.wait_for(boundary.coordinator.wait_idle(), timeout=3)
  assert len(resolution_log_records(caplog, 'processing', run_id=run.run_id)) == 1
  assert len(resolution_log_records(caplog, 'persistence', run_id=run.run_id)) == 1
  assert run.snapshot()['attempted'] == 0


@pytest.mark.parametrize('terminal', ['confirmed', 'known_not_committed', 'final_unknown'])
async def test_provisional_unknown_is_not_final_and_late_receipt_keeps_original_log(app, caplog, terminal):
  """Late final receipts settle only their originating run, once.

  app isolates imports, caplog captures final INFO, and terminal chooses the
  final truth after a provisional unknown. Duplicate events must be harmless.
  """
  # metrics creates production observations; old owns the receipt and observation receives its events.
  metrics = importlib.import_module('metrics.metrics')
  old = metrics.ResolutionRun('stored')
  old.select(1)
  observation = old.observe()
  # event walks one legitimate processing/admission lifecycle before a late outcome.
  for event in ('processing_started', 'success', 'admission_started', 'admitted', 'processing_finished'):
    observation.notify(event, old.started_at)
  caplog.set_level(logging.INFO)
  caplog.clear()
  old.finish(True)
  observation.notify('unknown', old.started_at + 1)
  assert resolution_log_records(caplog, 'persistence', run_id=old.run_id) == []
  # newer supersedes only gauge ownership, not old's pending final summary.
  newer = metrics.ResolutionRun('stored')
  observation.notify(terminal, old.started_at + 2)
  observation.notify(terminal, old.started_at + 3)
  assert len(resolution_log_records(caplog, 'processing', run_id=old.run_id)) == 1
  assert len(resolution_log_records(caplog, 'persistence', run_id=old.run_id)) == 1
  # final is the original run's final primitive summary, not the newer gauge snapshot.
  final = resolution_log_records(caplog, 'persistence', run_id=old.run_id)[0].args[2]
  assert final['unknown' if terminal == 'final_unknown' else terminal] == 1
  assert final['pending'] == 0
  assert newer.snapshot()['admitted'] == newer.snapshot()['confirmed'] == 0


async def test_cancelled_pass_never_reports_unstarted_members_as_completed(app, saving_boundary, caplog):
  """Cancellation logs interruption without claiming completion of queued members.

  app/saving_boundary hold one active member and two unstarted reservations;
  caplog checks final counters after the caller's cancellation cleanup.
  """
  # boundary holds the first DNS request; jobs chooses NEW; operation is the caller-owned pass.
  boundary = saving_boundary
  jobs = importlib.import_module('jobs.job_registry').Jobs
  # value assigns the three members selected before cancellation.
  boundary.repository.get_new_domains_for_resolve.return_value = [boundary.candidate(value) for value in (1, 2, 3)]
  boundary.gates['domain-1.example.test'] = asyncio.Event()
  caplog.set_level(logging.INFO)
  caplog.clear()
  operation = asyncio.create_task(boundary.resolver.domains_resolve(jobs.DOMAINS_RESOLVE_NEW))
  # The predicate waits for the first DNS attempt so cancellation leaves two members unstarted.
  await await_condition(lambda: len(boundary.queries) == 1)
  operation.cancel()
  with pytest.raises(asyncio.CancelledError):
    await asyncio.wait_for(operation, timeout=3)
  # summary preserves selected/attempted accounting despite cancellation before admission.
  summary = resolution_log_records(caplog, 'processing')[0].args[2]
  assert summary['selected'] == 3
  assert summary['attempted'] == summary['cancelled_processing'] == 1
  assert summary['completed_membership'] <= 1
  assert summary['remaining_membership'] == summary['selected'] - summary['completed_membership']
  assert summary['interrupted'] is True
  assert boundary.commands == []


async def test_repeated_new_generations_keep_progress_and_late_persistence_separate(
  app, saving_boundary, caplog, monkeypatch
):
  """A queued NEW successor has its own budget and cannot steal late receipt logs.

  app/saving_boundary isolate DNS and repository boundaries; monkeypatch installs
  real observation events around controlled pending receipts. caplog verifies
  each generation's origin while the coordinator never waits for commit.
  """
  # boundary supplies the actual coordinator; jobs identifies NEW; queue_dto supplies receipt outcomes.
  boundary = saving_boundary
  jobs = importlib.import_module('jobs.job_registry').Jobs
  queue_dto = importlib.import_module('models.dto.queue_dto')
  # value identifies the same three selected domains across both finite generations.
  boundary.repository.get_new_domains_for_resolve.return_value = [boundary.candidate(value) for value in (1, 2, 3)]
  # release prevents the first generation from completing before the successor is accepted.
  release = boundary.gates['domain-1.example.test'] = asyncio.Event()

  async def admit_pending(domain):
    """Admit domain with a real receipt while deliberately withholding commit truth."""
    boundary.commands.append(domain)
    domain.observation.notify('admission_started', domain.observation.run.started_at)
    domain.write_receipt.mark_admitted()
    domain.observation.notify('admitted', domain.observation.run.started_at)

  monkeypatch.setattr(boundary.repository.put_domain_after_resolve, 'side_effect', admit_pending)
  caplog.set_level(logging.INFO)
  caplog.clear()
  await boundary.coordinator.submit_scan(jobs.DOMAINS_RESOLVE_NEW, resolver=boundary.resolver)
  # The predicate waits for blocked first-generation DNS before accepting its NEW successor.
  await await_condition(lambda: len(boundary.queries) == 1)
  await boundary.coordinator.submit_scan(jobs.DOMAINS_RESOLVE_NEW, resolver=boundary.resolver)
  release.set()
  await asyncio.wait_for(boundary.coordinator.wait_idle(), timeout=3)
  # first owns all physical writes; second is the latest completed logical generation.
  first = boundary.commands[0].observation.run
  second = importlib.import_module('metrics.metrics').ResolutionRun._latest['new']
  assert first is not second
  assert boundary.repository.get_new_domains_for_resolve.await_count == 2
  assert len(boundary.queries) == len(boundary.commands) == 3
  assert first.snapshot()['attempted'] == first.snapshot()['pending'] == 3
  assert second.snapshot()['selected'] == second.snapshot()['covered'] == 3
  assert second.snapshot()['attempted'] == 0
  assert len(resolution_log_records(caplog, 'processing', run_id=first.run_id)) == 1
  assert len(resolution_log_records(caplog, 'processing', run_id=second.run_id)) == 1
  assert resolution_log_records(caplog, 'persistence', run_id=first.run_id) == []
  assert len(resolution_log_records(caplog, 'persistence', run_id=second.run_id)) == 1
  # command settles each first-generation receipt after the second generation already completed.
  for command in boundary.commands:
    command.write_receipt.set_outcome(queue_dto.WriteOutcome.CONFIRMED)
    command.observation.notify('confirmed', command.observation.run.started_at + 1)
  assert len(resolution_log_records(caplog, 'persistence', run_id=first.run_id)) == 1
  assert first.snapshot()['confirmed'] == 3
  assert second.snapshot()['confirmed'] == 0


@pytest.mark.parametrize('inside_root', [False, True])
@pytest.mark.parametrize('branch', [False, True])
def test_migration_coverage_merges_enrolled_copies_without_losing_contexts_or_originals(
  tmp_path, request, inside_root, branch
):
  from coverage import CoverageData

  root = tmp_path / 'project'
  originals = root / 'migrations'
  copies = (root / '.pytest_cache' if inside_root else tmp_path / 'external') / 'case' / 'migrations'
  unregistered = tmp_path / 'unregistered' / 'migrations'
  for directory in (originals, copies, unregistered):
    directory.mkdir(parents=True)
  source = 'if ready:\n  value = 1\nelse:\n  value = 2\n'
  original = originals / 'migration_matching.py'
  matching = copies / original.name
  untouched_copy = unregistered / original.name
  for path in (original, matching, untouched_copy):
    path.write_text(source, encoding='utf-8')
  changed_original = originals / 'migration_changed.py'
  changed_original.write_text('pass\n', encoding='utf-8')
  changed_copy = copies / changed_original.name
  changed_copy.write_text('raise RuntimeError("synthetic fault")\n', encoding='utf-8')
  deleted_copy = copies / 'migration_deleted_fault.py'
  unexecuted = originals / 'migration_unexecuted.py'
  unexecuted.write_text('pass\n', encoding='utf-8')
  application = root / 'application.py'
  application.write_text('pass\n', encoding='utf-8')
  normalize = next(
    plugin.normalize_migration_coverage
    for plugin in request.config.pluginmanager.get_plugins()
    if hasattr(plugin, 'normalize_migration_coverage')
  )
  data = CoverageData(basename=str(tmp_path / 'coverage-data'))
  original_values = {(1, 2), (2, -1)} if branch else {1, 2}
  copied_values = {(1, 4), (4, -1)} if branch else {1, 4}
  add = data.add_arcs if branch else data.add_lines
  read = data.arcs if branch else data.lines
  try:
    data.set_context('original-run')
    add({str(original): original_values, str(application): original_values})
    data.touch_files([str(unexecuted)])
    data.set_context('copied-run')
    add({str(path): copied_values for path in (matching, changed_copy, deleted_copy, untouched_copy)})
    contexts = data.measured_contexts()
    normalize(data, root, {copies})

    assert data.has_arcs() == branch
    assert data.measured_contexts() == contexts
    assert data.measured_files() == {str(original), str(application), str(unexecuted), str(untouched_copy)}
    assert set(read(str(original))) == original_values | copied_values
    assert set(read(str(application))) == original_values
    assert set(read(str(untouched_copy))) == copied_values
    assert read(str(unexecuted)) == []
    data.set_query_context('original-run')
    assert set(read(str(original))) == original_values
    data.set_query_context('copied-run')
    assert set(read(str(original))) == copied_values
    assert read(str(application)) == []
    data.set_query_contexts(None)
    # Repeated normalization must leave both the measurements and their contexts intact.
    normalize(data, root, {copies})
    assert set(read(str(original))) == original_values | copied_values
    assert data.measured_contexts() == contexts
  finally:
    data.close()


@pytest.mark.parametrize('model_name', ['pagination', 'statistics'])
@pytest.mark.parametrize(
  'dates',
  [
    {},
    {'start_date': '2024-02-29 00:00:00'},
    {'end_date': '2024-03-01 00:00:00'},
    {'start_date': '2024-02-29 23:59:59', 'end_date': '2024-03-01 00:00:00'},
  ],
)
async def test_date_query_preserves_optional_filters_and_ordered_leap_day(app, model_name, dates):
  if model_name == 'pagination':
    model = importlib.import_module('models.http.base').LimitOffsetQuery
    query = model(**dates)
  else:
    model = importlib.import_module('models.http.statistics_req').StatsGrowthQuery
    query = model(entity='domains', **dates)
  assert query.start_date == dates.get('start_date')
  assert query.end_date == dates.get('end_date')


@pytest.mark.parametrize('model_name', ['pagination', 'statistics'])
@pytest.mark.parametrize(
  ('dates', 'message'),
  [
    ({'start_date': '2023-02-29 00:00:00'}, 'Invalid start_date format'),
    ({'end_date': '2024-04-31 00:00:00'}, 'Invalid end_date format'),
    ({'start_date': '2024/02/29 00:00:00'}, 'Invalid start_date format'),
    ({'end_date': '2024-02-29 25:00:00'}, 'Invalid end_date format'),
    ({'start_date': '2024-03-01 00:00:00', 'end_date': '2024-03-01 00:00:00'}, 'start_date must'),
    ({'start_date': '2024-03-01 00:00:01', 'end_date': '2024-03-01 00:00:00'}, 'start_date must'),
  ],
)
async def test_date_query_rejects_invalid_calendar_format_and_nonincreasing_range(app, model_name, dates, message):
  from pydantic import ValidationError

  if model_name == 'pagination':
    model = importlib.import_module('models.http.base').LimitOffsetQuery
    values = dates
  else:
    model = importlib.import_module('models.http.statistics_req').StatsGrowthQuery
    values = {'entity': 'domains', **dates}
  with pytest.raises(ValidationError, match=message):
    model(**values)


@pytest.mark.parametrize('configured', [False, True])
async def test_router_update_waits_for_device_io_and_checks_before_reading_ips(app, monkeypatch, configured):
  """Wait for device I/O in update and avoid touching devices when no configs exist.

  app owns isolated clients, monkeypatch replaces boundary I/O, and configured
  selects whether there is a device to update.
  """
  # module and dto supply the updater and the config type used by the test.
  # config is the sole synthetic device; boundary provides controlled repository results.
  module = importlib.import_module('client.ros_updater_client')
  dto = importlib.import_module('models.dto.ros_config_dto')
  config = dto.RosConfigDto(1, 'router.example.test', 'test-user', 'test-password', 'test-routes')
  boundary = SimpleNamespace(
    get_all_configs_for_ros_update=AsyncMock(return_value=[config] if configured else []),
    get_all_ips_for_update=AsyncMock(return_value=[]),
  )
  # entered and release control the device check; requests records the device protocol sequence.
  entered, release = asyncio.Event(), asyncio.Event()
  requests = []

  async def upstream(request):
    """Hold the initial check and answer the remaining reads for this request's endpoint."""
    requests.append((request.method, request.url.path))
    if request.url.path == '/rest/system/resource':
      entered.set()
      await release.wait()
      # payload is the response body expected by each RouterOS resource.
      payload = {}
    elif request.url.path == '/rest/routing/table/print':
      payload = [{'.id': '*1', 'name': 'test-routes'}]
    elif request.url.path == '/rest/ip/route/print' and b'active=true' in request.content:
      payload = [{'gateway': '192.0.2.1', 'routing-table': 'main', 'immediate-gw': '192.0.2.1%WAN'}]
    else:
      payload = []
    return httpx.Response(200, json=payload)

  # instance is the updater under test; operation retains its sole test-owned task.
  instance = module.RosClient()
  monkeypatch.setattr(module, 'db', boundary)
  monkeypatch.setattr(instance, '_RosClient__client', app.make_http(upstream))
  operation = asyncio.create_task(instance.update(addr_type=4))
  try:
    if configured:
      await asyncio.wait_for(entered.wait(), timeout=1)
      assert not operation.done()
      boundary.get_all_ips_for_update.assert_not_awaited()
      release.set()
    await asyncio.wait_for(operation, timeout=1)
    if configured:
      assert requests == [
        ('GET', '/rest/system/resource'),
        ('POST', '/rest/ip/route/print'),
        ('POST', '/rest/routing/table/print'),
        ('POST', '/rest/ip/firewall/address-list/print'),
        ('POST', '/rest/ip/route/print'),
        ('POST', '/rest/ipv6/route/print'),
      ]
      boundary.get_all_ips_for_update.assert_awaited_once_with(addr_type=4)
    else:
      assert requests == []
      boundary.get_all_ips_for_update.assert_not_awaited()
  finally:
    release.set()
    operation.cancel()
    await asyncio.gather(operation, return_exceptions=True)


@pytest.mark.parametrize('terminal', ['error', 'cancel', 'shutdown'])
async def test_update_jobs_hold_slot_through_cleanup(app, terminal):
  """Keep the next job waiting until cleanup and discard it during shutdown.

  app isolates project imports. terminal chooses whether work fails, cancels
  itself, or receives cancellation from shutdown.
  """
  # jobs exposes the owner and valid kinds. owner contains only this scenario's two callbacks.
  jobs = importlib.import_module('jobs.job_registry')
  owner = jobs.UpdateJobs()
  # started marks active work; unwind initiates failure; cleaning and cleaned delimit its cleanup.
  # finish_cleanup releases cleanup; successor records entry of the deferred callback.
  started, unwind, cleaning = asyncio.Event(), asyncio.Event(), asyncio.Event()
  finish_cleanup, cleaned, successor = asyncio.Event(), asyncio.Event(), asyncio.Event()

  async def active():
    """Fail or cancel as directed, then retain the slot until cleanup is released."""
    try:
      started.set()
      await unwind.wait()
      if terminal == 'cancel':
        raise asyncio.CancelledError
      raise RuntimeError('Synthetic workload failure')
    finally:
      cleaning.set()
      await finish_cleanup.wait()
      cleaned.set()

  async def deferred():
    """Observe whether the deferred callback starts after the active cleanup."""
    assert cleaned.is_set()
    successor.set()

  # shutdown tracks the optional owner stop while active cleanup is held.
  shutdown = None
  owner.start()
  try:
    assert owner.submit(jobs.Jobs.DOMAINS_RESOLVE_STALE, active)
    async with asyncio.timeout(3):
      await started.wait()
      assert owner.submit(jobs.Jobs.ROS_UPDATE, deferred)
      if terminal == 'shutdown':
        shutdown = asyncio.create_task(owner.stop())
      else:
        unwind.set()
      await cleaning.wait()
      assert not successor.is_set()
      if shutdown is not None:
        assert not shutdown.done()
        with pytest.raises(RuntimeError):
          owner.submit(jobs.Jobs.ROS_UPDATE, deferred)
      finish_cleanup.set()
      if shutdown is None:
        await successor.wait()
      else:
        await shutdown
        assert cleaned.is_set()
        assert not successor.is_set()
  finally:
    finish_cleanup.set()
    if shutdown is not None:
      await asyncio.gather(shutdown, return_exceptions=True)
    await owner.stop()


async def scheduling_turn():
  """Allow scheduled owners to progress without a wall-clock delay."""
  reached = asyncio.Event()
  asyncio.get_running_loop().call_soon(reached.set)
  await reached.wait()


async def await_condition(predicate):
  async with asyncio.timeout(3):
    while not predicate():
      await scheduling_turn()


@pytest.fixture
def saving_boundary(app, resolver, repository, monkeypatch, dns_message):
  """Keep coordination and DNS classification real; control only repository and wire I/O."""
  monkeypatch.setattr(app.settings, 'domains_resolve_worker_limit', 1)
  monkeypatch.setattr(app.settings, 'queue_max_size', 8)
  repository.get_new_domains_for_resolve = AsyncMock(return_value=[])
  repository.get_stale_domains_for_resolve = AsyncMock(return_value=[])
  repository.get_dns_servers_for_resolve.return_value = ([app.Server(server='192.0.2.53')], [])
  evidence = SimpleNamespace(queries=[], commands=[], gates={}, outcomes={}, active=0, peak=0)
  queue_dto = importlib.import_module('models.dto.queue_dto')

  async def classic(boundary, qname, rdtype, **kwargs):
    evidence.queries.append((qname, boundary.nameservers[0], rdtype))
    evidence.active += 1
    evidence.peak = max(evidence.peak, evidence.active)
    try:
      gate = evidence.gates.get(qname)
      if gate is not None:
        await gate.wait()
      return SimpleNamespace(
        response=dns_message(evidence.outcomes.get(qname, 'nodata'), query=dns.message.make_query(qname, rdtype))
      )
    finally:
      evidence.active -= 1

  async def writer(domain):
    evidence.commands.append(domain)
    domain.write_receipt.mark_admitted()
    domain.write_receipt.set_outcome(queue_dto.WriteOutcome.CONFIRMED)

  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', classic)
  repository.put_domain_after_resolve.side_effect = writer
  evidence.coordinator = app.resolver.saving_coordinator
  evidence.resolver = resolver
  evidence.repository = repository
  evidence.candidate = lambda value: app.dto.DomainCandidate(
    id=value, name=f'domain-{value}.example.test', list_id=None
  )
  return evidence


async def test_new_acceptance_during_selection_stops_queued_stale_dispatch(app, saving_boundary):
  boundary = saving_boundary
  jobs = importlib.import_module('jobs.job_registry').Jobs
  boundary.repository.get_stale_domains_for_resolve.return_value = [boundary.candidate(value) for value in (1, 2, 3)]
  first_release = boundary.gates['domain-1.example.test'] = asyncio.Event()
  select_entered, select_release = asyncio.Event(), asyncio.Event()

  async def select_new():
    select_entered.set()
    await select_release.wait()
    return [boundary.candidate(9)]

  boundary.repository.get_new_domains_for_resolve.side_effect = select_new
  coordinator = boundary.coordinator
  await coordinator.submit_scan(jobs.DOMAINS_RESOLVE_STALE, resolver=boundary.resolver)
  await await_condition(lambda: len(boundary.queries) == 1)
  await asyncio.wait_for(coordinator.submit_scan(jobs.DOMAINS_RESOLVE_NEW, resolver=boundary.resolver), timeout=1)
  await asyncio.wait_for(select_entered.wait(), timeout=1)
  first_release.set()
  await await_condition(lambda: len(boundary.commands) == 1)
  for _ in range(5):
    await scheduling_turn()
  assert [name for name, _, _ in boundary.queries] == ['domain-1.example.test']
  select_release.set()
  await asyncio.wait_for(coordinator.wait_idle(), timeout=3)
  assert [name for name, _, _ in boundary.queries] == [
    'domain-1.example.test',
    'domain-9.example.test',
    'domain-2.example.test',
    'domain-3.example.test',
  ]
  assert [command.id for command in boundary.commands] == [1, 9, 2, 3]
  assert boundary.peak == 1


async def test_explicit_request_promotes_unstarted_stale_without_duplicate_attempt(app, saving_boundary):
  boundary = saving_boundary
  jobs = importlib.import_module('jobs.job_registry').Jobs
  boundary.repository.get_stale_domains_for_resolve.return_value = [boundary.candidate(value) for value in (1, 2, 3)]
  boundary.repository.get_domain_candidate_for_resolve.side_effect = lambda id, **kwargs: boundary.candidate(id)
  release = boundary.gates['domain-1.example.test'] = asyncio.Event()
  await boundary.coordinator.submit_scan(jobs.DOMAINS_RESOLVE_STALE, resolver=boundary.resolver)
  await await_condition(lambda: len(boundary.queries) == 1)
  await boundary.coordinator.submit_stored(2, resolver=boundary.resolver)
  release.set()
  await asyncio.wait_for(boundary.coordinator.wait_idle(), timeout=3)
  assert [name for name, _, _ in boundary.queries] == [
    'domain-1.example.test',
    'domain-2.example.test',
    'domain-3.example.test',
  ]
  assert [command.id for command in boundary.commands] == [1, 2, 3]
  promoted = boundary.commands[1]
  assert promoted.observation.run.snapshot()['selected'] == 1
  assert promoted.observation.run is not boundary.commands[0].observation.run
  assert boundary.repository.get_domain_candidate_for_resolve.await_count == 1


async def test_active_new_blocks_stale_until_admission_without_waiting_for_commit(app, saving_boundary, monkeypatch):
  boundary = saving_boundary
  jobs = importlib.import_module('jobs.job_registry').Jobs
  monkeypatch.setattr(app.settings, 'domains_resolve_worker_limit', 2)
  boundary.repository.get_stale_domains_for_resolve.return_value = [boundary.candidate(value) for value in (1, 2, 3)]
  boundary.repository.get_new_domains_for_resolve.return_value = [boundary.candidate(9)]
  first = boundary.gates['domain-1.example.test'] = asyncio.Event()
  second = boundary.gates['domain-2.example.test'] = asyncio.Event()
  priority = boundary.gates['domain-9.example.test'] = asyncio.Event()

  async def writer(domain):
    boundary.commands.append(domain)
    domain.write_receipt.mark_admitted()

  boundary.repository.put_domain_after_resolve.side_effect = writer
  await boundary.coordinator.submit_scan(jobs.DOMAINS_RESOLVE_STALE, resolver=boundary.resolver)
  await await_condition(lambda: len(boundary.queries) == 2)
  await boundary.coordinator.submit_scan(jobs.DOMAINS_RESOLVE_NEW, resolver=boundary.resolver)
  await await_condition(lambda: boundary.repository.get_new_domains_for_resolve.await_count == 1)
  first.set()
  await await_condition(lambda: any(name == 'domain-9.example.test' for name, _, _ in boundary.queries))
  second.set()
  await await_condition(lambda: len(boundary.commands) == 2)
  for _ in range(5):
    await scheduling_turn()
  assert [name for name, _, _ in boundary.queries] == [
    'domain-1.example.test',
    'domain-2.example.test',
    'domain-9.example.test',
  ]
  priority.set()
  await asyncio.wait_for(boundary.coordinator.wait_idle(), timeout=3)
  assert [name for name, _, _ in boundary.queries] == [
    'domain-1.example.test',
    'domain-2.example.test',
    'domain-9.example.test',
    'domain-3.example.test',
  ]
  assert [command.id for command in boundary.commands] == [1, 2, 9, 3]
  assert all(command.write_receipt.admitted for command in boundary.commands)
  assert all(command.write_receipt.outcome == 'pending' for command in boundary.commands)


async def test_each_accepted_saved_id_waits_known_write_then_reads_fresh_context(app, saving_boundary):
  boundary = saving_boundary
  queue_dto = importlib.import_module('models.dto.queue_dto')
  releases = []

  async def candidate(id, **kwargs):
    generation = len(releases) + 1
    releases.append(generation)
    return app.dto.DomainCandidate(id=id, name=f'fresh-{generation}.example.test', list_id=None)

  async def writer(domain):
    boundary.commands.append(domain)
    domain.write_receipt.mark_admitted()

  boundary.repository.get_domain_candidate_for_resolve.side_effect = candidate
  boundary.repository.put_domain_after_resolve.side_effect = writer
  first_release = boundary.gates['fresh-1.example.test'] = asyncio.Event()
  await boundary.coordinator.submit_stored(7, resolver=boundary.resolver)
  await await_condition(lambda: len(boundary.queries) == 1)
  await boundary.coordinator.submit_stored(7, resolver=boundary.resolver)
  await boundary.coordinator.submit_stored(7, resolver=boundary.resolver)
  first_release.set()
  await await_condition(lambda: len(boundary.commands) == 1)
  for _ in range(5):
    await scheduling_turn()
  assert releases == [1]
  assert [name for name, _, _ in boundary.queries] == ['fresh-1.example.test']
  boundary.repository.get_dns_servers_for_resolve.return_value = ([app.Server(server='192.0.2.54')], [])
  boundary.commands[0].write_receipt.set_outcome(queue_dto.WriteOutcome.CONFIRMED)
  await await_condition(lambda: len(boundary.commands) == 2)
  assert releases == [1, 2]
  boundary.commands[1].write_receipt.set_outcome(queue_dto.WriteOutcome.KNOWN_NOT_COMMITTED)
  await await_condition(lambda: len(boundary.commands) == 3)
  boundary.commands[2].write_receipt.set_outcome(queue_dto.WriteOutcome.CONFIRMED)
  await asyncio.wait_for(boundary.coordinator.wait_idle(), timeout=3)
  assert [(name, server) for name, server, _ in boundary.queries] == [
    ('fresh-1.example.test', '192.0.2.53'),
    ('fresh-2.example.test', '192.0.2.54'),
    ('fresh-3.example.test', '192.0.2.54'),
  ]
  assert len({id(command.write_receipt) for command in boundary.commands}) == 3
  assert [command.id for command in boundary.commands] == [7, 7, 7]
  assert boundary.peak == 1


async def test_blocked_same_id_does_not_hide_other_new_but_keeps_stale_barrier(app, saving_boundary):
  boundary = saving_boundary
  queue_dto = importlib.import_module('models.dto.queue_dto')
  jobs = importlib.import_module('jobs.job_registry').Jobs
  boundary.repository.get_domain_candidate_for_resolve.side_effect = lambda id, **kwargs: boundary.candidate(id)

  async def writer(domain):
    boundary.commands.append(domain)
    domain.write_receipt.mark_admitted()
    if domain.id != 1:
      domain.write_receipt.set_outcome(queue_dto.WriteOutcome.CONFIRMED)

  boundary.repository.put_domain_after_resolve.side_effect = writer
  await boundary.coordinator.submit_stored(1, resolver=boundary.resolver)
  await await_condition(lambda: len(boundary.commands) == 1)
  await boundary.coordinator.submit_stored(1, resolver=boundary.resolver)
  boundary.repository.get_stale_domains_for_resolve.return_value = [boundary.candidate(3)]
  await boundary.coordinator.submit_scan(jobs.DOMAINS_RESOLVE_STALE, resolver=boundary.resolver)
  await boundary.coordinator.submit_stored(2, resolver=boundary.resolver)
  await await_condition(lambda: len(boundary.commands) == 2)
  assert [command.id for command in boundary.commands] == [1, 2]
  assert [name for name, _, _ in boundary.queries] == ['domain-1.example.test', 'domain-2.example.test']
  boundary.commands[0].write_receipt.set_outcome(queue_dto.WriteOutcome.CONFIRMED)
  await await_condition(lambda: len(boundary.commands) == 4)
  assert [command.id for command in boundary.commands] == [1, 2, 1, 3]
  boundary.commands[2].write_receipt.set_outcome(queue_dto.WriteOutcome.CONFIRMED)
  await asyncio.wait_for(boundary.coordinator.wait_idle(), timeout=3)


@pytest.mark.parametrize('final', [False, True], ids=['provisional-can-confirm', 'final-remains-fenced'])
async def test_unknown_write_never_replays_same_id_or_expires_ownership(app, saving_boundary, final):
  boundary = saving_boundary
  queue_dto = importlib.import_module('models.dto.queue_dto')
  boundary.repository.get_domain_candidate_for_resolve.side_effect = lambda id, **kwargs: boundary.candidate(id)

  async def writer(domain):
    boundary.commands.append(domain)
    domain.write_receipt.mark_admitted()

  boundary.repository.put_domain_after_resolve.side_effect = writer
  await boundary.coordinator.submit_stored(1, resolver=boundary.resolver)
  await await_condition(lambda: len(boundary.commands) == 1)
  receipt = boundary.commands[0].write_receipt
  receipt.set_outcome(queue_dto.WriteOutcome.FINAL_UNKNOWN if final else queue_dto.WriteOutcome.PROVISIONAL_UNKNOWN)
  await boundary.coordinator.submit_stored(1, resolver=boundary.resolver)
  await boundary.coordinator.submit_stored(2, resolver=boundary.resolver)
  await await_condition(lambda: len(boundary.commands) == 2)
  assert [command.id for command in boundary.commands] == [1, 2]
  boundary.commands[1].write_receipt.set_outcome(queue_dto.WriteOutcome.CONFIRMED)
  receipt.set_outcome(queue_dto.WriteOutcome.CONFIRMED)
  if final:
    for _ in range(5):
      await scheduling_turn()
    assert [command.id for command in boundary.commands] == [1, 2]
    assert receipt.outcome == queue_dto.WriteOutcome.FINAL_UNKNOWN
  else:
    await await_condition(lambda: len(boundary.commands) == 3)
    assert [command.id for command in boundary.commands] == [1, 2, 1]
    boundary.commands[2].write_receipt.set_outcome(queue_dto.WriteOutcome.CONFIRMED)
    await asyncio.wait_for(boundary.coordinator.wait_idle(), timeout=3)


async def test_failed_real_attempt_crossing_select_covers_old_eligible_row(app, saving_boundary):
  """A completed failed stored operation covers a stale snapshot and saves one marker.

  app and saving_boundary isolate the coordinator and permit a deliberately delayed SELECT.
  """
  # boundary owns synthetic DNS and receipts; jobs identifies the stale scan kind.
  boundary = saving_boundary
  jobs = importlib.import_module('jobs.job_registry').Jobs
  # selected announces SELECT entry; release delays its finite result until stored completion.
  selected, release = asyncio.Event(), asyncio.Event()
  # name is a queried domain name; _ discards endpoint/query-type fields already covered elsewhere.
  # The candidate callback maps id to the current descriptor; kwargs carries unused helper options.

  async def stale_selection():
    """Return the original two-member snapshot after the competing attempt finishes."""
    selected.set()
    await release.wait()
    return [boundary.candidate(1), boundary.candidate(2)]

  boundary.repository.get_stale_domains_for_resolve.side_effect = stale_selection
  boundary.repository.get_domain_candidate_for_resolve.side_effect = lambda id, **kwargs: boundary.candidate(id)
  boundary.outcomes['domain-1.example.test'] = 'servfail'
  await boundary.coordinator.submit_scan(jobs.DOMAINS_RESOLVE_STALE, resolver=boundary.resolver)
  await asyncio.wait_for(selected.wait(), timeout=1)
  await boundary.resolver.resolve_stored_domain(1)
  assert [name for name, _, _ in boundary.queries] == ['domain-1.example.test', 'domain-1.example.test']
  assert [command.id for command in boundary.commands] == [1]  # command is the failed stored attempt.
  release.set()
  await asyncio.wait_for(boundary.coordinator.wait_idle(), timeout=3)
  assert [name for name, _, _ in boundary.queries] == [
    'domain-1.example.test',
    'domain-1.example.test',
    'domain-2.example.test',
  ]
  assert [command.id for command in boundary.commands] == [1, 2]


async def test_cancelled_reservation_without_attempt_cannot_revive_late_snapshot_row(app, saving_boundary):
  boundary = saving_boundary
  jobs = importlib.import_module('jobs.job_registry').Jobs
  select_entered, select_release, preparing, cleaned = (asyncio.Event() for _ in range(4))

  async def selection():
    select_entered.set()
    await select_release.wait()
    return [boundary.candidate(1), boundary.candidate(2)]

  async def candidate(id, *, new=None):
    if new is not None:
      return None
    preparing.set()
    try:
      await asyncio.Future()
    finally:
      cleaned.set()

  boundary.repository.get_stale_domains_for_resolve.side_effect = selection
  boundary.repository.get_domain_candidate_for_resolve.side_effect = candidate
  scan = asyncio.create_task(boundary.resolver.domains_resolve(jobs.DOMAINS_RESOLVE_STALE))
  await asyncio.wait_for(select_entered.wait(), timeout=1)
  explicit = asyncio.create_task(boundary.resolver.resolve_stored_domain(1))
  try:
    await asyncio.wait_for(preparing.wait(), timeout=1)
    explicit.cancel()
    with pytest.raises(asyncio.CancelledError):
      await asyncio.wait_for(explicit, timeout=2)
    assert cleaned.is_set()
    assert boundary.queries == []
    select_release.set()
    result = (await asyncio.wait_for(asyncio.gather(scan, return_exceptions=True), timeout=2))[0]
    assert [name for name, _, _ in boundary.queries] == ['domain-2.example.test']
    assert [command.id for command in boundary.commands] == [2]
    revalidations = [
      call
      for call in boundary.repository.get_domain_candidate_for_resolve.await_args_list
      if call.kwargs.get('new') is False
    ]
    if not revalidations:
      assert isinstance(result, app.database.DatabaseWriteError)
      assert metric_total('resolution_run_snapshot', mode='stale', field='processing_complete') == 0
    else:
      assert result is None
  finally:
    select_release.set()
    explicit.cancel()
    scan.cancel()
    await asyncio.gather(explicit, scan, return_exceptions=True)


async def test_cancelled_automatic_pass_keeps_accepted_promoted_explicit_interest(app, saving_boundary):
  boundary = saving_boundary
  jobs = importlib.import_module('jobs.job_registry').Jobs
  boundary.repository.get_stale_domains_for_resolve.return_value = [boundary.candidate(1), boundary.candidate(2)]
  boundary.repository.get_domain_candidate_for_resolve.side_effect = lambda id, **kwargs: boundary.candidate(id)
  first_release = boundary.gates['domain-1.example.test'] = asyncio.Event()
  scan = asyncio.create_task(boundary.resolver.domains_resolve(jobs.DOMAINS_RESOLVE_STALE))
  try:
    await await_condition(lambda: len(boundary.queries) == 1)
    await boundary.coordinator.submit_stored(2, resolver=boundary.resolver)
    scan.cancel()
    with pytest.raises(asyncio.CancelledError):
      await asyncio.wait_for(scan, timeout=2)
    await asyncio.wait_for(boundary.coordinator.wait_idle(), timeout=2)
    assert [name for name, _, _ in boundary.queries] == ['domain-1.example.test', 'domain-2.example.test']
    assert [command.id for command in boundary.commands] == [2]
    assert boundary.active == 0
  finally:
    first_release.set()
    scan.cancel()
    await asyncio.gather(scan, return_exceptions=True)


async def test_no_save_check_bypasses_saving_worker_and_same_id_fence(app, saving_boundary):
  boundary = saving_boundary
  boundary.repository.get_domain_candidate_for_resolve.side_effect = lambda id, **kwargs: boundary.candidate(id)
  release = boundary.gates['domain-1.example.test'] = asyncio.Event()
  await boundary.coordinator.submit_stored(1, resolver=boundary.resolver)
  await await_condition(lambda: len(boundary.queries) == 1)
  boundary.gates.pop('domain-1.example.test')
  result = await asyncio.wait_for(boundary.resolver.resolve_once('domain-1.example.test'), timeout=1)
  assert result.domain == 'domain-1.example.test'
  assert [(item.server, item.ips_v4) for item in result.results] == [('192.0.2.53', [])]
  assert boundary.commands == []
  assert [name for name, _, _ in boundary.queries] == ['domain-1.example.test', 'domain-1.example.test']
  assert boundary.active == 1
  release.set()
  await asyncio.wait_for(boundary.coordinator.wait_idle(), timeout=3)
  assert [command.id for command in boundary.commands] == [1]


async def test_repeated_new_triggers_during_selection_coalesce_one_fresh_successor(app, saving_boundary):
  boundary = saving_boundary
  jobs = importlib.import_module('jobs.job_registry').Jobs
  entered, release = asyncio.Event(), asyncio.Event()
  captures = []

  async def selection():
    captures.append(len(captures) + 1)
    if len(captures) == 1:
      entered.set()
      await release.wait()
      return [boundary.candidate(1)]
    return [boundary.candidate(1), boundary.candidate(2)]

  async def writer(domain):
    # A pending write keeps the old row NEW-eligible when the successor captures its membership.
    boundary.commands.append(domain)
    domain.write_receipt.mark_admitted()

  boundary.repository.get_new_domains_for_resolve.side_effect = selection
  boundary.repository.put_domain_after_resolve.side_effect = writer
  await boundary.coordinator.submit_scan(jobs.DOMAINS_RESOLVE_NEW, resolver=boundary.resolver)
  await asyncio.wait_for(entered.wait(), timeout=1)
  for _ in range(3):
    assert await boundary.coordinator.submit_scan(jobs.DOMAINS_RESOLVE_NEW, resolver=boundary.resolver) is True
  release.set()
  await asyncio.wait_for(boundary.coordinator.wait_idle(), timeout=3)
  assert captures == [1, 2]
  assert [name for name, _, _ in boundary.queries] == ['domain-1.example.test', 'domain-2.example.test']
  assert [command.id for command in boundary.commands] == [1, 2]
  assert all(command.write_receipt.outcome == 'pending' for command in boundary.commands)


async def test_repeated_new_waits_current_list_processing_then_scans_once_without_commit_drain(app, saving_boundary):
  """Repeated demand remembers one follow-up scan after the current list has been processed."""
  boundary = saving_boundary
  jobs = importlib.import_module('jobs.job_registry').Jobs
  captures = []
  release = boundary.gates['domain-1.example.test'] = asyncio.Event()

  async def select_new():
    captures.append(tuple(command.id for command in boundary.commands))
    values = (1, 2) if len(captures) == 1 else (1, 2, 3)
    return [boundary.candidate(value) for value in values]

  async def writer(domain):
    boundary.commands.append(domain)
    domain.write_receipt.mark_admitted()

  boundary.repository.get_new_domains_for_resolve.side_effect = select_new
  boundary.repository.put_domain_after_resolve.side_effect = writer
  await boundary.coordinator.submit_scan(jobs.DOMAINS_RESOLVE_NEW, resolver=boundary.resolver)
  try:
    await await_condition(lambda: len(boundary.queries) == 1)
    for _ in range(3):
      assert await boundary.coordinator.submit_scan(jobs.DOMAINS_RESOLVE_NEW, resolver=boundary.resolver) is True
    for _ in range(5):
      await scheduling_turn()
    assert captures == [()]
    assert boundary.commands == []
    release.set()
    await asyncio.wait_for(boundary.coordinator.wait_idle(), timeout=3)
    assert captures == [(), (1, 2)]
    assert [name for name, _, _ in boundary.queries] == [
      'domain-1.example.test',
      'domain-2.example.test',
      'domain-3.example.test',
    ]
    assert [command.id for command in boundary.commands] == [1, 2, 3]
    assert all(command.write_receipt.admitted for command in boundary.commands)
    assert all(command.write_receipt.outcome == 'pending' for command in boundary.commands)
  finally:
    release.set()


async def test_full_finite_pass_attempts_every_failed_member_once_with_bounded_heavy_state(
  app, saving_boundary, monkeypatch, dns_message
):
  """Finish every failed member once while retaining only lightweight admitted evidence.

  app/saving_boundary isolate real coordinator logic; monkeypatch and dns_message
  provide failed wire replies without retaining completed DomainResult objects.
  """
  # boundary supplies the real coordinator; jobs selects NEW and candidates is its finite membership.
  boundary = saving_boundary
  jobs = importlib.import_module('jobs.job_registry').Jobs
  monkeypatch.setattr(app.settings, 'domains_resolve_worker_limit', 4)
  monkeypatch.setattr(app.settings, 'domains_resolve_new_batch_size', 500)
  candidates = [
    app.dto.DomainCandidate(id=value, name=f'finite-failure-{value}.example.test') for value in range(1, 2106)
  ]
  boundary.repository.get_new_domains_for_resolve.return_value = candidates
  # value assigns each candidate ID; heavy_counts records live processing objects at two boundaries.
  heavy_counts = []
  # receipts preserves the real stub acknowledgement behavior without retaining its result arguments.
  receipts = boundary.repository.put_domain_after_resolve.side_effect

  async def release_result(domain):
    """Confirm domain, retaining only its immutable identifying and terminal evidence."""
    await receipts(domain)
    boundary.commands[-1] = SimpleNamespace(id=domain.id, last_attempt_at=domain.last_attempt_at)
    boundary.repository.put_domain_after_resolve.reset_mock()

  boundary.repository.put_domain_after_resolve.side_effect = release_result

  async def failed(boundary_resolver, qname, rdtype, **kwargs):
    """Classify qname/rdtype as SERVFAIL and sample processing allocations at fixed query counts."""
    boundary.queries.append((qname, boundary_resolver.nameservers[0], rdtype))
    if len(boundary.queries) in {1, 4209}:
      gc.collect()
      # value is each GC-tracked object inspected for an active heavy processing allocation.
      heavy_counts.append(
        sum(
          isinstance(value, app.dto.DomainResult) and value.name.startswith('finite-failure-')
          for value in gc.get_objects()
        )
      )
    return SimpleNamespace(response=dns_message('servfail', query=dns.message.make_query(qname, rdtype)))

  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', failed)
  await asyncio.wait_for(boundary.resolver.domains_resolve(jobs.DOMAINS_RESOLVE_NEW), timeout=10)
  # candidate identifies a selected domain; rdtype enumerates the required A/fallback CNAME queries.
  assert sorted(boundary.queries) == sorted(
    (candidate.name, '192.0.2.53', rdtype)
    for candidate in candidates
    for rdtype in (dns.rdatatype.A, dns.rdatatype.CNAME)
  )
  assert boundary.repository.get_new_domains_for_resolve.await_count == 1
  assert boundary.repository.get_dns_servers_for_resolve.await_count == 1
  # command is retained lightweight admission evidence; count is one sampled live-object total.
  assert sorted(command.id for command in boundary.commands) == list(range(1, 2106))
  assert len(heavy_counts) == 2
  assert all(0 < count <= 4 for count in heavy_counts), heavy_counts
  assert metric_total('resolution_run_snapshot', mode='new', field='selected') == 2105
  assert metric_total('resolution_run_snapshot', mode='new', field='attempted') == 2105
  assert metric_total('resolution_run_snapshot', mode='new', field='failure') == 2105


async def test_sticky_writer_failure_wakes_pending_obligations_without_another_enqueue(app, saving_boundary):
  boundary = saving_boundary
  jobs = importlib.import_module('jobs.job_registry').Jobs
  queue_dto = importlib.import_module('models.dto.queue_dto')
  boundary.repository.get_domain_candidate_for_resolve.side_effect = lambda id, **kwargs: boundary.candidate(id)

  async def writer(domain):
    boundary.commands.append(domain)
    domain.write_receipt.mark_admitted()

  boundary.repository.put_domain_after_resolve.side_effect = writer
  await boundary.coordinator.submit_stored(1, resolver=boundary.resolver)
  await await_condition(lambda: len(boundary.commands) == 1)
  receipt = boundary.commands[0].write_receipt
  receipt.set_outcome(queue_dto.WriteOutcome.PROVISIONAL_UNKNOWN)
  blocked = asyncio.create_task(boundary.resolver.resolve_stored_domain(1))
  await await_condition(lambda: len(boundary.repository.writer_wakeups) > 0)
  for _ in range(3):
    await scheduling_turn()
  assert not blocked.done()
  boundary.repository.writer_failure = app.database.WriterFailedError('Synthetic terminal writer failure')
  for wakeup in tuple(boundary.repository.writer_wakeups):
    wakeup.set()
  try:
    with pytest.raises(app.database.DatabaseWriteError):
      await asyncio.wait_for(blocked, timeout=2)
    with pytest.raises(app.database.DatabaseWriteError):
      await boundary.coordinator.submit_stored(2, resolver=boundary.resolver)
    with pytest.raises(app.database.DatabaseWriteError):
      await boundary.coordinator.submit_scan(jobs.DOMAINS_RESOLVE_NEW, resolver=boundary.resolver)
    receipt.set_outcome(queue_dto.WriteOutcome.CONFIRMED)
    for _ in range(5):
      await scheduling_turn()
    assert [command.id for command in boundary.commands] == [1]
    assert [name for name, _, _ in boundary.queries] == ['domain-1.example.test']
  finally:
    blocked.cancel()
    await asyncio.gather(blocked, return_exceptions=True)


async def test_same_id_successors_count_against_acceptance_capacity(app, saving_boundary, monkeypatch):
  boundary = saving_boundary
  monkeypatch.setattr(app.settings, 'queue_max_size', 1)
  boundary.repository.get_domain_candidate_for_resolve.side_effect = lambda id, **kwargs: boundary.candidate(id)
  release = boundary.gates['domain-1.example.test'] = asyncio.Event()
  await boundary.coordinator.submit_stored(1, resolver=boundary.resolver)
  await await_condition(lambda: len(boundary.queries) == 1)
  # Capacity follows accepted, unstarted demand even while its predecessor owns the ID.
  await asyncio.wait_for(boundary.coordinator.submit_stored(1, resolver=boundary.resolver), timeout=1)
  third = asyncio.create_task(boundary.coordinator.submit_stored(1, resolver=boundary.resolver))
  try:
    for _ in range(5):
      await scheduling_turn()
    assert not third.done()
    release.set()
    await asyncio.wait_for(third, timeout=3)
    await asyncio.wait_for(boundary.coordinator.wait_idle(), timeout=3)
    assert [name for name, _, _ in boundary.queries] == ['domain-1.example.test'] * 3
    assert [command.id for command in boundary.commands] == [1, 1, 1]
  finally:
    release.set()
    third.cancel()
    await asyncio.gather(third, return_exceptions=True)


@pytest.mark.parametrize('field', ['domains_resolve_worker_limit', 'domains_resolve_semaphore_limit', 'queue_max_size'])
@pytest.mark.parametrize('value', [0, -1])
async def test_resolution_resource_limits_reject_deadlock_configuration(app, field, value):
  from pydantic import ValidationError

  with pytest.raises(ValidationError) as failure:
    type(app.settings)(_env_file=None, **{field: value})
  assert field in {error['loc'][0] for error in failure.value.errors()}


async def test_fixed_domain_workers_overlap_and_writer_pressure_bounds_production(
  app, resolver, repository, monkeypatch, dns_message
):
  """A full writer boundary must bound work before all selected domains start."""
  jobs = importlib.import_module('jobs.job_registry')
  monkeypatch.setattr(app.settings, 'domains_resolve_worker_limit', 2)
  monkeypatch.setattr(app.settings, 'queue_max_size', 1)
  domains = [app.dto.DomainCandidate(id=index, name=f'domain-{index}.example.test') for index in range(1, 65)]
  repository.get_new_domains_for_resolve = AsyncMock(return_value=domains)
  repository.get_dns_servers_for_resolve.return_value = ([app.Server(server='192.0.2.53')], [])
  release, blocked = asyncio.Event(), asyncio.Event()
  queries, admitted = [], []

  async def classic(boundary, qname, rdtype, **kwargs):
    queries.append(qname)
    return SimpleNamespace(response=dns_message('positive', query=dns.message.make_query(qname, rdtype)))

  async def writer(domain):
    admitted.append(domain)
    if len(admitted) == 2:
      blocked.set()
    await release.wait()

  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', classic)
  repository.put_domain_after_resolve.side_effect = writer
  await app.resolver.saving_coordinator.start()
  original = asyncio.all_tasks()
  task = asyncio.create_task(resolver.domains_resolve(jobs.Jobs.DOMAINS_RESOLVE_NEW))
  try:
    await asyncio.wait_for(blocked.wait(), timeout=2)
    assert len(admitted) == len(queries) == 2
    assert not task.done()
    # Selected-but-unstarted domains must not each allocate a task.
    assert len(asyncio.all_tasks() - original) <= 10
    release.set()
    await asyncio.wait_for(task, timeout=3)
    assert sorted(queries) == sorted(domain.name for domain in domains)
    assert {domain.id for domain in admitted} == set(range(1, 65))
    assert all(domain.storage_ips == ('8.8.8.8',) for domain in admitted)
    repository.get_dns_servers_for_resolve.assert_awaited_once_with()
    assert asyncio.all_tasks() - original == set()
  finally:
    release.set()
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize('endpoints', ['classic', 'mixed'])
async def test_bulk_stored_and_check_share_the_same_dns_admission_limit(
  app, resolver, repository, monkeypatch, dns_message, endpoints
):
  jobs = importlib.import_module('jobs.job_registry')
  monkeypatch.setattr(app.settings, 'domains_resolve_worker_limit', 4)
  monkeypatch.setattr(app.settings, 'dns_operation_timeout', 5)
  monkeypatch.setattr(app.settings, 'doh_operation_timeout', 5)
  resolver._DomainsResolver__semaphore = asyncio.Semaphore(2)
  servers = [app.Server(server=f'192.0.2.{value}') for value in (53, 54)]
  repository.get_dns_servers_for_resolve.return_value = (
    (servers, []) if endpoints == 'classic' else (servers[:1], [app.Server(server='https://dns.example.test/query')])
  )
  repository.get_new_domains_for_resolve = AsyncMock(
    return_value=[app.dto.DomainResult(id=value, name=f'bulk-{value}.example.test') for value in range(1, 9)]
  )
  repository.get_domain_on_id = AsyncMock(
    return_value=SimpleNamespace(id=99, name='stored.example.test', domains_list_id=None)
  )
  entered, release = asyncio.Event(), asyncio.Event()
  active, peak = 0, 0
  queries = []

  async def answer(query):
    nonlocal active, peak
    qname = query.question[0].name.to_text().rstrip('.')
    queries.append(qname)
    active += 1
    peak = max(peak, active)
    if active == 2:
      entered.set()
    try:
      await release.wait()
      return dns_message('nodata', query=query)
    finally:
      active -= 1

  async def classic(boundary, qname, rdtype, **kwargs):
    return SimpleNamespace(response=await answer(dns.message.make_query(qname, rdtype)))

  async def doh(request):
    encoded = request.url.params['dns']
    query = dns.message.from_wire(urlsafe_b64decode(encoded + '=' * (-len(encoded) % 4)))
    message = await answer(query)
    return httpx.Response(200, headers={'Content-Type': 'application/dns-message'}, content=message.to_wire())

  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', classic)
  resolver._DomainsResolver__http_client = app.make_http(doh)
  await app.resolver.saving_coordinator.start()
  original = asyncio.all_tasks()
  tasks = [
    asyncio.create_task(resolver.domains_resolve(jobs.Jobs.DOMAINS_RESOLVE_NEW)),
    asyncio.create_task(resolver.resolve_stored_domain(99)),
    asyncio.create_task(resolver.resolve_once('check.example.test')),
  ]
  try:
    await asyncio.wait_for(entered.wait(), timeout=2)
    assert active == peak == 2
    release.set()
    await asyncio.wait_for(asyncio.gather(*tasks), timeout=3)
    assert active == 0
    assert peak == 2
    assert len(queries) == 20
    assert {'stored.example.test', 'check.example.test'} <= set(queries)
    assert asyncio.all_tasks() - original == set()
  finally:
    release.set()
    for task in tasks:
      task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


async def test_repeated_bulk_cancellation_awaits_nested_cleanup_before_job_release(
  app, resolver, repository, monkeypatch, dns_message
):
  jobs = importlib.import_module('jobs.job_registry')
  registry = jobs.JobRegistry()
  monkeypatch.setattr(app.resolver, 'job_registry', registry)
  monkeypatch.setattr(app.settings, 'domains_resolve_worker_limit', 2)
  monkeypatch.setattr(app.settings, 'queue_max_size', 1)
  monkeypatch.setattr(app.settings, 'dns_operation_timeout', 10)
  first = [app.dto.DomainResult(id=value, name=f'cancel-{value}.example.test') for value in range(1, 33)]
  next_domain = app.dto.DomainResult(id=99, name='next-job.example.test')
  repository.get_new_domains_for_resolve = AsyncMock(side_effect=[first, [next_domain]])
  repository.get_dns_servers_for_resolve.return_value = ([app.Server(server='192.0.2.53')], [])
  entered, cleanup, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
  active = 0
  names = []

  async def classic(boundary, qname, rdtype, **kwargs):
    nonlocal active
    names.append(qname)
    if qname == next_domain.name:
      return SimpleNamespace(response=dns_message('positive', query=dns.message.make_query(qname, rdtype)))
    active += 1
    if active == 2:
      entered.set()
    try:
      await asyncio.Future()
    finally:
      cleanup.set()
      await release.wait()
      active -= 1

  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', classic)
  assert await registry.try_start(jobs.Jobs.DOMAINS_RESOLVE)
  await app.resolver.saving_coordinator.start()
  original = asyncio.all_tasks()
  task = asyncio.create_task(resolver.domains_resolve(jobs.Jobs.DOMAINS_RESOLVE_NEW))
  try:
    await asyncio.wait_for(entered.wait(), timeout=2)
    task.cancel()
    await asyncio.wait_for(cleanup.wait(), timeout=2)
    task.cancel()
    assert await registry.is_active(jobs.Jobs.DOMAINS_RESOLVE)
    assert not task.done()
    release.set()
    with pytest.raises(asyncio.CancelledError):
      await asyncio.wait_for(task, timeout=2)
    assert active == 0
    assert not await registry.is_active(jobs.Jobs.DOMAINS_RESOLVE)
    assert asyncio.all_tasks() - original == set()
    assert sum(domain.processing_outcome is None for domain in first) >= 30
    assert await registry.try_start(jobs.Jobs.DOMAINS_RESOLVE)
    await asyncio.wait_for(resolver.domains_resolve(jobs.Jobs.DOMAINS_RESOLVE_NEW), timeout=2)
    assert asyncio.all_tasks() == original
    assert len(names) == 3
    assert [call.kwargs['domain'].id for call in repository.put_domain_after_resolve.await_args_list] == [99]
    assert not await registry.is_active(jobs.Jobs.DOMAINS_RESOLVE)
  finally:
    release.set()
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize('entrypoint', ['stored', 'check'])
@pytest.mark.parametrize('cancel_during_cleanup', [False, True])
async def test_unexpected_endpoint_failure_awaits_sibling_cleanup_before_public_exit(
  app, resolver, repository, monkeypatch, dns_message, entrypoint, cancel_during_cleanup
):
  """Scheduler failures must not abandon endpoint cleanup or allow later writes."""
  repository.get_dns_servers_for_resolve.return_value = (
    [app.Server(server='192.0.2.53'), app.Server(server='192.0.2.54')],
    [],
  )
  repository.get_domain_on_id = AsyncMock(
    return_value=SimpleNamespace(id=7, name='cleanup.example.test', domains_list_id=None)
  )
  monkeypatch.setattr(app.settings, 'dns_operation_timeout', 10)
  sibling_entered, cleanup_entered, release_cleanup = asyncio.Event(), asyncio.Event(), asyncio.Event()
  cleanup_finished = asyncio.Event()
  endpoint_tasks = set()
  failed_endpoint = None

  class FailingReleaseSemaphore(asyncio.Semaphore):
    async def __aexit__(self, *args):
      await super().__aexit__(*args)
      if asyncio.current_task() is failed_endpoint:
        # Fail the scheduler boundary, outside ordinary provider-error handling.
        raise RuntimeError('Synthetic endpoint semaphore release failure')

  resolver._DomainsResolver__semaphore = FailingReleaseSemaphore(2)

  async def classic(boundary, qname, rdtype, **kwargs):
    nonlocal failed_endpoint
    endpoint_tasks.add(asyncio.current_task())
    if boundary.nameservers == ['192.0.2.53']:
      failed_endpoint = asyncio.current_task()
      await sibling_entered.wait()
      return SimpleNamespace(response=dns_message('positive', query=dns.message.make_query(qname, rdtype)))
    sibling_entered.set()
    try:
      await asyncio.Future()
    finally:
      cleanup_entered.set()
      await release_cleanup.wait()
      cleanup_finished.set()

  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', classic)
  if entrypoint == 'stored':
    await app.resolver.saving_coordinator.start()
  original = asyncio.all_tasks()
  operation = (
    resolver.resolve_stored_domain(7) if entrypoint == 'stored' else resolver.resolve_once('cleanup.example.test')
  )
  task = asyncio.create_task(operation)
  try:
    await asyncio.wait_for(cleanup_entered.wait(), timeout=2)
    assert len(endpoint_tasks) == 2
    assert not task.done()
    assert not cleanup_finished.is_set()
    if cancel_during_cleanup:
      task.cancel()
      # Observe the caller's completion condition while mandatory cleanup is gated.
      done, _ = await asyncio.wait({task}, timeout=0.05)
      assert done == set(), 'Caller exited before its endpoint cleanup was released'
      assert not cleanup_finished.is_set()
    repository.put_domain_after_resolve.assert_not_awaited()
    repository.put_add_domains_to_queue.assert_not_awaited()
    release_cleanup.set()
    if cancel_during_cleanup:
      with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, timeout=2)
    elif entrypoint == 'check':
      with pytest.raises(RuntimeError, match='Synthetic endpoint semaphore release failure'):
        await asyncio.wait_for(task, timeout=2)
    else:
      await asyncio.wait_for(task, timeout=2)
    assert cleanup_finished.is_set()
    assert all(endpoint.done() for endpoint in endpoint_tasks)
    assert asyncio.all_tasks() - original == set()
    repository.get_all_ips_for_domain.assert_not_awaited()
    repository.put_domain_after_resolve.assert_not_awaited()
    repository.put_add_domains_to_queue.assert_not_awaited()
  finally:
    release_cleanup.set()
    task.cancel()
    await asyncio.gather(task, *endpoint_tasks, return_exceptions=True)


async def test_repeated_shutdown_cancellation_waits_for_nested_worker_cleanup(app, resolver, repository, monkeypatch):
  """The lifespan owner must retain cleanup even when its stop waiter is cancelled repeatedly."""
  entered, cleanup, release, finished = (asyncio.Event() for _ in range(4))
  repository.get_domain_on_id = AsyncMock(
    return_value=SimpleNamespace(id=1, name='shutdown.example.test', domains_list_id=None)
  )
  repository.get_dns_servers_for_resolve.return_value = ([app.Server(server='192.0.2.53')], [])

  async def classic(*args, **kwargs):
    entered.set()
    try:
      await asyncio.Future()
    finally:
      cleanup.set()
      await release.wait()
      finished.set()

  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', classic)
  original = asyncio.all_tasks()
  await app.resolver.saving_coordinator.submit_stored(1, resolver=resolver)
  await asyncio.wait_for(entered.wait(), timeout=2)
  task = asyncio.create_task(app.resolver.saving_coordinator.stop())
  try:
    await asyncio.wait_for(cleanup.wait(), timeout=2)
    for _ in range(3):
      task.cancel()
      await scheduling_turn()
      assert not task.done()
      assert not finished.is_set()
      with pytest.raises(app.database.DatabaseWriteError):
        await app.resolver.saving_coordinator.submit_stored(2, resolver=resolver)
    assert task.cancelling() == 3
    release.set()
    with pytest.raises(asyncio.CancelledError):
      await asyncio.wait_for(task, timeout=2)
    assert finished.is_set()
    await app.resolver.saving_coordinator.finish_close()
    assert asyncio.all_tasks() - original == set()
    repository.put_domain_after_resolve.assert_not_awaited()
    repository.put_add_domains_to_queue.assert_not_awaited()
  finally:
    release.set()
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


async def test_shutdown_retrieves_cancelled_dns_aggregate_after_immediate_cleanup(app, saving_boundary, monkeypatch):
  """Every aggregate future remains owned even when cancelled DNS children finish immediately."""
  boundary = saving_boundary
  jobs = importlib.import_module('jobs.job_registry').Jobs
  monkeypatch.setattr(app.settings, 'domains_resolve_worker_limit', 4)
  boundary.repository.get_new_domains_for_resolve.return_value = [boundary.candidate(value) for value in range(1, 5)]
  releases = [asyncio.Event() for _ in range(4)]
  boundary.gates.update({f'domain-{value}.example.test': releases[value - 1] for value in range(1, 5)})
  loop = asyncio.get_running_loop()
  previous_handler = loop.get_exception_handler()
  unhandled = []

  def record_exception(loop, context):
    unhandled.append(context)
    loop.default_exception_handler(context)

  original_tasks = asyncio.all_tasks()
  loop.set_exception_handler(record_exception)
  try:
    await boundary.coordinator.submit_scan(jobs.DOMAINS_RESOLVE_NEW, resolver=boundary.resolver)
    await await_condition(lambda: len(boundary.queries) == 4)
    await asyncio.wait_for(boundary.coordinator.stop(), timeout=2)
    await asyncio.wait_for(boundary.coordinator.finish_close(), timeout=2)
    await scheduling_turn()
    gc.collect()
    await scheduling_turn()
    assert boundary.active == 0
    assert boundary.commands == []
    assert asyncio.all_tasks() == original_tasks
    assert unhandled == [], [context.get('message') for context in unhandled]
  finally:
    for release in releases:
      release.set()
    loop.set_exception_handler(previous_handler)


async def test_immediate_stop_releases_operation_cancelled_before_its_first_step(app, saving_boundary):
  """A cancelled task that never entered its coroutine cannot run that coroutine's finally."""
  boundary = saving_boundary
  original_tasks = asyncio.all_tasks()
  await boundary.coordinator.submit_stored(1, resolver=boundary.resolver)
  stopping = asyncio.create_task(boundary.coordinator.stop())
  await asyncio.wait_for(stopping, timeout=2)
  await boundary.coordinator.finish_close()
  assert boundary.queries == []
  assert boundary.commands == []
  assert boundary.coordinator._owners == {}
  assert boundary.coordinator._active == {}
  assert boundary.coordinator._explicit_count == 0
  await asyncio.wait_for(boundary.coordinator.wait_idle(), timeout=1)
  await boundary.coordinator.start()
  await boundary.coordinator.stop()
  await boundary.coordinator.finish_close()
  assert asyncio.all_tasks() == original_tasks


@pytest.mark.parametrize('write_stage', ['resolution', 'cname'])
async def test_typed_writer_failure_stops_bulk_admission_and_releases_job(
  app, resolver, repository, network, monkeypatch, write_stage
):
  jobs = importlib.import_module('jobs.job_registry')
  registry = jobs.JobRegistry()
  monkeypatch.setattr(app.resolver, 'job_registry', registry)
  monkeypatch.setattr(app.settings, 'domains_resolve_worker_limit', 1)
  monkeypatch.setattr(app.settings, 'queue_max_size', 1)
  repository.get_new_domains_for_resolve = AsyncMock(
    return_value=[app.dto.DomainResult(id=value, name=f'failure-{value}.example.test') for value in range(1, 33)]
  )
  repository.get_dns_servers_for_resolve.return_value = ([app.Server(server='192.0.2.53')], [])
  requests = network({'192.0.2.53': 'alias-positive' if write_stage == 'cname' else 'positive'})
  boundary = repository.put_domain_after_resolve if write_stage == 'resolution' else repository.put_add_domains_to_queue
  boundary.side_effect = app.database.WriterClosedError('Synthetic closed writer')
  assert await registry.try_start(jobs.Jobs.DOMAINS_RESOLVE)
  await app.resolver.saving_coordinator.start()
  original = asyncio.all_tasks()
  with pytest.raises((app.database.DatabaseWriteError, ExceptionGroup)) as failure:
    await asyncio.wait_for(resolver.domains_resolve(jobs.Jobs.DOMAINS_RESOLVE_NEW), timeout=2)

  def contains_writer_error(error):
    return isinstance(error, app.database.DatabaseWriteError) or (
      isinstance(error, BaseExceptionGroup) and any(contains_writer_error(child) for child in error.exceptions)
    )

  assert contains_writer_error(failure.value)
  assert len(requests) == 1
  assert not await registry.is_active(jobs.Jobs.DOMAINS_RESOLVE)
  assert asyncio.all_tasks() - original == set()
  if write_stage == 'resolution':
    domain = repository.put_domain_after_resolve.await_args.kwargs['domain']
    assert domain.processing_outcome == 'success'
    assert domain.storage_ips == ('8.8.8.8',)
  else:
    repository.put_domain_after_resolve.assert_not_awaited()


@pytest.mark.parametrize('transport', ['classic', 'doh'])
@pytest.mark.parametrize('entrypoint', ['check', 'stored', 'new', 'stale'])
@pytest.mark.parametrize('kind', ['positive', 'alias-chain-positive', 'nodata', 'cname-only', 'timeout', 'alias-cycle'])
async def test_a_first_discovery_preserves_aliases_and_independent_ip_evidence(
  app, resolver, repository, network, monkeypatch, transport, entrypoint, kind
):
  """Alias discovery never promotes failed A evidence into deletion permission; saving attempts still get dates.

  Test fixtures isolate repository and network boundaries; scenario parameters select the evidence under test.
  """
  # endpoint is the selected classic or DoH address.
  # failure is the transport-specific timeout.
  # requests is observed DNS query types.
  # server is the selected configured endpoint.
  # domains is finite automatic membership.
  # aliases is reachable names expected independently from each wire scenario.
  # addresses is the trustworthy IPv4 evidence.
  # result is the diagnostic response that must remain unsaved.
  # jobs is the public automatic job enumeration.
  # discovered is alias writes collected from the repository boundary.
  # alias is one discovered alias DTO.
  # call is one alias-admission call.
  # name is one expected reachable alias name.
  # queued is the completed saving result.
  # record_type is one observed DNS record type.
  # _ is unused endpoint tuple entries.
  endpoint = '192.0.2.53' if transport == 'classic' else 'https://dns.example.test/dns-query'
  failure = dns.exception.Timeout() if transport == 'classic' else httpx.ReadTimeout('Synthetic A timeout')
  requests = network(
    {
      endpoint: failure if kind == 'timeout' else kind,
      (endpoint, dns.rdatatype.CNAME): 'alias-cycle' if kind == 'alias-cycle' else 'cname-only',
    },
    transport=transport,
  )
  server = app.Server(server=endpoint, id=42)
  repository.get_dns_servers_for_resolve.return_value = ([server], []) if transport == 'classic' else ([], [server])
  repository.get_domain_on_id = AsyncMock(
    return_value=SimpleNamespace(id=1, name='www.example.test', domains_list_id=7)
  )
  repository.get_all_ips_for_domain.return_value = [app.Ip(id=10, ip_address='9.9.9.9', addr_type=4)]
  domains = [app.dto.DomainResult(id=1, name='www.example.test', list_id=7)]
  repository.get_new_domains_for_resolve = AsyncMock(return_value=domains)
  repository.get_stale_domains_for_resolve = AsyncMock(return_value=domains)
  aliases = (
    ['edge.example.test', 'terminal.example.test']
    if kind == 'alias-chain-positive'
    else ['edge.example.test']
    if kind in {'cname-only', 'timeout'}
    else []
  )
  addresses = ['8.8.8.8'] if kind in {'positive', 'alias-chain-positive'} else []
  if entrypoint == 'check':
    result = await resolver.resolve_once('www.example.test')
    assert result.results[0].cnames == aliases
    assert result.results[0].ips_v4 == addresses
    repository.put_add_domains_to_queue.assert_not_awaited()
    repository.put_domain_after_resolve.assert_not_awaited()
  else:
    if entrypoint == 'stored':
      await resolver.resolve_stored_domain(1)
    else:
      jobs = importlib.import_module('jobs.job_registry')
      await asyncio.wait_for(
        resolver.domains_resolve(getattr(jobs.Jobs, f'DOMAINS_RESOLVE_{entrypoint.upper()}')), timeout=2
      )
    discovered = [
      (alias.domain, alias.list_id)
      for call in repository.put_add_domains_to_queue.await_args_list
      for alias in call.kwargs['domains']
    ]
    assert discovered == [(name, 7) for name in aliases]
    if kind in {'positive', 'alias-chain-positive', 'nodata'}:
      queued = repository.put_domain_after_resolve.await_args.kwargs['domain']
      assert queued.resolution_complete is True
      assert queued.result.A == addresses
      assert queued.insert.ips_delete == [10]
    else:
      repository.put_domain_after_resolve.assert_awaited_once()
      assert repository.put_domain_after_resolve.await_args.kwargs['domain'].resolution_complete is False
      assert repository.put_domain_after_resolve.await_args.kwargs['domain'].storage_ips == ()
      repository.get_all_ips_for_domain.assert_not_awaited()
  assert [record_type for _, record_type in requests] == (
    [dns.rdatatype.A, dns.rdatatype.CNAME] if kind in {'timeout', 'alias-cycle'} else [dns.rdatatype.A]
  )


async def test_job_reuses_one_classic_resolver_for_domains_and_fallback_but_reloads_next_job(
  app, resolver, repository, dns_message, monkeypatch
):
  """Reuse a classic resolver within a pass and reload configuration for the next pass, including failed attempts."""
  # jobs is the public job enumeration.
  # domains is two finite source records.
  # index is one source domain ID.
  # servers is mutable configuration returned to each snapshot read.
  # instances is created classic resolver objects.
  # queries is observed resolver settings and query types.
  # original is the real resolver constructor.
  # instance is one resolver created by the recording constructor.
  # row is one captured resolver/query observation.
  jobs = importlib.import_module('jobs.job_registry')
  domains = [app.dto.DomainResult(id=index, name=f'domain-{index}.example.test') for index in (1, 2)]
  repository.get_new_domains_for_resolve = AsyncMock(return_value=domains)
  servers = [app.Server(server='192.0.2.53', id=42)]
  repository.get_dns_servers_for_resolve.return_value = (servers, [])
  instances, queries = [], []
  original = dns.asyncresolver.Resolver

  def create(*args, **kwargs):
    """Construct and record a real resolver from args and kwargs."""
    instance = original(*args, **kwargs)
    instances.append(instance)
    return instance

  async def classic(boundary, qname, rdtype, **kwargs):
    """Record boundary settings for qname/rdtype, then fail A or return the alias response."""
    queries.append((boundary, boundary.nameservers[0], boundary.timeout, boundary.lifetime, qname, rdtype))
    servers[:] = [app.Server(server='192.0.2.54', id=42)]
    monkeypatch.setattr(app.settings, 'dns_timeout', 0.7)
    monkeypatch.setattr(app.settings, 'dns_lifetime', 0.9)
    if rdtype == dns.rdatatype.A:
      raise dns.exception.Timeout()
    return SimpleNamespace(response=dns_message('cname-only', query=dns.message.make_query(qname, rdtype)))

  monkeypatch.setattr(app.settings, 'dns_timeout', 0.2)
  monkeypatch.setattr(app.settings, 'dns_lifetime', 0.4)
  monkeypatch.setattr(app.resolver, 'Resolver', create)
  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', classic)
  await asyncio.wait_for(resolver.domains_resolve(jobs.Jobs.DOMAINS_RESOLVE_NEW), timeout=2)
  assert len(instances) == 1
  assert len(queries) == 4
  assert all(row[:4] == (instances[0], '192.0.2.53', 0.2, 0.4) for row in queries)
  queries.clear()
  await asyncio.wait_for(resolver.domains_resolve(jobs.Jobs.DOMAINS_RESOLVE_NEW), timeout=2)
  assert len(instances) == 2
  assert len(queries) == 4
  assert all(row[:4] == (instances[1], '192.0.2.54', 0.7, 0.9) for row in queries)
  assert repository.put_domain_after_resolve.await_count == 4


@pytest.mark.parametrize('transport', ['classic', 'doh'])
async def test_a_failure_does_not_hide_same_endpoint_recovery(app, resolver, repository, network, transport):
  endpoint = '192.0.2.53' if transport == 'classic' else 'https://dns.example.test/dns-query'
  kinds = {endpoint: 'servfail', (endpoint, dns.rdatatype.CNAME): 'nodata'}
  requests = network(kinds, transport=transport)
  server = app.Server(server=endpoint)
  repository.get_dns_servers_for_resolve.return_value = ([server], []) if transport == 'classic' else ([], [server])
  first = await resolver.resolve_once('www.example.test')
  assert first.results[0].ips_v4 == first.results[0].cnames == []
  kinds[endpoint] = 'alias-positive'
  second = await resolver.resolve_once('www.example.test')
  assert second.results[0].ips_v4 == ['8.8.8.8']
  assert second.results[0].cnames == ['edge.example.test']
  assert [record_type for _, record_type in requests] == [dns.rdatatype.A, dns.rdatatype.CNAME, dns.rdatatype.A]


@pytest.mark.parametrize('failed_transport', ['classic', 'doh'])
async def test_alias_fallback_is_endpoint_specific_and_never_completes_partial_ip_evidence(
  app, resolver, repository, network, failed_transport
):
  classic, doh = '192.0.2.53', 'https://dns.example.test/dns-query'
  failed = classic if failed_transport == 'classic' else doh
  requests = network(
    {
      classic: 'servfail' if failed_transport == 'classic' else 'alias-positive',
      doh: 'servfail' if failed_transport == 'doh' else 'alias-positive',
      (failed, dns.rdatatype.CNAME): 'cname-only',
    }
  )
  repository.get_dns_servers_for_resolve.return_value = ([app.Server(server=classic)], [app.Server(server=doh)])
  repository.get_domain_on_id = AsyncMock(
    return_value=SimpleNamespace(id=1, name='www.example.test', domains_list_id=7)
  )
  repository.get_all_ips_for_domain.return_value = [app.Ip(id=10, ip_address='9.9.9.9', addr_type=4)]
  await resolver.resolve_stored_domain(1)
  queued = repository.put_domain_after_resolve.await_args.kwargs['domain']
  assert queued.processing_outcome == app.dto.ProcessingOutcome.PARTIAL
  assert queued.resolution_complete is False
  assert queued.insert.ips_delete == []
  assert [ip.ip_address for ip in queued.insert.ips_insert] == ['8.8.8.8']
  aliases = [
    (alias.domain, alias.list_id)
    for call in repository.put_add_domains_to_queue.await_args_list
    for alias in call.kwargs['domains']
  ]
  assert aliases == [('edge.example.test', 7)]
  assert sorted(requests) == sorted([(classic, dns.rdatatype.A), (doh, dns.rdatatype.A), (failed, dns.rdatatype.CNAME)])


@pytest.mark.parametrize('transport', ['classic', 'doh'])
async def test_cancelled_a_discovery_propagates_without_starting_alias_fallback(
  app, resolver, repository, monkeypatch, transport
):
  entered, exited = asyncio.Event(), asyncio.Event()
  requests = []

  async def blocked(*args, **kwargs):
    requests.append(kwargs.get('rdtype', dns.rdatatype.A))
    entered.set()
    try:
      await asyncio.Future()
    finally:
      exited.set()

  server = app.Server(server='192.0.2.53' if transport == 'classic' else 'https://dns.example.test/dns-query')
  repository.get_dns_servers_for_resolve.return_value = ([server], []) if transport == 'classic' else ([], [server])
  if transport == 'classic':
    monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', blocked)
  else:
    resolver._DomainsResolver__http_client = app.make_http(blocked)
  task = asyncio.create_task(resolver.resolve_once('www.example.test'))
  try:
    await asyncio.wait_for(entered.wait(), timeout=1)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
      await task
    assert exited.is_set()
    assert requests == [dns.rdatatype.A]
    repository.put_add_domains_to_queue.assert_not_awaited()
    repository.put_domain_after_resolve.assert_not_awaited()
  finally:
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


@pytest.fixture
async def http_factory(app, monkeypatch):
  """Exercise the production retry chain while replacing only its wire boundary."""
  from httpx_retries import Retry

  module = importlib.import_module('client.http_base_client')
  await module.HttpClient.close()
  monkeypatch.setattr(app.settings, 'req_connection_retries', 3)
  calls, closes = [], []

  async def skip_wait(self, response):
    pass

  monkeypatch.setattr(Retry, 'asleep', skip_wait)

  def install(handler, *, name='default', timeout=None, retry_methods=None, **policy):
    async def send(transport, request):
      calls.append(request)
      result = handler(request)
      if asyncio.iscoroutine(result):
        result = await result
      return result

    async def close(transport):
      closes.append(transport)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, 'handle_async_request', send)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, 'aclose', close)
    kwargs = {} if retry_methods is None else {'retry_methods': retry_methods}
    return module.HttpClient.get_client(name, timeout=timeout, **kwargs, **policy)

  yield SimpleNamespace(install=install, calls=calls, closes=closes, factory=module.HttpClient)
  await module.HttpClient.close()


@pytest.mark.parametrize('method', ['GET', 'POST', 'PATCH', 'DELETE'])
@pytest.mark.parametrize('status', [429, 502, 503, 504])
async def test_router_retryable_methods_recover_from_transient_status(http_factory, method, status):
  def upstream(request):
    assert request.content == b'fixed payload'
    return httpx.Response(status if len(http_factory.calls) == 1 else 200, content=b'result')

  client = http_factory.install(upstream, name='ros', retry_methods=ROS_RETRY_METHODS)
  response = await client.request(method, 'http://router.example.test/rest/ip/route/print', content=b'fixed payload')
  assert response.status_code == 200
  assert response.content == b'result'
  assert len(http_factory.calls) == 2


@pytest.mark.parametrize('method', ['GET', 'POST', 'PATCH', 'DELETE'])
@pytest.mark.parametrize('error_type', [httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout, httpx.WriteError])
async def test_router_retryable_methods_recover_from_transport_failure(http_factory, method, error_type):
  error = error_type('Synthetic transport failure')

  def upstream(request):
    if len(http_factory.calls) == 1:
      raise error
    return httpx.Response(200, content=b'recovered')

  client = http_factory.install(upstream, name='ros', retry_methods=ROS_RETRY_METHODS)
  assert (await client.request(method, 'http://router.example.test/rest/ip/route/print')).content == b'recovered'
  assert len(http_factory.calls) == 2


@pytest.mark.parametrize('method', ['GET', 'HEAD'])
@pytest.mark.parametrize('failure', [503, httpx.ConnectError])
async def test_general_read_methods_retry_transient_provider_failures(http_factory, method, failure):
  def upstream(request):
    if len(http_factory.calls) == 1:
      if isinstance(failure, type):
        raise failure('Synthetic read attempt failure')
      return httpx.Response(failure)
    return httpx.Response(200)

  client = http_factory.install(upstream)
  assert (await client.request(method, 'https://provider.example.test/')).status_code == 200
  assert len(http_factory.calls) == 2


@pytest.mark.parametrize(
  'failure', [429, 502, 503, 504, httpx.ConnectError, httpx.ReadTimeout, httpx.RemoteProtocolError]
)
async def test_router_creation_put_is_never_automatically_replayed(http_factory, failure):
  error = failure('Synthetic uncertain creation') if isinstance(failure, type) else None

  def upstream(request):
    if error is not None:
      raise error
    assert isinstance(failure, int)
    return httpx.Response(failure)

  client = http_factory.install(upstream, name='ros', retry_methods=ROS_RETRY_METHODS)
  if error is None:
    assert (
      await client.put('http://router.example.test/rest/routing/table', json={'name': 'test'})
    ).status_code == failure
  else:
    with pytest.raises(type(error)) as caught:
      await client.put('http://router.example.test/rest/routing/table', json={'name': 'test'})
    assert caught.value is error
  assert len(http_factory.calls) == 1


@pytest.mark.parametrize('failure', [503, httpx.ConnectError])
async def test_retry_count_is_additional_attempts_and_final_outcome_is_preserved(http_factory, failure):
  error = failure('Synthetic unavailable provider') if isinstance(failure, type) else None

  def upstream(request):
    if error is not None:
      raise error
    assert isinstance(failure, int)
    return httpx.Response(failure, content=b'final provider response')

  client = http_factory.install(upstream)
  before_started = metric_total('httpx_exchanges_started_total')
  before_terminal = metric_total('httpx_exchanges_terminal_total')
  before_in_flight = metric_total('httpx_exchanges_in_flight')
  if error is None:
    response = await client.get('https://provider.example.test/')
    assert response.status_code == 503
    assert response.content == b'final provider response'
  else:
    with pytest.raises(type(error)) as caught:
      await client.get('https://provider.example.test/')
    assert caught.value is error
  assert len(http_factory.calls) == 4
  # Metrics describe one caller-visible exchange, including its hidden retry attempts.
  assert metric_total('httpx_exchanges_started_total') - before_started == 1
  assert metric_total('httpx_exchanges_terminal_total') - before_terminal == 1
  assert metric_total('httpx_exchanges_in_flight') == before_in_flight


@pytest.mark.parametrize('method', ['POST', 'PATCH', 'DELETE', 'PUT', 'OPTIONS'])
async def test_general_clients_do_not_retry_unselected_methods(http_factory, method):
  client = http_factory.install(lambda request: httpx.Response(503))
  assert (await client.request(method, 'https://provider.example.test/')).status_code == 503
  assert len(http_factory.calls) == 1


@pytest.mark.parametrize('status', [400, 401, 403, 404, 409, 422, 500])
async def test_retry_does_not_hide_permanent_http_failures(http_factory, status):
  client = http_factory.install(lambda request: httpx.Response(status, content=b'permanent'))
  response = await client.get('https://provider.example.test/')
  assert response.status_code == status
  assert response.content == b'permanent'
  assert len(http_factory.calls) == 1


@pytest.mark.parametrize(
  'error_type', [httpx.PoolTimeout, httpx.LocalProtocolError, ValueError, asyncio.CancelledError]
)
async def test_retry_does_not_replay_pool_pressure_programming_errors_or_cancellation(http_factory, error_type):
  error = error_type('Synthetic terminal failure')

  def upstream(request):
    raise error

  client = http_factory.install(upstream)
  with pytest.raises(error_type) as caught:
    await client.get('https://provider.example.test/')
  assert caught.value is error
  assert len(http_factory.calls) == 1
  assert metric_total('httpx_exchanges_in_flight') == 0


@pytest.mark.parametrize('terminal', ['eof', 'closed', 'read_error', 'cancelled'])
async def test_retry_chain_never_replays_returned_stream_and_closes_once(http_factory, terminal):
  touches = []
  error = asyncio.CancelledError() if terminal == 'cancelled' else httpx.ReadError('Synthetic body failure')

  class Stream(httpx.AsyncByteStream):
    async def __aiter__(self):
      touches.append('read')
      yield b'prefix'
      if terminal in {'read_error', 'cancelled'}:
        raise error
      yield b'suffix'

    async def aclose(self):
      touches.append('close')

  client = http_factory.install(lambda request: httpx.Response(200, stream=Stream()))
  before = metric_total('httpx_exchanges_terminal_total')
  response = await client.send(client.build_request('GET', 'https://provider.example.test/'), stream=True)
  assert touches == []
  assert metric_total('httpx_exchanges_in_flight') == 1
  if terminal == 'closed':
    await response.aclose()
  elif terminal == 'eof':
    assert await response.aread() == b'prefixsuffix'
  else:
    with pytest.raises(type(error)) as caught:
      await response.aread()
    assert caught.value is error
  await response.aclose()
  await response.aclose()
  assert touches.count('close') == 1
  assert len(http_factory.calls) == 1
  assert metric_total('httpx_exchanges_terminal_total') - before == 1
  assert metric_total('httpx_exchanges_in_flight') == 0


async def test_retry_discards_failed_response_stream_before_next_attempt(http_factory):
  touches = []

  class UnreadFailure(httpx.AsyncByteStream):
    async def __aiter__(self):
      pytest.fail('The discarded transient error body must not be consumed')
      yield b''

    async def aclose(self):
      touches.append('closed')

  def upstream(request):
    if len(http_factory.calls) == 1:
      return httpx.Response(503, stream=UnreadFailure())
    assert touches == ['closed']
    return httpx.Response(200, content=b'final')

  client = http_factory.install(upstream)
  assert (await client.get('https://provider.example.test/')).content == b'final'
  assert touches == ['closed']
  assert len(http_factory.calls) == 2


async def test_named_client_reuse_requires_matching_timeout_and_retry_policy(http_factory):
  timeout = httpx.Timeout(connect=1, read=2, write=3, pool=4)
  first = http_factory.install(lambda request: httpx.Response(200), name='named', timeout=timeout)
  assert http_factory.factory.get_client('named', timeout=httpx.Timeout(connect=1, read=2, write=3, pool=4)) is first
  with pytest.raises(ValueError, match='named'):
    http_factory.factory.get_client('named', timeout=httpx.Timeout(connect=1, read=2, write=3, pool=5))
  with pytest.raises(ValueError, match='named'):
    http_factory.factory.get_client('named', timeout=timeout, retry_methods=ROS_RETRY_METHODS)
  assert (await first.get('https://provider.example.test/')).status_code == 200


async def test_explicit_timeout_reaches_every_request_phase(http_factory):
  timeout = httpx.Timeout(connect=1, read=2, write=3, pool=4)

  def upstream(request):
    assert request.extensions['timeout'] == {'connect': 1, 'read': 2, 'write': 3, 'pool': 4}
    return httpx.Response(200)

  client = http_factory.install(upstream, timeout=timeout)
  assert client.timeout == timeout
  await client.get('https://provider.example.test/')


async def test_named_clients_close_underlying_transport_and_can_be_recreated(http_factory):
  first = http_factory.install(lambda request: httpx.Response(200), name='first')
  second = http_factory.install(lambda request: httpx.Response(200), name='second')
  await http_factory.factory.close()
  assert first.is_closed
  assert second.is_closed
  assert len(http_factory.closes) == 2
  await http_factory.factory.close()
  assert len(http_factory.closes) == 2
  replacement = http_factory.factory.get_client('first')
  assert replacement is not first
  assert not replacement.is_closed


@pytest.mark.parametrize('overrides', [False, True])
async def test_default_timeout_inherits_legacy_write_and_pool_defaults(app, http_factory, monkeypatch, overrides):
  monkeypatch.setattr(app.settings, 'req_timeout_default', 13)
  monkeypatch.setattr(app.settings, 'req_timeout_connect', 2)
  monkeypatch.setattr(app.settings, 'req_timeout_read', 7)
  monkeypatch.setattr(app.settings, 'req_timeout_write', 3 if overrides else None)
  monkeypatch.setattr(app.settings, 'req_timeout_pool', 4 if overrides else None)
  client = http_factory.install(lambda request: httpx.Response(200))
  await client.get('https://provider.example.test/')
  assert http_factory.calls[0].extensions['timeout'] == {
    'connect': 2,
    'read': 7,
    'write': 3 if overrides else 13,
    'pool': 4 if overrides else 13,
  }


@pytest.mark.parametrize(
  ('field', 'invalid'),
  [
    ('req_max_connections', 0),
    ('req_max_keepalive_connections', -1),
    ('req_connection_retries', -1),
    ('req_timeout_default', 0),
    ('req_timeout_connect', -1),
    ('req_timeout_read', math.inf),
    ('req_timeout_write', 0),
    ('req_timeout_pool', math.nan),
    ('req_retry_backoff_factor', -1),
    ('req_retry_backoff_jitter', 1.1),
    ('req_retry_max_backoff_wait', 0),
    ('req_retry_total_timeout', math.inf),
    ('ros_rest_api_default_timeout', 0),
    ('ros_rest_api_read_timeout', math.nan),
    ('ros_rest_api_write_timeout', -1),
    ('ros_rest_api_pool_timeout', 0),
  ],
)
async def test_http_settings_reject_unbounded_or_invalid_resource_policy(app, field, invalid):
  from pydantic import ValidationError

  settings_type = type(app.settings)
  with pytest.raises(ValidationError) as caught:
    settings_type(_env_file=None, **{field: invalid})
  assert field in {error['loc'][0] for error in caught.value.errors()}


async def test_http_settings_allow_disabled_retry_and_keepalive_and_inherited_timeouts(app):
  configured = type(app.settings)(
    _env_file=None,
    req_connection_retries=0,
    req_max_keepalive_connections=0,
    req_retry_backoff_factor=0,
    req_retry_backoff_jitter=0,
    req_timeout_write=None,
    req_timeout_pool=None,
    ros_rest_api_write_timeout=None,
    ros_rest_api_pool_timeout=None,
  )
  assert configured.req_connection_retries == configured.req_max_keepalive_connections == 0
  assert configured.req_timeout_write is configured.req_timeout_pool is None


@pytest.mark.parametrize(
  ('field', 'changed'),
  [
    ('req_max_connections', 8),
    ('req_max_keepalive_connections', 2),
    ('req_ssl_verify', False),
    ('req_connection_retries', 1),
    ('req_retry_backoff_factor', 0.5),
    ('req_retry_backoff_jitter', 0.5),
    ('req_retry_max_backoff_wait', 4),
    ('req_retry_total_timeout', 8),
    ('req_timeout_read', 8),
  ],
)
async def test_named_clients_reject_changed_effective_transport_policy(app, http_factory, monkeypatch, field, changed):
  first = http_factory.install(lambda request: httpx.Response(200), name='policy')
  monkeypatch.setattr(app.settings, field, changed)
  with pytest.raises(ValueError, match='policy'):
    http_factory.factory.get_client('policy')
  assert not first.is_closed
  assert (await first.get('https://provider.example.test/')).status_code == 200


@pytest.mark.parametrize('methods', [frozenset(), frozenset({'PUT'}), frozenset({'GET', 'PUT'})])
async def test_factory_rejects_unsafe_or_empty_retry_method_policy(http_factory, methods):
  with pytest.raises(ValueError, match='method'):
    http_factory.factory.get_client('invalid', retry_methods=methods)
  assert http_factory.calls == []


@pytest.mark.parametrize('overrides', [False, True])
async def test_real_router_client_selects_retry_methods_and_four_timeout_phases(
  app, http_factory, monkeypatch, overrides
):
  monkeypatch.setattr(app.settings, 'req_timeout_connect', 2)
  monkeypatch.setattr(app.settings, 'ros_rest_api_default_timeout', 59)
  monkeypatch.setattr(app.settings, 'ros_rest_api_read_timeout', 58)
  monkeypatch.setattr(app.settings, 'ros_rest_api_write_timeout', 7 if overrides else None)
  monkeypatch.setattr(app.settings, 'ros_rest_api_pool_timeout', 8 if overrides else None)
  # Re-import only the integration class so its import-owned policy uses this test's settings.
  monkeypatch.delitem(sys.modules, 'client.ros_updater_client', raising=False)
  module = importlib.import_module('client.ros_updater_client')
  client = module.RosClient._RosClient__client
  assert client.timeout == httpx.Timeout(connect=2, read=58, write=7 if overrides else 59, pool=8 if overrides else 59)
  outcomes = []

  async def send(transport, request):
    outcomes.append(request.method)
    return httpx.Response(503 if outcomes.count(request.method) == 1 else 200)

  monkeypatch.setattr(httpx.AsyncHTTPTransport, 'handle_async_request', send)
  for method in ('GET', 'POST', 'PATCH', 'DELETE'):
    assert (await client.request(method, 'http://router.example.test/rest/ip/route/print')).status_code == 200
    assert outcomes.count(method) == 2
  assert (await client.put('http://router.example.test/rest/routing/table')).status_code == 503
  assert outcomes.count('PUT') == 1


@pytest.mark.parametrize('retry_after', ['999999', 'Wed, 01 Jan 2098 00:00:00 GMT', 'malformed', None])
async def test_retry_after_and_backoff_have_per_wait_and_total_sleep_bounds(app, monkeypatch, retry_after):
  import httpx_retries.retry as retry_module

  factory = importlib.import_module('client.http_base_client').HttpClient
  await factory.close()
  monkeypatch.setattr(app.settings, 'req_connection_retries', 10)
  monkeypatch.setattr(app.settings, 'req_retry_backoff_factor', 1)
  monkeypatch.setattr(app.settings, 'req_retry_backoff_jitter', 0)
  monkeypatch.setattr(app.settings, 'req_retry_max_backoff_wait', 2)
  monkeypatch.setattr(app.settings, 'req_retry_total_timeout', 5)
  calls, delays = [], []

  async def fake_sleep(delay):
    delays.append(delay)

  async def upstream(transport, request):
    calls.append(request)
    return httpx.Response(429, headers={} if retry_after is None else {'Retry-After': retry_after}, content=b'limited')

  monkeypatch.setattr(retry_module, 'asyncio', SimpleNamespace(sleep=fake_sleep))
  monkeypatch.setattr(httpx.AsyncHTTPTransport, 'handle_async_request', upstream)
  try:
    response = await factory.get_client().get('https://provider.example.test/')
    assert response.status_code == 429
    assert response.content == b'limited'
    assert delays == [2, 2, 1]
    assert len(calls) == 4
    if retry_after is not None:
      assert response.headers['Retry-After'] == retry_after
  finally:
    await factory.close()


@pytest.mark.parametrize('fraction', [0.0, 0.5, 1.0])
async def test_retry_jitter_uses_configured_full_range_and_stays_within_wait_caps(app, monkeypatch, fraction):
  import httpx_retries.retry as retry_module

  factory = importlib.import_module('client.http_base_client').HttpClient
  await factory.close()
  monkeypatch.setattr(app.settings, 'req_connection_retries', 3)
  monkeypatch.setattr(app.settings, 'req_retry_backoff_factor', 0.25)
  monkeypatch.setattr(app.settings, 'req_retry_backoff_jitter', 1)
  monkeypatch.setattr(app.settings, 'req_retry_max_backoff_wait', 2)
  monkeypatch.setattr(app.settings, 'req_retry_total_timeout', 5)
  draws, delays, calls = [], [], []

  def uniform(low, high):
    draws.append((low, high))
    return low + (high - low) * fraction

  async def fake_sleep(delay):
    delays.append(delay)

  async def upstream(transport, request):
    calls.append(request)
    return httpx.Response(503)

  monkeypatch.setattr(retry_module, 'random', SimpleNamespace(uniform=uniform))
  monkeypatch.setattr(retry_module, 'asyncio', SimpleNamespace(sleep=fake_sleep))
  monkeypatch.setattr(httpx.AsyncHTTPTransport, 'handle_async_request', upstream)
  try:
    assert (await factory.get_client().get('https://provider.example.test/')).status_code == 503
    assert len(calls) == 4
    assert draws == [(0, 1)] * 3
    assert delays == [0.5 * fraction, fraction, 2 * fraction]
    assert all(0 <= delay <= 2 for delay in delays)
    assert sum(delays) <= 5
  finally:
    await factory.close()


@pytest.mark.parametrize('verify', [False, True])
async def test_transport_preserves_environment_certificate_policy(app, http_factory, monkeypatch, tmp_path, verify):
  """A configured CA file must be honored when verification is enabled."""
  monkeypatch.setenv('SSL_CERT_FILE', str(tmp_path / 'missing-test-ca.pem'))
  monkeypatch.setattr(app.settings, 'req_ssl_verify', verify)
  if verify:
    with pytest.raises(FileNotFoundError):
      http_factory.factory.get_client('certificate-policy')
  else:
    client = http_factory.factory.get_client('certificate-policy')
    assert not client.is_closed


@pytest.mark.parametrize('kind', ['firewall', 'route'])
@pytest.mark.parametrize('final_status', [204, 404, 403])
async def test_router_delete_recovers_lost_response_and_accepts_already_absent(
  app, http_factory, monkeypatch, caplog, kind, final_status
):
  module = importlib.import_module('client.ros_updater_client')
  config_module = importlib.import_module('models.dto.ros_config_dto')
  responses = importlib.import_module('models.http.ros_rest_api_resp')
  config = config_module.RosConfigDto(
    id=1, host='router.example.test', user='dummy-user', passwd='dummy-password', bgp_list_name='test'
  )
  address = (
    responses.RosFirewallIpResp(**{'.id': '*A', 'address': '8.8.8.8', 'list': 'test'})
    if kind == 'firewall'
    else responses.RosRoutingIpResp(**{'.id': '*A', 'dst-address': '8.8.8.8', 'gateway': '1.1.1.1'})
  )

  def upstream(request):
    if len(http_factory.calls) == 1:
      raise httpx.ReadError('Synthetic lost deletion response')
    return httpx.Response(final_status)

  client = http_factory.install(upstream, name='delete', retry_methods=ROS_RETRY_METHODS)
  instance = module.RosClient()
  monkeypatch.setattr(instance, '_RosClient__client', client)

  async def no_pause(delay):
    pass

  monkeypatch.setattr(module, 'sleep', no_pause)
  action = config_module.RosAction.FIREWALL_DELETE if kind == 'firewall' else config_module.RosAction.ROUTING_DELETE
  await instance._RosClient__delete_from_ros(config, action, [address])
  assert len(http_factory.calls) == 2
  assert all(request.method == 'DELETE' and request.url.path.endswith('/*A') for request in http_factory.calls)
  assert ('Delete failed' in caplog.text) is (final_status == 403)


def metric_total(name, **labels):
  """Read observable samples without resetting shared process collectors."""
  return sum(
    sample.value
    for family in REGISTRY.collect()
    for sample in family.samples
    if sample.name == name and all(sample.labels.get(key) == str(value) for key, value in labels.items())
  )


class HttpObservations:
  """Record transport notifications independently of Prometheus collectors."""

  def __init__(self, *, fail=False):
    self.events = []
    self.fail = fail

  def __getattr__(self, name):
    def record(*args, **kwargs):
      self.events.append((name, args, kwargs))
      if self.fail:
        raise RuntimeError('Synthetic observer failure')

    return record


@pytest.mark.parametrize(
  ('terminal', 'expected', 'phase'),
  [
    ('eof', 'eof', 'body'),
    ('closed', 'closed', 'close'),
    ('timeout', 'timeout', 'body'),
    ('network', 'network_error', 'body'),
    ('protocol', 'protocol_error', 'body'),
    ('cancelled', 'cancelled', 'body'),
    ('close_error', 'network_error', 'close'),
  ],
)
async def test_http_measurement_preserves_stream_and_exactly_one_terminal(app, monkeypatch, terminal, expected, phase):
  module = importlib.import_module('metrics.httpx_metrics')
  clock = SimpleNamespace(value=100.0)
  monkeypatch.setattr(module, 'perf_counter', lambda: clock.value)
  observations = HttpObservations()
  errors = {
    'timeout': httpx.ReadTimeout('synthetic private timeout'),
    'network': httpx.ReadError('synthetic private network'),
    'protocol': httpx.RemoteProtocolError('synthetic private protocol'),
    'cancelled': asyncio.CancelledError(),
    'close_error': httpx.ReadError('synthetic private cleanup'),
  }
  error = errors.get(terminal)
  touches = []

  class Stream(httpx.AsyncByteStream):
    async def __aiter__(self):
      touches.append('iterate')
      yield b'first\x00'
      clock.value = 109.0
      if error is not None:
        raise error
      yield b'second\xff'

    async def aclose(self):
      touches.append('close')
      clock.value = 113.0
      if terminal == 'close_error':
        assert error is not None
        raise error

  async def upstream(request):
    assert 'x-request-perf-counter' not in request.headers
    assert request.content == b'unchanged request'
    assert request.url.params['token'] == 'dummy-token'
    clock.value = 102.0
    return httpx.Response(503, stream=Stream())

  transport = module.ObservedAsyncTransport(httpx.MockTransport(upstream), integration='dns', metrics=observations)
  async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
    request = client.build_request(
      'POST', 'https://private.example.test/secret?token=dummy-token', content=b'unchanged request'
    )
    response = await client.send(request, stream=True)
    assert touches == []
    assert [event[0] for event in observations.events] == ['started', 'headers']
    if terminal in {'closed', 'close_error'}:
      if terminal == 'closed':
        await response.aclose()
      else:
        assert error is not None
        with pytest.raises(type(error)) as failure:
          await response.aclose()
        assert failure.value is error
    elif error is None:
      assert await response.aread() == b'first\x00second\xff'
    else:
      with pytest.raises(type(error)) as failure:
        await response.aread()
      assert failure.value is error
      await response.aclose()
    await response.aclose()
  finished = [event for event in observations.events if event[0] == 'finished']
  assert len(finished) == 1
  values = finished[0][2] or dict(
    zip(('integration', 'duration', 'method', 'status_code', 'phase', 'outcome'), finished[0][1], strict=True)
  )
  assert values['outcome'] == expected
  assert values['phase'] == phase
  assert values['status_code'] == 503
  assert values['duration'] == (13.0 if phase == 'close' else 9.0)
  assert touches.count('close') == 1


@pytest.mark.parametrize('failure_kind', ['timeout', 'network', 'protocol', 'cancelled'])
async def test_http_no_response_counts_request_and_preserves_original_failure(app, failure_kind):
  module = importlib.import_module('metrics.httpx_metrics')
  error = {
    'timeout': httpx.ConnectTimeout('dummy-private-value'),
    'network': httpx.ConnectError('dummy-private-value'),
    'protocol': httpx.RemoteProtocolError('dummy-private-value'),
    'cancelled': asyncio.CancelledError(),
  }[failure_kind]
  before = {
    name: metric_total(name)
    for name in (
      'httpx_requests_total',
      'httpx_responses_total',
      'httpx_requests_duration_seconds_count',
      'httpx_exchanges_started_total',
      'httpx_exchanges_terminal_total',
      'httpx_exchanges_in_flight',
    )
  }

  async def unavailable(request):
    raise error

  async with httpx.AsyncClient(
    transport=module.ObservedAsyncTransport(httpx.MockTransport(unavailable), integration='dns'),
    trust_env=False,
  ) as client:
    with pytest.raises(type(error)) as failure:
      await client.get('https://private.example.test/secret-path?token=dummy-private-value')
    assert failure.value is error
  for name in (
    'httpx_requests_total',
    'httpx_requests_duration_seconds_count',
    'httpx_exchanges_started_total',
    'httpx_exchanges_terminal_total',
  ):
    assert metric_total(name) - before[name] == 1
  assert metric_total('httpx_responses_total') == before['httpx_responses_total']
  assert metric_total('httpx_exchanges_in_flight') == before['httpx_exchanges_in_flight']
  samples = [
    sample for family in REGISTRY.collect() for sample in family.samples if sample.name == 'httpx_exceptions_total'
  ]
  assert all(set(sample.labels) == {'method', 'host', 'path', 'status_code', 'error', 'app_name'} for sample in samples)
  assert 'private.example.test' not in repr(samples)
  assert 'secret-path' not in repr(samples)
  assert 'dummy-private-value' not in repr(samples)


@pytest.mark.parametrize('fail_observer', [False, True])
async def test_http_preconsumed_response_and_observer_failure_preserve_payload(app, fail_observer):
  module = importlib.import_module('metrics.httpx_metrics')
  observations = HttpObservations(fail=fail_observer)
  response = httpx.Response(500, content=b'not JSON: \xff\x00')
  async with httpx.AsyncClient(
    transport=module.ObservedAsyncTransport(httpx.MockTransport(lambda request: response), metrics=observations),
    trust_env=False,
  ) as client:
    result = await client.get('https://example.test/')
    assert result is response
    assert result.content == b'not JSON: \xff\x00'
    await result.aclose()
  assert [event[0] for event in observations.events].count('finished') == 1


@pytest.mark.parametrize('body_error', [False, True])
async def test_http_cleanup_after_terminal_is_separate_and_error_status_counts_once(app, body_error):
  module = importlib.import_module('metrics.httpx_metrics')
  before_terminal = metric_total('httpx_exchanges_terminal_total')
  before_errors = metric_total('httpx_exceptions_total')
  before_cleanup = metric_total('httpx_stream_cleanup_errors_total')
  before_http_status = metric_total('httpx_exceptions_total', error='http_status')
  before_network = metric_total('httpx_exceptions_total', error='network_error', method='OTHER')
  cleanup_error = httpx.ReadError('dummy private close error')
  read_error = httpx.ReadError('dummy private body error')

  class Stream(httpx.AsyncByteStream):
    async def __aiter__(self):
      yield b'payload'
      if body_error:
        raise read_error

    async def aclose(self):
      raise cleanup_error

  async with httpx.AsyncClient(
    transport=module.ObservedAsyncTransport(
      httpx.MockTransport(lambda request: httpx.Response(503, stream=Stream())),
      integration='private.example.test',
    ),
    trust_env=False,
  ) as client:
    response = await client.send(client.build_request('PRIVATE-METHOD', 'https://example.test/'), stream=True)
    with pytest.raises(httpx.ReadError) as failure:
      await response.aread()
    assert failure.value is (read_error if body_error else cleanup_error)
    if body_error:
      with pytest.raises(httpx.ReadError) as cleanup:
        await response.aclose()
      assert cleanup.value is cleanup_error
  assert metric_total('httpx_exchanges_terminal_total') - before_terminal == 1
  assert metric_total('httpx_exceptions_total') - before_errors == 1
  assert metric_total('httpx_stream_cleanup_errors_total') - before_cleanup == 1
  assert metric_total('httpx_exceptions_total', error='http_status') - before_http_status == int(not body_error)
  assert metric_total('httpx_exceptions_total', error='network_error', method='OTHER') - before_network == int(
    body_error
  )
  assert metric_total('httpx_exchanges_in_flight', integration='other') == 0


async def test_http_open_stream_conservation_headers_and_redirect_exchange_count(app, monkeypatch):
  module = importlib.import_module('metrics.httpx_metrics')
  clock = SimpleNamespace(value=10.0)
  monkeypatch.setattr(module, 'perf_counter', lambda: clock.value)
  before = {
    name: metric_total(name)
    for name in (
      'httpx_requests_total',
      'httpx_exchanges_terminal_total',
      'httpx_exchanges_in_flight',
      'httpx_request_headers_duration_seconds_sum',
      'httpx_requests_duration_seconds_sum',
    )
  }

  class Stream(httpx.AsyncByteStream):
    async def __aiter__(self):
      yield b'body'

    async def aclose(self):
      clock.value = 20.0

  def upstream(request):
    if request.url.path == '/redirect':
      return httpx.Response(302, headers={'location': '/stream'}, content=b'')
    clock.value = 12.0
    return httpx.Response(200, stream=Stream())

  async with httpx.AsyncClient(
    transport=module.ObservedAsyncTransport(httpx.MockTransport(upstream), integration='file_loader'),
    trust_env=False,
    follow_redirects=True,
  ) as client:
    response = await client.send(client.build_request('GET', 'https://example.test/redirect'), stream=True)
    assert metric_total('httpx_requests_total') - before['httpx_requests_total'] == 2
    assert metric_total('httpx_exchanges_terminal_total') - before['httpx_exchanges_terminal_total'] == 1
    assert metric_total('httpx_exchanges_in_flight') - before['httpx_exchanges_in_flight'] == 1
    assert (
      metric_total('httpx_request_headers_duration_seconds_sum') - before['httpx_request_headers_duration_seconds_sum']
      == 2
    )
    assert metric_total('httpx_requests_duration_seconds_sum') - before['httpx_requests_duration_seconds_sum'] == 0
    await response.aclose()
  assert metric_total('httpx_exchanges_in_flight') == before['httpx_exchanges_in_flight']
  assert metric_total('httpx_exchanges_terminal_total') - before['httpx_exchanges_terminal_total'] == 2
  assert metric_total('httpx_requests_duration_seconds_sum') - before['httpx_requests_duration_seconds_sum'] == 10


@pytest.mark.parametrize('transport', ['classic', 'doh'])
@pytest.mark.parametrize(
  ('kind', 'expected'),
  [
    ('positive', 'ADDRESSES'),
    ('positive-unrelated', 'ADDRESSES'),
    ('alias-positive', 'ADDRESSES'),
    ('alias-duplicate', 'ADDRESSES'),
    ('nxdomain', 'ABSENT'),
    ('nxdomain-ns', 'ABSENT'),
    ('alias-nxdomain', 'ABSENT'),
    ('nodata', 'ABSENT'),
    ('alias-nodata', 'ABSENT'),
    ('empty', 'FAILURE'),
    ('cname-only', 'FAILURE'),
    ('foreign-soa', 'FAILURE'),
    ('wrong-soa-class', 'FAILURE'),
    ('unrelated-negative', 'FAILURE'),
    ('referral', 'FAILURE'),
    ('nxdomain-positive', 'FAILURE'),
    ('servfail', 'FAILURE'),
    ('refused', 'FAILURE'),
    ('wrong-name', 'FAILURE'),
    ('wrong-type', 'FAILURE'),
    ('wrong-class', 'FAILURE'),
    ('multiple-questions', 'FAILURE'),
    ('no-question', 'FAILURE'),
    ('not-response', 'FAILURE'),
    ('truncated', 'FAILURE'),
    ('wrong-opcode', 'FAILURE'),
    ('alias-cycle', 'FAILURE'),
    ('alias-address-collision', 'FAILURE'),
    ('alias-conflict', 'FAILURE'),
    ('aaaa-only', 'FAILURE'),
    ('chain-limit', 'FAILURE'),
    ('chain-below-limit', 'ADDRESSES'),
  ],
)
async def test_query_requires_trustworthy_ipv4_evidence(app, resolver, network, transport, kind, expected):
  server = '192.0.2.53' if transport == 'classic' else 'https://dns.example.test/dns-query'
  network({server: kind}, transport=transport)
  domain = app.dto.DomainResult(id=1, name='WWW.Example.Test')
  method = getattr(resolver, f'_DomainsResolver__{"default" if transport == "classic" else "doh"}_resolver')
  outcome = await method(domain=domain, dns_server=app.Server(server=server), lookup_type=dns.rdatatype.A)
  assert outcome.status == getattr(app.dto.DnsQueryStatus, expected)
  assert outcome.server == server
  assert outcome.server_type == transport
  assert outcome.lookup_type == dns.rdatatype.A
  assert set(outcome.addresses) == ({'8.8.8.8'} if expected == 'ADDRESSES' else set())
  assert domain.result.A == []
  assert domain.result.AAAA == []
  if expected == 'FAILURE':
    assert outcome.reason
  if expected == 'ADDRESSES' and kind == 'positive-unrelated':
    assert outcome.cnames == ()


@pytest.mark.parametrize('exception', [dns.exception.Timeout(), dns.resolver.NoAnswer(), dns.resolver.NXDOMAIN()])
async def test_classic_missing_response_is_failure(app, resolver, network, exception):
  server = '192.0.2.53'
  network({server: exception})
  outcome = await resolver._DomainsResolver__default_resolver(
    domain=app.dto.DomainResult(id=1, name='www.example.test'),
    dns_server=app.Server(server=server),
    lookup_type=dns.rdatatype.A,
  )
  assert outcome.status == app.dto.DnsQueryStatus.FAILURE
  assert outcome.addresses == ()


@pytest.mark.parametrize(
  ('status', 'media', 'mutation'),
  [
    (503, 'application/dns-message', None),
    (200, 'application/json', None),
    (200, 'application/dns-message', lambda wire: b'broken'),
    (200, 'application/dns-message', lambda wire: wire + b'trailing'),
    (200, 'application/dns-message', lambda wire: bytes([wire[0] ^ 1]) + wire[1:]),
  ],
)
async def test_doh_rejects_invalid_http_and_wire_contract(app, resolver, network, status, media, mutation):
  server = 'https://dns.example.test/dns-query'
  network({server: 'positive'}, transport='doh', status=status, media=media, mutate_wire=mutation)
  outcome = await resolver._DomainsResolver__doh_resolver(
    domain=app.dto.DomainResult(id=1, name='www.example.test'),
    dns_server=app.Server(server=server),
    lookup_type=dns.rdatatype.A,
  )
  assert outcome.status == app.dto.DnsQueryStatus.FAILURE
  assert outcome.addresses == ()


async def test_doh_accepts_normalized_dns_media_type(app, resolver, network):
  server = 'https://dns.example.test/dns-query'
  network({server: 'positive'}, transport='doh', media='Application/DNS-Message; charset=binary')
  outcome = await resolver._DomainsResolver__doh_resolver(
    domain=app.dto.DomainResult(id=1, name='www.example.test'),
    dns_server=app.Server(server=server),
    lookup_type=dns.rdatatype.A,
  )
  assert outcome.status == app.dto.DnsQueryStatus.ADDRESSES
  assert outcome.addresses == ('8.8.8.8',)


async def test_doh_failure_does_not_log_body_or_exception_payload(app, resolver, network, caplog):
  server = 'https://dns.example.test/dns-query'
  marker = 'private-upstream-payload'
  network({server: httpx.ReadTimeout(marker)}, transport='doh')
  outcome = await resolver._DomainsResolver__doh_resolver(
    domain=app.dto.DomainResult(id=1, name='www.example.test'),
    dns_server=app.Server(server=server),
    lookup_type=dns.rdatatype.A,
  )
  assert outcome.status == app.dto.DnsQueryStatus.FAILURE
  assert marker not in caplog.text
  assert marker not in (outcome.reason or '')


async def test_doh_http_failure_does_not_log_response_body(app, resolver, caplog):
  marker = 'private-upstream-response-body'
  resolver._DomainsResolver__http_client = app.make_http(
    lambda request: httpx.Response(503, content=marker.encode()),
  )
  caplog.set_level(logging.ERROR)
  outcome = await resolver._DomainsResolver__doh_resolver(
    domain=app.dto.DomainResult(id=1, name='www.example.test'),
    dns_server=app.Server(server='https://dns.example.test/dns-query'),
    lookup_type=dns.rdatatype.A,
  )
  assert outcome.status == app.dto.DnsQueryStatus.FAILURE
  assert marker not in caplog.text
  assert marker not in (outcome.reason or '')


@pytest.mark.parametrize(
  ('kinds', 'complete', 'ips'),
  [
    (['positive', 'positive'], True, {'8.8.8.8'}),
    (['positive', 'nodata'], False, {'8.8.8.8'}),
    (['positive', 'servfail'], False, {'8.8.8.8'}),
    (['nxdomain', 'nodata'], True, set()),
    (['servfail', 'empty'], False, set()),
    ([], False, set()),
  ],
)
async def test_cycle_completion_controls_mutation(app, resolver, repository, network, kinds, complete, ips):
  """Nonempty DNS configurations save terminal dates without widening IP completeness.

  app/resolver/repository/network isolate processing; kinds supplies endpoint evidence,
  complete is the independent completeness oracle and ips is the allowed addition set.
  """
  # servers names the synthetic endpoints; index allocates their stable addresses.
  # value is each configured endpoint; ip is each prepared address addition in the saved payload.
  servers = [f'192.0.2.{index + 1}' for index in range(len(kinds))]
  network(dict(zip(servers, kinds, strict=True)))
  repository.get_all_ips_for_domain.return_value = [
    app.Ip(id=10, ip_address='9.9.9.9', addr_type=4),
    app.Ip(id=11, ip_address='2001:4860:4860::8888', addr_type=6),
  ]
  # domain receives operation-local evidence and the terminal timestamp.
  domain = app.dto.DomainResult(id=1, name='www.example.test')
  await resolver._DomainsResolver__dns_main_tasker(
    domain=domain,
    default_dns_servers=[app.Server(server=value) for value in servers],
    doh_dns_servers=[],
  )
  assert domain.resolution_complete is complete
  if kinds:
    # queued is the sole saving result, including marker-only failures.
    repository.put_domain_after_resolve.assert_awaited_once()
    queued = repository.put_domain_after_resolve.await_args.kwargs['domain']
    assert {ip.ip_address for ip in queued.insert.ips_insert} == ips
    assert set(queued.insert.ips_delete) == ({10} if complete else set())
    assert queued.resolution_complete is complete
    assert queued.last_attempt_at.tzinfo is UTC
  else:
    repository.put_domain_after_resolve.assert_not_awaited()


async def test_distinct_server_addresses_are_unioned_before_reconciliation(
  app, resolver, repository, monkeypatch, dns_message
):
  async def classic(boundary, qname, rdtype, **kwargs):
    message = dns_message(query=dns.message.make_query(qname, rdtype), addresses=(boundary.nameservers[0],))
    return SimpleNamespace(response=message)

  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', classic)
  domain = app.dto.DomainResult(id=1, name='www.example.test')
  await resolver._DomainsResolver__dns_main_tasker(
    domain=domain,
    default_dns_servers=[app.Server(server='8.8.8.8'), app.Server(server='9.9.9.9')],
    doh_dns_servers=[],
  )
  queued = repository.put_domain_after_resolve.await_args.kwargs['domain']
  assert queued.resolution_complete is True
  assert {ip.ip_address for ip in queued.insert.ips_insert} == {'8.8.8.8', '9.9.9.9'}


@pytest.mark.parametrize('failure_site', ['read', 'preparation'])
async def test_storage_read_failure_enqueues_only_attempt_marker(app, resolver, repository, network, failure_site):
  """A post-DNS read/preparation error saves completion without unsafe IP or checkpoint changes.

  app/resolver/repository/network isolate successful DNS; failure_site selects a
  typed read error or a malformed repository record that fails real preparation.
  """
  network({'192.0.2.53': 'positive'})
  if failure_site == 'read':
    repository.get_all_ips_for_domain.side_effect = app.database.DomainIpReadError('Unable to read domain IPs')
  else:
    repository.get_all_ips_for_domain.return_value = [SimpleNamespace()]
  await resolver._DomainsResolver__dns_main_tasker(
    domain=app.dto.DomainResult(id=1, name='www.example.test'),
    default_dns_servers=[app.Server(server='192.0.2.53')],
    doh_dns_servers=[],
  )
  # queued contains no usable reconciliation evidence after the failed snapshot read.
  repository.put_domain_after_resolve.assert_awaited_once()
  queued = repository.put_domain_after_resolve.await_args.kwargs['domain']
  assert queued.resolution_complete is False
  assert queued.storage_ips == ()
  assert queued.last_attempt_at.tzinfo is UTC


@pytest.mark.parametrize('kind', ['positive', 'nodata', 'servfail'])
async def test_terminal_date_precedes_blocked_admission_and_is_not_recomputed(
  app, resolver, repository, network, monkeypatch, kind
):
  """Freeze successful, empty and failed completion before a delayed writer admission.

  app/resolver/repository/network isolate the boundary; monkeypatch controls UTC time
  and kind selects independently classified DNS evidence.
  """
  # instant is the processing completion; later represents arbitrary queue backpressure.
  instant = datetime(2026, 1, 2, 3, 4, 5, 123456, tzinfo=UTC)
  later = instant.replace(day=3)
  # clock changes only after the result reaches the admission boundary.
  clock = SimpleNamespace(now=instant)

  class Clock:
    """Return controlled UTC wall time without changing asyncio's scheduling clock."""

    @staticmethod
    def now(tz):
      """Return the selected time in the requested timezone tz."""
      return clock.now.astimezone(tz)

  monkeypatch.setattr(app.resolver, 'datetime', Clock)
  network({'192.0.2.53': kind})
  # entered/release bracket enqueue waiting; domain holds the result whose frozen date is inspected.
  entered, release = asyncio.Event(), asyncio.Event()
  domain = app.dto.DomainResult(id=1, name='completion.example.test')

  async def admit(domain):
    """Block this domain's admission after its completion time must already be frozen."""
    assert domain.last_attempt_at == instant
    entered.set()
    await release.wait()

  repository.put_domain_after_resolve.side_effect = admit
  # operation owns processing and is always reaped, including assertion failures.
  operation = asyncio.create_task(
    resolver._DomainsResolver__dns_main_tasker(domain, [app.Server(server='192.0.2.53')], [])
  )
  try:
    await asyncio.wait_for(entered.wait(), timeout=2)
    clock.now = later
    release.set()
    await asyncio.wait_for(operation, timeout=2)
    assert domain.last_attempt_at == instant
    repository.put_domain_after_resolve.assert_awaited_once()
  finally:
    operation.cancel()
    await asyncio.gather(operation, return_exceptions=True)


async def test_reused_result_clears_prior_date_before_unfinished_dns(app, resolver, repository, network, monkeypatch):
  """A new execution cannot save an earlier completion when DNS is cancelled unfinished.

  app/resolver/repository/network provide a prior completed cycle; monkeypatch
  blocks the next DNS operation before it can return trustworthy terminal evidence.
  """
  network({'192.0.2.53': 'nodata'})
  # domain is deliberately reused so stale operation state is observable.
  domain = app.dto.DomainResult(id=1, name='reuse.example.test')
  await resolver._DomainsResolver__dns_main_tasker(domain, [app.Server(server='192.0.2.53')], [])
  assert domain.last_attempt_at is not None
  repository.put_domain_after_resolve.reset_mock()
  # entered signals unfinished DNS; blocker prevents accidental terminal completion.
  entered, blocker = asyncio.Event(), asyncio.Event()

  async def blocked(*args, **kwargs):
    """Hold a synthetic DNS request until its owning operation cancels it."""
    assert domain.last_attempt_at is None
    entered.set()
    await blocker.wait()

  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', blocked)
  # operation owns the second execution and is cancelled only after actual DNS entry.
  operation = asyncio.create_task(
    resolver._DomainsResolver__dns_main_tasker(domain, [app.Server(server='192.0.2.53')], [])
  )
  try:
    await asyncio.wait_for(entered.wait(), timeout=2)
    operation.cancel()
    with pytest.raises(asyncio.CancelledError):
      await asyncio.wait_for(operation, timeout=2)
    assert domain.last_attempt_at is None
    repository.put_domain_after_resolve.assert_not_awaited()
  finally:
    operation.cancel()
    await asyncio.gather(operation, return_exceptions=True)


async def test_admission_error_never_creates_a_second_fallback_marker(app, resolver, repository, network):
  """An ordinary enqueue exception cannot be mistaken for a processing failure.

  app/resolver/repository/network isolate successful DNS and fail only its saving boundary.
  """
  network({'192.0.2.53': 'nodata'})
  repository.put_domain_after_resolve.side_effect = RuntimeError('Synthetic admission failure')
  # domain must retain its prepared result and exactly one admission attempt.
  domain = app.dto.DomainResult(id=1, name='admission.example.test')
  with pytest.raises(RuntimeError, match='Synthetic admission failure'):
    await resolver._DomainsResolver__dns_main_tasker(domain, [app.Server(server='192.0.2.53')], [])
  repository.put_domain_after_resolve.assert_awaited_once()
  assert domain.resolution_complete is True
  assert domain.last_attempt_at.tzinfo is UTC


async def test_storage_mapping_failure_is_typed_and_session_is_released(app, monkeypatch):
  session = AsyncMock(spec=app.database.AsyncSession)
  store = app.database.db
  monkeypatch.setattr(store, '_DataBase__read_connect', AsyncMock(return_value=session))
  monkeypatch.setattr(
    app.database.IpRecordsDbo,
    'get_ips_on_domain_id_extend',
    AsyncMock(return_value=[()]),
  )
  with pytest.raises(app.database.DomainIpReadError) as failure:
    await store.get_all_ips_for_domain(domain_id=1)
  assert isinstance(failure.value.__cause__, IndexError)
  session.rollback.assert_awaited_once()
  session.close.assert_awaited_once()


@pytest.mark.parametrize('complete', [False, True])
async def test_policy_filtering_does_not_change_positive_cycle_status(
  app, resolver, repository, monkeypatch, dns_message, complete
):
  async def classic(boundary, qname, rdtype, **kwargs):
    if boundary.nameservers[0] == '192.0.2.54':
      return SimpleNamespace(response=dns_message('nxdomain', query=dns.message.make_query(qname, rdtype)))
    return SimpleNamespace(response=dns_message(query=dns.message.make_query(qname, rdtype), addresses=('127.0.0.1',)))

  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', classic)
  repository.get_all_ips_for_domain.return_value = [app.Ip(id=10, ip_address='9.9.9.9', addr_type=4)]
  domain = app.dto.DomainResult(id=1, name='www.example.test')
  servers = ['192.0.2.53'] if complete else ['192.0.2.53', '192.0.2.54']
  await resolver._DomainsResolver__dns_main_tasker(
    domain=domain,
    default_dns_servers=[app.Server(server=value) for value in servers],
    doh_dns_servers=[],
  )
  assert domain.resolution_complete is complete
  assert domain.insert.ips_insert == []
  assert domain.insert.ips_delete == ([10] if complete else [])
  assert domain.storage_ips == ()


@pytest.mark.parametrize('stored', ['8.8.8.0', '8.8.8.0/24', '8.8.8.0/25'])
async def test_partial_cycle_preserves_existing_representation_without_enrichment(
  app, resolver, repository, monkeypatch, dns_message, stored
):
  async def classic(boundary, qname, rdtype, **kwargs):
    if boundary.nameservers[0] == '192.0.2.54':
      raise dns.exception.Timeout()
    return SimpleNamespace(response=dns_message(query=dns.message.make_query(qname, rdtype), addresses=('8.8.8.0',)))

  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', classic)
  repository.get_all_ips_for_domain.return_value = [app.Ip(id=10, ip_address=stored, addr_type=4)]
  ripe_boundary = AsyncMock(side_effect=AssertionError('Existing partial-cycle representation must stay untouched'))
  resolver._DomainsResolver__ripe_stat_client = SimpleNamespace(get_prefix=ripe_boundary)
  domain = app.dto.DomainResult(id=1, name='www.example.test')
  await resolver._DomainsResolver__dns_main_tasker(
    domain=domain,
    default_dns_servers=[app.Server(server='192.0.2.53'), app.Server(server='192.0.2.54')],
    doh_dns_servers=[],
  )
  assert domain.insert.ips_insert == []
  assert domain.insert.ips_delete == []
  assert domain.resolution_complete is False
  assert domain.storage_ips == (stored,)
  assert repository.put_domain_after_resolve.await_args.kwargs['domain'].storage_ips == (stored,)
  ripe_boundary.assert_not_awaited()


@pytest.mark.parametrize('complete', [True, False])
@pytest.mark.parametrize('existing', [True, False])
async def test_full_storage_payload_preserves_existing_filtered_match_but_never_adds_blocked_address(
  app, resolver, repository, monkeypatch, dns_message, complete, existing
):
  """Save every filtered terminal result while retaining only already-supported blocked addresses."""

  # servers is one or two endpoint descriptors controlling completeness.
  # domain is the processed result with policy-filtered storage evidence.
  async def classic(boundary, qname, rdtype, **kwargs):
    """Return blocked address evidence or a negative answer according to boundary endpoint."""
    if boundary.nameservers[0] == '192.0.2.54':
      raise dns.exception.Timeout()
    return SimpleNamespace(response=dns_message(query=dns.message.make_query(qname, rdtype), addresses=('127.0.0.1',)))

  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', classic)
  repository.get_all_ips_for_domain.return_value = (
    [app.Ip(id=10, ip_address='127.0.0.1', addr_type=4)] if existing else []
  )
  servers = [app.Server(server='192.0.2.53')]
  if not complete:
    servers.append(app.Server(server='192.0.2.54'))
  domain = app.dto.DomainResult(id=1, name='filtered.example.test')
  await resolver._DomainsResolver__dns_main_tasker(domain, servers, [])
  assert domain.resolution_complete is complete
  assert domain.storage_ips == (('127.0.0.1',) if existing else ())
  assert domain.insert.ips_insert == []
  repository.put_domain_after_resolve.assert_awaited_once()
  assert repository.put_domain_after_resolve.await_args.kwargs['domain'].storage_ips == domain.storage_ips
  assert domain.last_attempt_at.tzinfo is UTC


async def test_partial_payload_contains_all_matching_representations_and_no_unobserved_old_address(
  app, resolver, repository, monkeypatch, dns_message
):
  async def classic(boundary, qname, rdtype, **kwargs):
    if boundary.nameservers[0] == '192.0.2.54':
      raise dns.exception.Timeout()
    return SimpleNamespace(response=dns_message(query=dns.message.make_query(qname, rdtype), addresses=('8.8.8.0',)))

  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', classic)
  repository.get_all_ips_for_domain.return_value = [
    app.Ip(id=10, ip_address='8.8.8.0', addr_type=4),
    app.Ip(id=11, ip_address='8.8.8.0/24', addr_type=4),
    app.Ip(id=12, ip_address='9.9.9.9', addr_type=4),
  ]
  ripe = AsyncMock(side_effect=AssertionError('Existing representations must not be enriched again'))
  resolver._DomainsResolver__ripe_stat_client = SimpleNamespace(get_prefix=ripe)
  domain = app.dto.DomainResult(id=1, name='partial.example.test')
  await resolver._DomainsResolver__dns_main_tasker(
    domain, [app.Server(server=f'192.0.2.{value}') for value in (53, 54)], []
  )
  assert set(domain.storage_ips) == {'8.8.8.0', '8.8.8.0/24'}
  assert domain.resolution_complete is False
  assert domain.insert.ips_insert == domain.insert.ips_delete == []
  ripe.assert_not_awaited()


@pytest.mark.parametrize(
  ('payload', 'expected', 'log_level'),
  [
    ({'status': 'ok', 'data': {'prefix': '8.8.8.0/24'}}, '8.8.8.0/24', logging.DEBUG),
    ({'status': 'ok', 'data': {'prefix': '8.8.0.0/16'}}, '8.8.8.0', logging.DEBUG),
    ({'status': 'ok', 'data': {'prefix': None}}, '8.8.8.0', logging.DEBUG),
    ({'status': 'ok', 'data': {'prefix': ''}}, '8.8.8.0', logging.DEBUG),
    ({'status': 'error', 'message': 'Unavailable'}, '8.8.8.0/25', logging.WARNING),
  ],
)
async def test_complete_cycle_keeps_ripe_prefix_and_failure_contract(
  app, resolver, caplog, payload, expected, log_level
):
  """Check which IPv4 route a complete DNS result selects when a CIDR is already stored.

  The app and resolver fixtures isolate the lookup. Each payload has an expected
  storage value and log level, which caplog captures during IP processing.
  """
  # client passes outgoing calls to a callback. The callback ignores request and returns payload with HTTP 200.
  client = app.make_http(lambda request: httpx.Response(200, json=payload))
  # ripe parses the provider response and checks the real in-memory cache.
  ripe = app.ripe.RipeStatClient()
  ripe._RipeStatClient__client = client
  resolver._DomainsResolver__ripe_stat_client = ripe
  # domain has complete DNS evidence for the network address of the stored CIDR.
  domain = app.dto.DomainResult(id=1, name='www.example.test', resolution_complete=True)
  domain.result.A = ['8.8.8.0']
  # current contains the previously stored CIDR that can be kept on lookup failure.
  current = [app.Ip(id=10, ip_address='8.8.8.0/25', addr_type=4)]
  with caplog.at_level(logging.DEBUG):
    await resolver._DomainsResolver__ips_processing(domain=domain, current_ips=current)
  assert domain.storage_ips == (expected,)
  # record is a captured log entry. A prefix decision should produce exactly one such entry.
  assert [record.levelno for record in caplog.records if record.getMessage().startswith('RIPEstat prefix ')] == [
    log_level
  ]
  if expected == '8.8.8.0/25':
    assert domain.insert.ips_insert == []
    assert domain.insert.ips_delete == []
  else:
    # item is a prepared IP insert. Its address must be the only new representation.
    assert [item.ip_address for item in domain.insert.ips_insert] == [expected]
    assert domain.insert.ips_delete == [10]


@pytest.mark.parametrize('transport', ['classic', 'doh'])
@pytest.mark.parametrize('kind', ['alias-positive', 'alias-nxdomain'])
async def test_one_shot_preserves_public_shape_and_reachable_alias(app, resolver, repository, network, transport, kind):
  server = '192.0.2.53' if transport == 'classic' else 'https://dns.example.test/dns-query'
  network({server: kind}, transport=transport)
  repository.get_dns_servers_for_resolve.return_value = (
    ([app.Server(server=server)], []) if transport == 'classic' else ([], [app.Server(server=server)])
  )
  result = await resolver.resolve_once('www.example.test.')
  assert result.domain == 'www.example.test'
  assert len(result.results) == 1
  row = dataclasses.asdict(result.results[0])
  assert set(row) == {'server', 'server_type', 'ips_v4', 'ips_v6', 'cnames'}
  assert row['server'] == server
  assert row['server_type'] == transport
  assert row['ips_v4'] == (['8.8.8.8'] if kind == 'alias-positive' else [])
  assert row['ips_v6'] == []
  assert row['cnames'] == ['edge.example.test']


async def test_completion_permission_defaults_to_false(app):
  assert app.dto.DomainResult(id=1, name='www.example.test').resolution_complete is False


@pytest.mark.parametrize('kind', ['alias-conflict', 'alias-duplicate'])
async def test_supplied_message_rrsets_are_validated_without_original_wire(app, dns_message, kind):
  message = dns_message(kind)
  assert message.wire is None
  outcome = app.resolver.classify_dns_response(
    message,
    'www.example.test',
    '192.0.2.53',
    'classic',
  )
  assert outcome.status == (
    app.dto.DnsQueryStatus.FAILURE if kind == 'alias-conflict' else app.dto.DnsQueryStatus.ADDRESSES
  )


async def test_only_reachable_ipv4_records_are_deduplicated(app, dns_message):
  message = dns_message('positive', addresses=('9.9.9.9', '8.8.8.8', '9.9.9.9'))
  message.answer.append(dns.rrset.from_text('www.example.test.', 60, 'IN', 'AAAA', '2001:4860:4860::8888'))
  message.additional.append(dns.rrset.from_text('www.example.test.', 60, 'IN', 'A', '8.8.4.4'))
  outcome = app.resolver.classify_dns_response(message, 'www.example.test', '192.0.2.53', 'classic')
  assert outcome.status == app.dto.DnsQueryStatus.ADDRESSES
  assert set(outcome.addresses) == {'8.8.8.8', '9.9.9.9'}
  assert len(outcome.addresses) == 2


@pytest.mark.parametrize('discover_alias', [False, True])
async def test_stored_resolution_keeps_cname_discovery_best_effort(
  app,
  resolver,
  repository,
  monkeypatch,
  dns_message,
  discover_alias,
):
  requests = []

  async def classic(boundary, qname, rdtype, **kwargs):
    requests.append(rdtype)
    if rdtype == dns.rdatatype.CNAME and not discover_alias:
      raise dns.exception.Timeout()
    kind = 'alias-positive' if discover_alias else 'positive'
    return SimpleNamespace(response=dns_message(kind, query=dns.message.make_query(qname, rdtype)))

  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', classic)
  repository.get_domain_on_id = AsyncMock(
    return_value=SimpleNamespace(id=1, name='www.example.test', domains_list_id=7)
  )
  repository.get_dns_servers_for_resolve.return_value = ([app.Server(server='192.0.2.53')], [])
  await resolver.resolve_stored_domain(domain_id=1)
  queued = repository.put_domain_after_resolve.await_args.kwargs['domain']
  assert queued.resolution_complete is True
  assert [ip.ip_address for ip in queued.insert.ips_insert] == ['8.8.8.8']
  assert requests == [dns.rdatatype.A]
  if discover_alias:
    added = repository.put_add_domains_to_queue.await_args.kwargs['domains']
    assert [(domain.domain, domain.list_id) for domain in added] == [('edge.example.test', 7)]
  else:
    repository.put_add_domains_to_queue.assert_not_awaited()


@pytest.mark.parametrize('alias_write_fails', [False, True])
async def test_alias_nxdomain_survives_cname_query_and_alias_write_failures(
  app,
  resolver,
  repository,
  monkeypatch,
  dns_message,
  alias_write_fails,
):
  async def classic(boundary, qname, rdtype, **kwargs):
    if rdtype == dns.rdatatype.CNAME:
      raise dns.resolver.NoNameservers()
    query = dns.message.make_query(qname, rdtype)
    response = dns_message('alias-nxdomain', query=query)
    raise dns.resolver.NXDOMAIN(qnames=[query.question[0].name], responses={query.question[0].name: response})

  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', classic)
  repository.get_domain_on_id = AsyncMock(
    return_value=SimpleNamespace(id=1, name='www.example.test', domains_list_id=7)
  )
  repository.get_dns_servers_for_resolve.return_value = ([app.Server(server='192.0.2.53')], [])
  if alias_write_fails:
    repository.put_add_domains_to_queue.side_effect = RuntimeError('Synthetic alias queue failure')
  await resolver.resolve_stored_domain(domain_id=1)
  queued = repository.put_domain_after_resolve.await_args.kwargs['domain']
  assert queued.resolution_complete is True
  assert queued.result.A == []
  aliases = repository.put_add_domains_to_queue.await_args.kwargs['domains']
  assert [(alias.domain, alias.list_id) for alias in aliases] == [('edge.example.test', 7)]
  result = await resolver.resolve_once('www.example.test')
  assert result.results[0].ips_v4 == []
  assert result.results[0].cnames == ['edge.example.test']


@pytest.mark.parametrize('transport', ['classic', 'doh'])
@pytest.mark.parametrize(
  ('kind', 'a_outcome', 'cname_outcome'),
  [
    ('positive', 'addresses', 'no_alias'),
    ('nodata', 'absent', 'no_alias'),
    ('cname-only', 'failure', 'aliases'),
    ('servfail', 'failure', 'failure'),
  ],
)
async def test_dns_metrics_keep_a_and_cname_evidence_separate(
  app,
  resolver,
  network,
  transport,
  kind,
  a_outcome,
  cname_outcome,
):
  server = '192.0.2.53' if transport == 'classic' else 'https://dns.example.test/private-path'
  network({server: kind}, transport=transport)
  labels = {'server_id': '0', 'transport': transport}
  before_a = metric_total('resolution_dns_duration_seconds_count', **labels, record_type='A', outcome=a_outcome)
  before_cname = metric_total(
    'resolution_dns_duration_seconds_count', **labels, record_type='CNAME', outcome=cname_outcome
  )
  domain = app.dto.DomainResult(id=1, name='www.example.test')
  prefix = 'default' if transport == 'classic' else 'doh'
  dns_server = app.Server(server=server, id=0)
  await getattr(resolver, f'_DomainsResolver__{prefix}_resolver')(
    domain=domain,
    dns_server=dns_server,
    lookup_type=dns.rdatatype.A,
  )
  aliases = []
  await getattr(resolver, f'_DomainsResolver__cname_{prefix}_resolver')(
    domain=domain,
    dns_server=dns_server,
    cname_domains=aliases,
  )
  assert (
    metric_total('resolution_dns_duration_seconds_count', **labels, record_type='A', outcome=a_outcome) - before_a == 1
  )
  assert (
    metric_total('resolution_dns_duration_seconds_count', **labels, record_type='CNAME', outcome=cname_outcome)
    - before_cname
    == 1
  )
  assert [alias.domain for alias in aliases] == (['edge.example.test'] if kind == 'cname-only' else [])
  samples = [
    sample for family in REGISTRY.collect() for sample in family.samples if sample.name.startswith('resolution_dns_')
  ]
  assert server not in repr(samples)
  assert 'www.example.test' not in repr(samples)


@pytest.mark.parametrize('record_type', ['A', 'CNAME'])
@pytest.mark.parametrize('transport', ['classic', 'doh'])
async def test_dns_cancelled_semaphore_wait_does_not_invent_a_query(app, resolver, transport, record_type):
  entered = asyncio.Event()

  class HeldSemaphore:
    async def __aenter__(self):
      entered.set()
      await asyncio.Future()

    async def __aexit__(self, *args):
      return False

  resolver._DomainsResolver__semaphore = HeldSemaphore()
  labels = dict(server_id='991', transport=transport, record_type=record_type)
  before_wait = metric_total('resolution_dns_semaphore_wait_seconds_count', **labels, outcome='cancelled')
  before_query = metric_total('resolution_dns_duration_seconds_count', **labels)
  prefix = 'default' if transport == 'classic' else 'doh'
  arguments = dict(
    domain=app.dto.DomainResult(id=1, name='www.example.test'), dns_server=app.Server(server='192.0.2.53', id=991)
  )
  if record_type == 'A':
    method = getattr(resolver, f'_DomainsResolver__{prefix}_resolver')
    arguments['lookup_type'] = dns.rdatatype.A
  else:
    method = getattr(resolver, f'_DomainsResolver__cname_{prefix}_resolver')
    arguments['cname_domains'] = []
  task = asyncio.create_task(method(**arguments))
  await asyncio.wait_for(entered.wait(), timeout=2)
  task.cancel()
  with pytest.raises(asyncio.CancelledError):
    await task
  assert metric_total('resolution_dns_semaphore_wait_seconds_count', **labels, outcome='cancelled') - before_wait == 1
  assert metric_total('resolution_dns_duration_seconds_count', **labels) == before_query


@pytest.mark.parametrize(
  ('kinds', 'expected'),
  [
    (['positive'], 'success'),
    (['nodata'], 'success'),
    (['positive', 'servfail'], 'partial'),
    (['nodata', 'servfail'], 'partial'),
    (['servfail'], 'failure'),
    ([], 'failure'),
  ],
)
async def test_processing_outcomes_do_not_conflate_reliable_absence_partial_and_failure(
  app,
  resolver,
  repository,
  network,
  kinds,
  expected,
):
  """Keep DNS processing classifications independent of marker-only writer admissions."""
  # metrics is the production measurement module.
  # run is the current NEW operation.
  # observation is per-domain processing and persistence accounting.
  # servers is endpoint addresses for the evidence scenario.
  # index is one endpoint position.
  # domain is the processed saving result.
  # server is one configured endpoint.
  # snapshot is final primitive counters for the run.
  metrics = importlib.import_module('metrics.metrics')
  run = metrics.ResolutionRun('new')
  run.select(1)
  observation = run.observe()
  observation.notify('processing_started', run.started_at)
  servers = [f'192.0.2.{index + 1}' for index in range(len(kinds))]
  network(dict(zip(servers, kinds, strict=True)))
  domain = app.dto.DomainResult(id=1, name='www.example.test', observation=observation)
  await resolver._DomainsResolver__dns_main_tasker(domain, [app.Server(server=server) for server in servers], [])
  resolver._DomainsResolver__finish_domain_observation(domain)
  run.finish(True)
  snapshot = run.snapshot()
  assert domain.processing_outcome == expected
  assert snapshot[expected] == snapshot['attempted'] == 1
  assert snapshot['active'] == snapshot['not_started'] == 0
  assert snapshot['success'] + snapshot['partial'] + snapshot['failure'] == 1
  if kinds in (['nodata', 'servfail'], ['servfail'], []):
    repository.get_all_ips_for_domain.assert_not_awaited()
  if kinds:
    repository.put_domain_after_resolve.assert_awaited_once()
  else:
    repository.put_domain_after_resolve.assert_not_awaited()


@pytest.mark.parametrize('failure_kind', ['rejected', 'cancelled'])
async def test_prepared_processing_success_survives_writer_admission_failure(
  app,
  resolver,
  repository,
  network,
  failure_kind,
):
  metrics = importlib.import_module('metrics.metrics')
  run = metrics.ResolutionRun('stored')
  run.select(1)
  observation = run.observe()
  observation.notify('processing_started', run.started_at)
  network({'192.0.2.53': 'nodata'})
  repository.put_domain_after_resolve.side_effect = (
    asyncio.CancelledError()
    if failure_kind == 'cancelled'
    else app.database.WriterClosedError('Synthetic closed writer')
  )
  domain = app.dto.DomainResult(id=1, name='www.example.test', observation=observation)
  if failure_kind == 'cancelled':
    with pytest.raises(asyncio.CancelledError):
      await resolver._DomainsResolver__dns_main_tasker(domain, [app.Server(server='192.0.2.53')], [])
  else:
    with pytest.raises(app.database.WriterClosedError):
      await resolver._DomainsResolver__dns_main_tasker(domain, [app.Server(server='192.0.2.53')], [])
  resolver._DomainsResolver__finish_domain_observation(domain)
  assert domain.processing_outcome == 'success'
  assert run.snapshot()['success'] == 1
  assert run.snapshot()['cancelled_processing'] == run.snapshot()['failure'] == 0


async def test_run_generation_and_late_receipts_keep_origin_and_conservation(app, monkeypatch):
  metrics = importlib.import_module('metrics.metrics')
  clock = SimpleNamespace(value=10.0)
  monkeypatch.setattr(metrics, 'perf_counter', lambda: clock.value)
  old = metrics.ResolutionRun('stored')
  old.select(1)
  receipt = old.observe()
  for event in ('processing_started', 'success', 'admission_started', 'admitted', 'processing_finished'):
    receipt.notify(event, clock.value)
  clock.value = 12.0
  old.finish(True)
  assert old.snapshot()['processing_rate'] == 0.5
  assert math.isnan(old.snapshot()['saved_rate'])
  assert old.snapshot()['saved_rate_valid'] is False
  clock.value = 13.0
  newer = metrics.ResolutionRun('stored')
  assert metric_total('resolution_run_snapshot', mode='stored', field='selected') == 0
  receipt.notify('unknown', 14.0)
  assert old.snapshot()['admitted'] == old.snapshot()['unknown'] == 1
  receipt.notify('confirmed', 15.0)
  receipt.notify('confirmed', 16.0)
  receipt.notify('unknown', 17.0)
  assert old.snapshot()['confirmed'] == 1
  assert old.snapshot()['pending'] == old.snapshot()['unknown'] == old.snapshot()['known_not_committed'] == 0
  assert old.snapshot()['persistence_elapsed'] == 5.0
  assert old.snapshot()['saved_rate'] == 0.2
  assert metric_total('resolution_run_snapshot', mode='stored', field='confirmed') == 0
  assert newer.snapshot()['selected'] == 0


@pytest.mark.parametrize('normal', [False, True])
async def test_run_never_fabricates_rate_for_zero_elapsed_or_interruption(app, monkeypatch, normal):
  metrics = importlib.import_module('metrics.metrics')
  monkeypatch.setattr(metrics, 'perf_counter', lambda: 10.0)
  run = metrics.ResolutionRun('new')
  run.select(0)
  run.finish(normal)
  assert run.snapshot()['processing_elapsed'] == 0
  assert run.snapshot()['processing_rate_valid'] is False
  assert run.snapshot()['saved_rate_valid'] is False
  assert math.isnan(run.snapshot()['processing_rate'])
  assert math.isnan(run.snapshot()['saved_rate'])


@pytest.mark.parametrize(
  ('prefix', 'expected_prefix', 'expected_ttl'),
  [('8.8.8.0/24', '8.8.8.0/24', 101), (None, None, 37), ('', None, 37)],
)
async def test_ripe_direct_cache_hit_never_counts_another_network_lookup(
  app, monkeypatch, prefix, expected_prefix, expected_ttl
):
  """Use the same prefix and outcome on a cache miss and the following hit.

  The app fixture supplies isolated cache and HTTP state. The provider prefix,
  expected client prefix and expected TTL select the response and cache contract.
  Monkeypatch assigns distinct TTLs in seconds and observes the real cache write.
  """
  monkeypatch.setattr(app.settings, 'ripe_stat_prefix_cache_ttl_sec', 101)
  monkeypatch.setattr(app.settings, 'ripe_stat_empty_prefix_cache_ttl_sec', 37)
  # cache is the in-memory cache used by the client. save_prefix captures the write while forwarding it.
  cache = importlib.import_module('cache.cache').ripe_stat_cache
  save_prefix = AsyncMock(wraps=cache.set)
  monkeypatch.setattr(cache, 'set', save_prefix)
  # calls records each requested provider URL, so the second lookup can prove it used the cache.
  calls = []

  def upstream(request):
    """Record the outgoing request and return the scenario's successful JSON response."""
    calls.append(str(request.url))
    return httpx.Response(200, json={'status': 'ok', 'data': {'prefix': prefix}})

  # ripe is a real client with a simulated HTTP provider.
  ripe = app.ripe.RipeStatClient()
  ripe._RipeStatClient__client = app.make_http(upstream)
  # before_network and before_hit are metric baselines for provider requests and cache hits.
  before_network = metric_total('resolution_ripe_duration_seconds_count', phase='network')
  before_hit = metric_total(
    'resolution_ripe_duration_seconds_count',
    phase='lookup',
    source='cache',
    outcome='empty' if expected_prefix is None else 'prefix',
  )
  # first comes from the provider. second should come from the newly populated cache.
  first = await ripe.get_prefix('8.8.8.8')
  second = await ripe.get_prefix('8.8.8.8')
  assert first.prefix == second.prefix == expected_prefix
  save_prefix.assert_awaited_once_with(key='prefix:8.8.8.8', value=expected_prefix or '', expire=expected_ttl)
  assert len(calls) == 1
  assert metric_total('resolution_ripe_duration_seconds_count', phase='network') - before_network == 1
  assert (
    metric_total(
      'resolution_ripe_duration_seconds_count',
      phase='lookup',
      source='cache',
      outcome='empty' if expected_prefix is None else 'prefix',
    )
    - before_hit
    == 1
  )


async def test_ripe_recheck_hit_is_one_logical_lookup_without_network(app, monkeypatch):
  cache = importlib.import_module('cache.cache').ripe_stat_cache
  reads = []

  async def cache_read(key):
    reads.append(key)
    return None if len(reads) == 1 else '8.8.8.0/24'

  @asynccontextmanager
  async def concurrent_fill(**kwargs):
    yield

  monkeypatch.setattr(cache, 'get', cache_read)
  monkeypatch.setattr(cache, 'lock', concurrent_fill)
  ripe = app.ripe.RipeStatClient()
  ripe._RipeStatClient__client = app.make_http(lambda request: pytest.fail('A cache recheck hit must not call HTTP'))
  before = metric_total(
    'resolution_ripe_duration_seconds_count', phase='lookup', source='cache_after_lock', outcome='prefix'
  )
  before_network = metric_total('resolution_ripe_duration_seconds_count', phase='network')
  result = await ripe.get_prefix('8.8.8.8')
  assert result.prefix == '8.8.8.0/24'
  assert reads == ['prefix:8.8.8.8', 'prefix:8.8.8.8']
  assert (
    metric_total('resolution_ripe_duration_seconds_count', phase='lookup', source='cache_after_lock', outcome='prefix')
    - before
    == 1
  )
  assert metric_total('resolution_ripe_duration_seconds_count', phase='network') == before_network


@pytest.mark.parametrize('error_type', [RuntimeError, asyncio.CancelledError])
async def test_dns_metric_observer_failure_preserves_reliable_query(app, resolver, network, monkeypatch, error_type):
  metrics = importlib.import_module('metrics.metrics')

  def fail_observation(**labels):
    raise error_type('Synthetic observer failure')

  monkeypatch.setattr(metrics.dns_duration, 'labels', fail_observation)
  network({'192.0.2.53': 'positive'})
  outcome = await resolver._DomainsResolver__default_resolver(
    domain=app.dto.DomainResult(id=1, name='www.example.test'),
    dns_server=app.Server(server='192.0.2.53'),
    lookup_type=dns.rdatatype.A,
  )
  assert outcome.status == app.dto.DnsQueryStatus.ADDRESSES
  assert outcome.addresses == ('8.8.8.8',)


async def test_ripe_failure_then_recovery_is_not_cached_as_success(app):
  calls = []

  def upstream(request):
    calls.append(request)
    return httpx.Response(
      200, json=({'status': 'error'} if len(calls) == 1 else {'status': 'ok', 'data': {'prefix': None}})
    )

  ripe = app.ripe.RipeStatClient()
  ripe._RipeStatClient__client = app.make_http(upstream)
  before_failure = metric_total('resolution_ripe_duration_seconds_count', phase='network', outcome='failure')
  before_empty = metric_total('resolution_ripe_duration_seconds_count', phase='network', outcome='empty')
  with pytest.raises(app.ripe.RipeStatClientError):
    await ripe.get_prefix('8.8.8.8')
  assert (await ripe.get_prefix('8.8.8.8')).prefix is None
  assert (await ripe.get_prefix('8.8.8.8')).prefix is None
  assert len(calls) == 2
  assert (
    metric_total('resolution_ripe_duration_seconds_count', phase='network', outcome='failure') - before_failure == 1
  )
  assert metric_total('resolution_ripe_duration_seconds_count', phase='network', outcome='empty') - before_empty == 1


@pytest.mark.parametrize('transport', ['classic', 'doh'])
@pytest.mark.parametrize('record_type', ['A', 'CNAME'])
async def test_dns_query_cancellation_is_observed_and_reraised(
  app,
  resolver,
  monkeypatch,
  transport,
  record_type,
):
  entered = asyncio.Event()

  async def blocked(*args, **kwargs):
    entered.set()
    await asyncio.Future()

  if transport == 'classic':
    monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', blocked)
  else:
    resolver._DomainsResolver__http_client = app.make_http(blocked)
  labels = dict(server_id='992', transport=transport, record_type=record_type, outcome='cancelled')
  before = metric_total('resolution_dns_duration_seconds_count', **labels)
  prefix = 'default' if transport == 'classic' else 'doh'
  arguments = dict(
    domain=app.dto.DomainResult(id=1, name='www.example.test'),
    dns_server=app.Server(server='192.0.2.53' if transport == 'classic' else 'https://example.test/dns', id=992),
  )
  if record_type == 'A':
    method = getattr(resolver, f'_DomainsResolver__{prefix}_resolver')
    arguments['lookup_type'] = dns.rdatatype.A
  else:
    method = getattr(resolver, f'_DomainsResolver__cname_{prefix}_resolver')
    arguments['cname_domains'] = []
  task = asyncio.create_task(method(**arguments))
  await asyncio.wait_for(entered.wait(), timeout=2)
  task.cancel()
  with pytest.raises(asyncio.CancelledError):
    await task
  assert metric_total('resolution_dns_duration_seconds_count', **labels) - before == 1


async def test_overlapping_stored_operations_keep_their_own_observations(
  app,
  resolver,
  repository,
  dns_message,
  monkeypatch,
):
  first_entered, release = asyncio.Event(), asyncio.Event()

  async def classic(boundary, qname, rdtype, **kwargs):
    if qname.startswith('first.'):
      first_entered.set()
      await release.wait()
    return SimpleNamespace(response=dns_message('nodata', query=dns.message.make_query(qname, rdtype)))

  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', classic)
  repository.get_domain_on_id = AsyncMock(
    side_effect=lambda id: SimpleNamespace(
      id=id,
      name='first.example.test' if id == 1 else 'second.example.test',
      domains_list_id=None,
    )
  )
  repository.get_dns_servers_for_resolve.return_value = ([app.Server(server='192.0.2.53')], [])
  first = asyncio.create_task(resolver.resolve_stored_domain(1))
  await asyncio.wait_for(first_entered.wait(), timeout=2)
  try:
    await resolver.resolve_stored_domain(2)
    second_command = repository.put_domain_after_resolve.await_args.kwargs['domain']
    assert second_command.id == 2
    assert second_command.observation.run.snapshot()['success'] == 1
    assert metric_total('resolution_run_snapshot', mode='stored', field='selected') == 1
    assert metric_total('resolution_run_snapshot', mode='stored', field='success') == 1
  finally:
    release.set()
    await asyncio.wait_for(first, timeout=2)
  first_command = repository.put_domain_after_resolve.await_args.kwargs['domain']
  assert first_command.id == 1
  assert first_command.observation.run is not second_command.observation.run
  assert first_command.observation.run.snapshot()['success'] == 1
  assert metric_total('resolution_run_snapshot', mode='stored', field='success') == 1
  assert metric_total('resolution_run_snapshot', mode='stored', field='attempted') == 1


async def test_resolve_queue_measures_backpressure_and_residence_from_acceptance(app, saving_boundary, monkeypatch):
  metrics = importlib.import_module('metrics.metrics')
  boundary = saving_boundary
  clock = SimpleNamespace(value=10.0)
  monkeypatch.setattr(metrics, 'perf_counter', lambda: clock.value)
  monkeypatch.setattr(app.resolver, 'perf_counter', lambda: clock.value)
  monkeypatch.setattr(app.settings, 'queue_max_size', 1)
  boundary.repository.get_domain_candidate_for_resolve.side_effect = lambda id, **kwargs: boundary.candidate(id)
  first_release = boundary.gates['domain-1.example.test'] = asyncio.Event()
  second_release = boundary.gates['domain-2.example.test'] = asyncio.Event()
  before_admission = metric_total('resolution_queue_duration_seconds_sum', queue='resolve', phase='admission')
  before_residence = metric_total('resolution_queue_duration_seconds_sum', queue='resolve', phase='residence')
  await boundary.coordinator.submit_stored(1, resolver=boundary.resolver)
  await await_condition(lambda: len(boundary.queries) == 1)
  await boundary.coordinator.submit_stored(2, resolver=boundary.resolver)
  admission = asyncio.create_task(boundary.coordinator.submit_stored(3, resolver=boundary.resolver))
  try:
    await scheduling_turn()
    assert not admission.done()
    clock.value = 100.0
    first_release.set()
    await asyncio.wait_for(admission, timeout=2)
    await await_condition(lambda: len(boundary.queries) == 2)
    clock.value = 125.0
    second_release.set()
    await asyncio.wait_for(boundary.coordinator.wait_idle(), timeout=2)
    assert [command.id for command in boundary.commands] == [1, 2, 3]
    assert (
      metric_total('resolution_queue_duration_seconds_sum', queue='resolve', phase='admission') - before_admission == 90
    )
    assert (
      metric_total('resolution_queue_duration_seconds_sum', queue='resolve', phase='residence') - before_residence
      == 115
    )
  finally:
    first_release.set()
    second_release.set()
    admission.cancel()
    await asyncio.gather(admission, return_exceptions=True)


async def test_dns_snapshot_elements_reject_mutation(app):
  server = app.Server(server='192.0.2.53', id=42)
  with pytest.raises(dataclasses.FrozenInstanceError):
    server.server = '192.0.2.54'
  with pytest.raises(dataclasses.FrozenInstanceError):
    server.id = 43
  assert dataclasses.asdict(server) == {'server': '192.0.2.53', 'id': 42}


async def test_single_checks_reload_dns_and_explicit_selection_bypasses_configuration(
  app, resolver, repository, network
):
  requests = network({'192.0.2.53': 'positive', '192.0.2.54': 'nodata', '192.0.2.55': 'positive'})
  repository.get_dns_servers_for_resolve.side_effect = [
    ([app.Server(server='192.0.2.53', id=42)], []),
    ([app.Server(server='192.0.2.54', id=43)], []),
  ]
  first = await resolver.resolve_once('www.example.test')
  second = await resolver.resolve_once('www.example.test')
  assert [(row.server, row.ips_v4) for row in first.results] == [('192.0.2.53', ['8.8.8.8'])]
  assert [(row.server, row.ips_v4) for row in second.results] == [('192.0.2.54', [])]
  repository.get_dns_servers_for_resolve.side_effect = RuntimeError('Configuration must be bypassed')
  before = metric_total('resolution_dns_duration_seconds_count', server_id='88', transport='classic')
  selected = SimpleNamespace(id=88, server='192.0.2.55', doh_server=None)
  third = await resolver.resolve_once('www.example.test', selected_dns_servers=[selected])
  assert [(row.server, row.ips_v4) for row in third.results] == [('192.0.2.55', ['8.8.8.8'])]
  assert repository.get_dns_servers_for_resolve.await_count == 2
  assert {server for server, _ in requests} == {'192.0.2.53', '192.0.2.54', '192.0.2.55'}
  assert metric_total('resolution_dns_duration_seconds_count', server_id='88', transport='classic') - before == 1
  repository.put_domain_after_resolve.assert_not_awaited()


@pytest.mark.parametrize('mode', ['new', 'stale'])
async def test_empty_job_does_not_read_dns_or_admit_work(app, resolver, repository, mode):
  jobs = importlib.import_module('jobs.job_registry')
  repository.get_new_domains_for_resolve = AsyncMock(return_value=[])
  repository.get_stale_domains_for_resolve = AsyncMock(return_value=[])
  repository.get_dns_servers_for_resolve.side_effect = RuntimeError('An empty job needs no configuration')
  await asyncio.wait_for(resolver.domains_resolve(getattr(jobs.Jobs, f'DOMAINS_RESOLVE_{mode.upper()}')), timeout=2)
  repository.get_dns_servers_for_resolve.assert_not_awaited()
  repository.put_domain_after_resolve.assert_not_awaited()


@pytest.mark.parametrize('mode', ['new', 'stale'])
async def test_job_copies_dns_collections_before_network_work(
  app, resolver, repository, monkeypatch, dns_message, mode
):
  jobs = importlib.import_module('jobs.job_registry')
  domains = [app.dto.DomainResult(id=index, name=f'domain-{index}.example.test') for index in (1, 2)]
  repository.get_new_domains_for_resolve = AsyncMock(return_value=domains)
  repository.get_stale_domains_for_resolve = AsyncMock(return_value=domains)
  source_servers = [app.Server(server='192.0.2.53', id=42)]
  repository.get_dns_servers_for_resolve.return_value = (source_servers, [])
  requests = []

  async def classic(boundary, qname, rdtype, **kwargs):
    requests.append((boundary.nameservers[0], qname, rdtype))
    source_servers[:] = [app.Server(server='192.0.2.54', id=43)]
    return SimpleNamespace(response=dns_message('nodata', query=dns.message.make_query(qname, rdtype)))

  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', classic)
  await asyncio.wait_for(resolver.domains_resolve(getattr(jobs.Jobs, f'DOMAINS_RESOLVE_{mode.upper()}')), timeout=2)
  assert set(requests) == {
    ('192.0.2.53', domain.name, record_type) for domain in domains for record_type in (dns.rdatatype.A,)
  }
  repository.get_dns_servers_for_resolve.assert_awaited_once_with()
  assert repository.put_domain_after_resolve.await_count == 2
  assert all(call.kwargs['domain'].resolution_complete for call in repository.put_domain_after_resolve.await_args_list)


@pytest.mark.parametrize(
  'field',
  [
    'dns_timeout',
    'dns_lifetime',
    'dns_operation_timeout',
    'doh_timeout_connect',
    'doh_timeout_read',
    'doh_timeout_write',
    'doh_timeout_pool',
    'doh_retry_total_timeout',
    'doh_operation_timeout',
    'ripe_stat_timeout_connect',
    'ripe_stat_timeout_read',
    'ripe_stat_timeout_write',
    'ripe_stat_timeout_pool',
    'ripe_stat_retry_total_timeout',
    'ripe_stat_operation_timeout',
  ],
)
@pytest.mark.parametrize('invalid', [0, -1, math.inf, math.nan])
async def test_provider_duration_settings_reject_unbounded_or_nonpositive_values(app, field, invalid):
  from pydantic import ValidationError

  with pytest.raises(ValidationError) as caught:
    type(app.settings)(_env_file=None, **{field: invalid})
  assert field in {error['loc'][0] for error in caught.value.errors()}


@pytest.mark.parametrize('field', ['doh_connection_retries', 'ripe_stat_connection_retries'])
async def test_provider_retry_counts_allow_zero_and_reject_negative_values(app, field):
  from pydantic import ValidationError

  assert getattr(type(app.settings)(_env_file=None, **{field: 0}), field) == 0
  with pytest.raises(ValidationError) as caught:
    type(app.settings)(_env_file=None, **{field: -1})
  assert field in {error['loc'][0] for error in caught.value.errors()}


@pytest.mark.parametrize('value', [0, -1])
async def test_ripe_concurrency_setting_rejects_permanent_admission_deadlock(app, value):
  from pydantic import ValidationError

  with pytest.raises(ValidationError) as caught:
    type(app.settings)(_env_file=None, ripe_stat_requests_semaphore_limit=value)
  assert 'ripe_stat_requests_semaphore_limit' in {error['loc'][0] for error in caught.value.errors()}


async def test_provider_retry_override_is_independent_and_immutable(app, http_factory, monkeypatch):
  monkeypatch.setattr(app.settings, 'req_connection_retries', 9)
  client = http_factory.install(
    lambda request: httpx.Response(503), name='bounded-provider', connection_retries=1, retry_total_timeout=0.5
  )
  assert (await client.get('https://provider.example.test/')).status_code == 503
  assert len(http_factory.calls) == 2
  assert http_factory.factory.get_client('bounded-provider', connection_retries=1, retry_total_timeout=0.5) is client
  for policy in (
    {'connection_retries': 2, 'retry_total_timeout': 0.5},
    {'connection_retries': 1, 'retry_total_timeout': 0.6},
  ):
    with pytest.raises(ValueError, match='bounded-provider'):
      http_factory.factory.get_client('bounded-provider', **policy)


async def test_provider_retry_sleep_override_bounds_backoff_without_changing_general_policy(app, monkeypatch):
  import httpx_retries.retry as retry_module

  factory = importlib.import_module('client.http_base_client').HttpClient
  await factory.close()
  monkeypatch.setattr(app.settings, 'req_connection_retries', 9)
  monkeypatch.setattr(app.settings, 'req_retry_total_timeout', 5)
  monkeypatch.setattr(app.settings, 'req_retry_max_backoff_wait', 2)
  delays, calls = [], []

  async def sleep(delay):
    delays.append(delay)

  async def upstream(transport, request):
    calls.append(request)
    return httpx.Response(429, headers={'Retry-After': '999999'})

  monkeypatch.setattr(retry_module, 'asyncio', SimpleNamespace(sleep=sleep))
  monkeypatch.setattr(httpx.AsyncHTTPTransport, 'handle_async_request', upstream)
  try:
    client = factory.get_client('limited', connection_retries=9, retry_total_timeout=0.5)
    assert (await client.get('https://provider.example.test/')).status_code == 429
    assert delays == [0.5]
    assert len(calls) == 2
    assert app.settings.req_retry_total_timeout == 5
  finally:
    await factory.close()


@pytest.mark.parametrize('provider', ['doh', 'ripe_stat'])
@pytest.mark.parametrize('retries', [0, 2])
async def test_provider_composition_uses_its_own_phase_and_retry_settings(app, monkeypatch, provider, retries):
  from httpx_retries import Retry

  factory = importlib.import_module('client.http_base_client').HttpClient
  await factory.close()
  monkeypatch.setattr(app.settings, 'req_connection_retries', 9)
  monkeypatch.setattr(app.settings, f'{provider}_connection_retries', retries)
  phases = dict(connect=0.3, read=0.4, write=0.5, pool=0.6)
  for phase, value in phases.items():
    monkeypatch.setattr(app.settings, f'{provider}_timeout_{phase}', value)
  calls = []

  async def upstream(transport, request):
    calls.append(request)
    return httpx.Response(503)

  async def no_sleep(self, response):
    pass

  monkeypatch.setattr(httpx.AsyncHTTPTransport, 'handle_async_request', upstream)
  monkeypatch.setattr(Retry, 'asleep', no_sleep)
  module_name = 'client.domains_resolving_client' if provider == 'doh' else 'client.ripe_stat_client'
  monkeypatch.delitem(sys.modules, module_name, raising=False)
  module = importlib.import_module(module_name)
  client = (
    module.DomainsResolver._DomainsResolver__http_client
    if provider == 'doh'
    else module.RipeStatClient._RipeStatClient__client
  )
  try:
    assert (await client.get('https://provider.example.test/')).status_code == 503
    assert len(calls) == retries + 1
    assert all(request.extensions['timeout'] == phases for request in calls)
  finally:
    await factory.close()


@pytest.mark.parametrize('record_type', ['A', 'CNAME'])
async def test_classic_dns_passes_explicit_timeout_and_lifetime(app, resolver, dns_message, monkeypatch, record_type):
  monkeypatch.setattr(app.settings, 'dns_timeout', 0.4)
  monkeypatch.setattr(app.settings, 'dns_lifetime', 0.9)
  seen = []

  async def classic(boundary, qname, rdtype, **kwargs):
    seen.append((boundary.timeout, kwargs.get('lifetime', boundary.lifetime), rdtype, kwargs['search']))
    return SimpleNamespace(response=dns_message('nodata', query=dns.message.make_query(qname, rdtype)))

  monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', classic)
  domain = app.dto.DomainResult(id=1, name='www.example.test')
  server = app.Server(server='192.0.2.53')
  if record_type == 'A':
    result = await resolver._DomainsResolver__default_resolver(domain, server, dns.rdatatype.A)
    assert result.status == app.dto.DnsQueryStatus.ABSENT
  else:
    aliases = []
    await resolver._DomainsResolver__cname_default_resolver(domain, server, aliases)
    assert aliases == []
  assert seen == [(0.4, 0.9, getattr(dns.rdatatype, record_type), False)]


@pytest.mark.parametrize('transport', ['classic', 'doh'])
@pytest.mark.parametrize('record_type', ['A', 'CNAME'])
@pytest.mark.parametrize('phase', ['semaphore', 'query'])
async def test_dns_total_deadline_bounds_admission_and_query_without_external_cancellation(
  app, resolver, monkeypatch, transport, record_type, phase
):
  monkeypatch.setattr(
    app.settings, 'dns_operation_timeout' if transport == 'classic' else 'doh_operation_timeout', 0.02
  )
  entered = asyncio.Event()
  exited = asyncio.Event()
  calls = []

  async def blocked(*args, **kwargs):
    calls.append('query')
    entered.set()
    try:
      await asyncio.Future()
    finally:
      exited.set()

  semaphore = asyncio.Semaphore(1)
  resolver._DomainsResolver__semaphore = semaphore
  if phase == 'semaphore':
    await semaphore.acquire()
  if transport == 'classic':
    monkeypatch.setattr(dns.asyncresolver.Resolver, 'resolve', blocked)
  else:
    resolver._DomainsResolver__http_client = app.make_http(blocked)
  prefix = 'default' if transport == 'classic' else 'doh'
  arguments = dict(
    domain=app.dto.DomainResult(id=1, name='www.example.test'),
    dns_server=app.Server(server='192.0.2.53' if transport == 'classic' else 'https://dns.example.test/'),
  )
  aliases = []
  if record_type == 'A':
    method = getattr(resolver, f'_DomainsResolver__{prefix}_resolver')
    arguments['lookup_type'] = dns.rdatatype.A
  else:
    method = getattr(resolver, f'_DomainsResolver__cname_{prefix}_resolver')
    arguments['cname_domains'] = aliases
  try:
    result = await asyncio.wait_for(method(**arguments), timeout=1)
  finally:
    if phase == 'semaphore':
      semaphore.release()
  if record_type == 'A':
    assert result.status == app.dto.DnsQueryStatus.FAILURE
    assert result.addresses == ()
  else:
    assert aliases == []
  assert calls == (['query'] if phase == 'query' else [])
  assert entered.is_set() is (phase == 'query')
  assert exited.is_set() is (phase == 'query')
  await asyncio.wait_for(semaphore.acquire(), timeout=1)
  semaphore.release()


@pytest.mark.parametrize('provider', ['doh', 'ripe'])
async def test_provider_deadline_closes_a_stalled_response_body(app, resolver, monkeypatch, provider):
  setting = 'doh_operation_timeout' if provider == 'doh' else 'ripe_stat_operation_timeout'
  monkeypatch.setattr(app.settings, setting, 0.02)
  closed = []

  class Stream(httpx.AsyncByteStream):
    async def __aiter__(self):
      yield b'partial'
      await asyncio.Future()

    async def aclose(self):
      closed.append(True)

  client = app.make_http(lambda request: httpx.Response(200, stream=Stream()))
  if provider == 'doh':
    resolver._DomainsResolver__http_client = client
    result = await asyncio.wait_for(
      resolver._DomainsResolver__doh_resolver(
        app.dto.DomainResult(id=1, name='www.example.test'),
        app.Server(server='https://dns.example.test/'),
        dns.rdatatype.A,
      ),
      timeout=1,
    )
    assert result.status == app.dto.DnsQueryStatus.FAILURE
  else:
    ripe = app.ripe.RipeStatClient()
    ripe._RipeStatClient__client = client
    with pytest.raises(app.ripe.RipeStatClientError):
      await asyncio.wait_for(ripe.get_prefix('8.8.8.0'), timeout=1)
  assert closed == [True]


@pytest.mark.parametrize('phase', ['cache_read', 'cache_recheck', 'lock', 'network'])
@pytest.mark.parametrize('cancelled', [False, True])
async def test_ripe_total_deadline_and_external_cancellation_cover_every_wait(app, monkeypatch, phase, cancelled):
  cache = importlib.import_module('cache.cache').ripe_stat_cache
  monkeypatch.setattr(app.settings, 'ripe_stat_operation_timeout', 1 if cancelled else 0.02)
  entered, exited = asyncio.Event(), asyncio.Event()
  calls, reads, releases = [], [], []

  async def block():
    entered.set()
    try:
      await asyncio.Future()
    finally:
      exited.set()

  async def cache_read(key):
    reads.append(key)
    if phase == 'cache_read' or (phase == 'cache_recheck' and len(reads) == 2):
      await block()
    return None

  @asynccontextmanager
  async def lock(**kwargs):
    if phase == 'lock':
      await block()
    try:
      yield
    finally:
      releases.append(True)

  async def upstream(request):
    calls.append(request)
    await block()

  monkeypatch.setattr(cache, 'get', cache_read)
  monkeypatch.setattr(cache, 'lock', lock)
  ripe = app.ripe.RipeStatClient()
  ripe._RipeStatClient__client = app.make_http(upstream)
  metric_phase = {
    'cache_read': 'cache_lookup',
    'cache_recheck': 'cache_recheck',
    'lock': 'lock_wait',
    'network': 'network',
  }[phase]
  before_cancelled = metric_total('resolution_ripe_duration_seconds_count', phase=metric_phase, outcome='cancelled')
  before_failure = metric_total('resolution_ripe_duration_seconds_count', phase=metric_phase, outcome='failure')
  task = asyncio.create_task(ripe.get_prefix('8.8.8.0'))
  try:
    await asyncio.wait_for(entered.wait(), timeout=1)
    if cancelled:
      task.cancel()
    with pytest.raises(asyncio.CancelledError if cancelled else app.ripe.RipeStatClientError):
      await asyncio.wait_for(task, timeout=1)
    assert exited.is_set()
    assert len(calls) == int(phase == 'network')
    assert releases == ([True] if phase in {'cache_recheck', 'network'} else [])
    assert metric_total(
      'resolution_ripe_duration_seconds_count', phase=metric_phase, outcome='cancelled'
    ) - before_cancelled == int(cancelled)
    assert metric_total(
      'resolution_ripe_duration_seconds_count', phase=metric_phase, outcome='failure'
    ) - before_failure == int(not cancelled)
  finally:
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


async def test_ripe_deadline_failure_releases_real_cache_lock_and_is_not_cached(app, monkeypatch):
  monkeypatch.setattr(app.settings, 'ripe_stat_operation_timeout', 0.02)
  calls = []

  async def upstream(request):
    calls.append(request)
    if len(calls) == 1:
      await asyncio.Future()
    return httpx.Response(200, json={'status': 'ok', 'data': {'prefix': '8.8.8.0/24'}})

  ripe = app.ripe.RipeStatClient()
  ripe._RipeStatClient__client = app.make_http(upstream)
  with pytest.raises(app.ripe.RipeStatClientError):
    await asyncio.wait_for(ripe.get_prefix('8.8.8.0'), timeout=1)
  assert (await asyncio.wait_for(ripe.get_prefix('8.8.8.0'), timeout=1)).prefix == '8.8.8.0/24'
  assert (await asyncio.wait_for(ripe.get_prefix('8.8.8.0'), timeout=1)).prefix == '8.8.8.0/24'
  assert len(calls) == 2


async def test_ripe_admission_time_consumes_the_same_budget_as_network_wait(app, resolver, monkeypatch):
  monkeypatch.setattr(app.settings, 'ripe_stat_operation_timeout', 0.6)
  semaphore = asyncio.Semaphore(1)
  await semaphore.acquire()
  resolver._DomainsResolver__ripe_stat_semaphore = semaphore
  entered, exited = asyncio.Event(), asyncio.Event()

  async def upstream(request):
    entered.set()
    try:
      await asyncio.Future()
    finally:
      exited.set()

  ripe = app.ripe.RipeStatClient()
  ripe._RipeStatClient__client = app.make_http(upstream)
  resolver._DomainsResolver__ripe_stat_client = ripe
  # This controlled admission delay consumes most of the operation's real timer.
  release = asyncio.get_running_loop().call_later(0.4, semaphore.release)
  task = asyncio.create_task(resolver._DomainsResolver__get_ip_address_for_storage('8.8.8.0', []))
  try:
    await asyncio.wait_for(entered.wait(), timeout=1)
    # A fresh network budget would still be blocked after this remaining window.
    assert await asyncio.wait_for(task, timeout=0.4) == '8.8.8.0'
    assert exited.is_set()
  finally:
    release.cancel()
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


async def test_ripe_child_task_owns_deadline_after_parent_budget_scope_exits(app, monkeypatch):
  monkeypatch.setattr(app.settings, 'ripe_stat_operation_timeout', 0.03)
  entered, exited = asyncio.Event(), asyncio.Event()

  async def upstream(request):
    entered.set()
    try:
      await asyncio.Future()
    finally:
      exited.set()

  ripe = app.ripe.RipeStatClient()
  ripe._RipeStatClient__client = app.make_http(upstream)
  task = None
  try:
    async with ripe.lookup_budget():
      task = asyncio.create_task(ripe.get_prefix('8.8.8.0'))
      await asyncio.wait_for(entered.wait(), timeout=1)
    with pytest.raises(app.ripe.RipeStatClientError):
      await asyncio.wait_for(task, timeout=1)
    assert exited.is_set()
  finally:
    if task is not None:
      task.cancel()
      await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize('cancelled', [False, True])
async def test_resolver_ripe_deadline_and_external_cancellation_keep_distinct_metrics(
  app, resolver, monkeypatch, cancelled
):
  monkeypatch.setattr(app.settings, 'ripe_stat_operation_timeout', 1 if cancelled else 0.02)
  entered = asyncio.Event()

  async def upstream(request):
    entered.set()
    await asyncio.Future()

  ripe = app.ripe.RipeStatClient()
  ripe._RipeStatClient__client = app.make_http(upstream)
  resolver._DomainsResolver__ripe_stat_client = ripe
  before_cancelled = metric_total('resolution_ripe_duration_seconds_count', phase='lookup', outcome='cancelled')
  before_failure = metric_total('resolution_ripe_duration_seconds_count', phase='lookup', outcome='failure')
  task = asyncio.create_task(resolver._DomainsResolver__get_ip_address_for_storage('8.8.8.0', []))
  try:
    await asyncio.wait_for(entered.wait(), timeout=1)
    if cancelled:
      task.cancel()
      with pytest.raises(asyncio.CancelledError):
        await task
    else:
      assert await asyncio.wait_for(task, timeout=1) == '8.8.8.0'
    assert metric_total(
      'resolution_ripe_duration_seconds_count', phase='lookup', outcome='cancelled'
    ) - before_cancelled == int(cancelled)
    assert metric_total(
      'resolution_ripe_duration_seconds_count', phase='lookup', outcome='failure'
    ) - before_failure == int(not cancelled)
  finally:
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize('stored', [None, '8.8.8.0/25'])
async def test_ripe_semaphore_deadline_preserves_stored_prefix_or_host(app, resolver, monkeypatch, stored):
  monkeypatch.setattr(app.settings, 'ripe_stat_operation_timeout', 0.02)
  semaphore = asyncio.Semaphore(1)
  await semaphore.acquire()
  resolver._DomainsResolver__ripe_stat_semaphore = semaphore
  boundary = AsyncMock(side_effect=AssertionError('Admission timeout must not call the provider'))
  resolver._DomainsResolver__ripe_stat_client = SimpleNamespace(get_prefix=boundary)
  current = [] if stored is None else [app.Ip(id=10, ip_address=stored, addr_type=4)]
  try:
    result = await asyncio.wait_for(
      resolver._DomainsResolver__get_ip_address_for_storage('8.8.8.0', current), timeout=1
    )
  finally:
    semaphore.release()
  assert result == (stored or '8.8.8.0')
  boundary.assert_not_awaited()
  await asyncio.wait_for(semaphore.acquire(), timeout=1)
  semaphore.release()


async def test_independent_ripe_lookups_overlap_and_share_one_global_limit(app, resolver, monkeypatch):
  monkeypatch.setattr(app.settings, 'ripe_stat_requests_semaphore_limit', 2)
  monkeypatch.setattr(app.settings, 'ripe_stat_operation_timeout', 2)
  resolver._DomainsResolver__ripe_stat_semaphore = asyncio.Semaphore(2)
  release, overlapped = asyncio.Event(), asyncio.Event()
  active, peak = 0, 0
  addresses = []

  async def upstream(address):
    nonlocal active, peak
    addresses.append(address)
    active += 1
    peak = max(peak, active)
    if active == 2:
      overlapped.set()
    try:
      await release.wait()
      return SimpleNamespace(prefix=f'{address}/24')
    finally:
      active -= 1

  resolver._DomainsResolver__ripe_stat_client = SimpleNamespace(get_prefix=upstream)
  domains = [
    app.dto.DomainResult(id=index, name=f'domain-{index}.example.test', resolution_complete=True) for index in (1, 2)
  ]
  domains[0].result.A = ['8.8.8.0', '8.8.4.0', '8.8.8.0']
  domains[1].result.A = ['9.9.9.0', '1.1.1.0']
  tasks = [asyncio.create_task(resolver._DomainsResolver__ips_processing(domain, [])) for domain in domains]
  try:
    await asyncio.wait_for(overlapped.wait(), timeout=1)
    assert peak == active == 2
    release.set()
    await asyncio.wait_for(asyncio.gather(*tasks), timeout=2)
  finally:
    release.set()
    for task in tasks:
      task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
  assert peak == 2
  assert active == 0
  assert sorted(addresses) == ['1.1.1.0', '8.8.4.0', '8.8.8.0', '9.9.9.0']
  assert [{ip.ip_address for ip in domain.insert.ips_insert} for domain in domains] == [
    {'8.8.8.0/24', '8.8.4.0/24'},
    {'9.9.9.0/24', '1.1.1.0/24'},
  ]
  assert all(domain.insert.ips_delete == [] for domain in domains)


async def test_ripe_worker_cancellation_drains_started_requests_and_releases_global_limit(app, resolver, monkeypatch):
  monkeypatch.setattr(app.settings, 'ripe_stat_requests_semaphore_limit', 2)
  resolver._DomainsResolver__ripe_stat_semaphore = asyncio.Semaphore(2)
  entered = asyncio.Event()
  active = 0

  async def blocked(address):
    nonlocal active
    active += 1
    if active == 2:
      entered.set()
    try:
      await asyncio.Future()
    finally:
      active -= 1

  resolver._DomainsResolver__ripe_stat_client = SimpleNamespace(get_prefix=blocked)
  domain = app.dto.DomainResult(id=1, name='www.example.test', resolution_complete=True)
  domain.result.A = [f'8.8.{index}.0' for index in range(64)]
  original_tasks = asyncio.all_tasks()
  task = asyncio.create_task(resolver._DomainsResolver__ips_processing(domain, []))
  try:
    await asyncio.wait_for(entered.wait(), timeout=1)
    # Waiting IPs must not each retain a separate task behind the provider semaphore.
    assert len(asyncio.all_tasks() - original_tasks) <= 3
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
      await task
    assert active == 0
    assert domain.insert.ips_insert == domain.insert.ips_delete == []
    semaphore = resolver._DomainsResolver__ripe_stat_semaphore
    await asyncio.wait_for(semaphore.acquire(), timeout=1)
    await asyncio.wait_for(semaphore.acquire(), timeout=1)
    semaphore.release()
    semaphore.release()
  finally:
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


class ListDownloadStream(httpx.AsyncByteStream):
  """Expose incomplete transfers and response cleanup at the HTTP boundary."""

  def __init__(self, chunks, error=None):
    self.chunks = chunks
    self.error = error
    self.closes = 0

  async def __aiter__(self):
    for chunk in self.chunks:
      yield chunk
    if self.error is not None:
      raise self.error

  async def aclose(self):
    self.closes += 1


@pytest.fixture
def list_loader(app, monkeypatch):
  module = importlib.import_module('client.file_loader_client')
  domains = importlib.import_module('models.dto.domains_lists_dto')
  ips = importlib.import_module('models.dto.ips_lists_dto')
  instance = module.FileLoaderClient()

  def make_list(kind, id=1, **values):
    model = domains.DomainsListDto if kind == 'domains' else ips.IpsListDto
    return model(
      id=id,
      name=f'source-{id}',
      url=f'https://lists.example.test/{id}.txt',
      created_at=datetime(2024, 1, 1, tzinfo=UTC),
      attempts=2,
      **values,
    )

  def install(handler):
    monkeypatch.setattr(instance, '_FileLoaderClient__client', app.make_http(handler))

  return SimpleNamespace(instance=instance, make_list=make_list, install=install)


@pytest.mark.parametrize(
  ('kind', 'body', 'expected'),
  [
    (
      'domains',
      b'example.com\nwww.example.org example.com\nno domain here\n',
      {'example.com', 'www.example.org'},
    ),
    (
      'ips',
      b'8.8.8.8\n203.0.113.0/24 8.8.8.8\n2001:db8:0:0:0:0:0:1\n',
      {'8.8.8.8', '203.0.113.0/24', '2001:db8:0:0:0:0:0:1'},
    ),
  ],
)
async def test_list_download_deduplicates_records_and_reuses_content_hash(list_loader, kind, body, expected):
  streams, calls = [], []

  def upstream(request):
    calls.append((request.method, request.url.path))
    if request.method == 'HEAD':
      return httpx.Response(200)
    stream = ListDownloadStream([body[:7], body[7:]])
    streams.append(stream)
    return httpx.Response(200, stream=stream)

  list_loader.install(upstream)
  source = list_loader.make_list(kind)
  load = getattr(list_loader.instance, f'get_{kind}_from_lists')
  assert await load([source]) is None
  assert source.found_elements == expected
  assert source.hash == sha256(body).hexdigest().upper()
  assert source.attempts == 2
  # A fresh DTO with the persisted digest must not trigger a replacement import.
  unchanged = list_loader.make_list(kind, hash=source.hash)
  await load([unchanged])
  assert unchanged.found_elements is None
  assert unchanged.hash == source.hash
  assert calls == [('HEAD', '/1.txt'), ('GET', '/1.txt')] * 2
  assert [stream.closes for stream in streams] == [1, 1]


@pytest.mark.parametrize('kind', ['domains', 'ips'])
@pytest.mark.parametrize('body', [b'', b'no usable records\n', b'\n\n'])
async def test_empty_list_download_preserves_digest_and_does_not_publish_replacements(list_loader, kind, body):
  stream = ListDownloadStream([body])
  list_loader.install(
    lambda request: httpx.Response(200) if request.method == 'HEAD' else httpx.Response(200, stream=stream)
  )
  source = list_loader.make_list(kind, hash='previous-content-digest', found_elements={'old-record'})
  await getattr(list_loader.instance, f'get_{kind}_from_lists')([source])
  assert source.found_elements is None
  assert source.hash == 'previous-content-digest'
  assert source.attempts == 2
  assert stream.closes == 1


@pytest.mark.parametrize('kind', ['domains', 'ips'])
@pytest.mark.parametrize('status', [301, 404, 503])
async def test_unavailable_list_head_counts_attempt_without_get_and_continues(list_loader, kind, status):
  calls = []
  body = b'example.com\n' if kind == 'domains' else b'8.8.8.8\n'

  def upstream(request):
    calls.append((request.method, request.url.path))
    if request.url.path == '/1.txt':
      return httpx.Response(status, headers={'Location': 'https://other.example.test/list'})
    return httpx.Response(200, content=body if request.method == 'GET' else b'')

  list_loader.install(upstream)
  failed, healthy = list_loader.make_list(kind, hash='old'), list_loader.make_list(kind, id=2)
  await getattr(list_loader.instance, f'get_{kind}_from_lists')([failed, healthy])
  assert failed.attempts == 3
  assert failed.hash == 'old'
  assert failed.found_elements is None
  assert healthy.found_elements == ({'example.com'} if kind == 'domains' else {'8.8.8.8'})
  assert calls == [('HEAD', '/1.txt'), ('HEAD', '/2.txt'), ('GET', '/2.txt')]


@pytest.mark.parametrize('kind', ['domains', 'ips'])
@pytest.mark.parametrize('failure', ['head-network', 'get-status', 'body-network'])
async def test_failed_list_transfer_discards_partial_results_and_continues(list_loader, kind, failure):
  body = b'example.com\n' if kind == 'domains' else b'8.8.8.8\n'
  streams, calls = [], []

  def upstream(request):
    calls.append((request.method, request.url.path))
    if request.url.path == '/1.txt':
      if request.method == 'HEAD' and failure == 'head-network':
        raise httpx.ConnectError('Synthetic unavailable list', request=request)
      if request.method == 'GET':
        error = httpx.ReadError('Synthetic truncated list', request=request) if failure == 'body-network' else None
        stream = ListDownloadStream([body], error=error)
        streams.append(stream)
        return httpx.Response(403 if failure == 'get-status' else 200, stream=stream)
    return httpx.Response(200, content=body if request.method == 'GET' else b'')

  list_loader.install(upstream)
  failed, healthy = list_loader.make_list(kind, hash='old'), list_loader.make_list(kind, id=2)
  await getattr(list_loader.instance, f'get_{kind}_from_lists')([failed, healthy])
  assert failed.hash == 'old'
  assert failed.found_elements is None
  assert healthy.found_elements == ({'example.com'} if kind == 'domains' else {'8.8.8.8'})
  assert calls[-2:] == [('HEAD', '/2.txt'), ('GET', '/2.txt')]
  assert all(stream.closes == 1 for stream in streams)


@pytest.mark.parametrize('kind', ['domains', 'ips'])
async def test_list_transfer_cancellation_closes_stream_and_stops_later_sources(list_loader, kind):
  calls = []
  stream = ListDownloadStream([b'example.com\n8.8.8.8\n'], error=asyncio.CancelledError())

  def upstream(request):
    calls.append((request.method, request.url.path))
    return httpx.Response(200) if request.method == 'HEAD' else httpx.Response(200, stream=stream)

  list_loader.install(upstream)
  sources = [list_loader.make_list(kind, hash='old'), list_loader.make_list(kind, id=2)]
  with pytest.raises(asyncio.CancelledError):
    await getattr(list_loader.instance, f'get_{kind}_from_lists')(sources)
  assert [(source.hash, source.found_elements) for source in sources] == [('old', None), (None, None)]
  assert calls == [('HEAD', '/1.txt'), ('GET', '/1.txt')]
  assert stream.closes == 1


@pytest.mark.parametrize('kind', ['domains', 'ips'])
async def test_list_content_digest_is_independent_of_http_line_endings(list_loader, kind):
  content = b'example.com\nexample.org\n' if kind == 'domains' else b'8.8.8.8\n1.1.1.1\n'
  bodies = [content, content.replace(b'\n', b'\r\n')]

  def upstream(request):
    return httpx.Response(200, content=bodies.pop(0) if request.method == 'GET' else b'')

  list_loader.install(upstream)
  sources = [list_loader.make_list(kind, id=id) for id in (1, 2)]
  await getattr(list_loader.instance, f'get_{kind}_from_lists')(sources)
  assert sources[0].found_elements == sources[1].found_elements
  assert sources[0].hash == sources[1].hash == sha256(content).hexdigest().upper()


@pytest.mark.parametrize(
  ('values', 'expected'),
  [
    ({'domain': '  www.example.test.  '}, {'domain': 'www.example.test', 'id': None, 'dns_server_ids': None}),
    ({'domain': None, 'id': 1}, {'domain': None, 'id': 1, 'dns_server_ids': None}),
    (
      {'domain': 'example.test', 'dns_server_ids': [0, 2]},
      {'domain': 'example.test', 'id': None, 'dns_server_ids': [0, 2]},
    ),
  ],
)
async def test_domain_resolve_request_normalizes_one_source_and_preserves_explicit_dns_selection(app, values, expected):
  model = importlib.import_module('models.http.domains_req').DomainResolveReq
  assert model(**values).model_dump() == expected


@pytest.mark.parametrize(
  ('values', 'message'),
  [
    ({}, 'Specify exactly one'),
    ({'domain': 'example.test', 'id': 1}, 'Specify exactly one'),
    ({'domain': '   '}, 'must not be empty'),
    ({'domain': '.'}, 'must not be empty'),
    ({'domain': ''}, 'at least 1 character'),
    ({'domain': 'a' * 254}, 'at most 253 characters'),
    ({'id': 0}, 'greater than 0'),
    ({'id': -1}, 'greater than 0'),
    ({'id': 1, 'dns_server_ids': []}, 'at least 1 item'),
    ({'id': 1, 'dns_server_ids': [-1]}, 'greater than or equal to 0'),
    ({'id': 1, 'dns_server_ids': [2, 2]}, 'must be unique'),
  ],
)
async def test_domain_resolve_request_rejects_ambiguous_empty_and_invalid_selection(app, values, message):
  from pydantic import ValidationError

  model = importlib.import_module('models.http.domains_req').DomainResolveReq
  with pytest.raises(ValidationError, match=message):
    model(**values)


@pytest.mark.parametrize(
  ('values', 'expected'),
  [
    ({'address': ' 8.8.8.8 '}, {'address': '8.8.8.8', 'id': None}),
    ({'address': None, 'id': 7}, {'address': None, 'id': 7}),
    ({'address': '0.0.0.0'}, {'address': '0.0.0.0', 'id': None}),  # noqa: S104 - Parsing never binds a socket.
    ({'address': '255.255.255.255'}, {'address': '255.255.255.255', 'id': None}),
  ],
)
async def test_ripe_check_request_accepts_exactly_one_ipv4_or_record_id(app, values, expected):
  model = importlib.import_module('models.http.ripe_stat_req').RipeStatPrefixCheckReq
  assert model(**values).model_dump() == expected


@pytest.mark.parametrize(
  ('values', 'message'),
  [
    ({}, 'Specify exactly one'),
    ({'address': '8.8.8.8', 'id': 1}, 'Specify exactly one'),
    ({'address': '2001:db8::1'}, 'Only IPv4'),
    ({'address': '::ffff:8.8.8.8'}, 'Only IPv4'),
    ({'address': '8.8.8.0/24'}, 'Invalid IPv4'),
    ({'address': '999.8.8.8'}, 'Invalid IPv4'),
    ({'address': 'example.test'}, 'Invalid IPv4'),
    ({'address': '  '}, 'Invalid IPv4'),
    ({'id': 0}, 'greater than 0'),
    ({'id': -1}, 'greater than 0'),
  ],
)
async def test_ripe_check_request_rejects_non_ipv4_and_ambiguous_sources(app, values, message):
  from pydantic import ValidationError

  model = importlib.import_module('models.http.ripe_stat_req').RipeStatPrefixCheckReq
  with pytest.raises(ValidationError, match=message):
    model(**values)


@pytest.mark.parametrize('addr_type', [None, 4, 6])
async def test_ip_query_preserves_optional_family_and_gateway_filter(app, addr_type):
  model = importlib.import_module('models.http.ips_req').IpsQueryReq
  query = model(type=addr_type, default_gw=False)
  assert query.type == addr_type
  assert query.default_gw is False


@pytest.mark.parametrize('addr_type', [0, 5, -1])
async def test_ip_query_rejects_unknown_address_family(app, addr_type):
  from pydantic import ValidationError

  model = importlib.import_module('models.http.ips_req').IpsQueryReq
  with pytest.raises(ValidationError, match='either 4 or 6'):
    model(type=addr_type)


@pytest.mark.parametrize('address', ['8.8.8.8', '8.8.8.0/24', '2001:db8::1', '2001:db8::/32'])
async def test_ip_create_request_preserves_valid_host_or_network_and_ownership(app, address):
  model = importlib.import_module('models.http.ips_req').IpsPostElementReq
  record = model(addr=address, list_id=2, domain_id=3, ros_comment='managed address', use_default_gw=True)
  assert record.model_dump() == {
    'addr': address,
    'list_id': 2,
    'domain_id': 3,
    'ros_comment': 'managed address',
    'use_default_gw': True,
  }


@pytest.mark.parametrize('address', ['example.test', '8.8.8.999', '8.8.8.8/33', '8.8.8.8/24', '2001:db8::/129', None])
async def test_ip_create_request_rejects_invalid_address_or_noncanonical_network(app, address):
  from pydantic import ValidationError

  model = importlib.import_module('models.http.ips_req').IpsPostElementReq
  with pytest.raises(ValidationError, match='Invalid IP address type'):
    model(addr=address)


@pytest.mark.parametrize(
  'values',
  [{'server': '8.8.8.8'}, {'doh_server': 'https://dns.example.test/dns-query'}, {'server': '::1', 'doh_server': 'url'}],
)
async def test_dns_create_request_accepts_classic_doh_or_both_sources(app, values):
  model = importlib.import_module('models.http.dns_servers_req').DnsPostElementReq
  record = model(**values)
  assert record.server == values.get('server')
  assert record.doh_server == values.get('doh_server')


@pytest.mark.parametrize('values', [{}, {'server': None, 'doh_server': None}])
async def test_dns_create_request_requires_at_least_one_server(app, values):
  from pydantic import ValidationError

  model = importlib.import_module('models.http.dns_servers_req').DnsPostElementReq
  with pytest.raises(ValidationError, match='One of server or doh_server'):
    model(**values)


@pytest.mark.parametrize(
  'address', ['8.8.8.8', '8.8.8.8/32', '8.8.8.0/24', '2001:db8::1', '2001:db8::/64', '2001:db8::/32']
)
async def test_router_response_models_normalize_host_route_without_losing_network_prefix(app, address):
  module = importlib.import_module('models.http.ros_rest_api_resp')
  firewall = module.RosFirewallIpResp(**{'.id': '*1', 'address': address, 'list': 'managed'})
  route = module.RosRoutingIpResp(**{'.id': '*2', 'dst-address': address, 'gateway': '192.0.2.1'})
  expected = '8.8.8.8' if address == '8.8.8.8/32' else address
  assert firewall.address == address
  assert route.address == expected
  assert firewall.type == route.type == (6 if ':' in address else 4)
  assert firewall.id == '*1'
  assert firewall.list_name == 'managed'
  assert route.id == '*2'


async def test_router_deduplication_keeps_first_record_and_separates_firewall_list_memberships(app):
  module = importlib.import_module('models.http.ros_rest_api_resp')
  firewall = [
    module.RosFirewallIpResp(**{'.id': id, 'address': '8.8.8.8', 'list': name})
    for id, name in [('*1', 'managed'), ('*2', 'managed-strict'), ('*3', 'managed'), ('*4', 'managed-strict')]
  ]
  routes = [
    module.RosRoutingIpResp(**{'.id': id, 'dst-address': address, 'gateway': '192.0.2.1'})
    for id, address in [('*1', '8.8.8.8/32'), ('*2', '1.1.1.1'), ('*3', '8.8.8.8')]
  ]
  duplicate_fw, unique_fw = module.RosFirewallIpResp.separate_duplicates(firewall)
  duplicate_routes, unique_routes = module.RosRoutingIpResp.separate_duplicates(routes)
  assert [record.id for record in duplicate_fw] == ['*3', '*4']
  assert [record.id for record in unique_fw] == ['*1', '*2']
  assert [record.id for record in duplicate_routes] == ['*3']
  assert [record.id for record in unique_routes] == ['*1', '*2']
  assert module.RosFirewallIpResp.separate_duplicates([]) == ([], [])
  assert module.RosRoutingIpResp.separate_duplicates([]) == ([], [])


@pytest.mark.parametrize(
  ('address', 'network', 'version', 'without_prefix'),
  [
    ('8.8.8.8/32', '8.8.8.8', 4, '8.8.8.8'),
    ('192.0.2.0/24', '192.0.2.0', 4, '192.0.2.0/24'),
    ('2001:db8::1', '2001:db8::1', 6, '2001:db8::1'),
    ('2001:db8::/64', '2001:db8::', 6, '2001:db8::/64'),
    ('2001:db8::/32', '2001:db8::', 6, '2001:db8::/32'),
  ],
)
async def test_ip_utilities_preserve_network_meaning_and_remove_only_ipv4_host_prefix(
  app, address, network, version, without_prefix
):
  module = importlib.import_module('utils.utils')
  assert module.get_ip_version(address) == version
  assert module.get_ip_network_address(address) == network
  assert module.get_ip_without_prefix(address) == without_prefix


@pytest.mark.parametrize('function', ['get_ip_version', 'get_ip_network_address', 'get_ip_without_prefix'])
@pytest.mark.parametrize('address', ['not-an-ip', '8.8.8.8/33', '2001:db8::/129'])
async def test_ip_utilities_reject_invalid_addresses_without_silent_fallback(app, function, address):
  module = importlib.import_module('utils.utils')
  with pytest.raises(ValueError, match='does not appear to be'):
    getattr(module, function)(address)


@pytest.mark.parametrize('ip_subtype', [4, 6, '4', '6', None])
async def test_statistics_query_accepts_numeric_http_ip_filter_and_explicit_nullable_dates(app, ip_subtype):
  model = importlib.import_module('models.http.statistics_req').StatsGrowthQuery
  query = model(entity='ips', ip_subtype=ip_subtype, start_date=None, end_date=None)
  assert query.ip_subtype == (None if ip_subtype is None else int(ip_subtype))
  assert query.start_date is None
  assert query.end_date is None


@pytest.mark.parametrize('ip_subtype', [0, 5, -1, '0', '5', '-1', 'IPv4', '4.5', ''])
async def test_statistics_query_rejects_unsupported_ip_filter_values(app, ip_subtype):
  from pydantic import ValidationError

  model = importlib.import_module('models.http.statistics_req').StatsGrowthQuery
  with pytest.raises(ValidationError, match='ip_subtype'):
    model(entity='ips', ip_subtype=ip_subtype)


@pytest.mark.parametrize('entity', ['domains', 'lists'])
async def test_statistics_query_rejects_ip_filter_on_non_ip_entity(app, entity):
  from pydantic import ValidationError

  model = importlib.import_module('models.http.statistics_req').StatsGrowthQuery
  with pytest.raises(ValidationError, match='ip_subtype is only applicable'):
    model(entity=entity, ip_subtype=4)


@pytest.mark.parametrize('entity', ['ips', 'lists'])
async def test_statistics_query_rejects_last_resolved_filter_on_non_domain_entity(app, entity):
  from pydantic import ValidationError

  model = importlib.import_module('models.http.statistics_req').StatsGrowthQuery
  with pytest.raises(ValidationError, match='date_filter_field is only applicable'):
    model(entity=entity, date_filter_field='last_resolved_at')


@pytest.mark.parametrize('granularity', ['minute', 'hour', 'day', 'week', 'month', 'year'])
async def test_statistics_query_preserves_supported_granularity_and_domain_checkpoint_filter(app, granularity):
  model = importlib.import_module('models.http.statistics_req').StatsGrowthQuery
  query = model(entity='domains', granularity=granularity, date_filter_field='last_resolved_at')
  assert query.entity == 'domains'
  assert query.granularity == granularity
  assert query.date_filter_field == 'last_resolved_at'


@pytest.fixture
def router_sync(app, monkeypatch):
  """Run the real serial updater against fixture-owned repository and HTTP boundaries.

  app owns outbound clients and monkeypatch restores the device transport,
  repository, and clock after the test.
  """
  # module, dto and models expose RouterOS behavior and protocol types.
  # instance runs the updater; config is its default synthetic device.
  module = importlib.import_module('client.ros_updater_client')
  dto = importlib.import_module('models.dto.ros_config_dto')
  models = importlib.import_module('models.http.ros_rest_api_resp')
  instance = module.RosClient()
  config = dto.RosConfigDto(1, 'router.example.test', 'test-user', 'test-password', 'managed')

  async def no_pause(delay):
    """Replace the device pacing delay with one scheduling turn."""
    await scheduling_turn()

  monkeypatch.setattr(module, 'sleep', no_pause)
  # requests records every device exchange, including skipped or failed mutations.
  requests = []

  def install(handler):
    """Install a response handler for the updater's fixture-owned HTTP client."""

    def upstream(request):
      """Capture each actual updater request before passing it to the test's handler."""
      requests.append(request)
      return handler(request)

    monkeypatch.setattr(instance, '_RosClient__client', app.make_http(upstream))

  async def run(records, configs=None, *, failed_read=None):
    """Return the repository observations after syncing the supplied records and devices.

    failed_read can identify a repository method whose read raises a typed failure.
    """
    # repository supplies the fixture records or one controlled storage read failure.
    repository = SimpleNamespace(
      get_all_configs_for_ros_update=AsyncMock(return_value=configs if configs is not None else [config]),
      get_all_ips_for_update=AsyncMock(return_value=records),
    )
    if failed_read is not None:
      getattr(repository, failed_read).side_effect = app.database.DatabaseReadError('Synthetic read failure')
    monkeypatch.setattr(module, 'db', repository)
    await asyncio.wait_for(instance.update(addr_type=4), timeout=2)
    return repository

  return SimpleNamespace(
    instance=instance, config=config, dto=dto, models=models, install=install, run=run, requests=requests
  )


@pytest.mark.parametrize('read', ['configs', 'ips', 'empty'])
async def test_router_sync_distinguishes_failed_read_from_authoritative_empty(router_sync, read, caplog):
  """Preserve device state on storage failure, but delete obsolete entries on a successful empty read.

  router_sync supplies the real updater with controlled storage and device I/O.
  read selects a failed configuration/IP query or a successful empty IP query;
  caplog captures the failure classification for the background caller.
  """

  def upstream(request):
    """Return one obsolete entry in each managed resource and accept its deletion."""
    if request.method == 'GET':
      return httpx.Response(200, json={})
    if request.method == 'DELETE':
      return httpx.Response(204)
    if request.url.path == '/rest/ip/route/print' and b'active=true' in request.content:
      return httpx.Response(
        200, json=[{'gateway': '192.0.2.1', 'routing-table': 'main', 'immediate-gw': '192.0.2.1%WAN'}]
      )
    # existing maps managed reads to their current RouterOS state before synchronization.
    existing = {
      '/rest/routing/table/print': [{'.id': '*table', 'name': 'managed'}],
      '/rest/ip/firewall/address-list/print': [{'.id': '*fw', 'address': '8.8.8.8', 'list': 'managed'}],
      '/rest/ip/route/print': [{'.id': '*route', 'dst-address': '8.8.8.8/32', 'gateway': '192.0.2.1'}],
      '/rest/ipv6/route/print': [],
    }
    return httpx.Response(200, json=existing[request.url.path])

  router_sync.install(upstream)
  if read == 'configs':
    await router_sync.run([], failed_read='get_all_configs_for_ros_update')
    assert router_sync.requests == []
  elif read == 'ips':
    await router_sync.run([], failed_read='get_all_ips_for_update')
    # request identifies the sole allowed device health check before the IP read failed.
    assert [(request.method, request.url.path) for request in router_sync.requests] == [
      ('GET', '/rest/system/resource')
    ]
  else:
    await router_sync.run([])
    # request is each captured exchange; compare the exact route/firewall deletions.
    assert {(request.method, request.url.path) for request in router_sync.requests if request.method == 'DELETE'} == {
      ('DELETE', '/rest/ip/firewall/address-list/*fw'),
      ('DELETE', '/rest/ip/route/*route'),
    }
  if read != 'empty':
    assert 'DatabaseReadError' in caplog.text
    assert 'Synthetic read failure' not in caplog.text


@pytest.mark.parametrize('already_synchronized', [False, True])
async def test_router_sync_reconciles_managed_memberships_routes_and_duplicate_records(
  app, router_sync, already_synchronized
):
  """Check the exact RouterOS request sequence for matching state and mixed changes.

  app builds the stored IP records, and router_sync captures requests sent to the
  fake device. already_synchronized selects matching state or a missing table,
  wrong gateways, duplicate and obsolete entries, and missing memberships.
  """
  # firewall and routes hold the managed rows returned by the device before reconciliation.
  firewall = [
    {'.id': '*fw8', 'address': '8.8.8.8', 'list': 'managed'},
    {'.id': '*fw1', 'address': '1.1.1.1', 'list': 'managed'},
  ]
  routes = [
    {'.id': '*r8', 'dst-address': '8.8.8.8/32', 'gateway': '192.0.2.1'},
    {'.id': '*r1', 'dst-address': '1.1.1.1/32', 'gateway': '192.0.2.1' if already_synchronized else '192.0.2.99'},
  ]
  if already_synchronized:
    firewall.extend(
      [
        {'.id': '*fw1s', 'address': '1.1.1.1', 'list': 'managed-strict'},
        {'.id': '*fw9', 'address': '9.9.9.9', 'list': 'managed'},
      ]
    )
    routes.append({'.id': '*r9', 'dst-address': '9.9.9.9/32', 'gateway': '192.0.2.1'})
  else:
    firewall.extend(
      [
        {'.id': '*fw8dup', 'address': '8.8.8.8', 'list': 'managed'},
        {'.id': '*fwold', 'address': '4.4.4.4', 'list': 'managed'},
        {'.id': '*fw8s', 'address': '8.8.8.8', 'list': 'managed-strict'},
      ]
    )
    routes.extend(
      [
        {'.id': '*r8dup', 'dst-address': '8.8.8.8/32', 'gateway': '192.0.2.99'},
        {'.id': '*rold', 'dst-address': '4.4.4.4/32', 'gateway': '192.0.2.1'},
      ]
    )

  def upstream(request):
    """Serve device state and accept each mutation sent in request."""
    if request.method == 'GET':
      return httpx.Response(200, json={})
    if request.method != 'POST':
      return httpx.Response(204)
    if request.url.path == '/rest/ip/route/print':
      # data carries the query that distinguishes the default gateway lookup from the managed routes read.
      data = json.loads(request.content)
      if 'active=true' in data['.query']:
        return httpx.Response(
          200, json=[{'gateway': '192.0.2.1', 'routing-table': 'main', 'immediate-gw': '192.0.2.1%WAN'}]
        )
      return httpx.Response(200, json=routes)
    # payloads maps the remaining read endpoints to their fixture rows.
    payloads = {
      '/rest/routing/table/print': [{'.id': '*table', 'name': 'managed'}] if already_synchronized else [],
      '/rest/ip/firewall/address-list/print': firewall,
      '/rest/ipv6/route/print': [],
    }
    return httpx.Response(200, json=payloads[request.url.path])

  router_sync.install(upstream)
  # records defines the desired addresses. RouterOS starts without the last address in the mixed-change case.
  records = [
    app.Ip('8.8.8.8', comment='normal', addr_type=4),
    app.Ip('1.1.1.1', comment='default gateway', addr_type=4, use_default_gw=True),
    app.Ip('9.9.9.9', comment='new address', addr_type=4),
  ]
  # repository records how the updater requested the authoritative IP snapshot.
  repository = await router_sync.run(records)
  repository.get_all_ips_for_update.assert_awaited_once_with(addr_type=4)
  # request is each exchange sent to the configured device with its synthetic credentials.
  assert all(request.url.host == 'router.example.test' for request in router_sync.requests)
  assert all(
    urlsafe_b64decode(request.headers['Authorization'].split()[1]).decode() == 'test-user:test-password'
    for request in router_sync.requests
  )
  # expected_reads describes the initial RouterOS snapshot shared by both scenarios.
  expected_reads = [
    ('GET', '/rest/system/resource', None),
    (
      'POST',
      '/rest/ip/route/print',
      {'.proplist': ['gateway', 'routing-table', 'immediate-gw'], '.query': ['dst-address=0.0.0.0/0', 'active=true']},
    ),
    (
      'POST',
      '/rest/routing/table/print',
      {'.proplist': ['.id', 'name'], '.query': ['name=managed', 'disabled=false']},
    ),
    (
      'POST',
      '/rest/ip/firewall/address-list/print',
      {
        '.proplist': ['.id', 'address', 'list'],
        '.query': ['list=managed', 'list=managed-strict', '#|', 'disabled=false'],
      },
    ),
    (
      'POST',
      '/rest/ip/route/print',
      {'.proplist': ['.id', 'dst-address', 'gateway'], '.query': ['routing-table=managed', 'disabled=false']},
    ),
    (
      'POST',
      '/rest/ipv6/route/print',
      {'.proplist': ['.id', 'dst-address', 'gateway'], '.query': ['routing-table=managed', 'disabled=false']},
    ),
  ]
  # exchanges keeps method, path and decoded JSON in order, using None for empty bodies.
  # request is one HTTP request captured by the synthetic device.
  exchanges = [
    (request.method, request.url.path, json.loads(request.content) if request.content else None)
    for request in router_sync.requests
  ]
  if already_synchronized:
    assert exchanges == expected_reads
    return
  # expected_changes lists the actions after the reads, including the gateway patch for the later-deleted duplicate.
  expected_changes = [
    (
      'PUT',
      '/rest/routing/table',
      {'name': 'managed', 'disabled': False, 'fib': 'yes', 'comment': 'Routing table for bgp list managed'},
    ),
    ('PATCH', '/rest/ip/route/*r1', {'gateway': '192.0.2.1'}),
    ('PATCH', '/rest/ip/route/*r8dup', {'gateway': '192.0.2.1'}),
    ('DELETE', '/rest/ip/firewall/address-list/*fwold', None),
    ('DELETE', '/rest/ip/firewall/address-list/*fw8s', None),
    ('DELETE', '/rest/ip/firewall/address-list/*fw8dup', None),
    ('DELETE', '/rest/ip/route/*rold', None),
    ('DELETE', '/rest/ip/route/*r8dup', None),
    (
      'PUT',
      '/rest/ip/firewall/address-list',
      {'address': '1.1.1.1', 'disabled': False, 'list': 'managed-strict', 'comment': 'default gateway'},
    ),
    (
      'PUT',
      '/rest/ip/firewall/address-list',
      {'address': '9.9.9.9', 'disabled': False, 'list': 'managed', 'comment': 'new address'},
    ),
    (
      'PUT',
      '/rest/ip/route',
      {
        'routing-table': 'managed',
        'dst-address': '9.9.9.9',
        'disabled': False,
        'comment': 'new address',
        'gateway': '192.0.2.1',
      },
    ),
  ]
  assert exchanges == expected_reads + expected_changes


async def test_router_sync_releases_unchanged_device_rows_before_next_phase(app, router_sync, monkeypatch):
  """Check that parsed rows without pending changes are released during synchronization.

  app creates the matching stored IP. router_sync runs the public update against
  mocked HTTP; monkeypatch records weak references as the response models parse.
  """
  # parsed_rows observes response models by RouterOS ID without keeping them alive.
  parsed_rows = {}

  def observe_rows(model):
    """Record rows of the selected response model while preserving its normal validation."""
    # original_init is the model constructor before this test adds the observer.
    original_init = model.__init__

    def record_row(row, **fields):
      """Initialize row from the response fields, then observe its lifetime."""
      original_init(row, **fields)
      parsed_rows[row.id] = ref(row)

    monkeypatch.setattr(model, '__init__', record_row)

  observe_rows(router_sync.models.RosFirewallIpResp)
  observe_rows(router_sync.models.RosRoutingIpResp)
  # released records whether each unchanged row was already gone at the next device request.
  released = {}

  def upstream(request):
    """Serve matching entries and measure lifetime before the reads and writes in request."""
    if request.method == 'GET':
      return httpx.Response(200, json={})
    if request.url.path == '/rest/ip/firewall/address-list/print':
      return httpx.Response(200, json=[{'.id': '*firewall', 'address': '8.8.8.8', 'list': 'managed'}])
    if request.url.path == '/rest/ip/route/print':
      if 'active=true' in json.loads(request.content)['.query']:
        return httpx.Response(
          200, json=[{'gateway': '192.0.2.1', 'routing-table': 'main', 'immediate-gw': '192.0.2.1%WAN'}]
        )
      released['firewall'] = parsed_rows['*firewall']() is None
      return httpx.Response(200, json=[{'.id': '*route', 'dst-address': '8.8.8.8/32', 'gateway': '192.0.2.1'}])
    if request.method == 'PUT' and request.url.path == '/rest/routing/table':
      released['route'] = parsed_rows['*route']() is None
      return httpx.Response(201)
    return httpx.Response(200, json=[])

  router_sync.install(upstream)
  await router_sync.run([app.Ip('8.8.8.8', addr_type=4)])

  # Check outside the transport callback so the updater cannot catch an assertion as a device error.
  assert released == {'firewall': True, 'route': True}


@pytest.mark.parametrize('failure', ['missing-gateway', 'ambiguous-gateway', 'ambiguous-table', 'check-unavailable'])
async def test_router_sync_stops_before_mutations_when_prerequisite_reads_fail(router_sync, failure, caplog):
  gateway = {'gateway': '192.0.2.1', 'routing-table': 'main', 'immediate-gw': '192.0.2.1%WAN'}

  def upstream(request):
    if request.method == 'GET':
      return httpx.Response(503 if failure == 'check-unavailable' else 200, json={})
    if request.url.path == '/rest/ip/route/print':
      return httpx.Response(
        200, json=[] if failure == 'missing-gateway' else [gateway] * (2 if failure == 'ambiguous-gateway' else 1)
      )
    if request.url.path == '/rest/routing/table/print':
      return httpx.Response(200, json=[{'.id': '*1', 'name': 'managed'}, {'.id': '*2', 'name': 'managed'}])
    raise AssertionError(f'Unexpected request after invalid prerequisite: {request.method} {request.url.path}')

  router_sync.install(upstream)
  await router_sync.run([])
  assert all(request.method in {'GET', 'POST'} for request in router_sync.requests)
  assert 'Unexpected error in flow' in caplog.text
  assert (
    len(router_sync.requests)
    == {'check-unavailable': 1, 'missing-gateway': 2, 'ambiguous-gateway': 2, 'ambiguous-table': 3}[failure]
  )


async def test_router_sync_continues_to_next_config_after_protocol_failure(router_sync):
  second = router_sync.dto.RosConfigDto(2, 'healthy-router.example.test', 'test-user', 'test-password', 'managed')

  def upstream(request):
    if request.url.host == 'router.example.test':
      raise httpx.RemoteProtocolError('Synthetic unavailable router', request=request)
    if request.method == 'GET':
      return httpx.Response(200, json={})
    if request.url.path == '/rest/ip/route/print' and 'active=true' in json.loads(request.content)['.query']:
      return httpx.Response(
        200, json=[{'gateway': '192.0.2.1', 'routing-table': 'main', 'immediate-gw': '192.0.2.1%WAN'}]
      )
    if request.url.path == '/rest/routing/table/print':
      return httpx.Response(200, json=[{'.id': '*1', 'name': 'managed'}])
    return httpx.Response(200, json=[])

  router_sync.install(upstream)
  repository = await router_sync.run([], configs=[router_sync.config, second])
  repository.get_all_ips_for_update.assert_awaited_once_with(addr_type=4)
  assert [request.url.host for request in router_sync.requests] == ['router.example.test'] + [
    'healthy-router.example.test'
  ] * 6


@pytest.mark.parametrize('action', ['FIREWALL_ADD', 'ROUTING_ADD'])
@pytest.mark.parametrize('gateway', [False, True])
async def test_router_add_payloads_preserve_comments_strict_membership_and_optional_gateway(
  app, router_sync, action, gateway
):
  router_sync.install(lambda request: httpx.Response(201))
  record = app.Ip('8.8.8.8', comment='managed address', addr_type=4, use_default_gw=True)
  default = router_sync.models.RosIpRouteDefaultGatewayResp(
    **{'gateway': '192.0.2.1', 'routing-table': 'main', 'immediate-gw': '192.0.2.1%WAN'}
  )
  await router_sync.instance._RosClient__add_to_ros(
    router_sync.config,
    getattr(router_sync.dto.RosAction, action),
    [record],
    route_gateway=default if gateway else None,
  )
  if action == 'FIREWALL_ADD':
    expected = [
      {'address': '8.8.8.8', 'disabled': False, 'list': name, 'comment': 'managed address'}
      for name in ['managed', 'managed-strict']
    ]
    path = '/rest/ip/firewall/address-list'
  else:
    expected = [{'routing-table': 'managed', 'dst-address': '8.8.8.8', 'disabled': False, 'comment': 'managed address'}]
    if gateway:
      expected[0]['gateway'] = '192.0.2.1'
    path = '/rest/ip/route'
  assert [(request.method, request.url.path) for request in router_sync.requests] == [('PUT', path)] * len(expected)
  assert [json.loads(request.content) for request in router_sync.requests] == expected


async def test_router_firewall_add_skips_ipv6_and_continues_after_failed_ipv4(app, router_sync, caplog):
  router_sync.install(lambda request: httpx.Response(500 if len(router_sync.requests) == 1 else 201))
  records = [
    app.Ip('2001:db8::1', addr_type=6),
    app.Ip('8.8.8.8', comment='first', addr_type=4),
    app.Ip('1.1.1.1', comment='second', addr_type=4),
  ]
  await router_sync.instance._RosClient__add_to_ros(router_sync.config, router_sync.dto.RosAction.FIREWALL_ADD, records)
  assert [json.loads(request.content)['address'] for request in router_sync.requests] == ['8.8.8.8', '1.1.1.1']
  assert 'Adding failed' in caplog.text


async def test_router_gateway_update_uses_family_endpoint_and_continues_after_failure(router_sync, caplog):
  router_sync.install(lambda request: httpx.Response(403 if len(router_sync.requests) == 1 else 204))
  records = [
    router_sync.models.RosRoutingIpResp(**{'.id': id, 'dst-address': address, 'gateway': 'old'})
    for id, address in [('*v4', '8.8.8.8'), ('*v6', '2001:db8::1')]
  ]
  default = router_sync.models.RosIpRouteDefaultGatewayResp(
    **{'gateway': '192.0.2.1', 'routing-table': 'main', 'immediate-gw': '192.0.2.1%WAN'}
  )
  await router_sync.instance._RosClient__update_wrong_route_gateway(router_sync.config, default, records)
  assert [(request.method, request.url.path) for request in router_sync.requests] == [
    ('PATCH', '/rest/ip/route/*v4'),
    ('PATCH', '/rest/ipv6/route/*v6'),
  ]
  assert [json.loads(request.content) for request in router_sync.requests] == [{'gateway': '192.0.2.1'}] * 2
  assert 'Update wrong gateway failed' in caplog.text


@pytest.mark.parametrize(
  'domain',
  [
    'service.technology',
    'xn--e1afmkfd.xn--p1ai',
    'api-service.example.technology',
    'API-SERVICE.EXAMPLE.TECHNOLOGY',
    'XN--E1AFMKFD.XN--P1AI',
  ],
)
async def test_domain_list_download_preserves_complete_long_and_punycode_top_level_domain(list_loader, domain):
  body = f'{domain}\n'.encode()
  list_loader.install(lambda request: httpx.Response(200, content=body if request.method == 'GET' else b''))
  source = list_loader.make_list('domains')
  await list_loader.instance.get_domains_from_lists([source])
  assert source.found_elements == {domain}


@pytest.mark.parametrize(
  'address',
  [
    '2001:4860:4860::8888',
    '2001:4860::/32',
    '2001:4860:0:0:0:0:0:8888',
    '2001:db8:0:0:0:0:0:1/128',
    '2001:4860::',
    '2001:DB8::ABCD',
    '::ffff:808:808',
    '::1:2:3:4:5:6:7',
    '2001:db8:1:2::3:4:5',
    '::ffff:192.0.2.1',
    '::ffff:192.0.2.0/120',
    '::1',
    '::',
    '::/128',
    '8.8.8.8/32',
  ],
)
async def test_ip_list_download_preserves_complete_compressed_address_and_prefix(list_loader, address):
  list_loader.install(
    lambda request: httpx.Response(200, content=f'{address}\n'.encode() if request.method == 'GET' else b'')
  )
  source = list_loader.make_list('ips')
  await list_loader.instance.get_ips_from_lists([source])
  assert source.found_elements == {address}


async def test_ip_list_download_skips_invalid_ipv6_tokens_and_keeps_valid_neighbors(list_loader):
  body = b':::1 a:::b 2001:db8::1/129\n[2001:db8::2]:443 8.8.8.8:53 9.9.9.0/24\n'
  list_loader.install(lambda request: httpx.Response(200, content=body if request.method == 'GET' else b''))
  source = list_loader.make_list('ips')

  await list_loader.instance.get_ips_from_lists([source])

  assert source.found_elements == {'2001:db8::2', '8.8.8.8', '9.9.9.0/24'}


@pytest.mark.parametrize('transport', ['classic', 'doh'])
async def test_domain_lookup_accumulates_only_address_records_by_ip_family(app, transport):
  domain = app.dto.DomainResult(id=1, name='www.example.test')
  rrsets = [
    dns.rrset.from_text('www.example.test.', 60, 'IN', 'A', '8.8.8.8', '1.1.1.1'),
    dns.rrset.from_text('www.example.test.', 60, 'IN', 'AAAA', '2001:4860:4860::8888'),
    dns.rrset.from_text('www.example.test.', 60, 'IN', 'TXT', '"not an address"'),
  ]
  if transport == 'classic':
    domain.append_lookup([record for rrset in rrsets for record in rrset])
  else:
    domain.append_doh_lookup(rrsets)
  assert domain.result.A == ['8.8.8.8', '1.1.1.1']
  assert domain.result.AAAA == ['2001:4860:4860::8888']
  assert domain.insert.ips_insert == []
  assert domain.insert.ips_delete == []


async def test_domain_insert_filter_blocks_overlapping_networks_and_delete_requires_persisted_id(app, monkeypatch):
  monkeypatch.setattr(app.settings, 'ip_not_allowed', '127.0.0.0/8, 2001:db8::/32')
  domain = app.dto.DomainResult(id=1, name='www.example.test')
  records = [
    app.Ip('8.8.8.8', id=1),
    app.Ip('127.0.0.1', id=2),
    app.Ip('2001:db8::1', id=3),
    app.Ip('1.1.1.1'),
  ]
  domain.append_ips_to_insert(records)
  domain.append_ips_to_delete(records)
  assert domain.insert.ips_insert == [records[0], records[3]]
  assert domain.insert.ips_delete == [1, 2, 3]
  # Mutable lookup and writer buffers belong to one domain, including nested defaults.
  untouched = app.dto.DomainResult(id=2, name='other.example.test')
  domain.result.A.append('8.8.8.8')
  assert untouched.result.A == untouched.result.AAAA == []
  assert untouched.insert.ips_insert == untouched.insert.ips_delete == []


@pytest.mark.parametrize(
  ('address', 'blocked', 'allowed'),
  [
    ('8.8.8.8', '', True),
    ('127.0.0.1', '127.0.0.0/8', False),
    ('126.255.255.255', '127.0.0.0/8', True),
    ('127.255.255.255', '127.0.0.0/8', False),
    ('126.0.0.0/7', '127.0.0.0/8', False),
    ('2001:db8::1', '127.0.0.0/8, 2001:db8::/32', False),
    ('2001:4860:4860::8888', '2001:db8::/32', True),
  ],
)
async def test_ip_policy_rejects_any_overlap_but_keeps_other_family_and_neighboring_networks(
  app, monkeypatch, address, blocked, allowed
):
  monkeypatch.setattr(app.settings, 'ip_not_allowed', blocked)
  module = importlib.import_module('utils.utils')
  assert module.check_ip_allow(address) is allowed


@pytest.mark.parametrize('source', ['blank-name', 'no-servers', 'missing-selected-address'])
async def test_one_shot_resolution_rejects_missing_source_before_network_or_storage(app, resolver, repository, source):
  if source == 'blank-name':
    name, selected, error, message = ' . ', None, ValueError, 'must not be empty'
  elif source == 'no-servers':
    name, selected, error, message = 'www.example.test', None, RuntimeError, 'DNS servers for resolve not found'
    repository.get_dns_servers_for_resolve.return_value = ([], [])
  else:
    name = 'www.example.test'
    selected = [SimpleNamespace(id=12, server=None, doh_server=None)]
    error, message = RuntimeError, 'does not contain a server address'
  with pytest.raises(error, match=message):
    await resolver.resolve_once(name, selected_dns_servers=selected)
  repository.put_domain_after_resolve.assert_not_awaited()
  repository.get_all_ips_for_domain.assert_not_awaited()
  assert repository.get_dns_servers_for_resolve.await_count == (1 if source == 'no-servers' else 0)


async def test_saving_dns_snapshot_requires_available_configuration(app, resolver, repository):
  repository.get_dns_servers_for_resolve.return_value = ([], [])
  with pytest.raises(app.database.DnsConfigurationReadError, match='Cannot read DNS configuration'):
    await resolver.saving_dns_snapshot()
  repository.put_domain_after_resolve.assert_not_awaited()


@pytest.mark.parametrize(
  ('exists', 'regular_file', 'metadata', 'expected'),
  [
    (False, False, None, 'unknown'),
    (True, False, None, 'unknown'),
    (True, True, {}, 'unknown'),
    (True, True, {'project': {}}, 'unknown'),
    (True, True, {'project': {'version': '2.3.0'}}, '2.3.0'),
  ],
)
async def test_settings_version_uses_project_metadata_only_when_regular_manifest_exists(
  app, monkeypatch, exists, regular_file, metadata, expected
):
  module = importlib.import_module('config.config')
  paths, reads = [], []

  def fake_path(path):
    paths.append(path)
    return SimpleNamespace(exists=lambda: exists, is_file=lambda: regular_file)

  def load(path):
    reads.append(path)
    return metadata

  monkeypatch.setattr(module, 'Path', fake_path)
  monkeypatch.setattr(module, 'load', load)
  configuration = module.Settings(_env_file=None, root_path='synthetic-project')
  assert configuration.app_version == expected
  assert len(paths) == 1
  assert paths[0].endswith('pyproject.toml')
  assert len(reads) == int(exists and regular_file)


@pytest.mark.parametrize(
  ('configured', 'matching', 'nonmatching'),
  [
    ('example.com', 'www.EXAMPLE.com', 'www.exampleXcom'),
    ('example.com,other.test', 'other.test', 'another.test'),
    ('test+literal.example', 'test+literal.example', 'testttliteral.example'),
  ],
)
async def test_domain_block_pattern_matches_literal_case_insensitive_configured_names(
  app, monkeypatch, configured, matching, nonmatching
):
  monkeypatch.setattr(app.settings, 'domains_black_list', configured)
  pattern = app.settings.domains_not_allowed_pattern
  assert pattern is not None
  assert pattern.search(matching) is not None
  assert pattern.search(nonmatching) is None


async def test_empty_domain_block_list_has_no_pattern_and_metrics_title_is_normalized(app, monkeypatch):
  monkeypatch.setattr(app.settings, 'domains_black_list', '')
  monkeypatch.setattr(app.settings, 'app_title', '  GOST RDPR (API) / 2.3  ')
  assert app.settings.domains_not_allowed_pattern is None
  assert app.settings.app_title_metrics == 'gost-rdpr-api-2-3'


async def test_file_checksum_hashes_utf8_content_with_sha256(app, monkeypatch):
  from pathlib import Path

  module = importlib.import_module('utils.utils')
  opened = mock_open(read_data='abc')
  monkeypatch.setattr(module, 'open', opened, raising=False)
  path = Path('synthetic-list.txt')
  assert module.calculate_checksum(path) == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
  opened.assert_called_once_with(path, encoding='utf-8')


@pytest.mark.parametrize(
  'error_type', [httpx.PoolTimeout, httpx.LocalProtocolError, ValueError, asyncio.CancelledError]
)
async def test_http2_preference_never_replays_local_failures_or_cancellation(http_factory, error_type):
  """Keep pool pressure, local misuse and caller cancellation outside protocol fallback.

  http_factory isolates the wire; error_type chooses a terminal failure whose
  identity must survive the preferred-protocol transport unchanged.
  """
  # error is the exact terminal exception; client owns both protocol pools under one retry policy.
  error = error_type('Synthetic terminal failure')

  def upstream(request):
    """Raise the selected terminal exception for the fixture-owned request."""
    raise error

  client = http_factory.install(upstream, prefer_http2=True, connection_retries=1)
  with pytest.raises(error_type) as caught:
    # caught exposes exception identity rather than only its class.
    await client.get('https://provider.example.test/dns-query')
  assert caught.value is error
  assert len(http_factory.calls) == 1
  assert metric_total('httpx_exchanges_in_flight') == 0


async def test_named_http2_policy_conflicts_and_both_pools_close(http_factory):
  """A named client's HTTP policy is immutable and its two owned pools close once.

  http_factory replaces the wire and records actual pool close calls.
  """
  # client is the preferred-protocol profile; its callback returns a healthy synthetic response for any request.
  client = http_factory.install(lambda request: httpx.Response(200), name='doh', prefer_http2=True)
  assert http_factory.factory.get_client('doh', prefer_http2=True) is client
  with pytest.raises(ValueError, match='doh'):
    http_factory.factory.get_client('doh', prefer_http2=False)
  await http_factory.factory.close()
  assert client.is_closed
  assert len(http_factory.closes) == 2
  assert http_factory.closes[0] is not http_factory.closes[1]
  await http_factory.factory.close()
  assert len(http_factory.closes) == 2


@pytest.mark.parametrize('retries', [0, 1, 2])
async def test_http2_fallback_shares_one_additional_attempt_budget(http_factory, retries):
  """Persistent wire failure consumes exactly the configured shared attempt budget.

  http_factory records each request; retries is the number of extra attempts,
  including any transition from the preferred protocol to HTTP/1.1.
  """

  def unavailable(request):
    """Reject every synthetic wire attempt with the same retryable failure."""
    raise httpx.ConnectError('Synthetic unavailable endpoint')

  # client uses the explicit extra-attempt count and no nested resolver retry layer.
  client = http_factory.install(unavailable, prefer_http2=True, connection_retries=retries)
  with pytest.raises(httpx.ConnectError):
    await client.get('https://provider.example.test/dns-query')
  assert len(http_factory.calls) == retries + 1
