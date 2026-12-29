import logging
from asyncio import (
  CancelledError,
  Event,
  Queue,
  QueueFull,
  QueueShutDown,
  Task,
  create_task,
  shield,
  sleep,
  to_thread,
  wait_for,
)
from collections.abc import Generator, Iterator, Sequence
from contextlib import ExitStack, contextmanager, suppress
from contextvars import ContextVar
from datetime import UTC, datetime
from enum import StrEnum
from importlib.machinery import ModuleSpec
from importlib.util import module_from_spec, spec_from_file_location
from itertools import batched, chain
from json import loads
from pathlib import Path
from re import findall
from sqlite3 import SQLITE_BUSY, SQLITE_LIMIT_VARIABLE_NUMBER, SQLITE_LOCKED
from sqlite3 import Error as SQLiteError
from tempfile import TemporaryDirectory, TemporaryFile
from time import monotonic, perf_counter
from types import ModuleType
from typing import Any, Self, TextIO, cast

from aiosqlite import Connection as AioSQLiteConnection
from aiosqlite import __version__ as aiosqlite_version
from sqlalchemy import Result, Row, delete, event, exists, func, insert, select, text, update
from sqlalchemy import __version__ as sqlalchemy_version
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import AsyncAdaptedQueuePool, NullPool
from sqlalchemy.schema import CreateIndex, CreateTable

from client.file_loader_client import FileLoaderClient, SortedDomainRuns
from config.config import settings
from jobs.job_registry import Jobs, job_registry
from logger.logger import Logger, logger
from metrics.metrics import (
  log_persistence_summaries,
  observe_duration,
  observe_writer_batch_size,
  observe_writer_phase,
  observe_writer_sql_dispatch,
  persistence_summaries,
  queue_duration,
  writer_duration,
)
from migrations.migration_202618042123 import ip_schema_kind, validate_support_state
from models.db.dns_servers_dbo import DnsServersDbo
from models.db.domains_dbo import DomainsDbo
from models.db.domains_lists_dbo import DomainsListsDbo
from models.db.ip_records_dbo import IpRecordsDbo, IpSupportDbo
from models.db.ips_lists_dbo import IpsListsDbo
from models.db.migrations_dbo import MigrationsDbo
from models.db.ros_configs_dbo import RosConfigsDbo
from models.dto.dns_server_dto import DnsServerDto, DnsServerType
from models.dto.domains_dto import DomainCandidate, DomainResult
from models.dto.domains_lists_dto import DomainsListDto
from models.dto.ip_record_dto import IpRecordDto
from models.dto.ips_lists_dto import IpsListDto
from models.dto.migrations_dto import MigrationsDto
from models.dto.queue_dto import (
  DomainListImport,
  DomainResolutionIntent,
  IpListWithdrawal,
  QueueElementDto,
  TargetAction,
  WriteOutcome,
  WriteReceipt,
  WriteScope,
  notify_observation,
)
from models.dto.ros_config_dto import RosConfigDto
from models.http.dns_servers_req import DnsPostElementReq
from models.http.dns_servers_resp import DnsElementResp, DnsPayloadResp

#
from models.http.domains_lists_req import DomainsListsPostElementReq
from models.http.domains_lists_resp import DomainsListElementResp, DomainsListsPayloadResp

#
from models.http.domains_req import DomainsPostElementReq
from models.http.domains_resp import DomainElementResp, DomainsPayloadResp

#
from models.http.ips_lists_req import IpsListsPostElementReq
from models.http.ips_lists_resp import IpsListElementResp, IpsListsPayloadResp

#
from models.http.ips_req import IpsPostElementReq
from models.http.ips_resp import IpsElementResp, IpsPayloadResp

#
from models.http.ros_configs_req import RosConfigsPostElementReq
from models.http.ros_configs_resp import RosConfigElementResp, RosConfigPayloadResp

#
from models.http.statistics_req import DATE_FORMAT, GrowthDateField, GrowthEntity, GrowthGranularity
from models.http.statistics_resp import (
  StatsDnsData,
  StatsDomainsData,
  StatsDomainsListItem,
  StatsGrowthPoint,
  StatsGrowthResp,
  StatsIpsData,
  StatsIpsListItem,
  StatsResp,
  StatsRosData,
)
from utils.utils import calculate_checksum, check_ip_allow, get_ip_version

LEGACY_IMPORT_MIGRATION = 'migration_202511031501.py'
GATEWAY_MIGRATION = 'migration_202618042122.py'
DNS_SQL_PARAMETER_CAP = 900
# DOMAIN_IMPORT_BATCH_SIZE limits stored-row fetches and staged writer pages.
DOMAIN_IMPORT_BATCH_SIZE = 1024
DNS_GLOBAL_ROW_BINDS = 4
DNS_SUPPORT_ROW_BINDS = 3
DNS_SUPPORT_PAGE_FIXED_BINDS = 4
DNS_SUPPORT_PAGE_SIZE = 256
STARTUP_MIGRATION_CHECKSUMS = {
  LEGACY_IMPORT_MIGRATION: '23e09b7e710a02b949a6c429de55dd174fd54ddbd9fbaa386ad80b7be57b1f22',
  GATEWAY_MIGRATION: '7f6330db2d7fcbe020712ede6b53596570ac93e18786c506c63bec72f984f68b',
}
LEGACY_BUSINESS_COLUMNS = {
  'dns_servers': ('id', 'server', 'doh_server', 'description', 'created_at'),
  'ros_configs': ('id', 'host', 'user', 'pass', 'bgp_list_name', 'description', 'created_at'),
  'domains_lists': ('id', 'name', 'url', 'description', 'hash', 'created_at', 'updated_at'),
  'ip_lists': ('id', 'name', 'url', 'description', 'hash', 'created_at', 'updated_at'),
  'domains': ('id', 'domain_list_id', 'resolved', 'name', 'ros_comment', 'created_at', 'updated_at'),
  'ip_records': ('id', 'ip_list_id', 'domain_id', 'addr_type', 'ip_address', 'ros_comment', 'created_at'),
}


class DatabaseReadError(RuntimeError):
  """A database snapshot required for resolution or RouterOS synchronization could not be read."""


class DomainIpReadError(RuntimeError):
  """The current IP snapshot for a domain could not be read safely."""


class DnsConfigurationReadError(RuntimeError):
  """The committed DNS configuration could not be read safely."""


class DatabaseWriteError(RuntimeError):
  """A sanitized failure of database initialization or queued persistence."""

  def __init__(
    self,
    message: str,
    *,
    retryable: bool = False,
    committed: bool = False,
    outcome_unknown: bool = False,
    pending_count: int = 0,
    unknown_count: int = 0,
  ) -> None:
    super().__init__(message)
    self.retryable = retryable
    self.committed = committed
    self.outcome_unknown = outcome_unknown
    self.pending_count = pending_count
    self.unknown_count = unknown_count


class DatabaseConfigurationError(DatabaseWriteError):
  """SQLite connection settings are invalid or could not be established."""


class BatchWriteError(DatabaseWriteError):
  """A batch failed or its committed transaction could not be cleaned up."""


class WriterClosedError(DatabaseWriteError):
  """The writer no longer admits commands in this lifecycle."""


class WriterFailedError(DatabaseWriteError):
  """The writer stopped after a terminal persistence failure."""


class DatabaseShutdownError(WriterFailedError):
  """Shutdown could not confirm a complete drain within its wait budget."""


class WriterState(StrEnum):
  NEW = 'NEW'
  RUNNING = 'RUNNING'
  STOPPING = 'STOPPING'
  STOPPED = 'STOPPED'
  FAILED = 'FAILED'


class DataBase:
  """
  Bulk ORM DELETE not supported right now
  https://docs.sqlalchemy.org/en/20/orm/queryguide/dml.html#orm-queryguide-update-delete-where
  """

  __state: bool = False
  __read_engine: AsyncEngine
  __write_engine: AsyncEngine
  __read_session_factory: async_sessionmaker[AsyncSession]
  __write_session_factory: async_sessionmaker[AsyncSession]
  __migrations_path: Path = Path('migrations')

  def __init__(self: Self) -> None:
    """Configure pooled reads, single-connection write batches and their event-loop bookkeeping."""
    # __connection_pragmas supplies the validated settings for each physical connection.
    self.__connection_pragmas = self.__validated_connection_pragmas()
    # __state gates storage access; __initialization_failed records an incomplete startup migration.
    self.__state = False
    self.__initialization_failed = False
    # db_save_queue limits admitted commands waiting for the writer; __pending_batch collects its next transaction.
    self.db_save_queue: Queue[QueueElementDto] = Queue(maxsize=settings.queue_max_size)
    self.__pending_batch: list[QueueElementDto] = []
    # __observations retains optional metrics; __commands owns receipts until their outcome is known.
    self.__observations: dict[int, QueueElementDto] = {}
    self.__commands: dict[int, QueueElementDto] = {}
    # __write_scope carries the producing pass through DNS helpers to the actual admission point.
    self.__write_scope: ContextVar[WriteScope | None] = ContextVar('resolution_write_scope', default=None)
    # __batch_quiescence_unproven remembers attempts without native completion evidence in this batch.
    self.__batch_quiescence_unproven = False
    # __writer_failure_wakeups notifies lifecycle listeners; __failure_summaries retains metrics during failure.
    self.__writer_failure_wakeups: set[Event] = set()
    self.__failure_summaries: dict[str, dict] = {}
    # __writer_state gates admission; __writer_failure retains the first terminal failure.
    self.__writer_state = WriterState.NEW
    # __writer_task owns the queue loop; __batch_task owns its shielded transaction and cleanup.
    self.__writer_task: Task[None] | None = None
    self.__batch_task: Task[None] | None = None
    # __close_task retains shutdown and engine disposal across caller cancellation.
    self.__close_task: Task[None] | None = None
    self.__writer_failure: WriterFailedError | None = None
    # __unknown_count measures uncertain writer outcomes; __session_cleanup_failed suppresses engine disposal.
    self.__unknown_count = 0
    self.__session_cleanup_failed = False
    logging.getLogger('sqlalchemy.engine').setLevel(Logger.LOGGER_LEVEL[settings.db_log_level])
    logging.getLogger('sqlalchemy.pool').setLevel(Logger.LOGGER_LEVEL[settings.db_log_level])
    #
    logger.debug(f'SQLAlchemy version="{sqlalchemy_version}"')
    logger.debug(f'aiosqlite version="{aiosqlite_version}"')
    logger.debug(f'db_connection="{settings.db_connection}"')
    self.__migrations_path.mkdir(exist_ok=True)
    # __read_engine pools short snapshot connections; __write_engine creates a connection per write session.
    self.__read_engine: AsyncEngine = create_async_engine(
      url=settings.db_connection,
      connect_args={'timeout': settings.db_timeout},
      pool_timeout=settings.db_pool_timeout,
      pool_size=settings.db_pool_size,
      pool_recycle=settings.db_pool_recycle,
      max_overflow=settings.db_pool_size_overflow,
      poolclass=AsyncAdaptedQueuePool,
      pool_pre_ping=True,
    )
    self.__write_engine: AsyncEngine = create_async_engine(
      url=settings.db_connection, connect_args={'timeout': settings.db_timeout}, poolclass=NullPool
    )
    event.listen(self.__read_engine.sync_engine, 'connect', self.__configure_connection)
    event.listen(self.__write_engine.sync_engine, 'connect', self.__configure_connection)
    event.listen(self.__write_engine.sync_engine, 'do_execute', self.__observe_execute)
    event.listen(self.__write_engine.sync_engine, 'do_executemany', self.__observe_executemany)
    event.listen(self.__write_engine.sync_engine, 'do_execute_no_params', self.__observe_execute_no_params)
    self.__read_engine.dialect.identifier_preparer.initial_quote = ''
    self.__read_engine.dialect.identifier_preparer.final_quote = ''
    self.__write_engine.dialect.identifier_preparer.initial_quote = ''
    self.__write_engine.dialect.identifier_preparer.final_quote = ''
    # __read_session_factory and __write_session_factory open sessions on their matching engines.
    self.__read_session_factory = async_sessionmaker(
      bind=self.__read_engine, expire_on_commit=False, autocommit=False, autoflush=True
    )
    self.__write_session_factory = async_sessionmaker(
      bind=self.__write_engine, expire_on_commit=False, autocommit=False, autoflush=True
    )
    # file_loader_client retrieves list contents for the existing refresh workflow.
    self.file_loader_client: FileLoaderClient = FileLoaderClient()
    logger.debug(f'{self.__class__.__name__} INIT OK')

  @property
  def __db_read_session(self: Self) -> async_sessionmaker[AsyncSession]:
    return self.__read_session_factory

  @property
  def __db_write_session(self: Self) -> async_sessionmaker[AsyncSession]:
    return self.__write_session_factory

  @property
  def read_pool_status(self: Self) -> str:
    return self.__read_engine.pool.status()

  @property
  def writer_state(self) -> WriterState:
    return self.__writer_state

  @property
  def writer_task(self) -> Task[None] | None:
    return self.__writer_task

  @property
  def writer_failure(self) -> WriterFailedError | None:
    return self.__writer_failure

  def register_writer_failure_wakeup(self, wakeup: Event) -> None:
    """Wake saving owners immediately on an existing or future terminal failure."""
    self.__writer_failure_wakeups.add(wakeup)
    if self.__writer_failure is not None:
      wakeup.set()

  def unregister_writer_failure_wakeup(self, wakeup: Event) -> None:
    self.__writer_failure_wakeups.discard(wakeup)

  @contextmanager
  def bind_write_scope(self, scope: WriteScope) -> Generator[None]:
    """Attribute writes admitted in this producer context to scope until the producer exits."""
    # token restores the producer's previous context even when DNS or admission is cancelled.
    token = self.__write_scope.set(scope)
    try:
      yield
    finally:
      self.__write_scope.reset(token)

  async def wait_for_write_scope(self, scope: WriteScope) -> None:
    """After scope's producers exit, wait until its admitted queue items cannot write again.

    Cancelling this wait leaves the writer and the admitted items under database ownership.
    """
    if scope.outstanding:
      await scope.settled.wait()

  @property
  def pending_count(self) -> int:
    """Count admitted commands that have not been positively committed."""
    return self.db_save_queue.qsize() + len(self.__pending_batch)

  def writer_counts(self) -> dict[str, int]:
    """Report retained commands and observers without inspecting their payloads."""
    return {
      'queued': self.db_save_queue.qsize(),
      'batch': len(self.__pending_batch),
      'registered': len(self.__commands),
      'observed': len(self.__observations),
      'unknown': self.__unknown_count,
    }

  def read_pool_counts(self) -> dict[str, int]:
    """Report read connection counts without checking out a connection."""
    # pool owns the read connections. The NullPool writer is outside these counts.
    pool = self.__read_engine.pool
    if not isinstance(pool, AsyncAdaptedQueuePool):
      return {}
    return {'size': pool.size(), 'idle': pool.checkedin(), 'checked_out': pool.checkedout()}

  @property
  def unknown_count(self) -> int:
    return self.__unknown_count

  #

  @staticmethod
  def __validated_connection_pragmas() -> tuple[tuple[str, int | str], ...]:
    """Normalize fixed SQLite settings before any connection or startup SQL."""
    if not all(
      isinstance(value, str)
      for value in (settings.db_tune_journal_mode, settings.db_tune_temp_store, settings.db_tune_synchronous)
    ):
      raise DatabaseConfigurationError('Invalid SQLite connection mode')
    journal_mode = settings.db_tune_journal_mode.strip().upper()
    if journal_mode not in {'DELETE', 'TRUNCATE', 'PERSIST', 'MEMORY', 'WAL'}:
      raise DatabaseConfigurationError('Unsupported SQLite journal mode')
    temp_modes = {'DEFAULT': 0, 'FILE': 1, 'MEMORY': 2, '0': 0, '1': 1, '2': 2}
    sync_modes = {'OFF': 0, 'NORMAL': 1, 'FULL': 2, 'EXTRA': 3, '0': 0, '1': 1, '2': 2, '3': 3}
    temp_store = temp_modes.get(settings.db_tune_temp_store.strip().upper())
    synchronous = sync_modes.get(settings.db_tune_synchronous.strip().upper())
    if temp_store is None or synchronous is None:
      raise DatabaseConfigurationError('Unsupported SQLite connection mode')
    integers = (
      ('busy_timeout', settings.db_tune_busy_timeout, 0, 2**31 - 1),
      ('mmap_size', settings.db_tune_mmap_size, -(2**63), 2**63 - 1),
      ('cache_size', settings.db_tune_cache_size, -(2**31), 2**31 - 1),
      ('wal_autocheckpoint', settings.db_tune_wal_autocheckpoint, 0, 2**31 - 1),
    )
    for _, value, minimum, maximum in integers:
      if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise DatabaseConfigurationError('Invalid SQLite connection setting')
    # Timeout precedes lock-sensitive journal setup; all values below are validated.
    return (
      ('busy_timeout', settings.db_tune_busy_timeout),
      ('foreign_keys', 1),
      ('journal_mode', journal_mode.lower()),
      ('temp_store', temp_store),
      ('mmap_size', max(-1, settings.db_tune_mmap_size)),
      ('cache_size', settings.db_tune_cache_size),
      ('wal_autocheckpoint', settings.db_tune_wal_autocheckpoint),
      ('synchronous', synchronous),
    )

  def __configure_connection(self, dbapi_connection: Any, connection_record: Any) -> None:
    """Configure and verify each fresh physical connection outside transactions."""
    try:
      cursor = dbapi_connection.cursor()
      try:
        for name, expected in self.__connection_pragmas:
          effective_expected = expected
          if name == 'mmap_size' and isinstance(expected, int) and expected < 0:
            # A negative request restores the fresh connection's platform default.
            cursor.execute('PRAGMA mmap_size')
            initial = cursor.fetchone()
            if initial is None or not isinstance(initial[0], int) or initial[0] < 0:
              raise DatabaseConfigurationError('SQLite mapping default is unavailable')
            effective_expected = initial[0]
          cursor.execute(f'PRAGMA {name}={expected}')
          cursor.execute(f'PRAGMA {name}')
          row = cursor.fetchone()
          if row is None:
            raise DatabaseConfigurationError('SQLite connection setting is unavailable')
          actual = row[0]
          if (
            name == 'mmap_size'
            and isinstance(actual, int)
            and isinstance(effective_expected, int)
            and 0 <= actual < effective_expected
          ):
            # SQLite may cap mappings, including disabling them in its build.
            logger.debug(f'SQLite mmap_size capped to {actual} bytes')
          elif actual != effective_expected:
            raise DatabaseConfigurationError('SQLite connection setting could not be established')
      finally:
        cursor.close()
    except Exception as err:
      raise DatabaseConfigurationError('Cannot configure SQLite connection') from err

  @staticmethod
  def __observe_execute(cursor: Any, statement: str, parameters: Any, context: Any) -> None:
    # Returning None leaves dialect execution untouched, including insertmanyvalues.
    with suppress(Exception, CancelledError):
      observe_writer_sql_dispatch('execute', 1)

  @staticmethod
  def __observe_executemany(cursor: Any, statement: str, parameters: Sequence[Any], context: Any) -> None:
    with suppress(Exception, CancelledError):
      observe_writer_sql_dispatch('executemany', len(parameters))

  @staticmethod
  def __observe_execute_no_params(cursor: Any, statement: str, context: Any) -> None:
    with suppress(Exception, CancelledError):
      observe_writer_sql_dispatch('execute_no_params', 1)

  async def __create_tables(self: Self) -> None:
    """Initialize schema, migrations, imported data and defaults atomically."""
    self.__initialization_failed = False
    # NullPool closes this dedicated connection, including its temporary FK mode.
    async with self.__write_engine.connect() as conn:
      try:
        await conn.execute(text('PRAGMA foreign_keys=OFF'))
        if (await conn.execute(text('PRAGMA foreign_keys'))).scalar_one() != 0:
          raise DatabaseWriteError('Cannot configure schema initialization')
        # Driver legacy transaction control does not begin transactions for DDL.
        await conn.execute(text('BEGIN IMMEDIATE'))
        original_schema = {
          row.name: (row.type, row.sql)
          for row in (
            await conn.execute(text("SELECT name, type, sql FROM sqlite_master WHERE type IN ('table', 'view')"))
          )
        }
        applied = (
          await self.__get_all_applied_migrations(conn) if MigrationsDbo.__tablename__ in original_schema else []
        )
        completed = {migration.name for migration in applied if migration.applied_at is not None}
        legacy_counts, remap_default_domain = await self.__startup_legacy_preflight(conn, original_schema, completed)
        await conn.run_sync(MigrationsDbo.metadata.create_all)
        migrations_processed = await self.__main_migrations(
          conn,
          completed=completed,
          legacy_counts=legacy_counts,
          remap_default_domain=remap_default_domain,
        )
        if not (await conn.execute(select(DnsServersDbo.id).where(DnsServersDbo.id == 0))).first():
          await conn.execute(
            insert(DnsServersDbo).values(id=0, server='1.1.1.1', description='Cloudflare DNS - Default')
          )
        if not (await conn.execute(select(DomainsDbo.id).where(DomainsDbo.id == 0))).first():
          await conn.execute(
            insert(DomainsDbo).values(
              id=0, resolved=True, name='default', ros_comment='Default Domain', last_resolved_at=func.now()
            )
          )
        if migrations_processed:
          await self.__check_startup_foreign_keys(conn)
          await validate_support_state(conn)
        await conn.commit()
      except BaseException:
        self.__initialization_failed = True
        # Release rolls back pre-commit failures; commit errors can have unknown outcomes.
        logger.error('Database schema initialization failed')
        raise

  @staticmethod
  def __startup_identifier(name: str) -> str:
    """Quote an internal SQLite identifier independently of engine formatting."""
    return '"' + name.replace('"', '""') + '"'

  @staticmethod
  def __startup_sql_tokens(sql: str) -> list[str]:
    """Compare conservative DDL signatures without changing string literals."""
    tokens = findall(r"'(?:''|[^'])*'|\"(?:\"\"|[^\"])*\"|\w+|[^\s]", sql)
    return [token if token.startswith("'") else token.lower() for token in tokens]

  @staticmethod
  def __legacy_targets() -> dict[str, str]:
    return {
      'dns_servers': DnsServersDbo.__tablename__,
      'ros_configs': RosConfigsDbo.__tablename__,
      'domains_lists': DomainsListsDbo.__tablename__,
      'ip_lists': IpsListsDbo.__tablename__,
      'domains': DomainsDbo.__tablename__,
      'ip_records': IpRecordsDbo.__tablename__,
    }

  async def __compatible_current_table(self, conn: AsyncConnection, name: str, sql: str | None) -> bool:
    """Check exact target DDL and unique indexes during pending legacy preflight.

    conn is the startup transaction, name is a fixed mapped target, and sql is
    its captured DDL. Only the domains table also accepts its exact prior DDL
    without the nullable attempt column; all other constraints remain mandatory.
    Completed imports skip this preflight through their existing history path.
    """
    if name == IpRecordsDbo.__tablename__:
      try:
        await ip_schema_kind(conn, allow_missing_gateway=True)
      except RuntimeError:
        return False
      return True
    # table supplies the current mapped DDL; expected_tokens preserves every constraint.
    table = MigrationsDbo.metadata.tables[name]
    expected_tokens = self.__startup_sql_tokens(str(CreateTable(table).compile(dialect=conn.dialect)))
    # accepted_tokens allows only exact current DDL, plus the single known prior domains shape.
    accepted_tokens = [expected_tokens]
    if name == DomainsDbo.__tablename__:
      # previous_tokens removes precisely the new nullable column's three-token declaration.
      previous_tokens = expected_tokens.copy()
      # attempt_position locates that known declaration in the freshly compiled current DDL.
      attempt_position = previous_tokens.index('last_attempt_at')
      if previous_tokens[attempt_position : attempt_position + 3] != ['last_attempt_at', 'timestamp', ',']:
        return False
      del previous_tokens[attempt_position : attempt_position + 3]
      accepted_tokens.append(previous_tokens)
    if sql is None or self.__startup_sql_tokens(sql) not in accepted_tokens:
      return False
    # expected_unique_indexes contains compiled unique-index signatures; index is each mapped index.
    expected_unique_indexes = {
      tuple(self.__startup_sql_tokens(str(CreateIndex(index).compile(dialect=conn.dialect))))
      for index in table.indexes
      if index.unique
    }
    # indexes lists actual uniqueness sources; actual_unique_indexes collects explicit index DDL.
    indexes = (
      await conn.execute(text('SELECT name, origin FROM pragma_index_list(:name) WHERE "unique" = 1'), {'name': name})
    ).all()
    actual_unique_indexes = set()
    # index is now each physical unique index; index_sql is its captured SQLite DDL.
    for index in indexes:
      if index.origin == 'u':
        # Inline UNIQUE constraints are already covered by the exact table DDL.
        continue
      index_sql = (
        await conn.execute(
          text("SELECT sql FROM sqlite_master WHERE type = 'index' AND name = :name"), {'name': index.name}
        )
      ).scalar_one()
      if index_sql is None:
        return False
      actual_unique_indexes.add(tuple(self.__startup_sql_tokens(index_sql)))
    return actual_unique_indexes == expected_unique_indexes

  async def __startup_legacy_preflight(
    self,
    conn: AsyncConnection,
    original_schema: dict[str, tuple[str, str | None]],
    completed: set[str],
  ) -> tuple[dict[str, int], bool]:
    if LEGACY_IMPORT_MIGRATION in completed:
      return {}, False
    targets = self.__legacy_targets()
    sources = set(LEGACY_BUSINESS_COLUMNS) | {'jobs'}
    present = sources & original_schema.keys()
    overlap = sources & set(targets.values())
    if overlap:
      # Current names alone cannot establish the presence of old source data.
      if present - overlap:
        raise DatabaseWriteError('Legacy source and target tables overlap')
      for name in present:
        kind, sql = original_schema[name]
        if kind != 'table' or not await self.__compatible_current_table(conn, name, sql):
          raise DatabaseWriteError('Overlapping schema cannot be identified safely')
      return {}, False
    if not present:
      return {}, False
    if present != sources or any(original_schema[name][0] != 'table' for name in sources):
      raise DatabaseWriteError('Legacy schema is incomplete or unsupported')
    for name, columns in LEGACY_BUSINESS_COLUMNS.items():
      shape = (await conn.execute(text('SELECT * FROM pragma_table_xinfo(:name)'), {'name': name})).all()
      if {column.name for column in shape} != set(columns) or any(column.hidden for column in shape):
        raise DatabaseWriteError('Legacy business columns are unsupported')
      for column in shape:
        expected_type = (
          'INTEGER'
          if column.name in {'id', 'domain_list_id', 'ip_list_id', 'domain_id', 'resolved', 'addr_type'}
          else 'TIMESTAMP'
          if column.name in {'created_at', 'updated_at'}
          else 'TEXT'
        )
        if column.type.upper() != expected_type or column.pk != (1 if column.name == 'id' else 0):
          raise DatabaseWriteError('Legacy business column format is unsupported')
      # Source identities must remain real integers rather than generated target IDs.
      invalid_ids_query = (
        'SELECT 1 FROM ' + self.__startup_identifier(name) + " WHERE typeof(id) != 'integer' LIMIT 1"  # noqa: S608
      )
      invalid_ids = await conn.execute(text(invalid_ids_query))
      if invalid_ids.first():
        raise DatabaseWriteError('Legacy business identities are unsupported')
    for query in (
      'SELECT 1 FROM domains c WHERE c.domain_list_id IS NOT NULL AND NOT EXISTS '
      '(SELECT 1 FROM domains_lists p WHERE p.id = c.domain_list_id) LIMIT 1',
      'SELECT 1 FROM ip_records c WHERE c.domain_id IS NULL OR NOT EXISTS '
      '(SELECT 1 FROM domains p WHERE p.id = c.domain_id) LIMIT 1',
      'SELECT 1 FROM ip_records c WHERE c.ip_list_id IS NOT NULL AND NOT EXISTS '
      '(SELECT 1 FROM ip_lists p WHERE p.id = c.ip_list_id) LIMIT 1',
      'SELECT 1 FROM domains WHERE id = -1 AND domain_list_id IS NOT NULL LIMIT 1',
    ):
      if (await conn.execute(text(query))).first():
        raise DatabaseWriteError('Legacy parent identities are inconsistent')
    for name in ('dns_servers', 'domains'):
      query = 'SELECT count(*) FROM ' + self.__startup_identifier(name) + ' WHERE id IN (-1, 0)'  # noqa: S608
      result = await conn.execute(text(query))
      if result.scalar_one() == 2:
        raise DatabaseWriteError('Legacy default identities conflict')
    affected = sources | set(targets.values())
    triggers = (await conn.execute(text("SELECT tbl_name FROM sqlite_master WHERE type = 'trigger'"))).scalars()
    if any(name in affected for name in triggers):
      raise DatabaseWriteError('Legacy import cannot preserve data with table triggers')
    for name in targets.values():
      if name in original_schema:
        kind, sql = original_schema[name]
        if kind != 'table' or not await self.__compatible_current_table(conn, name, sql):
          raise DatabaseWriteError('Legacy target schema is incompatible')
        if await self.__startup_count(conn, name):
          raise DatabaseWriteError('Legacy import requires empty target tables')
    counts = {name: await self.__startup_count(conn, name) for name in targets}
    remap_default_domain = (await conn.execute(text('SELECT 1 FROM domains WHERE id = -1'))).first() is not None
    return counts, remap_default_domain

  async def __startup_count(self, conn: AsyncConnection, name: str) -> int:
    # The name comes from the fixed source map or ORM metadata and is quoted.
    query = 'SELECT count(*) FROM ' + self.__startup_identifier(name)  # noqa: S608
    result = await conn.execute(text(query))
    return result.scalar_one()

  async def __check_startup_foreign_keys(self, conn: AsyncConnection) -> None:
    for name in (*self.__legacy_targets().values(), IpSupportDbo.__tablename__):
      result = await conn.execute(text('SELECT * FROM pragma_foreign_key_check(:name)'), {'name': name})
      if result.first() is not None:
        raise DatabaseWriteError('Managed database foreign key integrity check failed')

  async def __gateway_effect(self, conn: AsyncConnection) -> bool:
    table = await conn.execute(
      text("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = :name"),
      {'name': IpRecordsDbo.__tablename__},
    )
    if table.first() is None:
      return False
    result = await conn.execute(
      text('SELECT type, "notnull", dflt_value, pk, hidden FROM pragma_table_xinfo(:name) WHERE name = :column'),
      {'name': IpRecordsDbo.__tablename__, 'column': 'use_default_gw'},
    )
    column = result.one_or_none()
    if column is None:
      return False
    default = str(column.dflt_value).strip()
    # SQLite preserves parentheses and quoting in reflected defaults.
    while default.startswith('(') and default.endswith(')'):
      default = default[1:-1].strip()
    if (
      column.type.upper() != 'BOOLEAN'
      or column.notnull != 1
      or column.pk
      or column.hidden
      or default not in {'0', "'0'", '"0"'}
    ):
      raise DatabaseWriteError('Gateway column has an incompatible contract')
    return True

  async def __read_connect(self: Self) -> AsyncSession:
    if not self.__state:
      raise Exception('Database not ready to work')
    return self.__db_read_session()

  async def __write_connect(self: Self) -> AsyncSession:
    if not self.__state:
      raise DatabaseWriteError('Database is not ready for writes')
    # The batch owns this session, including connection failures and cancellation.
    return self.__db_write_session()

  async def setup(self: Self) -> None:
    """Initialize storage before starting the owned writer task."""
    if self.__writer_state == WriterState.RUNNING:
      return
    if self.__writer_state in (WriterState.FAILED, WriterState.STOPPING):
      raise WriterClosedError('Database writer cannot be initialized in this state')
    db_session: AsyncSession | None = None
    try:
      await self.__create_tables()
      if self.__initialization_failed:
        raise DatabaseWriteError('Database migrations did not complete')
      db_session = self.__db_read_session()
      result: Result = await db_session.execute(text('SELECT sqlite_version() AS version'))
      logger.info(f'SQLite version="{result.scalar()!s}"')
      await db_session.close()
      db_session = None
    except (Exception, CancelledError) as err:
      if db_session is not None:
        try:
          await db_session.close()
        except Exception, CancelledError:
          self.__session_cleanup_failed = True
          logger.error(
            'Database initialization session cleanup failed',
            exc_info=DatabaseWriteError('Database initialization session cleanup failed'),
          )
      failure = WriterFailedError('Database initialization failed', pending_count=self.pending_count)
      self.__fail_writer(failure)
      if not self.__session_cleanup_failed:
        try:
          await self.__dispose_engines()
        except Exception, CancelledError:
          logger.error(
            'Database initialization engine cleanup failed',
            exc_info=DatabaseWriteError('Database initialization engine cleanup failed'),
          )
      if isinstance(err, CancelledError):
        raise
      raise DatabaseWriteError('Database initialization failed') from err
    self.__state = True
    await self.start_writer()

  async def start_writer(self) -> None:
    """Start one writer after readiness; a failed lifecycle cannot restart."""
    if self.__writer_state == WriterState.RUNNING:
      return
    if self.__writer_state == WriterState.FAILED:
      if self.__writer_failure is not None:
        raise self.__writer_failure
      raise WriterFailedError(
        'Database writer has failed',
        pending_count=self.pending_count,
        unknown_count=self.unknown_count,
        outcome_unknown=bool(self.unknown_count),
      )
    if self.__writer_state == WriterState.STOPPING or not self.__state:
      raise WriterClosedError('Database writer is not ready to start')
    if self.__writer_state == WriterState.STOPPED:
      if self.pending_count or (self.__close_task is not None and not self.__close_task.done()):
        raise WriterClosedError('Database writer has not finished shutdown')
      self.db_save_queue = Queue(maxsize=settings.queue_max_size)
      self.__close_task = None
    self.__writer_state = WriterState.RUNNING
    self.__writer_task = create_task(self.__task_process_commit_db_from_queue(), name='database_writer')
    self.__writer_task.add_done_callback(self.__observe_writer)

  def __observe_writer(self, task: Task[None]) -> None:
    if task.cancelled() or task.exception() is not None:
      self.__fail_writer(
        WriterFailedError(
          'Database writer terminated unexpectedly',
          pending_count=self.pending_count,
          unknown_count=self.unknown_count,
          outcome_unknown=bool(self.unknown_count),
        )
      )

  def __check_admission(self) -> None:
    if self.__writer_state == WriterState.FAILED:
      raise WriterFailedError(
        'Database writer has failed',
        pending_count=self.pending_count,
        unknown_count=self.unknown_count,
        outcome_unknown=bool(self.unknown_count),
      )
    if self.__writer_state not in (WriterState.NEW, WriterState.RUNNING):
      raise WriterClosedError('Database writer is closed', pending_count=self.pending_count)

  def __notify_item(self, item: QueueElementDto, event: str, *, final: bool = False) -> None:
    """Publish the event for a queued item and retire its final metrics when requested.

    The receipt records the outcome independently of observers. An unknown
    outcome keeps the admitted command registered even after its metrics end.
    """
    # outcomes maps the events that carry receipt evidence to their write states.
    outcomes = {
      'confirmed': WriteOutcome.CONFIRMED,
      'known_not_committed': WriteOutcome.KNOWN_NOT_COMMITTED,
      'not_admitted': WriteOutcome.KNOWN_NOT_COMMITTED,
      'unknown': WriteOutcome.PROVISIONAL_UNKNOWN,
      'final_unknown': WriteOutcome.FINAL_UNKNOWN,
    }
    if event in outcomes:
      item.receipt.set_outcome(outcomes[event])
    if item.receipt.outcome in (WriteOutcome.CONFIRMED, WriteOutcome.KNOWN_NOT_COMMITTED):
      self.__commands.pop(id(item), None)
    # observation records optional metrics for this command.
    for observation in item.observations:
      notify_observation(observation, event, perf_counter())
    if final:
      if item.target == TargetAction.DOMAINS_LISTS_IMPORT and item.receipt.admitted:
        item.elements[0].close()
      if self.__observations.pop(id(item), None) is not None and not self.__observations:
        self.__observations.clear()
      item.observations = ()

  def __notify_batch(self, items: list[QueueElementDto], event: str, *, final: bool = False) -> None:
    for item in items:
      self.__notify_item(item, event, final=final)

  def __admitted(self, item: QueueElementDto) -> None:
    """Record queue admission and attribute the item before the writer can dequeue it."""
    item.admitted_at = perf_counter()
    self.__commands[id(item)] = item
    # scope is the pass identity captured by this admission, including CNAME helper writes.
    scope = self.__write_scope.get()
    if scope is not None:
      item.write_scope = scope
      scope.outstanding += 1
      scope.settled.clear()
    item.receipt.mark_admitted()
    if item.observations:
      self.__observations[id(item)] = item
    self.__notify_item(item, 'admitted')

  @staticmethod
  def __retire_scope(item: QueueElementDto) -> None:
    """Release this item's scope contribution once its physical write work has ended."""
    # scope is detached once so repeated writer-failure notifications cannot retire an item twice.
    scope = item.write_scope
    if scope is not None:
      item.write_scope = None
      scope.outstanding -= 1
      if not scope.outstanding:
        scope.settled.set()

  async def __put_write(self, item: QueueElementDto) -> None:
    started = perf_counter()
    outcome = 'rejected'
    self.__notify_item(item, 'admission_started')
    try:
      self.__check_admission()
      try:
        await self.db_save_queue.put(item)
      except QueueShutDown:
        self.__check_admission()
        raise WriterClosedError('Database writer queue is closed') from None
      self.__admitted(item)
      outcome = 'admitted'
    except CancelledError:
      outcome = 'cancelled'
      raise
    finally:
      if outcome != 'admitted':
        self.__notify_item(item, 'not_admitted', final=True)
      observe_duration(queue_duration, started, queue='writer', phase='admission', outcome=outcome)

  def __put_write_nowait(self, item: QueueElementDto) -> None:
    started = perf_counter()
    outcome = 'rejected'
    self.__notify_item(item, 'admission_started')
    try:
      self.__check_admission()
      try:
        self.db_save_queue.put_nowait(item)
      except QueueShutDown:
        self.__check_admission()
        raise WriterClosedError('Database writer queue is closed') from None
      self.__admitted(item)
      outcome = 'admitted'
    finally:
      if outcome != 'admitted':
        self.__notify_item(item, 'not_admitted', final=True)
      observe_duration(queue_duration, started, queue='writer', phase='admission', outcome=outcome)

  def __fail_writer(self, failure: WriterFailedError) -> None:
    """Stop future writes and release scopes whose remaining items cannot reach SQLite.

    A batch already on its way to SQLite remains fenced until its task finishes
    with native completion evidence. Queue entries outside that batch cannot run.
    """
    self.__writer_state = WriterState.FAILED
    if self.__writer_failure is None:
      self.__writer_failure = failure
    self.db_save_queue.shutdown(immediate=False)
    # active contains command identities still owned by the shielded batch task.
    # item is the command examined in each pending or admitted collection below.
    active = (
      {id(item) for item in self.__pending_batch}
      if self.__batch_task is not None and not self.__batch_task.done()
      else set()
    )
    # fenced also retains a finished batch when an attempt lacked native completion evidence.
    fenced = {id(item) for item in self.__pending_batch} if self.__batch_quiescence_unproven else active
    if not fenced:
      for item in self.__pending_batch:
        self.__retire_scope(item)
    # observations contains optional listeners from the failed lifecycle; observation is one listener.
    observations = tuple(observation for item in self.__observations.values() for observation in item.observations)
    # key is the admitted command identity; wakeup notifies a registered lifecycle listener.
    for key, item in tuple(self.__commands.items()):
      if key not in fenced:
        self.__retire_scope(item)
      if key in active:
        self.__notify_item(item, 'unknown')
      elif item.receipt.outcome != WriteOutcome.FINAL_UNKNOWN:
        self.__notify_item(item, 'known_not_committed', final=True)
    for wakeup in tuple(self.__writer_failure_wakeups):
      wakeup.set()
    self.__failure_summaries.update(persistence_summaries(observations))
    logger.error(f'Database writer failed; pending={self.pending_count}, unknown={self.unknown_count}')

  async def __dispose_engines(self) -> None:
    try:
      await self.__read_engine.dispose()
    finally:
      await self.__write_engine.dispose()

  async def __finish_close(self) -> None:
    try:
      if self.__writer_task is not None:
        try:
          await self.__writer_task
        except CancelledError:
          if self.__writer_failure is None:
            self.__fail_writer(
              WriterFailedError(
                'Database writer was cancelled',
                pending_count=self.pending_count,
                unknown_count=self.unknown_count,
              )
            )
      if self.__writer_failure is None:
        if self.pending_count:
          self.__fail_writer(
            WriterFailedError(
              'Database writer stopped with pending commands',
              pending_count=self.pending_count,
            )
          )
        else:
          await self.db_save_queue.join()
      if self.__writer_failure is not None:
        raise self.__writer_failure
    finally:
      # A cancelled caller must not dispose an engine still used by the writer.
      if not self.__session_cleanup_failed:
        try:
          await self.__dispose_engines()
        except Exception:
          failure = WriterFailedError(
            'Database engine cleanup failed',
            pending_count=self.pending_count,
          )
          logger.error('Database engine cleanup failed', exc_info=failure)
          self.__fail_writer(failure)
      if self.__writer_failure is None:
        self.__writer_state = WriterState.STOPPED

  @staticmethod
  def __observe_close(task: Task[None]) -> None:
    if not task.cancelled():
      task.exception()

  async def close(self, timeout: float | None = None) -> None:
    """Stop admission, drain accepted writes and release idle engines.

    A timeout reports failure immediately while the owned task finishes native
    work and cleanup. It does not imply that in-memory commands are durable.
    """
    if self.__close_task is None:
      if self.__writer_state == WriterState.NEW and self.pending_count and self.__state:
        await self.start_writer()
      if self.__writer_state != WriterState.FAILED:
        self.__writer_state = WriterState.STOPPING
      self.db_save_queue.shutdown(immediate=False)
      self.__close_task = create_task(self.__finish_close(), name='database_close')
      self.__close_task.add_done_callback(self.__observe_close)
    try:
      await wait_for(
        shield(self.__close_task),
        timeout=settings.db_shutdown_timeout if timeout is None else timeout,
      )
    except (TimeoutError, CancelledError) as err:
      if self.__batch_task is not None and not self.__batch_task.done():
        self.__unknown_count = len(self.__pending_batch)
      failure = DatabaseShutdownError(
        'Database shutdown did not confirm a complete drain',
        pending_count=self.pending_count,
        unknown_count=self.unknown_count,
        outcome_unknown=bool(self.unknown_count),
      )
      self.__fail_writer(failure)
      if self.__writer_task is not None and not self.__writer_task.done():
        self.__writer_task.cancel()
      raise failure from err
    if self.__writer_failure is not None:
      raise self.__writer_failure

  async def wait_closed_cleanup(self) -> None:
    """Await retained native cleanup without another shutdown deadline or admission."""
    if self.__close_task is not None:
      await shield(self.__close_task)
    elif self.__batch_task is not None:
      await shield(self.__batch_task)
    if self.__writer_failure is not None:
      raise self.__writer_failure

  # Migrations

  async def __get_migrations_files(self: Self) -> list[Path]:
    logger.debug('Try get migrations files ...')
    migration_files: list[Path] = []
    try:
      for file_path in self.__migrations_path.glob('*.py'):
        if file_path.name != '__init__.py' and not file_path.name.startswith('__pycache__'):
          migration_files.append(file_path)
      migration_files.sort(key=lambda x: x.name)
      logger.debug(f'{migration_files=}')
      return migration_files
    except Exception as err:
      raise err

  async def __get_all_applied_migrations(self: Self, conn: AsyncConnection) -> list[MigrationsDto]:
    migrations = cast(Sequence[Row[int, str, str, datetime]], await MigrationsDbo.get_all(conn=conn))
    return [
      MigrationsDto(id=migration[0], name=migration[1], checksum=migration[2], applied_at=migration[3])
      for migration in migrations
    ]

  async def __run_migration(self: Self, migration_file: Path, conn: AsyncConnection) -> bool:
    spec: ModuleSpec | None = spec_from_file_location(name=migration_file.stem, location=migration_file)
    if spec is None or spec.loader is None:
      raise DatabaseWriteError('Migration module cannot be loaded')
    migration_module: ModuleType = module_from_spec(spec=spec)
    spec.loader.exec_module(module=migration_module)
    if hasattr(migration_module, 'upgrade'):
      await migration_module.upgrade(conn=conn)
    if hasattr(migration_module, 'downgrade'):
      await migration_module.downgrade(conn=conn)
    return True

  async def __main_migrations(
    self,
    conn: AsyncConnection,
    *,
    completed: set[str],
    legacy_counts: dict[str, int],
    remap_default_domain: bool,
  ) -> bool:
    """Apply and stamp pending migrations; report whether any were processed."""
    migrations_processed = False
    migration_files = await self.__get_migrations_files()
    if legacy_counts and LEGACY_IMPORT_MIGRATION not in {migration.name for migration in migration_files}:
      raise DatabaseWriteError('Legacy import migration is unavailable')
    for migration in migration_files:
      if migration.name in completed:
        continue
      checksum = calculate_checksum(file_path=migration)
      expected_checksum = STARTUP_MIGRATION_CHECKSUMS.get(migration.name)
      if expected_checksum is not None and checksum != expected_checksum:
        raise DatabaseWriteError('Known startup migration source has changed')
      if migration.name == LEGACY_IMPORT_MIGRATION:
        if legacy_counts:
          await self.__run_migration(migration_file=migration, conn=conn)
          if remap_default_domain:
            await conn.execute(
              update(IpRecordsDbo).where(IpRecordsDbo.domain_id == -1).values(domain_id=0, updated_at=None)
            )
          for source, target in self.__legacy_targets().items():
            if await self.__startup_count(conn, target) != legacy_counts[source]:
              raise DatabaseWriteError('Legacy import did not preserve every business row')
          await self.__check_startup_foreign_keys(conn)
      elif migration.name == GATEWAY_MIGRATION:
        if not await self.__gateway_effect(conn):
          await self.__run_migration(migration_file=migration, conn=conn)
        if not await self.__gateway_effect(conn):
          raise DatabaseWriteError('Gateway migration did not establish its column')
      else:
        await self.__run_migration(migration_file=migration, conn=conn)
      await conn.execute(
        insert(MigrationsDbo).values(
          name=migration.name,
          checksum=checksum,
          applied_at=datetime.now(UTC),
        )
      )
      migrations_processed = True
    return migrations_processed

  # DNS servers

  async def get_all_dns_servers(
    self: Self,
    before_time: float,
    limit: int,
    offset: int,
    start_date: str | None = None,
    end_date: str | None = None,
    default: bool | None = None,
    search_text: str | None = None,
  ) -> DnsPayloadResp:
    logger.debug('Try get all DNS servers ...')
    logger.debug(f'{limit=}, {offset=}, {start_date=}, {end_date=}, {default=}, {search_text=}')
    payload: list[DnsElementResp] = []
    db_session: AsyncSession | None = None
    try:
      db_session = await self.__read_connect()
      #
      total: int = await DnsServersDbo.get_total(db_session=db_session)
      if total > 0:
        dns_servers: Sequence[Row[int, str | None, str | None, str | None, datetime, datetime | None]] = cast(
          Sequence[Row[int, str | None, str | None, str | None, datetime, datetime | None]],
          await DnsServersDbo.get_all(
            db_session=db_session,
            limit=limit,
            offset=offset,
            start_date=start_date,
            end_date=end_date,
            default=default,
            search_text=search_text,
          ),
        )
        #
        for server in dns_servers:
          payload.append(
            DnsElementResp(
              id=server[0],
              server=server[1],
              doh_server=server[2],
              description=server[3],
              created_at=server[4].timestamp(),
              created_at_hum=server[4].strftime('%Y-%m-%d %H:%M:%S'),
              updated_at=None if server[5] is None else cast(datetime, server[5]).timestamp(),
              updated_at_hum=None if server[5] is None else cast(datetime, server[5]).strftime('%Y-%m-%d %H:%M:%S'),
            )
          )
      return DnsPayloadResp(
        limit=limit, offset=offset, total=total, count=len(payload), duration=monotonic() - before_time, payload=payload
      )
    except Exception as err:
      logger.error(f'Try get all DNS servers failed : {err}', exc_info=True)
      if db_session is not None:
        await db_session.rollback()
      return DnsPayloadResp(
        limit=limit, offset=offset, total=0, count=0, duration=monotonic() - before_time, payload=payload
      )
    finally:
      if db_session is not None:
        await db_session.close()

  async def get_dns_server_on_id(self: Self, id: int) -> DnsElementResp | None:
    logger.debug(f'Try get DNS server on ID={id} ...')
    db_session: AsyncSession | None = None
    try:
      db_session = await self.__read_connect()
      dns_server: Row[int, str | None, str | None, str | None, datetime, datetime | None] | None = cast(
        Row[int, str | None, str | None, str | None, datetime, datetime | None] | None,
        await DnsServersDbo.get_on_id(db_session=db_session, id=id),
      )
      if dns_server is not None:
        return DnsElementResp(
          id=dns_server[0],
          server=dns_server[1],
          doh_server=dns_server[2],
          description=dns_server[3],
          created_at=dns_server[4].timestamp(),
          created_at_hum=dns_server[4].strftime('%Y-%m-%d %H:%M:%S'),
          updated_at=None if dns_server[5] is None else cast(datetime, dns_server[5]).timestamp(),
          updated_at_hum=None if dns_server[5] is None else cast(datetime, dns_server[5]).strftime('%Y-%m-%d %H:%M:%S'),
        )
      return None
    except Exception as err:
      logger.error(f'Try get DNS server on ID={id} failed : {err}', exc_info=True)
      if db_session is not None:
        await db_session.rollback()
      return None
    finally:
      if db_session is not None:
        await db_session.close()

  async def put_add_dns_servers_to_queue(self: Self, dns_servers: list[DnsPostElementReq]) -> None:
    logger.debug('Try send DNS servers to Queue ...')
    try:
      dns_server_element: QueueElementDto = QueueElementDto(target=TargetAction.DNS_SERVERS_ADD, elements=dns_servers)
      await self.__put_write(item=dns_server_element)
    except DatabaseWriteError:
      raise
    except QueueFull:
      logger.error(f'Queue is full for try send DNS servers {dns_servers=} to Queue')
    except Exception as err:
      logger.error(f'Unexpected error - Try send DNS servers to Queue : {err}', exc_info=True)

  async def put_delete_dns_servers_to_queue(self: Self, id: int | None = None) -> None:
    logger.debug('Try send deleted DNS servers to Queue ...')
    try:
      if id is not None:
        logger.debug(f'Once DNS server delete {id=}')
        dns_server_element: QueueElementDto = QueueElementDto(target=TargetAction.DNS_SERVERS_DELETE, elements=[id])
      else:
        dns_server_element: QueueElementDto = QueueElementDto(target=TargetAction.DNS_SERVERS_DELETE_ALL, elements=[])
      await self.__put_write(item=dns_server_element)
    except DatabaseWriteError:
      raise
    except QueueFull:
      logger.error('Queue is full for try send deleted DNS servers to Queue')
    except Exception as err:
      logger.error(f'Unexpected error - Try send deleted DNS servers to Queue : {err}', exc_info=True)

  async def get_dns_servers_for_resolve(self: Self) -> tuple[list[DnsServerDto], list[DnsServerDto]]:
    """Read custom-or-default DNS from one committed query, closing before return."""
    try:
      async with await self.__read_connect() as db_session:
        try:
          rows = await DnsServersDbo.get_all_for_resolve(db_session=db_session)
          servers = (
            [DnsServerDto(server=cast(str, row[0]), id=row[3]) for row in rows if row[2] == DnsServerType.DEFAULT],
            [DnsServerDto(server=cast(str, row[1]), id=row[3]) for row in rows if row[2] == DnsServerType.DOH],
          )
          if not any(servers):
            raise DnsConfigurationReadError('Cannot read DNS configuration')
          return servers
        except Exception:
          await db_session.rollback()
          raise
    except Exception as err:
      logger.error('DNS configuration read failed')
      raise DnsConfigurationReadError('Cannot read DNS configuration') from err

  # Domains Lists

  async def get_all_domains_lists(
    self: Self,
    before_time: float,
    limit: int,
    offset: int,
    start_date: str | None = None,
    end_date: str | None = None,
    search_text: str | None = None,
    attempts: int | None = None,
  ) -> DomainsListsPayloadResp:
    logger.debug('Try get all Domains lists ...')
    logger.debug(f'{limit=}, {offset=}, {start_date=}, {end_date=}, {search_text=}')
    payload: list[DomainsListElementResp] = []
    db_session: AsyncSession | None = None
    try:
      db_session = await self.__read_connect()
      total: int = await DomainsListsDbo.get_total(db_session=db_session)
      if total > 0:
        domains_lists: Sequence[Row[int, str, str, str | None, str | None, int, datetime, datetime | None]] = cast(
          Sequence[Row[int, str, str, str | None, str | None, int, datetime, datetime | None]],
          await DomainsListsDbo.get_all(
            db_session=db_session,
            limit=limit,
            offset=offset,
            start_date=start_date,
            end_date=end_date,
            search_text=search_text,
            attempts=attempts,
          ),
        )
        #
        for list in domains_lists:
          elements_count: int = await DomainsDbo.get_total_on_domains_list(
            db_session=db_session, domains_list_id=list[0]
          )
          payload.append(
            DomainsListElementResp(
              id=list[0],
              name=list[1],
              url=list[2],
              description=list[3],
              hash=list[4],
              attempts=list[5],
              elements_count=elements_count,
              created_at=list[6].timestamp(),
              created_at_hum=list[6].strftime('%Y-%m-%d %H:%M:%S'),
              updated_at=None if list[7] is None else cast(datetime, list[7]).timestamp(),
              updated_at_hum=None if list[7] is None else cast(datetime, list[7]).strftime('%Y-%m-%d %H:%M:%S'),
            )
          )
      return DomainsListsPayloadResp(
        limit=limit, offset=offset, total=total, count=len(payload), duration=monotonic() - before_time, payload=payload
      )
    except Exception as err:
      logger.error(f'Try get all Domains lists failed : {err}', exc_info=True)
      if db_session is not None:
        await db_session.rollback()
      return DomainsListsPayloadResp(
        limit=limit, offset=offset, total=0, count=0, duration=monotonic() - before_time, payload=payload
      )
    finally:
      if db_session is not None:
        await db_session.close()

  async def get_domains_list_on_id(self: Self, id: int) -> DomainsListElementResp | None:
    logger.debug(f'Try get Domains list on ID={id} ...')
    db_session: AsyncSession | None = None
    try:
      db_session = await self.__read_connect()
      domains_list: Row[int, str, str, str | None, str | None, int, datetime, datetime | None] | None = cast(
        Row[int, str, str, str | None, str | None, int, datetime, datetime | None] | None,
        await DomainsListsDbo.get_on_id(db_session=db_session, id=id),
      )
      if domains_list is not None:
        elements_count: int = await DomainsDbo.get_total_on_domains_list(db_session=db_session, domains_list_id=id)
        return DomainsListElementResp(
          id=domains_list[0],
          name=domains_list[1],
          url=domains_list[2],
          description=domains_list[3],
          hash=domains_list[4],
          attempts=domains_list[5],
          elements_count=elements_count,
          created_at=domains_list[6].timestamp(),
          created_at_hum=domains_list[6].strftime('%Y-%m-%d %H:%M:%S'),
          updated_at=None if domains_list[7] is None else cast(datetime, domains_list[7]).timestamp(),
          updated_at_hum=None
          if domains_list[7] is None
          else cast(datetime, domains_list[7]).strftime('%Y-%m-%d %H:%M:%S'),
        )
      return None
    except Exception as err:
      logger.error(f'Try get Domains list on ID={id} failed : {err}', exc_info=True)
      if db_session is not None:
        await db_session.rollback()
      return None
    finally:
      if db_session is not None:
        await db_session.close()

  async def put_add_domains_lists_to_queue(self: Self, domains_lists: list[DomainsListsPostElementReq]) -> None:
    logger.debug('Try send Domains lists to Queue ...')
    try:
      domains_lists_element: QueueElementDto = QueueElementDto(
        target=TargetAction.DOMAINS_LISTS_ADD, elements=domains_lists
      )
      await self.__put_write(item=domains_lists_element)
    except DatabaseWriteError:
      raise
    except QueueFull:
      logger.error(f'Queue is full for try send domains lists {domains_lists=} to Queue')
    except Exception as err:
      logger.error(f'Unexpected error - Try send domains lists to Queue : {err}', exc_info=True)

  async def put_delete_domains_list_to_queue(self: Self, id: int | None = None) -> None:
    logger.debug('Try send deleted Domains list to Queue ...')
    try:
      if id is not None:
        logger.debug(f'One Domains list delete {id=}')
        domains_list_element: QueueElementDto = QueueElementDto(target=TargetAction.DOMAINS_LISTS_DELETE, elements=[id])
      else:
        domains_list_element: QueueElementDto = QueueElementDto(
          target=TargetAction.DOMAINS_LISTS_DELETE_ALL, elements=[]
        )
      await self.__put_write(item=domains_list_element)
    except DatabaseWriteError:
      raise
    except QueueFull:
      logger.error('Queue is full for try send deleted Domains list to Queue')
    except Exception as err:
      logger.error(f'Unexpected error - Try send deleted Domains list to Queue : {err}', exc_info=True)

  async def update_domains_lists(self: Self, domains_lists: list[DomainsListDto]) -> None:
    logger.debug('Try send update Domains lists to Queue ...')
    try:
      logger.debug(f'One Domains lists update {domains_lists=}')
      domains_list_element: QueueElementDto = QueueElementDto(
        target=TargetAction.DOMAINS_LISTS_UPDATE, elements=domains_lists
      )
      await self.__put_write(item=domains_list_element)
    except DatabaseWriteError:
      raise
    except QueueFull:
      logger.error('Queue is full for try send update Domains lists to Queue')
    except Exception as err:
      logger.error(f'Unexpected error - Try send update Domains lists to Queue : {err}', exc_info=True)

  # Domains

  async def get_all_domains(
    self: Self,
    before_time: float,
    limit: int,
    offset: int,
    resolved: bool | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
    default: bool | None = None,
    search_text: str | None = None,
    unprocessed: bool = False,
  ) -> DomainsPayloadResp:
    """Convert a filtered domain page to the shared list/search HTTP response.

    before_time supplies duration timing; limit and offset bound the page.
    resolved, start_date, end_date, default and search_text are passed to the
    mapped read. unprocessed=True adds the undated positive-ID subset; false
    adds no filter. All filters apply together. Dates retain their existing conversion.
    A read error keeps the established empty-response behavior and closes the session.
    """
    logger.debug('Try get all Domains ...')
    logger.debug(f'{limit=}, {offset=}, {start_date=}, {end_date=}, {search_text=}')
    # payload accumulates response rows; query_total counts matches before page bounds.
    payload: list[DomainElementResp] = []
    query_total = 0
    # db_session owns all page and supported-address reads until the response is detached.
    db_session: AsyncSession | None = None
    try:
      db_session = await self.__read_connect()
      # total and resolved_count retain the established global domain statistics.
      total: int = await DomainsDbo.get_total(db_session=db_session)
      resolved_count: int = await DomainsDbo.get_total_resolved(db_session=db_session)
      if total > 0:
        # domains_and_query bundles the detached page with its full filtered count.
        domains_and_query = await DomainsDbo.get_all(
          db_session=db_session,
          limit=limit,
          offset=offset,
          resolved=resolved,
          start_date=start_date,
          end_date=end_date,
          default=default,
          search_text=search_text,
          unprocessed=unprocessed,
        )
        # domains is the selected page, while query_total records its unpaginated size.
        domains = domains_and_query[0]
        query_total: int = domains_and_query[1]
        # ips_by_domain loads supported addresses once; domain is each row whose ID is requested.
        ips_by_domain = await IpRecordsDbo.get_ips_on_domain_ids(
          db_session=db_session, domain_ids=[domain[0] for domain in domains]
        )
        # ip_addr_v4 and ip_addr_v6 are the supported address lists for the current domain.
        for domain in domains:
          ip_addr_v4, ip_addr_v6 = ips_by_domain[domain[0]]
          payload.append(
            DomainElementResp(
              id=domain[0],
              domains_list_id=domain[1],
              resolved=domain[2],
              name=domain[3],
              ros_comment=domain[4],
              ips_v4=ip_addr_v4 if len(ip_addr_v4) > 0 else None,
              ips_v6=ip_addr_v6 if len(ip_addr_v6) > 0 else None,
              created_at=domain[5].timestamp(),
              created_at_hum=domain[5].strftime('%Y-%m-%d %H:%M:%S'),
              updated_at=None if domain[6] is None else cast(datetime, domain[6]).timestamp(),
              updated_at_hum=None if domain[6] is None else cast(datetime, domain[6]).strftime('%Y-%m-%d %H:%M:%S'),
              last_resolved_at=None if domain[7] is None else cast(datetime, domain[7]).timestamp(),
              last_resolved_at_hum=None
              if domain[7] is None
              else cast(datetime, domain[7]).strftime('%Y-%m-%d %H:%M:%S'),
              last_attempt_at=None if domain[8] is None else cast(datetime, domain[8]).timestamp(),
              last_attempt_at_hum=None
              if domain[8] is None
              else cast(datetime, domain[8]).strftime('%Y-%m-%d %H:%M:%S'),
            )
          )
      return DomainsPayloadResp(
        limit=limit,
        offset=offset,
        total=total,
        total_resolved=resolved_count,
        total_query=query_total,
        count=len(payload),
        duration=monotonic() - before_time,
        payload=payload,
      )
    # err preserves the existing page-read logging and empty-response boundary.
    except Exception as err:
      logger.error(f'Try get all Domains failed : {err}', exc_info=True)
      if db_session is not None:
        await db_session.rollback()
      return DomainsPayloadResp(
        limit=limit, offset=offset, total=0, count=0, duration=monotonic() - before_time, payload=payload
      )
    finally:
      if db_session is not None:
        await db_session.close()

  async def get_domain_on_id(self: Self, id: int) -> DomainElementResp | None:
    """Return id's shared domain response with supported addresses, or None.

    Dates use the same conversion as list/search. The short read session is
    closed on success or error, preserving the existing absent/error contract.
    """
    logger.debug(f'Try get Domain on ID={id} ...')
    # db_session owns descriptor and supported-address reads until response conversion.
    db_session: AsyncSession | None = None
    try:
      db_session = await self.__read_connect()
      # domain is the detached nine-field projection, or None for an absent ID.
      domain = await DomainsDbo.get_on_id(db_session=db_session, id=id)
      if domain is not None:
        # ip_addr_v4 and ip_addr_v6 contain the domain's independently supported address families.
        ip_addr_v4, ip_addr_v6 = await IpRecordsDbo.get_ips_on_domain_id(db_session=db_session, domain_id=domain[0])
        return DomainElementResp(
          id=domain[0],
          domains_list_id=domain[1],
          resolved=domain[2],
          name=domain[3],
          ros_comment=domain[4],
          ips_v4=ip_addr_v4 if len(ip_addr_v4) > 0 else None,
          ips_v6=ip_addr_v6 if len(ip_addr_v6) > 0 else None,
          created_at=domain[5].timestamp(),
          created_at_hum=domain[5].strftime('%Y-%m-%d %H:%M:%S'),
          updated_at=None if domain[6] is None else cast(datetime, domain[6]).timestamp(),
          updated_at_hum=None if domain[6] is None else cast(datetime, domain[6]).strftime('%Y-%m-%d %H:%M:%S'),
          last_resolved_at=None if domain[7] is None else cast(datetime, domain[7]).timestamp(),
          last_resolved_at_hum=None if domain[7] is None else cast(datetime, domain[7]).strftime('%Y-%m-%d %H:%M:%S'),
          last_attempt_at=None if domain[8] is None else cast(datetime, domain[8]).timestamp(),
          last_attempt_at_hum=None if domain[8] is None else cast(datetime, domain[8]).strftime('%Y-%m-%d %H:%M:%S'),
        )
      return None
    # err is logged while preserving the established detail-read failure response.
    except Exception as err:
      logger.error(f'Try get Domain on ID={id} failed : {err}', exc_info=True)
      if db_session is not None:
        await db_session.rollback()
      return None
    finally:
      if db_session is not None:
        await db_session.close()

  async def put_add_domains_to_queue(self: Self, domains: list[DomainsPostElementReq]) -> None:
    """Filter the requested domains and queue allowed rows for the writer to insert."""
    logger.debug('Try send Domains to Queue ...')
    try:
      # domain is one request row. filtered_domains holds the allowed names.
      filtered_domains = [domain for domain in domains if self.__domain_can_be_added(domain.domain)]
      # domains_element is the ordinary in-memory command from the domain API.
      domains_element = QueueElementDto(target=TargetAction.DOMAINS_ADD, elements=filtered_domains)
      await self.__put_write(item=domains_element)
    except DatabaseWriteError:
      raise
    except QueueFull:
      logger.error(f'Queue is full for try send domains {domains=} to Queue')
    # err is an unexpected preparation or admission failure logged by the domain API path.
    except Exception as err:
      logger.error(f'Unexpected error - Try send domains to Queue : {err}', exc_info=True)

  async def put_delete_domains_to_queue(self: Self, id: int | None = None) -> None:
    logger.debug('Try send deleted Domains to Queue ...')
    try:
      if id is not None:
        logger.debug(f'One Domains delete {id=}')
        domains_element: QueueElementDto = QueueElementDto(target=TargetAction.DOMAINS_DELETE, elements=[id])
      else:
        domains_element: QueueElementDto = QueueElementDto(target=TargetAction.DOMAINS_DELETE_ALL, elements=[])
      await self.__put_write(item=domains_element)
    except DatabaseWriteError:
      raise
    except QueueFull:
      logger.error('Queue is full for try send deleted Domains to Queue')
    except Exception as err:
      logger.error(f'Unexpected error - Try send deleted Domains to Queue : {err}', exc_info=True)

  async def get_new_domains_for_resolve(self: Self) -> list[DomainCandidate]:
    """Capture all currently NEW members and close the read session before return."""
    try:
      async with await self.__read_connect() as db_session:
        domains = await DomainsDbo.get_new_for_resolve(db_session=db_session)
        return [DomainCandidate(id=domain[0], name=domain[1], list_id=domain[2]) for domain in domains]
    except Exception as err:
      logger.error('New domain selection failed')
      raise DatabaseReadError('Cannot select new domains for resolution') from err

  async def get_stale_domains_for_resolve(self: Self) -> list[DomainCandidate]:
    """Capture all STALE members in effective-attempt-date and ID order.

    The finite detached selection closes its read session before processing starts.
    """
    try:
      # db_session owns only the finite selection read.
      async with await self.__read_connect() as db_session:
        # domains is the ordered mapped projection; domain is each detached candidate row.
        domains = await DomainsDbo.get_stale_for_resolve(db_session=db_session)
        return [DomainCandidate(id=domain[0], name=domain[1], list_id=domain[2]) for domain in domains]
    # err is translated to the coordinator's sanitized selection-failure contract.
    except Exception as err:
      logger.error('Stale domain selection failed')
      raise DatabaseReadError('Cannot select stale domains for resolution') from err

  async def get_domain_candidate_for_resolve(self, id: int, *, new: bool | None = None) -> DomainCandidate | None:
    """Read id with optional NEW or STALE eligibility; new=None bypasses the interval.

    This helper does not change the coordinator's fixed finite scan membership.
    Read failures are translated to DatabaseReadError before crossing the boundary.
    """
    try:
      # db_session owns this short descriptor read and closes before the result escapes.
      async with await self.__read_connect() as db_session:
        # statement excludes the default context while preserving manual interval bypass.
        statement = select(DomainsDbo.id, DomainsDbo.name, DomainsDbo.domain_list_id).where(
          DomainsDbo.id == id, DomainsDbo.id > 0
        )
        if new is True:
          statement = statement.where(DomainsDbo.last_attempt_at.is_(None), DomainsDbo.last_resolved_at.is_(None))
        elif new is False:
          # effective_date and elapsed exactly match the automatic STALE selection.
          effective_date = func.coalesce(DomainsDbo.last_attempt_at, DomainsDbo.last_resolved_at)
          elapsed = func.coalesce(func.unixepoch(func.current_timestamp()) - func.unixepoch(effective_date), 0)
          statement = statement.where(effective_date.is_not(None), elapsed >= settings.domains_update_interval)
        # domain is the detached descriptor, or None when absent or ineligible.
        domain = (await db_session.execute(statement)).one_or_none()
        return None if domain is None else DomainCandidate(id=domain[0], name=domain[1], list_id=domain[2])
    # err is the source read failure retained as the sanitized exception's cause.
    except Exception as err:
      logger.error('Domain resolution descriptor read failed')
      raise DatabaseReadError('Cannot read domain for resolution') from err

  async def get_all_domains_on_domains_list(self: Self, domains_list_id: int) -> Sequence[Row[int, str]]:
    """Read the member IDs and names for domains_list_id and close the read session."""
    logger.debug(f'Try get Domains on domains list {domains_list_id=} ...')
    # domains holds the detached SQL projection, which contains no resolution state.
    domains: Sequence[Row[int, str]] = []
    # db_session owns the query and is closed even when reading fails.
    db_session: AsyncSession | None = None
    try:
      db_session = await self.__read_connect()
      domains = await DomainsDbo.get_all_on_domains_list(db_session=db_session, domains_list_id=domains_list_id)
      logger.debug('Domains on domains list %s: count=%s', domains_list_id, len(domains))
      return domains
    # err explains why the member projection could not be read.
    except Exception as err:
      logger.error(f'Try get Domains on domains list {domains_list_id=} failed : {err}', exc_info=True)
      if db_session is not None:
        await db_session.rollback()
      return domains
    finally:
      if db_session is not None:
        await db_session.close()

  async def put_domain_after_resolve(self: Self, domain: DomainResult) -> WriteReceipt:
    """Freeze domain's terminal result and return admission, never commit, evidence.

    The caller must supply last_attempt_at from processing completion. Missing
    time is a contract error, never replaced by admission or writer clock time.
    Cancellation before admission leaves no command; admitted work is writer-owned.
    """
    if domain.last_attempt_at is None:
      raise DatabaseWriteError('Domain resolution completion time is unavailable')
    if domain.write_receipt is None:
      domain.write_receipt = WriteReceipt()
    # receipt is retained by the saving coordinator independently of optional metrics.
    receipt = domain.write_receipt
    try:
      # domains_resolved_element freezes the timestamp and prepared addresses before a queue wait.
      domains_resolved_element: QueueElementDto = QueueElementDto(
        target=TargetAction.DOMAINS_RESOLVED,
        elements=[
          DomainResolutionIntent(
            domain.id, domain.resolution_complete, tuple(domain.storage_ips), domain.last_attempt_at
          )
        ],
        observations=(domain.observation,) if domain.observation is not None else (),
        receipt=receipt,
      )
      await self.__put_write(item=domains_resolved_element)
      return receipt
    except DatabaseWriteError:
      raise
    # err is an unexpected admission failure translated to the persistence contract.
    except Exception as err:
      logger.error('Domain resolution admission failed')
      raise DatabaseWriteError('Cannot admit resolved domain') from err

  # Ip Address Lists

  async def get_all_ips_lists(
    self: Self,
    before_time: float,
    limit: int,
    offset: int,
    start_date: str | None = None,
    end_date: str | None = None,
    search_text: str | None = None,
    attempts: int | None = None,
  ) -> IpsListsPayloadResp:
    logger.debug('Try get all IP address lists ...')
    logger.debug(f'{limit=}, {offset=}, {start_date=}, {end_date=}, {search_text=}')
    payload: list[IpsListElementResp] = []
    db_session: AsyncSession | None = None
    try:
      db_session = await self.__read_connect()
      total: int = await IpsListsDbo.get_total(db_session=db_session)
      if total > 0:
        ips_lists: Sequence[Row[int, str, str, str | None, str | None, int, datetime, datetime | None]] = cast(
          Sequence[Row[int, str, str, str | None, str | None, int, datetime, datetime | None]],
          await IpsListsDbo.get_all(
            db_session=db_session,
            limit=limit,
            offset=offset,
            start_date=start_date,
            end_date=end_date,
            search_text=search_text,
            attempts=attempts,
          ),
        )
        for list in ips_lists:
          ip_v4_count, ip_v6_count = await IpRecordsDbo.get_total_ips_on_ips_list(
            db_session=db_session, ip_list_id=list[0]
          )
          payload.append(
            IpsListElementResp(
              id=list[0],
              name=list[1],
              url=list[2],
              description=list[3],
              hash=list[4],
              attempts=list[5],
              ip_v4_count=ip_v4_count,
              ip_v6_count=ip_v6_count,
              created_at=list[6].timestamp(),
              created_at_hum=list[6].strftime('%Y-%m-%d %H:%M:%S'),
              updated_at=None if list[7] is None else cast(datetime, list[7]).timestamp(),
              updated_at_hum=None if list[7] is None else cast(datetime, list[7]).strftime('%Y-%m-%d %H:%M:%S'),
            )
          )
      return IpsListsPayloadResp(
        limit=limit, offset=offset, total=total, count=len(payload), duration=monotonic() - before_time, payload=payload
      )
    except Exception as err:
      logger.error(f'Try get all IP address lists failed : {err}', exc_info=True)
      if db_session is not None:
        await db_session.rollback()
      return IpsListsPayloadResp(
        limit=limit, offset=offset, total=0, count=0, duration=monotonic() - before_time, payload=payload
      )
    finally:
      if db_session is not None:
        await db_session.close()

  async def get_ips_list_on_id(self: Self, id: int) -> IpsListElementResp | None:
    logger.debug(f'Try get Ips list on ID={id} ...')
    db_session: AsyncSession | None = None
    try:
      db_session = await self.__read_connect()
      ips_list: Row[int, str, str, str | None, str | None, int, datetime, datetime | None] | None = cast(
        Row[int, str, str, str | None, str | None, int, datetime, datetime | None] | None,
        await IpsListsDbo.get_on_id(db_session=db_session, id=id),
      )
      if ips_list is not None:
        ip_v4_count, ip_v6_count = await IpRecordsDbo.get_total_ips_on_ips_list(
          db_session=db_session, ip_list_id=ips_list[0]
        )
        return IpsListElementResp(
          id=ips_list[0],
          name=ips_list[1],
          url=ips_list[2],
          description=ips_list[3],
          hash=ips_list[4],
          attempts=ips_list[5],
          ip_v4_count=ip_v4_count,
          ip_v6_count=ip_v6_count,
          created_at=ips_list[6].timestamp(),
          created_at_hum=ips_list[6].strftime('%Y-%m-%d %H:%M:%S'),
          updated_at=None if ips_list[7] is None else cast(datetime, ips_list[7]).timestamp(),
          updated_at_hum=None if ips_list[7] is None else cast(datetime, ips_list[7]).strftime('%Y-%m-%d %H:%M:%S'),
        )
      return None
    except Exception as err:
      logger.error(f'Try get Ips list on ID={id} failed : {err}', exc_info=True)
      if db_session is not None:
        await db_session.rollback()
      return None
    finally:
      if db_session is not None:
        await db_session.close()

  async def put_add_ips_lists_to_queue(self: Self, ips_lists: list[IpsListsPostElementReq]) -> None:
    logger.debug('Try send Ips lists to Queue ...')
    try:
      ips_lists_element: QueueElementDto = QueueElementDto(target=TargetAction.IPS_LISTS_ADD, elements=ips_lists)
      await self.__put_write(item=ips_lists_element)
    except DatabaseWriteError:
      raise
    except QueueFull:
      logger.error(f'Queue is full for try send ips lists {ips_lists=} to Queue')
    except Exception as err:
      logger.error(f'Unexpected error - Try send ips lists to Queue : {err}', exc_info=True)

  async def put_delete_ips_list_to_queue(self: Self, id: int | None = None) -> None:
    logger.debug('Try send deleted Ips list to Queue ...')
    try:
      if id is not None:
        logger.debug(f'One Ips list delete {id=}')
        ips_list_element: QueueElementDto = QueueElementDto(target=TargetAction.IPS_LISTS_DELETE, elements=[id])
      else:
        ips_list_element: QueueElementDto = QueueElementDto(target=TargetAction.IPS_LISTS_DELETE_ALL, elements=[])
      await self.__put_write(item=ips_list_element)
    except DatabaseWriteError:
      raise
    except QueueFull:
      logger.error('Queue is full for try send deleted Ips list to Queue')
    except Exception as err:
      logger.error(f'Unexpected error - Try send deleted Ips list to Queue : {err}', exc_info=True)

  async def update_ips_lists(self: Self, ips_lists: list[IpsListDto]) -> None:
    logger.debug('Try send update Ips lists to Queue ...')
    try:
      logger.debug(f'One Ips lists update {ips_lists=}')
      ips_list_element: QueueElementDto = QueueElementDto(target=TargetAction.IPS_LISTS_UPDATE, elements=ips_lists)
      await self.__put_write(item=ips_list_element)
    except DatabaseWriteError:
      raise
    except QueueFull:
      logger.error('Queue is full for try send update Ips lists to Queue')
    except Exception as err:
      logger.error(f'Unexpected error - Try send update Ips lists to Queue : {err}', exc_info=True)

  # IP address records

  async def get_all_ips(
    self: Self,
    before_time: float,
    limit: int,
    offset: int,
    start_date: str | None = None,
    end_date: str | None = None,
    search_text: str | None = None,
    addr_type: int | None = None,
    use_default_gw: bool | None = None,
  ) -> IpsPayloadResp:
    logger.debug('Try get all IP address records ...')
    logger.debug(f'{limit=}, {offset=}, {start_date=}, {end_date=}, {search_text=}')
    payload: list[IpsElementResp] = []
    db_session: AsyncSession | None = None
    try:
      db_session = await self.__read_connect()
      total: int = await IpRecordsDbo.get_total(db_session=db_session)
      if total > 0:
        ips: Sequence[
          Row[int, int | None, str, int | None, str, int, str, str | None, bool, datetime, datetime | None]
        ] = cast(
          Sequence[Row[int, int | None, str, int | None, str, int, str, str | None, bool, datetime, datetime | None]],
          await IpRecordsDbo.get_all(
            db_session=db_session,
            limit=limit,
            offset=offset,
            start_date=start_date,
            end_date=end_date,
            search_text=search_text,
            addr_type=addr_type,
            use_default_gw=use_default_gw,
          ),
        )
        #
        for ip in ips:
          payload.append(
            IpsElementResp(
              id=ip[0],
              type=ip[5],
              addr=ip[6],
              ip_list_id=ip[1],
              ip_list_name=ip[2],
              domain_id=ip[3],
              domain_name=ip[4],
              ros_comment=ip[7],
              use_default_gw=ip[8],
              created_at=ip[9].timestamp(),
              created_at_hum=ip[9].strftime('%Y-%m-%d %H:%M:%S'),
              updated_at=None if ip[10] is None else cast(datetime, ip[10]).timestamp(),
              updated_at_hum=None if ip[10] is None else cast(datetime, ip[10]).strftime('%Y-%m-%d %H:%M:%S'),
            )
          )
      return IpsPayloadResp(
        limit=limit, offset=offset, total=total, count=len(payload), duration=monotonic() - before_time, payload=payload
      )
    except Exception as err:
      logger.error(f'Try get all Domains failed : {err}', exc_info=True)
      if db_session is not None:
        await db_session.rollback()
      return IpsPayloadResp(
        limit=limit, offset=offset, total=0, count=0, duration=monotonic() - before_time, payload=payload
      )
    finally:
      if db_session is not None:
        await db_session.close()

  async def get_ip_record_on_id(self: Self, id: int) -> IpsElementResp | None:
    logger.debug(f'Try get IP address record on ID={id} ...')
    db_session: AsyncSession | None = None
    try:
      db_session = await self.__read_connect()
      ip_address_record: (
        Row[int, int | None, str, int | None, str, str, int, str | None, bool, datetime, datetime | None] | None
      ) = cast(
        Row[int, int | None, str, int | None, str, str, int, str | None, bool, datetime, datetime | None] | None,
        await IpRecordsDbo.get_on_id(db_session=db_session, id=id),
      )
      if ip_address_record is not None:
        return IpsElementResp(
          id=ip_address_record[0],
          ip_list_id=ip_address_record[1],
          ip_list_name=ip_address_record[2],
          domain_id=ip_address_record[3],
          domain_name=ip_address_record[4],
          addr=ip_address_record[5],
          type=ip_address_record[6],
          ros_comment=ip_address_record[7],
          use_default_gw=ip_address_record[8],
          created_at=ip_address_record[9].timestamp(),
          created_at_hum=ip_address_record[9].strftime('%Y-%m-%d %H:%M:%S'),
          updated_at=None if ip_address_record[10] is None else cast(datetime, ip_address_record[10]).timestamp(),
          updated_at_hum=None
          if ip_address_record[10] is None
          else cast(datetime, ip_address_record[10]).strftime('%Y-%m-%d %H:%M:%S'),
        )
      return None
    except Exception as err:
      logger.error(f'Try get IP address record on ID={id} failed : {err}', exc_info=True)
      if db_session is not None:
        await db_session.rollback()
      return None
    finally:
      if db_session is not None:
        await db_session.close()

  async def get_not_allowed_ip_record_ids(self: Self) -> list[int]:
    logger.debug('Try get IP address records blocked by IP_NOT_ALLOWED ...')
    db_session: AsyncSession | None = None
    try:
      db_session = await self.__read_connect()
      ip_records: Sequence[Row[int, str]] = cast(
        Sequence[Row[int, str]], await IpRecordsDbo.get_all_ids_and_addresses(db_session=db_session)
      )
      result = await to_thread(lambda: [record[0] for record in ip_records if not check_ip_allow(record[1])])
      logger.debug(f'IP address records blocked by IP_NOT_ALLOWED: {len(result)}')
      return result
    except Exception as err:
      logger.error(f'Try get IP address records blocked by IP_NOT_ALLOWED failed : {err}', exc_info=True)
      if db_session is not None:
        await db_session.rollback()
      raise err
    finally:
      if db_session is not None:
        await db_session.close()

  async def put_add_ips_to_queue(self: Self, ips: list[IpsPostElementReq]) -> None:
    logger.debug('Try send Ips to Queue ...')
    try:
      ips_element: QueueElementDto = QueueElementDto(target=TargetAction.IPS_ADD, elements=ips)
      await self.__put_write(item=ips_element)
    except DatabaseWriteError:
      raise
    except QueueFull:
      logger.error(f'Queue is full for try send ips {ips=} to Queue')
    except Exception as err:
      logger.error(f'Unexpected error - Try send ips to Queue : {err}', exc_info=True)

  async def put_delete_ips_to_queue(self: Self, id_or_ip: int | str | None = None) -> None:
    logger.debug('Try send deleted Ips to Queue ...')
    try:
      if id_or_ip is not None:
        try:
          id: int = int(id_or_ip)
        except TypeError, ValueError:
          try:
            get_ip_version(str(id_or_ip))
          except ValueError:
            return
          logger.debug(f'IP address delete is ADDRESS {id_or_ip=}')
          ips_element = QueueElementDto(target=TargetAction.IPS_DELETE_ADDR, elements=[id_or_ip])
        else:
          logger.debug(f'IP address delete is ID {id=}')
          ips_element = QueueElementDto(target=TargetAction.IPS_DELETE_ID, elements=[id])
      else:
        ips_element: QueueElementDto = QueueElementDto(target=TargetAction.IPS_DELETE_ALL, elements=[])
      await self.__put_write(item=ips_element)
    except DatabaseWriteError:
      raise
    except QueueFull:
      logger.error('Queue is full for try send deleted Domains to Queue')
    except Exception as err:
      logger.error(f'Unexpected error - Try send deleted Domains to Queue : {err}', exc_info=True)

  async def put_delete_ip_records_to_queue(self: Self, ids: list[int]) -> bool:
    logger.debug('Try send IP address records for deletion to Queue ...')
    if len(ids) < 1:
      return True
    try:
      ips_element: QueueElementDto = QueueElementDto(target=TargetAction.IPS_DELETE_ID, elements=ids)
      logger.debug(f'Put IP address records for deletion to Queue: {len(ids)}')
      self.__put_write_nowait(item=ips_element)
      return True
    except QueueFull, DatabaseWriteError:
      logger.error('Queue is full for IP address records deletion')
      return False
    except Exception as err:
      logger.error(f'Unexpected error - Try send IP address records for deletion to Queue : {err}', exc_info=True)
      return False

  async def put_withdraw_ip_list_records_to_queue(self, list_id: int, ids: list[int]) -> None:
    """Wait for admission of a source-scoped IP-list membership withdrawal."""
    if ids:
      await self.__put_write(
        QueueElementDto(
          target=TargetAction.IPS_LIST_WITHDRAW,
          elements=[IpListWithdrawal(list_id, tuple(ids))],
        )
      )

  async def cleanup_not_allowed_ip_records(self: Self) -> None:
    logger.debug('Start cleanup of IP address records blocked by IP_NOT_ALLOWED')
    try:
      ids: list[int] = await self.get_not_allowed_ip_record_ids()
      is_queued: bool = await self.put_delete_ip_records_to_queue(ids)
      if is_queued:
        logger.info(f'IP address records blocked by IP_NOT_ALLOWED queued for deletion: {len(ids)}')
    except Exception as err:
      logger.error(f'Cleanup of IP address records blocked by IP_NOT_ALLOWED failed : {err}', exc_info=True)

  async def get_all_ips_for_domain(self: Self, domain_id: int) -> list[IpRecordDto]:
    logger.debug(f'Try get all IP address records for Domain {domain_id=} ...')
    result: list[IpRecordDto] = []
    db_session: AsyncSession | None = None
    read_error: Exception | None = None
    try:
      db_session = await self.__read_connect()
      ips_result: Sequence[Row[int, str, int]] = cast(
        Sequence[Row[int, str, int]],
        await IpRecordsDbo.get_ips_on_domain_id_extend(db_session=db_session, domain_id=domain_id),
      )
      result = [IpRecordDto(id=ip[0], ip_address=ip[1], addr_type=ip[2]) for ip in ips_result]
    except Exception as err:
      read_error = err
      logger.error('Domain IP snapshot read failed', exc_info=DomainIpReadError('Domain IP snapshot read failed'))
      if db_session is not None:
        try:
          await db_session.rollback()
        except Exception:
          logger.error(
            'Rollback of domain IP snapshot read failed', exc_info=DomainIpReadError('Domain IP read rollback failed')
          )
    finally:
      if db_session is not None:
        try:
          await db_session.close()
        except Exception as err:
          if read_error is None:
            read_error = err
          logger.error(
            'Closing the domain IP snapshot read session failed',
            exc_info=DomainIpReadError('Domain IP read session cleanup failed'),
          )
    if read_error is not None:
      raise DomainIpReadError('Unable to read domain IP records') from read_error
    return result

  async def get_all_ips_on_ips_list(self: Self, ips_list_id: int) -> list[IpRecordDto]:
    logger.debug(f'Try get all IP address records for ips list {ips_list_id=} ...')
    result: list[IpRecordDto] = []
    db_session: AsyncSession | None = None
    try:
      db_session = await self.__read_connect()
      ips_result: Sequence[Row[int, str]] = cast(
        Sequence[Row[int, str]], await IpRecordsDbo.get_all_on_ips_list(db_session=db_session, ip_list_id=ips_list_id)
      )
      result = [IpRecordDto(id=ip[0], ip_address=ip[1]) for ip in ips_result]
      return result
    except Exception as err:
      logger.error(f'Try get all IP address records for ips list {ips_list_id=} failed : {err}', exc_info=True)
      if db_session is not None:
        await db_session.rollback()
      return result
    finally:
      if db_session is not None:
        await db_session.close()

  async def get_all_ips_for_update(self: Self, addr_type: int | None = None) -> list[IpRecordDto]:
    """Return committed RouterOS IP records for addr_type, or all types when it is None.

    An empty list is authoritative only after the query and session cleanup succeed.
    """
    try:
      # db_session owns this snapshot; all_ips contains its rows and ip is one projected record.
      async with await self.__read_connect() as db_session:
        all_ips: Sequence[Row[str, str, bool, int]] = cast(
          Sequence[Row[str, str, bool, int]],
          await IpRecordsDbo.get_all_for_update(db_session=db_session, addr_type=addr_type),
        )
        return [IpRecordDto(ip_address=ip[0], comment=ip[1], use_default_gw=ip[2], addr_type=ip[3]) for ip in all_ips]
    # err is the underlying read or cleanup failure; the log carries only the operation name.
    except Exception as err:
      logger.error('RouterOS IP snapshot read failed')
      raise DatabaseReadError('Cannot read IP records for RouterOS update') from err

  # Router OS configs

  async def get_all_ros_configs(
    self: Self,
    before_time: float,
    limit: int,
    offset: int,
    start_date: str | None = None,
    end_date: str | None = None,
    default: bool | None = None,
    search_text: str | None = None,
  ) -> RosConfigPayloadResp:
    logger.debug('Try get all RoS configs ...')
    logger.debug(f'{limit=}, {offset=}, {start_date=}, {end_date=}, {default=}, {search_text=}')
    payload: list[RosConfigElementResp] = []
    db_session: AsyncSession | None = None
    try:
      db_session = await self.__read_connect()
      #
      total: int = await RosConfigsDbo.get_total(db_session=db_session)
      if total > 0:
        ros_configs: Sequence[Row[int, str, str, str, str, str | None, datetime, datetime | None]] = cast(
          Sequence[Row[int, str, str, str, str, str | None, datetime, datetime | None]],
          await RosConfigsDbo.get_all(
            db_session=db_session,
            limit=limit,
            offset=offset,
            start_date=start_date,
            end_date=end_date,
            default=default,
            search_text=search_text,
          ),
        )
        #
        for config in ros_configs:
          payload.append(
            RosConfigElementResp(
              id=config[0],
              host=config[1],
              user=config[2],
              password=config[3],
              bgp_list_name=config[4],
              description=config[5],
              created_at=config[6].timestamp(),
              created_at_hum=config[6].strftime('%Y-%m-%d %H:%M:%S'),
              updated_at=None if config[7] is None else cast(datetime, config[7]).timestamp(),
              updated_at_hum=None if config[7] is None else cast(datetime, config[7]).strftime('%Y-%m-%d %H:%M:%S'),
            )
          )
      return RosConfigPayloadResp(
        limit=limit, offset=offset, total=total, count=len(payload), duration=monotonic() - before_time, payload=payload
      )
    except Exception as err:
      logger.error(f'Try get all RoS configs failed : {err}', exc_info=True)
      if db_session is not None:
        await db_session.rollback()
      return RosConfigPayloadResp(
        limit=limit, offset=offset, total=0, count=0, duration=monotonic() - before_time, payload=payload
      )
    finally:
      if db_session is not None:
        await db_session.close()

  async def get_ros_config_on_id(self: Self, id: int) -> RosConfigElementResp | None:
    logger.debug(f'Try get RoS config on ID={id} ...')
    db_session: AsyncSession | None = None
    try:
      db_session = await self.__read_connect()
      ros_config: Row[int, str, str, str, str, str | None, datetime, datetime | None] | None = cast(
        Row[int, str, str, str, str, str | None, datetime, datetime | None] | None,
        await RosConfigsDbo.get_on_id(db_session=db_session, id=id),
      )
      if ros_config is not None:
        return RosConfigElementResp(
          id=ros_config[0],
          host=ros_config[1],
          user=ros_config[2],
          password=ros_config[3],
          bgp_list_name=ros_config[4],
          description=ros_config[5],
          created_at=ros_config[6].timestamp(),
          created_at_hum=ros_config[6].strftime('%Y-%m-%d %H:%M:%S'),
          updated_at=None if ros_config[7] is None else cast(datetime, ros_config[7]).timestamp(),
          updated_at_hum=None if ros_config[7] is None else cast(datetime, ros_config[7]).strftime('%Y-%m-%d %H:%M:%S'),
        )
      return None
    except Exception as err:
      logger.error(f'Try get RoS config on ID={id} failed : {err}', exc_info=True)
      if db_session is not None:
        await db_session.rollback()
      return None
    finally:
      if db_session is not None:
        await db_session.close()

  async def put_add_ros_configs_to_queue(self: Self, ros_configs: list[RosConfigsPostElementReq]) -> None:
    logger.debug('Try send RoS configs to Queue ...')
    try:
      ros_configs_element: QueueElementDto = QueueElementDto(target=TargetAction.ROS_CONFIG_ADD, elements=ros_configs)
      await self.__put_write(item=ros_configs_element)
    except DatabaseWriteError:
      raise
    except QueueFull:
      logger.error(f'Queue is full for try send RoS configs {ros_configs=} to Queue')
    except Exception as err:
      logger.error(f'Unexpected error - Try send RoS configs to Queue : {err}', exc_info=True)

  async def put_delete_ros_configs_to_queue(self: Self, id: int | None = None) -> None:
    logger.debug('Try send deleted Router OS configs to Queue ...')
    try:
      if id is not None:
        logger.debug(f'One Router OS config delete {id=}')
        ros_configs_element: QueueElementDto = QueueElementDto(target=TargetAction.ROS_CONFIG_DELETE, elements=[id])
      else:
        ros_configs_element: QueueElementDto = QueueElementDto(target=TargetAction.ROS_CONFIG_DELETE_ALL, elements=[])
      await self.__put_write(item=ros_configs_element)
    except DatabaseWriteError:
      raise
    except QueueFull:
      logger.error('Queue is full for try send deleted Router OS configs to Queue')
    except Exception as err:
      logger.error(f'Unexpected error - Try send deleted Router OS configs to Queue : {err}', exc_info=True)

  async def get_all_configs_for_ros_update(self: Self) -> list[RosConfigDto]:
    """Return committed RouterOS device configurations or raise DatabaseReadError on an unsuccessful read."""
    try:
      # db_session owns the device read; ros_configs contains its rows and config is one detached device projection.
      async with await self.__read_connect() as db_session:
        ros_configs: Sequence[Row[int, str, str, str, str]] = cast(
          Sequence[Row[int, str, str, str, str]], await RosConfigsDbo.get_all_for_update(db_session=db_session)
        )
        return [
          RosConfigDto(id=config[0], host=config[1], user=config[2], passwd=config[3], bgp_list_name=config[4])
          for config in ros_configs
        ]
    # err retains the cause for database diagnostics; the log avoids device configuration and exception contents.
    except Exception as err:
      logger.error('RouterOS configuration snapshot read failed')
      raise DatabaseReadError('Cannot read configurations for RouterOS update') from err

  # Job

  @staticmethod
  def __domain_can_be_added(name: str) -> bool:
    """Apply the shared insertion filter without changing existing list membership comparisons."""
    # denied is the configured pattern that excludes otherwise eligible new names.
    denied = settings.domains_not_allowed_pattern
    return len(name) > settings.domains_filtered_min_len and (denied is None or denied.search(name) is None)

  def __stage_domain_addition(self, changes: DomainListImport, list_id: int, name: str) -> None:
    """Record a new, eligible name with its owner using delimiters excluded by the domain parser."""
    if self.__domain_can_be_added(name):
      changes.additions.write(f'{list_id}\t{name}\n')

  async def __stage_domain_list_delta(
    self, list_id: int, incoming_names: Iterator[str], changes: DomainListImport
  ) -> None:
    """Compare two sorted disk streams and append this list's changes before writer admission."""
    # directory owns the stored snapshot's runs for the duration of this comparison.
    with TemporaryDirectory(prefix='gost-domain-members-') as directory:
      # stored_runs sorts the current rows outside SQLite, using the same fixed run bounds as the source loader.
      stored_runs = SortedDomainRuns(Path(directory))
      # session owns the connection. pages yields bounded fetches of each domain_id and name.
      async with (
        await self.__read_connect() as session,
        DomainsDbo.stream_list_members(session, list_id, DOMAIN_IMPORT_BATCH_SIZE) as pages,
      ):
        # page is the buffered group of memberships. domain_id and name are each stored row's identifier and key.
        async for page in pages:
          for domain_id, name in page:
            # Hex preserves lexical name order and escapes arbitrary stored delimiters.
            # '!' sorts before hex digits, preserving the order of names with a common prefix.
            stored_runs.add(f'{name.encode("utf-8").hex()}!{domain_id}')

      # records streams the sorted snapshot, or is None when this list had no stored members.
      with stored_runs.open_records() as records:
        # incoming is the next source name. record contains the stored key and ID.
        incoming = next(incoming_names, None)
        for record in records or ():
          # escaped_name decodes to stored_name. stored_id is written for a dropped name and _ skips the separator.
          escaped_name, _, stored_id = record.partition('!')
          stored_name = bytes.fromhex(escaped_name).decode('utf-8')
          while incoming is not None and incoming < stored_name:
            self.__stage_domain_addition(changes, list_id, incoming)
            incoming = next(incoming_names, None)
          if incoming == stored_name:
            incoming = next(incoming_names, None)
          else:
            changes.deletions.write(f'{stored_id}\n')

        # name is an incoming record beyond the end of the stored snapshot.
        for name in chain(() if incoming is None else (incoming,), incoming_names):
          self.__stage_domain_addition(changes, list_id, name)

  async def __prepare_domain_list_import(self, sources: list[DomainsListDto]) -> None:
    """Finish downloading all sources before comparing memberships and admitting the refresh."""
    if not sources:
      return
    # owner closes the staged changes on failed admission. downloads owns all sealed source runs.
    with ExitStack() as owner, ExitStack() as downloads:
      # changes holds staged additions, deletions and metadata. inactive contains retired source IDs.
      # prepared retains one sealed set of runs per changed source in registry order.
      # Windows wraps the text files and forwards their stream operations.
      changes = DomainListImport(
        additions=cast(TextIO, owner.enter_context(TemporaryFile(mode='w+t', encoding='utf-8', newline='\n'))),
        deletions=cast(TextIO, owner.enter_context(TemporaryFile(mode='w+t', encoding='utf-8', newline='\n'))),
        lists=[],
      )
      inactive: list[int] = []
      prepared: list[tuple[int, SortedDomainRuns]] = []
      # source is the next registry entry. source_files owns its directory unless the changed content is needed.
      for source in sources:
        with ExitStack() as source_files:
          # directory receives the runs and snapshot identifies the sealed result for a changed, nonempty source.
          directory = Path(source_files.enter_context(TemporaryDirectory(prefix='gost-domain-source-')))
          snapshot = await self.file_loader_client.prepare_domains_from_list(source, directory)
          if source.attempts >= settings.attempts_limit:
            inactive.append(source.id)
            continue
          changes.lists.append(source)
          if snapshot is not None:
            prepared.append((source.id, snapshot))
            downloads.enter_context(source_files.pop_all())

      # list_id is a retired source whose cascade is queued before new memberships.
      for list_id in inactive:
        await self.put_delete_domains_list_to_queue(id=list_id)
      # source_id selects the list being reconciled. incoming borrows only this source's merged stream.
      for source_id, snapshot in prepared:
        with snapshot.open_records() as incoming:
          if incoming is not None:
            await self.__stage_domain_list_delta(source_id, incoming, changes)

      changes.additions.flush()
      changes.deletions.flush()
      if changes.lists:
        # command takes ownership on admission, including if its producer is then cancelled.
        command = QueueElementDto(target=TargetAction.DOMAINS_LISTS_IMPORT, elements=[changes])
        try:
          await self.__put_write(command)
        finally:
          if command.receipt.admitted:
            owner.pop_all()

  async def lists_load(self: Self, forced: bool) -> None:
    """Download eligible sources and queue changes to their domains and IP addresses.

    With forced set, the normal refresh interval is bypassed. The writer applies
    the queued changes after admission. The job slot is released on exit.
    """
    logger.info(f'Lists load - START {forced=}')
    # db_session reads the list registry and is closed before this job releases its slot.
    db_session: AsyncSession | None = None
    try:
      db_session = await self.__read_connect()
      # domains_lists_total and ips_lists_total skip refresh work for empty registries.
      domains_lists_total: int = await DomainsListsDbo.get_total(db_session=db_session)
      ips_lists_total: int = await IpsListsDbo.get_total(db_session=db_session)
      if domains_lists_total > 0:
        logger.debug(f'Load Domains lists {domains_lists_total=} ...')
        # domains_lists contains the sources selected for refresh.
        domains_lists: list[DomainsListDto] = await DomainsListsDbo.get_for_update(db_session=db_session, forced=forced)
        logger.debug('Domain lists selected for refresh: count=%s', len(domains_lists))
        await db_session.close()
        db_session = None
        await self.__prepare_domain_list_import(domains_lists)
      if ips_lists_total > 0:
        if db_session is None:
          db_session = await self.__read_connect()
        logger.debug(f'Load IPs lists {ips_lists_total=} ...')
        # ips_lists contains the IP sources selected for refresh.
        ips_lists: list[IpsListDto] = await IpsListsDbo.get_for_update(db_session=db_session, forced=forced)
        logger.debug('IP lists selected for refresh: count=%s', len(ips_lists))
        await self.file_loader_client.get_ips_from_lists(lists=ips_lists)
        # unactive_ips_lists reached the failure limit. active_ips_lists remains eligible.
        # list is the IP source being classified, removed, or reconciled.
        unactive_ips_lists: list[IpsListDto] = [list for list in ips_lists if list.attempts >= settings.attempts_limit]
        active_ips_lists: list[IpsListDto] = [list for list in ips_lists if list.attempts < settings.attempts_limit]
        if len(unactive_ips_lists) > 0:
          for list in unactive_ips_lists:
            await self.put_delete_ips_list_to_queue(id=list.id)
        if len(active_ips_lists) > 0:
          # ips_add holds new memberships. withdrawals groups obsolete memberships by their source list.
          ips_add: list[IpsPostElementReq] = []
          withdrawals: list[tuple[int, list[int]]] = []
          for list in active_ips_lists:
            # found_elements holds the addresses parsed from a changed, nonempty source.
            found_elements = list.found_elements
            if found_elements is None:
              continue
            # current_ips keeps the IDs for withdrawals. current_ip_addresses indexes the addresses.
            # ip is a stored row when scanning current_ips and an address when scanning found_elements.
            current_ips: list[IpRecordDto] = await self.get_all_ips_on_ips_list(ips_list_id=list.id)
            current_ip_addresses = {ip.ip_address for ip in current_ips}
            ips_add.extend(
              IpsPostElementReq(addr=ip, list_id=list.id) for ip in found_elements if ip not in current_ip_addresses
            )
            del current_ip_addresses
            withdrawals.append(
              (list.id, [ip.id for ip in current_ips if ip.id is not None and ip.ip_address not in found_elements])
            )
            # The writer needs the calculated membership changes and list metadata.
            list.found_elements = None
            del found_elements, current_ips
          await self.put_add_ips_to_queue(ips=ips_add)
          # list_id is the source losing its memberships. ids identifies only the records withdrawn from that source.
          for list_id, ids in withdrawals:
            await self.put_withdraw_ip_list_records_to_queue(list_id, ids)
          await self.update_ips_lists(ips_lists=active_ips_lists)
    except DatabaseWriteError:
      raise
    # err describes the failure that interrupted the refresh.
    except Exception as err:
      logger.error(f'Try Lists load failed : {err}', exc_info=True)
      if db_session is not None:
        await db_session.rollback()
    finally:
      try:
        if db_session is not None:
          await db_session.close()
      finally:
        await job_registry.finish(Jobs.LISTS_LOAD)

  # Stats

  async def stats(self: Self) -> StatsResp:
    """Convert committed catalog aggregates to the public statistics response.

    Reads use a short-lived session. Domain unprocessed counts exclude the
    default context and require both attempt and checkpoint dates to be absent.
    A read failure preserves the established partially populated response.
    """
    logger.debug('Try get all statistics ...')
    # result starts with zero-valued sections and receives each detached catalog aggregate.
    result: StatsResp = StatsResp(
      generated_at=datetime.now(UTC).astimezone().strftime(DATE_FORMAT),
      dns=StatsDnsData(),
      domains=StatsDomainsData(),
      ips=StatsIpsData(),
      ros=StatsRosData(),
    )
    # db_session owns the aggregate reads and is closed before returning the response.
    db_session: AsyncSession | None = None
    try:
      db_session = await self.__read_connect()
      # dns_stats contains total, classic and DoH counts from the DNS aggregate.
      dns_stats: Row[int, int, int] = cast(Row[int, int, int], await DnsServersDbo.get_stats(db_session=db_session))
      # domains_stats includes the existing domain/list counts and the new undated-domain count.
      domains_stats: Row[int, int, int, int, Any, int] = await DomainsDbo.get_stats(db_session=db_session)
      # ips_stats contains global address counts and the serialized per-list breakdown.
      ips_stats: Row[int, int, int, int, int, int, str] = cast(
        Row[int, int, int, int, int, int, str], await IpRecordsDbo.get_stats(db_session=db_session)
      )
      # ros_stats contains the number of configured RouterOS devices.
      ros_stats: Row[int] = cast(Row[int], await RosConfigsDbo.get_stats(db_session=db_session))
      #
      result.dns = StatsDnsData(total=dns_stats.total, classic=dns_stats.classic, doh=dns_stats.doh)
      result.domains = StatsDomainsData(
        total=domains_stats.total,
        resolved=domains_stats.resolved or 0,
        unresolved=domains_stats.unresolved or 0,
        lists_total=domains_stats.lists_total,
        # item is one decoded list aggregate used to build its public domain-list entry.
        per_list=[StatsDomainsListItem(**item) for item in loads(domains_stats.per_list or '[]')],
        unprocessed=domains_stats.unprocessed or 0,
      )
      result.ips = StatsIpsData(
        total=ips_stats.total,
        v4_total=ips_stats.v4_total or 0,
        v6_total=ips_stats.v6_total or 0,
        linked_to_domain=ips_stats.linked_to_domain or 0,
        standalone=ips_stats.standalone or 0,
        lists_total=ips_stats.lists_total,
        # item is one decoded list aggregate used to build its public IP-list entry.
        per_list=[StatsIpsListItem(**item) for item in loads(ips_stats.per_list or '[]')],
      )
      result.ros = StatsRosData(total=ros_stats.total)
      #
      return result
    # err preserves the existing logging, rollback and partial-response boundary.
    except Exception as err:
      logger.error(f'Try get all statistics failed : {err}', exc_info=True)
      if db_session is not None:
        await db_session.rollback()
      return result
    finally:
      if db_session is not None:
        await db_session.close()

  async def stats_growth(
    self: Self,
    before_time: float,
    entity: GrowthEntity,
    granularity: GrowthGranularity,
    date_field: GrowthDateField,
    start_date: str | None = None,
    end_date: str | None = None,
    ip_subtype: int | None = None,
  ) -> StatsGrowthResp:
    logger.debug('Try get aggregated metrics ...')
    result: StatsGrowthResp = StatsGrowthResp(
      entity=entity,
      granularity=granularity,
      start_date=start_date,
      end_date=end_date,
      ip_subtype=ip_subtype,
      duration=monotonic() - before_time,
    )
    logger.debug(f'{entity=} {granularity=} {start_date=} {end_date=} {ip_subtype=}')
    db_session: AsyncSession | None = None
    try:
      db_session = await self.__read_connect()
      if entity == GrowthEntity.DOMAINS:
        domains_stats_growth: Sequence[Row[str, int]] = await DomainsDbo.get_stats_growth(
          db_session=db_session,
          granularity=granularity,
          start_date=start_date,
          end_date=end_date,
          date_field=date_field,
        )
        result.payload = [StatsGrowthPoint(date=row[0], count=row[1]) for row in domains_stats_growth]
        result.total_in_period = sum(row[1] for row in domains_stats_growth)
        result.duration = monotonic() - before_time
      elif entity == GrowthEntity.LISTS:
        # ALL LISTS - DOMAINS AND IPS !!!
        all_lists_stats_growth: Sequence[Row[str, int]] = cast(
          Sequence[Row[str, int]],
          await DomainsListsDbo.get_stats_growth(
            db_session=db_session,
            granularity=granularity,
            start_date=start_date,
            end_date=end_date,
            date_field=date_field,
          ),
        )
        result.payload = [StatsGrowthPoint(date=row[0], count=row[1]) for row in all_lists_stats_growth]
        result.total_in_period = sum(row[1] for row in all_lists_stats_growth)
        result.duration = monotonic() - before_time
      elif entity == GrowthEntity.IPS:
        ips_stats_growth: Sequence[Row[str, int]] = cast(
          Sequence[Row[str, int]],
          await IpRecordsDbo.get_stats_growth(
            db_session=db_session,
            granularity=granularity,
            start_date=start_date,
            end_date=end_date,
            date_field=date_field,
            ip_subtype=ip_subtype,
          ),
        )
        result.payload = [StatsGrowthPoint(date=row[0], count=row[1]) for row in ips_stats_growth]
        result.total_in_period = sum(row[1] for row in ips_stats_growth)
        result.duration = monotonic() - before_time
      return result
    except Exception as err:
      logger.error(f'Try get aggregated metrics failed : {err}', exc_info=True)
      if db_session is not None:
        await db_session.rollback()
      return result
    finally:
      if db_session is not None:
        await db_session.close()

  #

  def __acknowledge_batch(self) -> None:
    """Acknowledge committed commands and settle proven scope contributions after cleanup."""
    self.__notify_batch(self.__pending_batch, 'confirmed', final=True)
    # item is each command acknowledged against the writer queue and, when proven, its scope.
    for item in self.__pending_batch:
      if not self.__batch_quiescence_unproven:
        self.__retire_scope(item)
      self.db_save_queue.task_done()
    self.__pending_batch.clear()
    self.__batch_quiescence_unproven = False
    self.__unknown_count = 0
    if self.__writer_failure is not None:
      self.__writer_failure.committed = True
      self.__writer_failure.outcome_unknown = False
      self.__writer_failure.pending_count = self.pending_count
      self.__writer_failure.unknown_count = 0

  async def __commit_pending(self) -> None:
    observations = tuple(observation for item in self.__pending_batch for observation in item.observations)
    for item in self.__pending_batch:
      if not item.dwell_observed and item.dequeued_at is not None:
        observe_duration(writer_duration, item.dequeued_at, phase='batch_dwell', outcome='attempted')
        item.dwell_observed = True
    try:
      for attempt in range(3):
        if self.__writer_state == WriterState.FAILED:
          # Earlier retryable failures have already been rolled back and released.
          raise BatchWriteError('Database batch stopped before the next write attempt')
        try:
          await self.__batch_items_commit(self.__pending_batch)
          return
        except BatchWriteError as err:
          if not err.retryable or attempt == 2:
            raise
          retry_started = perf_counter()
          retry_outcome = 'complete'
          try:
            await sleep(0.1 * (attempt + 1))
          except CancelledError:
            retry_outcome = 'cancelled'
            raise
          finally:
            observe_duration(writer_duration, retry_started, phase='retry_wait', outcome=retry_outcome)
    except BatchWriteError as err:
      event = 'confirmed' if err.committed else 'final_unknown' if err.outcome_unknown else 'known_not_committed'
      self.__notify_batch(self.__pending_batch, event, final=True)
      raise
    except Exception, CancelledError:
      self.__notify_batch(self.__pending_batch, 'final_unknown', final=True)
      raise
    finally:
      summaries = persistence_summaries(observations)
      for key, summary in summaries.items():
        if key in self.__failure_summaries:
          self.__failure_summaries[key] = summary
      log_persistence_summaries(summaries)

  async def __flush_pending(self) -> None:
    if not self.__pending_batch:
      return
    self.__batch_task = create_task(self.__commit_pending(), name='database_batch')
    try:
      await shield(self.__batch_task)
    except CancelledError:
      # Native SQLite work may continue after cancellation of its awaiter.
      self.__unknown_count = len(self.__pending_batch)
      self.__fail_writer(
        WriterFailedError(
          'Database writer was cancelled',
          pending_count=self.pending_count,
          unknown_count=self.unknown_count,
          outcome_unknown=True,
        )
      )
      while not self.__batch_task.done():
        try:
          await shield(self.__batch_task)
        except CancelledError:
          pass
        except Exception:
          logger.error(
            'Database batch failed during writer cancellation',
            exc_info=DatabaseWriteError('Database batch failed during writer cancellation'),
          )
          break
      try:
        self.__batch_task.result()
      except DatabaseWriteError as err:
        if err.committed:
          self.__acknowledge_batch()
        elif not err.outcome_unknown:
          self.__unknown_count = 0
          if self.__writer_failure is not None:
            self.__writer_failure.outcome_unknown = False
            self.__writer_failure.unknown_count = 0
      except Exception, CancelledError:
        logger.error(
          'Database batch outcome could not be confirmed after cancellation',
          exc_info=DatabaseWriteError('Database batch outcome could not be confirmed after cancellation'),
        )
      else:
        self.__acknowledge_batch()
      raise
    except BatchWriteError as err:
      if err.committed:
        self.__acknowledge_batch()
      elif err.outcome_unknown:
        self.__unknown_count = len(self.__pending_batch)
      raise
    else:
      self.__acknowledge_batch()

  async def __task_process_commit_db_from_queue(self: Self) -> None:
    """Collect commands and flush them when the batch fills, goes idle or shuts down.

    The pending batch keeps each dequeued command until the flush settles it.
    Cancellation and commit failures preserve the writer's evidence for cleanup.
    """
    logger.info('Database writer started')
    # deadline is the monotonic time when an idle partial batch must flush.
    deadline = 0.0
    try:
      while self.__writer_state != WriterState.FAILED:
        if self.__pending_batch and (
          len(self.__pending_batch) >= max(1, settings.db_save_batch_size) or monotonic() >= deadline
        ):
          await self.__flush_pending()
          deadline = 0.0
        # queue_element holds one command until it is handed to the pending batch.
        try:
          if self.__pending_batch:
            queue_element = await wait_for(self.db_save_queue.get(), timeout=max(0.0, deadline - monotonic()))
          else:
            queue_element = await self.db_save_queue.get()
        except TimeoutError:
          await self.__flush_pending()
          deadline = 0.0
          continue
        except QueueShutDown:
          await self.__flush_pending()
          break
        deadline = monotonic() + settings.db_save_batch_timeout
        queue_element.dequeued_at = perf_counter()
        if queue_element.admitted_at is not None:
          observe_duration(
            queue_duration, queue_element.admitted_at, queue='writer', phase='residence', outcome='dequeued'
          )
          queue_element.admitted_at = None
        self.__pending_batch.append(queue_element)
        # The batch owns the command now. The idle loop can wait indefinitely after it commits.
        del queue_element
    except CancelledError:
      self.__fail_writer(
        WriterFailedError(
          'Database writer was cancelled',
          pending_count=self.pending_count,
          unknown_count=self.unknown_count,
          outcome_unknown=bool(self.unknown_count),
        )
      )
      raise
    # err carries the last known batch outcome into the writer failure.
    except DatabaseWriteError as err:
      self.__fail_writer(
        WriterFailedError(
          'Database batch persistence failed',
          pending_count=self.pending_count,
          unknown_count=self.unknown_count,
          outcome_unknown=bool(self.unknown_count),
          committed=err.committed,
        )
      )
    except Exception:
      # failure reports an unexpected termination with the retained command counts.
      failure = WriterFailedError(
        'Database writer failed unexpectedly',
        pending_count=self.pending_count,
        unknown_count=self.unknown_count,
        outcome_unknown=bool(self.unknown_count),
      )
      logger.error('Database writer failed unexpectedly', exc_info=failure)
      self.__fail_writer(failure)
    finally:
      if self.__writer_state != WriterState.FAILED:
        self.__writer_state = WriterState.STOPPED
      log_persistence_summaries(self.__failure_summaries)
      self.__failure_summaries.clear()
      logger.info('Database writer stopped')

  async def __add_explicit_ips(self, session: AsyncSession, items: list[dict[str, Any]]) -> None:
    """Create explicit records while preserving supported duplicate semantics."""
    for item in items:
      if item['domain_id'] is None:
        continue
      current = (
        await session.execute(select(IpRecordsDbo.id).where(IpRecordsDbo.ip_address == item['ip_address']))
      ).scalar_one_or_none()
      if current is not None:
        supported = (
          await session.execute(select(IpSupportDbo.id).where(IpSupportDbo.ip_record_id == current).limit(1))
        ).first()
        if supported is not None:
          continue
      # Validate context before replacing a transient orphan. Domain 0 is real.
      if not (await session.execute(select(DomainsDbo.id).where(DomainsDbo.id == item['domain_id']))).first():
        raise DatabaseWriteError('Explicit IP domain is unavailable')
      if (
        item['ip_list_id'] is not None
        and not (await session.execute(select(IpsListsDbo.id).where(IpsListsDbo.id == item['ip_list_id']))).first()
      ):
        raise DatabaseWriteError('Explicit IP list is unavailable')
      if current is not None:
        await session.execute(delete(IpRecordsDbo).where(IpRecordsDbo.id == current))
      created = (
        await session.execute(insert(IpRecordsDbo).values(**item).prefix_with('OR IGNORE').returning(IpRecordsDbo.id))
      ).scalar_one_or_none()
      if created is not None:
        await session.execute(
          insert(IpSupportDbo).values(ip_record_id=created, domain_id=item['domain_id'], ip_list_id=item['ip_list_id'])
        )

  @staticmethod
  def __prepare_domain_groups(intents: list[DomainResolutionIntent]) -> list[tuple[DomainResolutionIntent, ...]]:
    """Validate intents and group distinct domains without changing admission order.

    Repeated IDs start another group so reconciliation sees each successive
    intent. Completion dates survive deduplication, regrouping and batch retries.
    """
    # groups is the ordered result; group accumulates distinct domains for one SQL reconciliation.
    groups: list[tuple[DomainResolutionIntent, ...]] = []
    group: list[DomainResolutionIntent] = []
    # domain_ids tracks identities already placed in group; intent is the next admitted result.
    domain_ids: set[int] = set()
    for intent in intents:
      if intent.last_attempt_at is None:
        raise DatabaseWriteError('Domain resolution completion time is unavailable')
      # addresses removes duplicate prepared values; address is each value checked for IPv4 authority.
      addresses = tuple(dict.fromkeys(intent.storage_ips))
      if any(get_ip_version(address) != 4 for address in addresses):
        raise DatabaseWriteError('Resolved storage payload must contain IPv4 addresses')
      if intent.id in domain_ids:
        groups.append(tuple(group))
        group = []
        domain_ids.clear()
      group.append(DomainResolutionIntent(intent.id, intent.resolution_complete, addresses, intent.last_attempt_at))
      domain_ids.add(intent.id)
    if group:
      groups.append(tuple(group))
    return groups

  @staticmethod
  async def __writer_parameter_budget(connection: AsyncConnection, minimum: int) -> int:
    """Read this physical connection's native limit on its owning driver thread."""
    try:
      if aiosqlite_version != '0.22.1':
        raise DatabaseConfigurationError('SQLite parameter limit driver is unsupported')
      raw_connection = await connection.get_raw_connection()
      driver = raw_connection.driver_connection
      if driver is None:
        raise DatabaseConfigurationError('SQLite parameter limit driver is unavailable')
      actual_limit = await driver._execute(driver._conn.getlimit, SQLITE_LIMIT_VARIABLE_NUMBER)
    except Exception as err:
      raise DatabaseConfigurationError('Cannot determine SQLite statement parameter budget') from err
    if type(actual_limit) is not int or actual_limit < minimum:
      raise DatabaseConfigurationError('SQLite statement parameter budget is insufficient')
    return min(actual_limit, DNS_SQL_PARAMETER_CAP)

  async def __reconcile_domain_group(
    self, session: AsyncSession, group: tuple[DomainResolutionIntent, ...], budget: int
  ) -> None:
    """Reconcile distinct domains together without changing shared-address ownership."""
    domain_ids = tuple(intent.id for intent in group)
    if any(domain_id <= 0 for domain_id in domain_ids):
      raise DatabaseWriteError('Resolved domain is unavailable')
    for portion in batched(domain_ids, budget, strict=False):
      parents = (await session.execute(select(DomainsDbo.id).where(DomainsDbo.id.in_(portion)))).scalars().all()
      if set(parents) != set(portion):
        raise DatabaseWriteError('Resolved domain is unavailable')

    owners: dict[str, int] = {}
    for intent in group:
      for address in intent.storage_ips:
        owners.setdefault(address, intent.id)
    # The mapped use_default_gw client default adds a fourth bind to each row.
    for portion in batched(owners.items(), budget // DNS_GLOBAL_ROW_BINDS, strict=False):
      await session.execute(
        insert(IpRecordsDbo)
        .values([{'ip_address': address, 'domain_id': domain_id, 'addr_type': 4} for address, domain_id in portion])
        .prefix_with('OR IGNORE')
      )

    address_ids: dict[str, int] = {}
    for portion in batched(owners, budget, strict=False):
      rows = (
        await session.execute(
          select(IpRecordsDbo.ip_address, IpRecordsDbo.id).where(IpRecordsDbo.ip_address.in_(portion))
        )
      ).all()
      for address, ip_id in rows:
        if address in address_ids:
          raise DatabaseWriteError('Resolved IP identity mapping is inconsistent')
        address_ids[address] = ip_id
    if address_ids.keys() != owners.keys():
      raise DatabaseWriteError('Resolved IP identity mapping is incomplete')

    supports = (
      {'ip_record_id': address_ids[address], 'domain_id': intent.id, 'ip_list_id': None}
      for intent in group
      for address in intent.storage_ips
    )
    for portion in batched(supports, budget // DNS_SUPPORT_ROW_BINDS, strict=False):
      await session.execute(insert(IpSupportDbo).values(list(portion)).prefix_with('OR IGNORE'))

    complete = {intent.id: set(intent.storage_ips) for intent in group if intent.resolution_complete}
    if not complete:
      return
    # SQLite LIMIT also binds OFFSET; reserve both, IPv4, and the keyset cursor.
    for portion in batched(complete, budget - DNS_SUPPORT_PAGE_FIXED_BINDS, strict=False):
      last_support_id: int | None = None
      while True:
        page = (
          select(IpSupportDbo.id, IpSupportDbo.domain_id, IpRecordsDbo.ip_address)
          .join(IpRecordsDbo, IpRecordsDbo.id == IpSupportDbo.ip_record_id)
          .where(IpSupportDbo.domain_id.in_(portion), IpRecordsDbo.addr_type == 4)
          .order_by(IpSupportDbo.id)
          .limit(DNS_SUPPORT_PAGE_SIZE)
        )
        if last_support_id is not None:
          page = page.where(IpSupportDbo.id > last_support_id)
        rows = (await session.execute(page)).all()
        if not rows:
          break
        last_support_id = rows[-1][0]
        obsolete = (support_id for support_id, domain_id, address in rows if address not in complete[domain_id])
        for obsolete_portion in batched(obsolete, budget, strict=False):
          await session.execute(delete(IpSupportDbo).where(IpSupportDbo.id.in_(obsolete_portion)))

  async def __finish_ip_supports(self, session: AsyncSession) -> None:
    """Delete final orphans and repair only vanished incumbent projections."""
    has_support = exists().where(IpSupportDbo.ip_record_id == IpRecordsDbo.id)
    await session.execute(delete(IpRecordsDbo).where(~has_support))
    incumbent = (
      IpRecordsDbo.ip_list_id.is_(None)
      & exists().where(
        IpSupportDbo.ip_record_id == IpRecordsDbo.id,
        IpSupportDbo.domain_id == IpRecordsDbo.domain_id,
        IpSupportDbo.ip_list_id.is_(None),
      )
    ) | (
      IpRecordsDbo.ip_list_id.is_not(None)
      & exists().where(
        IpSupportDbo.ip_record_id == IpRecordsDbo.id,
        IpSupportDbo.domain_id == IpRecordsDbo.domain_id,
        IpSupportDbo.ip_list_id.is_not(None),
        IpSupportDbo.ip_list_id == IpRecordsDbo.ip_list_id,
      )
    )
    representative = (
      select(IpSupportDbo.domain_id, IpSupportDbo.ip_list_id)
      .where(IpSupportDbo.ip_record_id == IpRecordsDbo.id)
      .order_by(IpSupportDbo.domain_id, IpSupportDbo.ip_list_id.is_not(None), IpSupportDbo.ip_list_id)
      .limit(1)
      .correlate(IpRecordsDbo)
    )
    await session.execute(
      update(IpRecordsDbo)
      .where(~incumbent)
      .values(
        domain_id=representative.with_only_columns(IpSupportDbo.domain_id).scalar_subquery(),
        ip_list_id=representative.with_only_columns(IpSupportDbo.ip_list_id).scalar_subquery(),
        updated_at=IpRecordsDbo.updated_at,
      )
    )

  @staticmethod
  def __domain_addition_rows(queue_elements: list[QueueElementDto]) -> Iterator[dict[str, Any]]:
    """Yield ready insert parameters in admission order, reopening staged input at each retry."""
    # command selects normal or staged additions. item is an ordinary domain request.
    for command in queue_elements:
      if command.target == TargetAction.DOMAINS_ADD:
        for item in command.elements:
          yield {'name': item.domain, 'domain_list_id': item.list_id, 'ros_comment': item.ros_comment}
      if command.target == TargetAction.DOMAINS_LISTS_IMPORT:
        # changes owns the replayable file. line holds list_id and name, separated by the tab discarded as _.
        changes: DomainListImport = command.elements[0]
        changes.additions.seek(0)
        for line in changes.additions:
          list_id, _, name = line.removesuffix('\n').partition('\t')
          yield {'name': name, 'domain_list_id': int(list_id), 'ros_comment': None}

  @staticmethod
  def __domain_deletion_ids(queue_elements: list[QueueElementDto]) -> Iterator[int]:
    """Yield direct deletion IDs from normal commands and replayable refresh files."""
    # command selects the deletion source. changes owns the staged file with one ID per line.
    for command in queue_elements:
      if command.target == TargetAction.DOMAINS_DELETE:
        yield from command.elements
      if command.target == TargetAction.DOMAINS_LISTS_IMPORT:
        changes: DomainListImport = command.elements[0]
        changes.deletions.seek(0)
        # line holds one staged obsolete domain ID.
        for line in changes.deletions:
          yield int(line)

  async def __batch_items_commit(self: Self, queue_elements: list[QueueElementDto]) -> None:
    """Persist queue_elements atomically and translate persistence failures.

    Category phases retain their existing order. Resolution intents reconcile
    supports first, then record all attempt dates before direct domain deletion;
    complete-only checkpoints remain after deletion. Commit confirms receipts.
    Only known precommit BUSY/LOCKED failures with successful rollback and release
    are retryable; an uncertain commit never becomes an automatic replay.
    Tagged batches also record physical completion separately from receipt evidence.
    """
    logger.debug(f'Try prepare elements count={len(queue_elements)} ...')
    # attempt_started times this batch attempt; preparation_finished distinguishes preparation failures.
    attempt_started = perf_counter()
    preparation_finished = False
    # transaction_started and transaction_outcome track the explicit write transaction's metric interval.
    transaction_started: float | None = None
    transaction_outcome = 'failure'
    # db_session owns the only runtime write transaction for this batch.
    db_session: AsyncSession | None = None
    # driver is the existing aiosqlite connection when this attempt contains scoped writes.
    driver: AioSQLiteConnection | None = None
    # native_write_ended initially reflects the absence of BEGIN and later requires native return evidence.
    native_write_ended = True
    # commit_started marks ambiguous-outcome territory; committed records a confirmed commit return.
    commit_started = False
    committed = False
    # failure retains the first persistence error; rollback_ok and release_ok gate safe retries.
    failure: Exception | CancelledError | None = None
    rollback_ok = True
    release_ok = True

    def record_native_commit(_session: Session) -> None:
      """Record commit return before SQLAlchemy releases the connection.

      SQLAlchemy passes _session to the listener registered on that same session.
      No additional inspection is needed to record this event for the attempt.
      """
      nonlocal native_write_ended
      native_write_ended = True

    try:
      # queue_element is each admitted category command; item is its category-specific payload.
      # dns_servers_add prepares server rows; dns_servers_delete selects IDs and
      # dns_servers_delete_all records whether the nondefault-server set must be cleared.
      dns_servers_add: list[dict[str, str | None]] = [
        {
          DnsServersDbo.server.property.key: item.server,
          DnsServersDbo.doh_server.property.key: item.doh_server,
          DnsServersDbo.description.property.key: item.description,
        }
        for queue_element in queue_elements
        if queue_element.target == TargetAction.DNS_SERVERS_ADD
        for item in queue_element.elements
      ]
      dns_servers_delete: list[int] = [
        item
        for queue_element in queue_elements
        if queue_element.target == TargetAction.DNS_SERVERS_DELETE
        for item in queue_element.elements
      ]
      dns_servers_delete_all: list[QueueElementDto] = [
        queue_element for queue_element in queue_elements if queue_element.target == TargetAction.DNS_SERVERS_DELETE_ALL
      ]
      # domains_lists_add prepares new lists; domains_lists_delete selects list IDs;
      # domains_lists_delete_all requests a clear; domains_lists_update carries metadata changes.
      domains_lists_add: list[dict[str, str | None]] = [
        {
          DomainsListsDbo.name.property.key: item.name,
          DomainsListsDbo.url.property.key: item.url,
          DomainsListsDbo.description.property.key: item.description,
        }
        for queue_element in queue_elements
        if queue_element.target == TargetAction.DOMAINS_LISTS_ADD
        for item in queue_element.elements
      ]
      domains_lists_delete: list[int] = [
        item
        for queue_element in queue_elements
        if queue_element.target == TargetAction.DOMAINS_LISTS_DELETE
        for item in queue_element.elements
      ]
      domains_lists_delete_all: list[QueueElementDto] = [
        queue_element
        for queue_element in queue_elements
        if queue_element.target == TargetAction.DOMAINS_LISTS_DELETE_ALL
      ]
      domains_lists_update: list[dict[str, str | int | None]] = [
        {
          DomainsListsDbo.id.property.key: item.id,
          DomainsListsDbo.name.property.key: item.name,
          DomainsListsDbo.url.property.key: item.url,
          DomainsListsDbo.description.property.key: item.description,
          DomainsListsDbo.hash.property.key: item.hash,
          DomainsListsDbo.attempts.property.key: item.attempts,
        }
        for queue_element in queue_elements
        if queue_element.target in (TargetAction.DOMAINS_LISTS_UPDATE, TargetAction.DOMAINS_LISTS_IMPORT)
        for item in (
          queue_element.elements[0].lists
          if queue_element.target == TargetAction.DOMAINS_LISTS_IMPORT
          else queue_element.elements
        )
      ]
      # domains_delete_all requests a clear after direct domain deletions.
      domains_delete_all: list[QueueElementDto] = [
        queue_element for queue_element in queue_elements if queue_element.target == TargetAction.DOMAINS_DELETE_ALL
      ]
      # domains_resolved_update advances complete-only checkpoints using the existing writer-time clock.
      # domain is each immutable result carried by a resolved-domain command.
      domains_resolved_update: list[dict[str, int | bool | datetime]] = [
        {
          DomainsDbo.id.property.key: domain.id,
          DomainsDbo.resolved.property.key: True,
          DomainsDbo.last_resolved_at.property.key: datetime.now(UTC),
        }
        for queue_element in queue_elements
        if queue_element.target == TargetAction.DOMAINS_RESOLVED
        for domain in queue_element.elements
        if domain.resolution_complete
      ]
      # ips_lists_add prepares list rows; ips_lists_delete selects IDs;
      # ips_lists_delete_all requests a clear; ips_lists_update carries list metadata changes.
      ips_lists_add: list[dict[str, str | None]] = [
        {
          IpsListsDbo.name.property.key: item.name,
          IpsListsDbo.url.property.key: item.url,
          IpsListsDbo.description.property.key: item.description,
        }
        for queue_element in queue_elements
        if queue_element.target == TargetAction.IPS_LISTS_ADD
        for item in queue_element.elements
      ]
      ips_lists_delete: list[int] = [
        item
        for queue_element in queue_elements
        if queue_element.target == TargetAction.IPS_LISTS_DELETE
        for item in queue_element.elements
      ]
      ips_lists_delete_all: list[QueueElementDto] = [
        queue_element for queue_element in queue_elements if queue_element.target == TargetAction.IPS_LISTS_DELETE_ALL
      ]
      ips_lists_update: list[dict[str, str | int | None]] = [
        {
          IpsListsDbo.id.property.key: item.id,
          IpsListsDbo.name.property.key: item.name,
          IpsListsDbo.url.property.key: item.url,
          IpsListsDbo.description.property.key: item.description,
          IpsListsDbo.hash.property.key: item.hash,
          IpsListsDbo.attempts.property.key: item.attempts,
        }
        for queue_element in queue_elements
        if queue_element.target == TargetAction.IPS_LISTS_UPDATE
        for item in queue_element.elements
      ]
      # ips_add prepares explicit global IP insertions without changing DNS ownership semantics.
      ips_add: list[dict[str, str | int]] = [
        {
          IpRecordsDbo.ip_address.property.key: item.addr,
          IpRecordsDbo.ip_list_id.property.key: item.list_id,
          IpRecordsDbo.domain_id.property.key: item.domain_id,
          IpRecordsDbo.addr_type.property.key: get_ip_version(item.addr),
          IpRecordsDbo.ros_comment.property.key: item.ros_comment,
          IpRecordsDbo.use_default_gw.property.key: item.use_default_gw,
        }
        for queue_element in queue_elements
        if queue_element.target == TargetAction.IPS_ADD
        for item in queue_element.elements  # item = IpsPostElementReq
      ]
      # resolution_intents retains admission order; element is each command and intent its frozen result.
      resolution_intents: list[DomainResolutionIntent] = [
        intent
        for element in queue_elements
        if element.target == TargetAction.DOMAINS_RESOLVED
        for intent in element.elements
      ]
      # resolution_groups keeps repeated-ID reconciliation sequential while batching distinct IDs.
      resolution_groups = self.__prepare_domain_groups(resolution_intents)
      # domains_attempt_update preserves each frozen time in admission order, including repeated IDs.
      domains_attempt_update = [
        {DomainsDbo.id.property.key: intent.id, DomainsDbo.last_attempt_at.property.key: intent.last_attempt_at}
        for intent in resolution_intents
      ]
      # list_withdrawals collects ownership removals; withdrawal is one list-specific payload.
      list_withdrawals: list[IpListWithdrawal] = [
        withdrawal
        for element in queue_elements
        if element.target == TargetAction.IPS_LIST_WITHDRAW
        for withdrawal in element.elements
      ]
      # ips_id_delete and ips_addr_delete select explicit global deletions;
      # ips_delete_all records a request to clear all nondefault global IPs.
      ips_id_delete: list[int] = [
        item
        for queue_element in queue_elements
        if queue_element.target == TargetAction.IPS_DELETE_ID
        for item in queue_element.elements
      ]
      ips_addr_delete: list[str] = [
        item
        for queue_element in queue_elements
        if queue_element.target == TargetAction.IPS_DELETE_ADDR
        for item in queue_element.elements
      ]
      ips_delete_all: list[QueueElementDto] = [
        queue_element for queue_element in queue_elements if queue_element.target == TargetAction.IPS_DELETE_ALL
      ]
      # ros_configs_add prepares device rows; ros_configs_delete selects IDs;
      # ros_configs_delete_all requests a clear of nondefault devices.
      ros_configs_add: list[dict[str, str | None]] = [
        {
          RosConfigsDbo.host.property.key: item.host,
          RosConfigsDbo.user.property.key: item.user,
          RosConfigsDbo.passwd.property.key: item.user_password,
          RosConfigsDbo.bgp_list_name.property.key: item.bgp_list_name,
          RosConfigsDbo.description.property.key: item.description,
        }
        for queue_element in queue_elements
        if queue_element.target == TargetAction.ROS_CONFIG_ADD
        for item in queue_element.elements  # item = RosConfigsPostElementReq
      ]
      ros_configs_delete: list[int] = [
        item
        for queue_element in queue_elements
        if queue_element.target == TargetAction.ROS_CONFIG_DELETE
        for item in queue_element.elements
      ]
      ros_configs_delete_all: list[QueueElementDto] = [
        queue_element for queue_element in queue_elements if queue_element.target == TargetAction.ROS_CONFIG_DELETE_ALL
      ]
      preparation_finished = True
      observe_duration(writer_duration, attempt_started, phase='prepare', outcome='complete')
      with suppress(Exception, CancelledError):
        observe_writer_batch_size(
          len(queue_elements), len(resolution_intents), sum(len(intent.storage_ips) for intent in resolution_intents)
        )
      #
      #
      db_session = await self.__write_connect()
      # Connection setup precedes the timed explicit write transaction.
      # connection is the physical batch connection whose bind budget controls reconciliation.
      connection = await db_session.connection()
      # The unchanged final projection uses two LIMIT/OFFSET pairs even without DNS work.
      # minimum_budget accommodates the existing projection and any complete-support withdrawal page.
      minimum_budget = max(
        DNS_GLOBAL_ROW_BINDS,
        DNS_SUPPORT_PAGE_FIXED_BINDS + 1 if any(intent.resolution_complete for intent in resolution_intents) else 0,
      )
      # parameter_budget bounds every reconciliation statement for this physical connection.
      parameter_budget = await self.__writer_parameter_budget(connection, minimum_budget)
      if any(queue_element.write_scope is not None for queue_element in queue_elements):
        # raw_driver is the actual driver checked out by this session, before BEGIN can reach SQLite.
        raw_driver = (await connection.get_raw_connection()).driver_connection
        if not isinstance(raw_driver, AioSQLiteConnection):
          raise DatabaseConfigurationError('Scoped write requires the active SQLite driver')
        driver = raw_driver
        event.listen(db_session.sync_session, 'after_commit', record_native_commit)
      # Recording with immediate write lock
      transaction_started = perf_counter()
      native_write_ended = driver is None
      await db_session.execute(text('BEGIN IMMEDIATE'))
      # DNS SERVERS
      if len(dns_servers_add) > 0:
        await DnsServersDbo.add_batch(db_session=db_session, items=dns_servers_add)
      if len(dns_servers_delete) > 0:
        await db_session.execute(delete(DnsServersDbo).where(DnsServersDbo.id.in_(dns_servers_delete)))
      if len(dns_servers_delete_all) > 0:
        await db_session.execute(delete(DnsServersDbo).where(DnsServersDbo.id > 0))
      # DOMAINS LISTS
      if len(domains_lists_add) > 0:
        await DomainsListsDbo.add_batch(db_session=db_session, items=domains_lists_add)
      if len(domains_lists_delete) > 0:  # ATTEMPTS
        await db_session.execute(delete(DomainsListsDbo).where(DomainsListsDbo.id.in_(domains_lists_delete)))
      if len(domains_lists_delete_all) > 0:
        await db_session.execute(delete(DomainsListsDbo).where(DomainsListsDbo.id > 0))
      if len(domains_lists_update) > 0:
        await db_session.execute(update(DomainsListsDbo), domains_lists_update)
      # IPS LISTS
      if len(ips_lists_add) > 0:
        await IpsListsDbo.add_batch(db_session=db_session, items=ips_lists_add)
      if len(ips_lists_delete) > 0:  # ATTEMPTS
        await db_session.execute(delete(IpsListsDbo).where(IpsListsDbo.id.in_(ips_lists_delete)))
      if len(ips_lists_delete_all) > 0:
        await db_session.execute(delete(IpsListsDbo).where(IpsListsDbo.id > 0))
      if len(ips_lists_update) > 0:
        await db_session.execute(update(IpsListsDbo), ips_lists_update)
      # IPS
      if ips_add:
        await self.__add_explicit_ips(db_session, ips_add)
      with observe_writer_phase('reconcile'):
        # group is the next distinct-ID portion, preserving repeated-ID intent order.
        for group in resolution_groups:
          await self.__reconcile_domain_group(db_session, group, parameter_budget)
      # Mark every reconciled attempt while all domain parents still exist. A
      # later partial-result deletion may commit, while complete checkpoints keep
      # their existing post-deletion row-count validation and rollback behavior.
      if domains_attempt_update:
        await db_session.execute(update(DomainsDbo), domains_attempt_update)
      for withdrawal in list_withdrawals:
        await db_session.execute(
          delete(IpSupportDbo).where(
            IpSupportDbo.ip_list_id == withdrawal.list_id,
            IpSupportDbo.ip_record_id.in_(withdrawal.ip_record_ids),
          )
        )
      if len(ips_id_delete) > 0:
        await db_session.execute(delete(IpRecordsDbo).where(IpRecordsDbo.id.in_(ips_id_delete)))
      if len(ips_addr_delete) > 0:
        await db_session.execute(delete(IpRecordsDbo).where(IpRecordsDbo.ip_address.in_(ips_addr_delete)))
      if len(ips_delete_all) > 0:
        await db_session.execute(delete(IpRecordsDbo).where(IpRecordsDbo.id > 0))
      # DOMAINS (after ips processing)
      # additions and deletions are single DML pages. Direct deletions also respect the connection's bind limit.
      for additions in batched(self.__domain_addition_rows(queue_elements), DOMAIN_IMPORT_BATCH_SIZE, strict=False):
        await DomainsDbo.add_batch(db_session=db_session, items=list(additions))
      for deletions in batched(
        self.__domain_deletion_ids(queue_elements), min(DOMAIN_IMPORT_BATCH_SIZE, parameter_budget), strict=False
      ):
        await db_session.execute(delete(DomainsDbo).where(DomainsDbo.id.in_(deletions)))
      if len(domains_delete_all) > 0:
        await db_session.execute(delete(DomainsDbo).where(DomainsDbo.id > 0))
      if len(domains_resolved_update) > 0:
        await db_session.execute(update(DomainsDbo), domains_resolved_update)
      # ROS CONFIGS
      if len(ros_configs_add) > 0:
        await RosConfigsDbo.add_batch(db_session=db_session, items=ros_configs_add)
      if len(ros_configs_delete) > 0:
        await db_session.execute(delete(RosConfigsDbo).where(RosConfigsDbo.id.in_(ros_configs_delete)))
      if len(ros_configs_delete_all) > 0:
        await db_session.execute(delete(RosConfigsDbo).where(RosConfigsDbo.id > 0))
      #
      with observe_writer_phase('finish'):
        await self.__finish_ip_supports(db_session)
      # Any failure from commit itself has an ambiguous physical outcome.
      commit_started = True
      # commit_timer measures physical commit; commit_outcome stays unknown until commit returns.
      commit_timer = perf_counter()
      commit_outcome = 'unknown'
      try:
        await db_session.commit()
        native_write_ended = True
        committed = True
        commit_outcome = 'confirmed'
      finally:
        observe_duration(writer_duration, commit_timer, phase='commit', outcome=commit_outcome)
      transaction_outcome = 'confirmed'
      observe_duration(writer_duration, transaction_started, phase='transaction', outcome=transaction_outcome)
      transaction_started = None
      self.__notify_batch(queue_elements, 'confirmed', final=True)
    # err is the preparation/transaction failure retained for cleanup and sanitized translation.
    except (Exception, CancelledError) as err:
      failure = err
      if not preparation_finished:
        observe_duration(
          writer_duration,
          attempt_started,
          phase='prepare',
          outcome='cancelled' if isinstance(err, CancelledError) else 'failure',
        )
      logger.error('Database batch attempt failed', exc_info=DatabaseWriteError('Database batch attempt failed'))
      if transaction_started is not None:
        transaction_outcome = (
          'unknown' if commit_started else 'cancelled' if isinstance(err, CancelledError) else 'failure'
        )
        observe_duration(writer_duration, transaction_started, phase='transaction', outcome=transaction_outcome)
        transaction_started = None
      if driver is not None and not native_write_ended:
        # The same driver's FIFO orders this rollback behind any BEGIN, SQL or COMMIT still in flight.
        try:
          await driver.rollback()
        except Exception, CancelledError:
          logger.error(
            'Native rollback did not confirm the end of a scoped write',
            exc_info=DatabaseWriteError('Scoped write cleanup could not be confirmed'),
          )
        else:
          native_write_ended = True
      if db_session is not None:
        # rollback_started times the attempt to release precommit changes safely.
        rollback_started = perf_counter()
        try:
          await db_session.rollback()
        except Exception, CancelledError:
          rollback_ok = False
          logger.error(
            'Database batch rollback failed',
            exc_info=DatabaseWriteError('Database batch rollback failed'),
          )
        finally:
          observe_duration(
            writer_duration, rollback_started, phase='rollback', outcome='complete' if rollback_ok else 'failure'
          )
    finally:
      # Preserve missing evidence from earlier retries. A successful later attempt uses a different connection.
      self.__batch_quiescence_unproven |= not native_write_ended
      if db_session is not None:
        # cleanup_started times physical session release after commit or rollback.
        cleanup_started = perf_counter()
        try:
          await db_session.close()
        except (Exception, CancelledError) as err:
          release_ok = False
          self.__session_cleanup_failed = True
          if failure is None:
            failure = err
          logger.error(
            'Database batch session cleanup failed',
            exc_info=DatabaseWriteError('Database batch session cleanup failed'),
          )
        finally:
          observe_duration(
            writer_duration, cleanup_started, phase='cleanup', outcome='complete' if release_ok else 'failure'
          )
      observe_duration(
        writer_duration,
        attempt_started,
        phase='attempt',
        outcome=(
          'confirmed'
          if committed
          else 'unknown'
          if commit_started
          else 'failure'
          if failure is not None
          else 'complete'
        ),
      )
    if failure is not None:
      # SQLite extended result codes retain the primary code in the low byte.
      # original unwraps configuration causes to inspect the actual SQLite error without exposing it.
      original = getattr(failure, 'orig', failure)
      while isinstance(original, DatabaseConfigurationError) and original.__cause__ is not None:
        original = original.__cause__
      # sqlite_code identifies BUSY/LOCKED; retryable requires known rollback/release before commit began.
      sqlite_code = getattr(original, 'sqlite_errorcode', None)
      retryable = (
        not commit_started
        and rollback_ok
        and release_ok
        and isinstance(original, SQLiteError)
        and isinstance(sqlite_code, int)
        and sqlite_code & 0xFF in (SQLITE_BUSY, SQLITE_LOCKED)
        and not isinstance(failure, CancelledError)
      )
      raise BatchWriteError(
        'Database batch cleanup failed after commit' if committed else 'Database batch could not be committed',
        retryable=retryable,
        committed=committed,
        outcome_unknown=commit_started and not committed,
      ) from failure


# Init DataBase
try:
  db: DataBase = DataBase()
except Exception as err:
  raise err
