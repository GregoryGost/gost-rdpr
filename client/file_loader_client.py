from collections.abc import AsyncGenerator, Generator, Iterator
from contextlib import ExitStack, asynccontextmanager, contextmanager
from hashlib import sha256
from heapq import merge
from ipaddress import IPv6Network
from itertools import groupby
from pathlib import Path
from re import Pattern, compile
from tempfile import TemporaryDirectory
from typing import Self

from httpx import AsyncClient, Response

from logger.logger import logger
from models.dto.domains_lists_dto import DomainsListDto
from models.dto.ips_lists_dto import IpsListDto

from .http_base_client import HttpClient


class _DomainRunWriteError(OSError):
  """Report incomplete local staging separately from a failed download."""


class SortedDomainRuns:
  """Stage text records on disk with bounded sort buffers and merge fan-in."""

  # _max_records and _max_chars cap the pending run. _merge_width caps open inputs.
  _max_records = 4096
  _max_chars = 1024 * 1024
  _merge_width = 16

  def __init__(self, directory: Path) -> None:
    """Use a caller-owned directory for the lifetime of these sorted runs."""
    # _directory holds named runs. _pending stores unique records for the next run.
    self._directory = directory
    self._pending: set[str] = set()
    # _chars counts buffered characters and _runs counts completed first-pass files.
    self._chars = 0
    self._runs = 0

  def add(self, record: str) -> None:
    """Append a newline-free record, spilling the current run at the buffer limit."""
    if record in self._pending:
      return
    self._pending.add(record)
    self._chars += len(record)
    if len(self._pending) >= self._max_records or self._chars >= self._max_chars:
      self._flush()

  def _flush(self) -> None:
    """Write one sorted run and release its in-memory records."""
    # output receives the next run and record is one unique buffered key.
    with (self._directory / f'0-{self._runs}').open('w', encoding='utf-8', newline='\n') as output:
      output.writelines(f'{record}\n' for record in sorted(self._pending))
    self._pending.clear()
    self._chars = 0
    self._runs += 1

  def seal(self) -> bool:
    """Flush the last buffered run and report whether this snapshot has any records."""
    if self._pending:
      self._flush()
    return bool(self._runs)

  @contextmanager
  def open_records(self) -> Generator[Iterator[str] | None]:
    """Consume the sorted runs once, replacing intermediate files when another merge pass is needed."""
    if not self.seal():
      yield None
      return

    # level and runs identify the current pass and its number of dense, numbered files.
    level = 0
    runs = self._runs
    while runs > self._merge_width:
      # next_runs counts outputs. offset and index select at most one fan-in group.
      next_runs = 0
      for offset in range(0, runs, self._merge_width):
        # paths holds this group's filenames and target receives their merged keys.
        paths = [self._directory / f'{level}-{index}' for index in range(offset, min(runs, offset + self._merge_width))]
        target = self._directory / f'{level + 1}-{next_runs}'
        # stack closes the group before removal. path names an input and inputs holds the streams.
        with ExitStack() as stack:
          inputs = [stack.enter_context(path.open(encoding='utf-8', newline='\n')) for path in paths]
          # output is the new run and line is each distinct key. _ discards the duplicate group.
          output = stack.enter_context(target.open('w', encoding='utf-8', newline='\n'))
          output.writelines(line for line, _ in groupby(merge(*inputs)))
        for path in paths:
          path.unlink()
        next_runs += 1
      level += 1
      runs = next_runs
    # stack owns the final readers. index names each remaining run and inputs holds the streams.
    with ExitStack() as stack:
      inputs = [
        stack.enter_context((self._directory / f'{level}-{index}').open(encoding='utf-8', newline='\n'))
        for index in range(runs)
      ]
      # line is the distinct key without its newline when returned. _ discards its duplicate group.
      yield (line.removesuffix('\n') for line, _ in groupby(merge(*inputs)))


class FileLoaderClient:
  __ips_pattern: Pattern[str] = compile(
    r'(?<![\w:])(?P<ipv6>[0-9a-fA-F]*:[0-9a-fA-F]*:(?:[0-9a-fA-F:.]*[0-9a-fA-F:])?'
    r'(?:/[0-9]+)?)(?![\w:/])|'
    r'(?P<ipv4>\b(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}'
    r'(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:/(?:[0-9]|[1-2][0-9]|3[0-2]))?\b)'
  )
  __domains_pattern: Pattern[str] = compile(
    r'(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.){1,}'
    r'(?:[xX][nN]--[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,57}[a-zA-Z0-9])?|[a-zA-Z]{2,63})(?![a-zA-Z0-9-])'
  )
  __client: AsyncClient = HttpClient.get_client('file_loader')

  def __init__(self: Self):
    logger.debug(f'{self.__class__.__name__} init ...')

  async def get_domains_from_lists(self: Self, lists: list[DomainsListDto]) -> None:
    """Populate legacy list DTOs for callers that ask for the complete domain sets."""
    # source receives the digest and a materialized set. domains borrows the merged stream.
    for source in lists:
      async with self.open_domains_from_list(source) as domains:
        if domains is not None:
          source.found_elements = set(domains)

  @asynccontextmanager
  async def open_domains_from_list(self, source: DomainsListDto) -> AsyncGenerator[Iterator[str] | None]:
    """Expose sorted names from a changed, nonempty source for the caller's context.

    The file is deleted when the context ends, including on cancellation. HTTP
    failure, an unchanged digest, or an empty source yields no replacement.
    """
    # directory owns the scratch files. runs holds the sealed result until this context ends.
    with TemporaryDirectory(prefix='gost-domain-source-') as directory:
      runs = await self.prepare_domains_from_list(source, Path(directory))
      if runs is None:
        yield None
        return
      # records is the bounded merge stream for this single source.
      with runs.open_records() as records:
        yield records

  async def prepare_domains_from_list(self, source: DomainsListDto, directory: Path) -> SortedDomainRuns | None:
    """Download and seal one source in an empty, caller-owned directory.

    Only a changed, nonempty download updates source.hash. A returned snapshot
    owns no open file handles or buffered records, so it can await later sources.
    """
    # runs prepares the accepted names. digest is the hash of the downloaded content.
    runs = SortedDomainRuns(directory)
    digest = await self.__download_domain_runs(source, runs)
    if digest is None or digest == source.hash:
      return None
    if not runs.seal():
      source.found_elements = None
      return None
    source.hash = digest
    return runs

  async def __download_domain_runs(self, source: DomainsListDto, runs: SortedDomainRuns) -> str | None:
    """Parse domain tokens into runs and hash the same decoded lines as earlier refreshes."""
    # hasher measures the decoded lines with normalized newline separators.
    hasher = sha256()
    try:
      # head_response indicates whether to try downloading the source body.
      head_response = await self.__client.head(url=source.url)
      if not head_response.is_success:
        source.attempts += 1
        return None

      # response owns the body stream. line holds decoded text and match is an accepted token.
      async with self.__client.stream(method='GET', url=source.url) as response:
        response.raise_for_status()
        async for line in response.aiter_lines():
          hasher.update(line.encode('utf-8', errors='ignore'))
          hasher.update(b'\n')
          for match in self.__domains_pattern.finditer(line):
            try:
              runs.add(match[0])
            # err is a scratch write failure, which makes the entire preparation incomplete.
            except OSError as err:
              raise _DomainRunWriteError('Cannot stage domain records') from err
      return hasher.hexdigest().upper()
    except _DomainRunWriteError:
      # A scratch file failure aborts preparation because the output may be incomplete.
      raise
    # err explains a download failure that still allows other sources to refresh.
    except Exception as err:
      logger.error('Download domains list "%s" failed: [%s] %s', source.name, type(err).__name__, err, exc_info=True)
      return None

  async def get_ips_from_lists(self: Self, lists: list[IpsListDto]) -> None:
    """Download IP sources and record changed, nonempty lists for reconciliation."""
    logger.debug('Downloading IP lists: count=%s', len(lists))
    try:
      # file describes the source and receives its digest, entries or failed HEAD count.
      for file in lists:
        # found_elements deduplicates accepted addresses within this download.
        found_elements: set[str] = set()
        # hasher measures the decoded lines with normalized newline separators.
        hasher = sha256()
        try:
          # head_response indicates whether to try downloading the source body.
          head_response: Response = await self.__client.head(url=file.url)
          if not head_response.is_success:
            # If the file does not exist, update attempts: + 1
            file.attempts = file.attempts + 1
            continue
          # response owns the body stream until this source has been read or fails.
          async with self.__client.stream(method='GET', url=file.url) as response:
            response.raise_for_status()
            #
            # line is one decoded line. line_bytes is its contribution before the newline separator.
            async for line in response.aiter_lines():
              line_bytes: bytes = line.encode('utf-8', errors='ignore')
              hasher.update(line_bytes)
              hasher.update(b'\n')
              #
              # match identifies the next IP token. ipv4 holds its IPv4 form when present.
              for match in self.__ips_pattern.finditer(line):
                if ipv4 := match['ipv4']:
                  found_elements.add(ipv4)
                  continue
                # ipv6 is the IPv6 candidate, which can still fail network validation.
                ipv6 = match['ipv6']
                try:
                  IPv6Network(ipv6)
                except ValueError:
                  logger.debug('Skipping an invalid IPv6 token in an IP list')
                  continue
                found_elements.add(ipv6)
          # hash is compared with the last saved digest before applying any membership changes.
          hash: str = hasher.hexdigest().upper()
          if hash == file.hash:
            continue
          if len(found_elements) == 0:
            file.found_elements = None
            continue
          file.hash = hash
          file.found_elements = found_elements
          logger.debug('Parsed IP list %s: count=%s hash=%s', file.name, len(found_elements), hash)
        # err records this source's failure while the remaining sources can still be downloaded.
        except Exception as err:
          logger.error(f'Download ips lists file "{file.name}" error: [{err.__class__.__name__}] {err}', exc_info=True)
          continue
      logger.debug('Finished downloading IP lists: count=%s', len(lists))
    # err describes a failure outside the download of a single source.
    except Exception as err:
      logger.error(f'Download ips lists error: [{err.__class__.__name__}] {err}')
      raise err
