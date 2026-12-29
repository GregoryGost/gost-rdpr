from typing import Any, Self

from cashews import cache
from cashews.backends.interface import Backend

from config.config import settings
from logger.logger import logger
from metrics.metrics import ripe_cache_entries


class Cache:
  """
  Async cache framework with simple API to build fast and reliable applications.
  Doc: https://github.com/Krukov/cashews
  """

  def __init__(self, prefix: str, size: int | None = None) -> None:
    if size is not None:
      mem = f'mem://?size={size}'
    else:
      mem = 'mem://'
    self.cache: Backend = cache.setup(mem, prefix=prefix)
    logger.debug(f'{self.__class__.__name__} init')

  async def get(self: Self, key: str) -> Any | None:
    return await self.cache.get(key)

  async def clear(self: Self) -> None:
    await self.cache.clear()

  async def set(self: Self, key: str, value: Any, expire: float | None = None) -> None:
    await self.cache.set(key=key, value=value, expire=expire)

  def lock(self: Self, key: str, expire: float, wait: bool = True) -> Any:
    return self.cache.lock(key=key, expire=expire, wait=wait)


try:
  ripe_stat_cache: Cache = Cache('ripe_stat_cache', size=settings.ripe_stat_cache_size)
except Exception as err:
  raise err


async def sample_ripe_cache_entries() -> None:
  """Sample retained in-memory RIPEstat keys without reading their values."""
  try:
    # entries counts all keys still stored by the backend, including keys awaiting expiration cleanup.
    entries = await ripe_stat_cache.cache.get_keys_count()
  except OSError, RuntimeError:
    ripe_cache_entries.set(float('nan'))
  else:
    ripe_cache_entries.set(entries)
