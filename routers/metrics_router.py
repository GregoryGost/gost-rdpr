from typing import Self

from fastapi import APIRouter, status
from fastapi.responses import PlainTextResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, REGISTRY
from prometheus_client.openmetrics.exposition import generate_latest

from cache.cache import sample_ripe_cache_entries
from client import domains_resolving_client
from database.db import db
from jobs.job_registry import background_job_counts
from logger.logger import logger
from metrics.metrics import register_runtime_counts
from models.http.base import ErrorResp

from .base_router import BaseRouter

# Scrape registration belongs to the metrics integration, independent of imports of worker modules.
register_runtime_counts(
  'gost_sqlite_writer_items', 'Commands and observers retained by the SQLite writer', db.writer_counts
)
register_runtime_counts(
  'gost_sqlite_read_pool_connections', 'SQLite read pool capacity and connection counts', db.read_pool_counts
)
# The callback reads the coordinator currently serving the application.
register_runtime_counts(
  'gost_resolution_items',
  'Work and pass metadata retained by the resolution coordinator',
  lambda: domains_resolving_client.saving_coordinator.runtime_counts(),
)
register_runtime_counts('gost_background_job_active', 'Whether the background stage is active', background_job_counts)


class MetricsRouter(BaseRouter):
  """
  /metrics [GET] - prometheus metrics
  """

  def __init__(self: Self) -> None:
    self.router: APIRouter = APIRouter(tags=[self.tags.metrics_tag.name])
    logger.info('MetricsRouter init')

  def get_router(self: Self) -> APIRouter:
    """Return the public Prometheus scrape route."""
    # router receives the handler and the existing OpenAPI metadata.
    router: APIRouter = self.router

    @router.get(
      path='/metrics',
      name='Metrics',
      description='Prometheus metrics',
      response_class=PlainTextResponse,
      responses={status.HTTP_500_INTERNAL_SERVER_ERROR: {'model': ErrorResp}},
    )
    async def metrics() -> Response:
      """Return the registered metrics with a current sample of the asynchronous memory cache."""
      logger.debug('Call API route: GET /metrics')
      try:
        await sample_ripe_cache_entries()
        return PlainTextResponse(
          content=generate_latest(REGISTRY),
          headers={'Content-Type': CONTENT_TYPE_LATEST},
          status_code=status.HTTP_200_OK,
        )
      # err is the registry or exposition failure translated by the shared API boundary.
      except Exception as err:  # noqa: BLE001 - The shared API boundary logs and translates every exception.
        return self.errorResp(err)

    return router
