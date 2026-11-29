from asyncio import sleep
from typing import ClassVar, Self

from httpx import AsyncClient, BasicAuth, RemoteProtocolError, Response, Timeout
from httpx._types import HeaderTypes

from config.config import settings
from database.db import db
from logger.logger import logger
from models.dto.ip_record_dto import IpRecordDto
from models.dto.ros_config_dto import RosAction, RosConfigDto
from models.dto.ros_firewall_ip_add_dto import RosFirewallIpAddDto
from models.http.ros_rest_api_resp import (
  RosFirewallIpResp,
  RosIpRouteDefaultGatewayResp,
  RosRoutingIpResp,
  RosRoutingTableResp,
)

from .http_base_client import HttpClient


class RosClient:
  """
  HTTP REST API support starting with RouterOS v7.9
  DOC: https://help.mikrotik.com/docs/spaces/ROS/pages/47579162/REST+API
  """

  ros_update_sleep_timeout: float = 0.1
  # __protocol_error_delay preserves the short pause before moving past a protocol failure.
  __protocol_error_delay: float = settings.queue_sleep_timeout
  __task_exception_error_timeout: float = 10.0
  __headers: ClassVar[HeaderTypes] = {
    'Accept': '*/*',
    'Content-Type': 'application/json',
    'User-Agent': f'{settings.app_title} [{settings.app_version}]',
  }
  __timeout: Timeout = Timeout(
    connect=settings.req_timeout_connect,
    read=settings.ros_rest_api_read_timeout,
    write=(
      settings.ros_rest_api_write_timeout
      if settings.ros_rest_api_write_timeout is not None
      else settings.ros_rest_api_default_timeout
    ),
    pool=(
      settings.ros_rest_api_pool_timeout
      if settings.ros_rest_api_pool_timeout is not None
      else settings.ros_rest_api_default_timeout
    ),
  )
  # POST only reads /print; PATCH sets a fixed gateway; DELETE targets an exact object ID.
  __client: AsyncClient = HttpClient.get_client(
    'ros', timeout=__timeout, retry_methods=frozenset({'GET', 'POST', 'PATCH', 'DELETE'})
  )
  __fw_strict_addr_list_postfix: str = 'strict'

  def __init__(self: Self) -> None:
    logger.debug(f'{self.__class__.__name__} init ...')

  async def __sync_config(self: Self, config: RosConfigDto) -> None:
    """Reconcile one device's managed entries after checking it and reading its committed IPs.

    The caller owns cancellation and continues with later devices after a failure.
    A failed IP read exits before any mutation of this device.
    """
    logger.debug('Start RouterOS sync for config_id=%s', config.id)
    # check connection
    await self.__check(config=config)
    #
    # DATABASE
    #
    # get all addresses from database
    # stored_ip_address is the committed snapshot filtered by the device's address family when one is set.
    stored_ip_address: list[IpRecordDto] = await db.get_all_ips_for_update(addr_type=config.addr_type)
    logger.info(f'IP address count for ros update: {len(stored_ip_address)}')
    # get default gateway
    # default_ipv4_gateway is the device gateway to use when reconciling managed IPv4 routes.
    default_ipv4_gateway: RosIpRouteDefaultGatewayResp = await self.__get_ipv4_default_gateway(config=config)
    # get rdpr routing table
    # routing_table is the existing managed table, if the device already has it.
    routing_table: RosRoutingTableResp | None = await self.__get_routing_table(config=config)
    #
    # FIREWALL ADDRESS LIST
    #
    # get all ips from firewall list
    # all_ips_from_firewall_list contains the device's current managed firewall entries.
    all_ips_from_firewall_list: list[RosFirewallIpResp] = await self.__get_all_ips_from_firewall_list(config=config)
    # all_ips_from_firewall_set allows membership checks by address and list. ip is one RouterOS firewall row.
    all_ips_from_firewall_set: set[tuple[str, str]] = {(ip.address, ip.list_name) for ip in all_ips_from_firewall_list}
    # firewall_address_list_name and firewall_strict_address_list_name identify the normal and strict managed lists.
    firewall_address_list_name: str = config.bgp_list_name
    firewall_strict_address_list_name: str = f'{config.bgp_list_name}-{self.__fw_strict_addr_list_postfix}'
    # stored_firewall_addresses_set holds desired (address, list) pairs.
    # firewall_address_add holds the IPv4 records needed to create missing memberships.
    stored_firewall_addresses_set: set[tuple[str, str]] = set()
    firewall_address_add: list[RosFirewallIpAddDto] = []
    #
    # address is the next stored IP and its routing policy.
    for address in stored_ip_address:
      stored_firewall_addresses_set.add((address.ip_address, firewall_address_list_name))
      #
      if address.use_default_gw:
        stored_firewall_addresses_set.add((address.ip_address, firewall_strict_address_list_name))
      if address.addr_type == 6:
        continue
      #
      if (address.ip_address, firewall_address_list_name) not in all_ips_from_firewall_set:
        firewall_address_add.append(
          RosFirewallIpAddDto(
            ip_address=address.ip_address,
            list_name=firewall_address_list_name,
            comment=address.comment,
            addr_type=address.addr_type,
          )
        )
      if address.use_default_gw:
        if (address.ip_address, firewall_strict_address_list_name) not in all_ips_from_firewall_set:
          firewall_address_add.append(
            RosFirewallIpAddDto(
              ip_address=address.ip_address,
              list_name=firewall_strict_address_list_name,
              comment=address.comment,
              addr_type=address.addr_type,
            )
          )
    # duplicate protection in firewall list
    # duplicate_firewall_ips marks extra rows. unique_firewall_ips keeps one candidate per membership.
    duplicate_firewall_ips, unique_firewall_ips = RosFirewallIpResp.separate_duplicates(
      addresses=all_ips_from_firewall_list
    )
    # prepared firewall
    # firewall_address_delete contains duplicate and obsolete managed entries. address is the row being compared.
    firewall_address_delete: list[RosFirewallIpResp] = [
      address
      for address in unique_firewall_ips
      if (address.address, address.list_name) not in stored_firewall_addresses_set
    ]
    firewall_address_delete.extend(duplicate_firewall_ips)
    # The firewall changes now hold every row they need. Drop the working collections before reading routes.
    del all_ips_from_firewall_list, all_ips_from_firewall_set, stored_firewall_addresses_set
    del duplicate_firewall_ips, unique_firewall_ips
    #
    logger.info(f'Update RoS config [{config.id}] : firewall-address-list DELETE count={len(firewall_address_delete)}')
    logger.info(f'Update RoS config [{config.id}] : firewall-address-list ADD count={len(firewall_address_add)}')
    #
    # ROUTING
    #
    # all_ips_from_routing contains the device's current managed routes.
    all_ips_from_routing: list[RosRoutingIpResp] = await self.__get_all_ips_from_routing(config=config)
    # all_ips_from_routing_set supports presence checks. ip is a row from the device.
    all_ips_from_routing_set: set[str] = {ip.address for ip in all_ips_from_routing}
    # routing_ipv4_address_wrong_gateway_update selects IPv4 routes whose gateway differs. address is a route row.
    routing_ipv4_address_wrong_gateway_update: list[RosRoutingIpResp] = [
      address
      for address in all_ips_from_routing
      if address.gateway != default_ipv4_gateway.gateway and address.type == 4
    ]
    logger.info(
      f'Update RoS config [{config.id}] : ipv4-routing wrong gateway UPDATE '
      f'count={len(routing_ipv4_address_wrong_gateway_update)}'
    )
    # duplicate protection in route
    # duplicate_routing_ips holds extra rows. unique_routing_ips keeps one route row per normalized address.
    duplicate_routing_ips, unique_routing_ips = RosRoutingIpResp.separate_duplicates(addresses=all_ips_from_routing)
    # stored_addresses_set supports deletion checks against the SQLite snapshot. ip is one stored record.
    stored_addresses_set: set[str] = {ip.ip_address for ip in stored_ip_address}
    # routing_address_delete includes duplicate routes and routes with no stored address. address is a device row.
    routing_address_delete: list[RosRoutingIpResp] = [
      address for address in unique_routing_ips if address.address not in stored_addresses_set
    ]
    routing_address_delete.extend(duplicate_routing_ips)
    logger.info(f'Update RoS config [{config.id}] : ip-routing DELETE count={len(routing_address_delete)}')
    # routing_address_add contains absent stored routes. address is an IP record from the committed snapshot.
    routing_address_add: list[IpRecordDto] = [
      address for address in stored_ip_address if address.ip_address not in all_ips_from_routing_set
    ]
    # Release the snapshots and indexes before the mutation requests, which can take much longer than planning.
    del all_ips_from_routing, all_ips_from_routing_set, duplicate_routing_ips, unique_routing_ips
    del stored_addresses_set, stored_ip_address
    logger.info(f'Update RoS config [{config.id}] : ip-routing ADD count={len(routing_address_add)}')
    #
    # ROUTING TABLE
    #
    if routing_table is None:
      await self.__add_routing_table(config=config)
    # CHANGE WRONG GATEWAY
    if len(routing_ipv4_address_wrong_gateway_update) > 0:
      await self.__update_wrong_route_gateway(
        config=config, default_gateway=default_ipv4_gateway, address_list=routing_ipv4_address_wrong_gateway_update
      )
    # DELETE FROM FIREWALL AND ROUTING
    if len(firewall_address_delete) > 0:
      await self.__delete_from_ros(
        config=config, action=RosAction.FIREWALL_DELETE, address_list=firewall_address_delete
      )
    if len(routing_address_delete) > 0:
      await self.__delete_from_ros(config=config, action=RosAction.ROUTING_DELETE, address_list=routing_address_delete)
    # ADD NEW TO FIREWALL AND ROUTING
    if len(firewall_address_add) > 0:
      await self.__add_to_ros(config=config, action=RosAction.FIREWALL_ADD, address_list=firewall_address_add)
    if len(routing_address_add) > 0:
      await self.__add_to_ros(
        config=config,
        action=RosAction.ROUTING_ADD,
        address_list=routing_address_add,
        route_gateway=default_ipv4_gateway,
      )
    logger.debug('Finish RouterOS sync for config_id=%s', config.id)

  async def __check(self: Self, config: RosConfigDto) -> None:
    logger.debug(f'Try check RouterOS {config.host=} ...')
    try:
      url: str = f'http://{config.host}/rest/system/resource'
      auth: BasicAuth = BasicAuth(username=config.user, password=config.passwd)
      system_resource_response: Response = await self.__client.get(url=url, auth=auth)
      system_resource_response.raise_for_status()
      logger.debug(f'RoS check {config.host=} is OK')
    except Exception as err:
      raise err

  async def __get_ipv4_default_gateway(self: Self, config: RosConfigDto) -> RosIpRouteDefaultGatewayResp:
    logger.debug(f'Get default gateway in {config.host=} ...')
    try:
      url: str = f'http://{config.host}/rest/ip/route/print'
      auth: BasicAuth = BasicAuth(username=config.user, password=config.passwd)
      data: dict[str, list[str]] = {
        '.proplist': ['gateway', 'routing-table', 'immediate-gw'],
        '.query': ['dst-address=0.0.0.0/0', 'active=true'],
      }
      ip_route_response: Response = await self.__client.post(url=url, auth=auth, json=data, headers=self.__headers)
      ip_route_response.raise_for_status()
      """
      [
        {
          "gateway": "1.1.1.1",
          "immediate-gw": "1.1.1.1%WAN-Eth1",
          "routing-table": "main"
        }
      ]
      """
      result_list: list[RosIpRouteDefaultGatewayResp] = [
        RosIpRouteDefaultGatewayResp(**item) for item in ip_route_response.json()
      ]
      if len(result_list) < 1:
        raise Exception(
          f'Not found active default gateway on {config.host=} for active route and dst-address=0.0.0.0/0'
        )
      if len(result_list) > 1:
        raise Exception(
          f'Found many default gateway on {config.host=} for active route and dst-address=0.0.0.0/0. {result_list=}'
        )
      result: RosIpRouteDefaultGatewayResp = result_list[0]
      logger.debug(
        f'Default gateway in {config.host=} : {result.gateway=}, {result.routing_table=}, {result.immediate_gw=}'
      )
      return result
    except Exception as err:
      raise err

  async def __get_routing_table(self: Self, config: RosConfigDto) -> RosRoutingTableResp | None:
    logger.debug(f'Get routing table in {config.host=} ...')
    try:
      url: str = f'http://{config.host}/rest/routing/table/print'
      auth: BasicAuth = BasicAuth(username=config.user, password=config.passwd)
      data: dict[str, list[str]] = {
        '.proplist': ['.id', 'name'],
        '.query': [f'name={config.bgp_list_name}', 'disabled=false'],
      }
      routing_table_response: Response = await self.__client.post(url=url, auth=auth, json=data, headers=self.__headers)
      routing_table_response.raise_for_status()
      """
      [
        {
          ".id": "*200",
          "name": "bgp-networks"
        }
      ]
      """
      result_list: list[RosRoutingTableResp] = [RosRoutingTableResp(**item) for item in routing_table_response.json()]
      if len(result_list) < 1:
        return None
      if len(result_list) > 1:
        raise Exception(
          f'Found many routing tables on {config.host=} for active table '
          f'and name={config.bgp_list_name}. {result_list=}'
        )
      result: RosRoutingTableResp = result_list[0]
      logger.debug(f'Routing table in {config.host=} : {result.id=}, {result.name=}')
      return result
    except Exception as err:
      raise err

  async def __add_routing_table(self: Self, config: RosConfigDto) -> None:
    logger.debug(f'Set rdpr routing table to {config.host=}')
    try:
      url: str = f'http://{config.host}/rest/routing/table'
      auth: BasicAuth = BasicAuth(username=config.user, password=config.passwd)
      data: dict[str, str | bool] = {
        'name': config.bgp_list_name,
        'disabled': False,
        'fib': 'yes',
        'comment': f'Routing table for bgp list {config.bgp_list_name}',
      }
      routing_table_add_response: Response = await self.__client.put(
        url=url, auth=auth, json=data, headers=self.__headers
      )
      routing_table_add_response.raise_for_status()
    except Exception as err:
      raise err

  # ROS CPU intensive usage operation
  async def __get_all_ips_from_firewall_list(self: Self, config: RosConfigDto) -> list[RosFirewallIpResp]:
    """ROS CPU intensive usage operation"""
    logger.debug(f'Get all ips address from firewall list from {config.host=} ...')
    result: list[RosFirewallIpResp] = []
    firewall_list_name: str = config.bgp_list_name
    firewall_strict_list_name: str = f'{config.bgp_list_name}-{self.__fw_strict_addr_list_postfix}'
    try:
      url: str = f'http://{config.host}/rest/ip/firewall/address-list/print'
      auth: BasicAuth = BasicAuth(username=config.user, password=config.passwd)
      data: dict[str, list[str]] = {
        '.proplist': ['.id', 'address', 'list'],
        '.query': [f'list={firewall_list_name}', f'list={firewall_strict_list_name}', '#|', 'disabled=false'],
      }
      routing_table_response: Response = await self.__client.post(url=url, auth=auth, json=data, headers=self.__headers)
      routing_table_response.raise_for_status()
      """
      [
        {
          ".id": "*A",
          "address": "172.67.182.196"
        },
        {
          ".id": "*B",
          "address": "104.21.32.39"
        },
        {
          ".id": "*15",
          "address": "193.46.255.26"
        }
      ]
      """
      result = [RosFirewallIpResp(**item) for item in routing_table_response.json()]
      logger.debug(
        f'All ips from firewall list {config.host=}, {firewall_list_name=} '
        f'and {firewall_strict_list_name=} : count={len(result)}'
      )
      return result
    except Exception as err:
      raise err

  # ROS CPU intensive usage operation
  async def __get_all_ips_from_routing(self: Self, config: RosConfigDto) -> list[RosRoutingIpResp]:
    """ROS CPU intensive usage operation"""
    logger.debug(f'Get all ips address from firewall list from {config.host=} ...')
    result: list[RosRoutingIpResp] = []
    route_base_url: str = f'http://{config.host}/rest/ip/route/print'
    routev6_base_url: str = f'http://{config.host}/rest/ipv6/route/print'
    auth: BasicAuth = BasicAuth(username=config.user, password=config.passwd)
    try:
      data: dict[str, list[str]] = {
        '.proplist': ['.id', 'dst-address', 'gateway'],
        '.query': [f'routing-table={config.bgp_list_name}', 'disabled=false'],
      }
      ipv4_route_response: Response = await self.__client.post(
        url=route_base_url, auth=auth, json=data, headers=self.__headers
      )
      ipv4_route_response.raise_for_status()
      #
      ipv6_route_response: Response = await self.__client.post(
        url=routev6_base_url, auth=auth, json=data, headers=self.__headers
      )
      ipv6_route_response.raise_for_status()
      """
      [
        {
          ".id": "*80022B07",
          "dst-address": "0.0.0.0/32",
          "gateway": "81.200.155.1"
        },
        {
          ".id": "*8000693E",
          "dst-address": "1.7.196.211/32",
          "gateway": "81.200.155.1"
        },
        {
          ".id": "*8000C376",
          "dst-address": "1.9.57.77/32",
          "gateway": "81.200.155.1"
        }
      ]
      """
      [result.append(RosRoutingIpResp(**item)) for item in ipv4_route_response.json()]
      [result.append(RosRoutingIpResp(**item)) for item in ipv6_route_response.json()]
      logger.debug(f'All ips from routing {config.host=}, {config.bgp_list_name=} : count={len(result)}')
      return result
    except Exception as err:
      raise err

  async def __update_wrong_route_gateway(
    self: Self,
    config: RosConfigDto,
    default_gateway: RosIpRouteDefaultGatewayResp,
    address_list: list[RosRoutingIpResp],
  ) -> None:
    logger.debug(f'Update wrong gateway for IP addresses in {config.host=} ...')
    try:
      auth: BasicAuth = BasicAuth(username=config.user, password=config.passwd)
      for address in address_list:
        if address.type == 6:
          url: str = f'http://{config.host}/rest/ipv6/route/{address.id}'
        else:
          url: str = f'http://{config.host}/rest/ip/route/{address.id}'
        data = {'gateway': default_gateway.gateway}
        try:
          ip_route_response: Response = await self.__client.patch(url=url, auth=auth, json=data, headers=self.__headers)
          ip_route_response.raise_for_status()
        except Exception as err:
          logger.error(f'Update wrong gateway failed for IP [{address.id}]{address.address}: {err}', exc_info=True)
          continue
        finally:
          await sleep(self.ros_update_sleep_timeout)
    except Exception as err:
      raise err

  async def __delete_from_ros(
    self: Self, config: RosConfigDto, action: RosAction, address_list: list[RosFirewallIpResp] | list[RosRoutingIpResp]
  ) -> None:
    logger.debug('Delete from %s in %s ...', f'{action=}', f'{config.host=}')
    try:
      auth: BasicAuth = BasicAuth(username=config.user, password=config.passwd)
      for address in address_list:
        try:
          if action == RosAction.FIREWALL_DELETE:
            url = f'http://{config.host}/rest/ip/firewall/address-list/{address.id}'
            response: Response = await self.__client.delete(url=url, auth=auth, headers=self.__headers)
            if response.status_code != 404:
              response.raise_for_status()
          if action == RosAction.ROUTING_DELETE:
            if address.type == 4:
              url = f'http://{config.host}/rest/ip/route/{address.id}'
              response: Response = await self.__client.delete(url=url, auth=auth, headers=self.__headers)
              if response.status_code != 404:
                response.raise_for_status()
            else:
              url = f'http://{config.host}/rest/ipv6/route/{address.id}'
              continue
        except Exception as err:
          logger.error(f'Delete failed for {action=} {address=}: {err}', exc_info=True)
          continue
        finally:
          await sleep(self.ros_update_sleep_timeout)
    except Exception as err:
      raise err

  async def __add_to_ros(
    self: Self,
    config: RosConfigDto,
    action: RosAction,
    address_list: list[IpRecordDto] | list[RosFirewallIpAddDto],
    route_gateway: RosIpRouteDefaultGatewayResp | None = None,
  ) -> None:
    logger.debug(f'Add to {action=} in {config.host=} ...')
    fw_base_url: str = f'http://{config.host}/rest/ip/firewall/address-list'
    route_base_url: str = f'http://{config.host}/rest/ip/route'
    auth: BasicAuth = BasicAuth(username=config.user, password=config.passwd)
    firewall_address_list_name: str = config.bgp_list_name
    firewall_strict_address_list_name: str = f'{config.bgp_list_name}-{self.__fw_strict_addr_list_postfix}'
    try:
      for address in address_list:
        try:
          if action == RosAction.FIREWALL_ADD:
            if address.addr_type == 6:
              continue
            if isinstance(address, RosFirewallIpAddDto):
              data: dict[str, str | bool] = {
                'address': address.ip_address,
                'disabled': False,
                'list': address.list_name,
                'comment': address.comment,
              }
              response: Response = await self.__client.put(
                url=fw_base_url, auth=auth, json=data, headers=self.__headers
              )
              response.raise_for_status()
            else:
              data: dict[str, str | bool] = {
                'address': address.ip_address,
                'disabled': False,
                'list': firewall_address_list_name,
                'comment': address.comment,
              }
              response: Response = await self.__client.put(
                url=fw_base_url, auth=auth, json=data, headers=self.__headers
              )
              response.raise_for_status()
              if address.use_default_gw:
                data['list'] = firewall_strict_address_list_name
                response: Response = await self.__client.put(
                  url=fw_base_url, auth=auth, json=data, headers=self.__headers
                )
                response.raise_for_status()

          if action == RosAction.ROUTING_ADD:
            data: dict[str, str | bool] = {
              'routing-table': config.bgp_list_name,
              'dst-address': address.ip_address,
              'disabled': False,
              'comment': address.comment,
            }
            if route_gateway is not None:
              data['gateway'] = route_gateway.gateway
            #
            # A single IP address or range of IPs to add to the address list or DNS name.
            # RouterOS converts '192.168.0.0-192.168.1.255' to 192.168.0.0/23 on saving.
            # IP-IP ranges are supported only for IPv4 addresses.
            #
            response: Response = await self.__client.put(
              url=route_base_url, auth=auth, json=data, headers=self.__headers
            )
            response.raise_for_status()
        except Exception as err:
          logger.error(f'[{err.__class__.__name__}] Adding failed for {action=} {address=}: {err}', exc_info=True)
          continue
        finally:
          await sleep(self.ros_update_sleep_timeout)
    except Exception as err:
      raise err

  async def update(self: Self, addr_type: int | None = None) -> None:
    """Synchronize devices serially in the caller's task.

    addr_type overrides the family on each loaded configuration. Cancellation
    unwinds the current device before returning and leaves later devices untouched.
    """
    logger.info(f'Run update ROS configs {addr_type=}')
    try:
      # configs contains the committed device settings in their existing processing order.
      configs = await db.get_all_configs_for_ros_update()
    # error is the configuration read failure. Avoid logging device credentials or database details.
    except Exception as error:  # noqa: BLE001 - The update boundary records failures before any device work.
      logger.error('Update ROS configs failed [%s]', type(error).__name__)
      return
    logger.info(f'Configs for update: {len(configs)}')
    # config is the next device to reconcile before moving on to later devices.
    for config in configs:
      if addr_type is not None:
        config.addr_type = addr_type
      try:
        await self.__sync_config(config)
      # error is the current device's transport or reconciliation failure.
      except RemoteProtocolError as error:
        logger.error('ERROR Update ROS configs [%s]', type(error).__name__)
        await sleep(self.__protocol_error_delay)
      except Exception as error:  # noqa: BLE001 - One failed device must not skip later configurations.
        logger.error('Unexpected error in flow - Update ROS configs [%s]', type(error).__name__)
        await sleep(self.__task_exception_error_timeout)
    logger.info('Update ROS configs DONE')
