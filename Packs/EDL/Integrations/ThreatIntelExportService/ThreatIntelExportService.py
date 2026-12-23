import glob
import hashlib
import ipaddress
import os
import re
import tempfile
import time
import uuid
import zipfile
from base64 import b64decode
from collections.abc import Callable, Iterable, Iterator
from datetime import datetime
from enum import Enum
from math import ceil
from pathlib import Path
from typing import IO

import demistomock as demisto  # noqa: F401
import urllib3
from CommonServerPython import *  # noqa: F401
from flask import Flask, Response, request, send_file
from netaddr import IPNetwork, IPRange, IPSet

# Disable insecure warnings
urllib3.disable_warnings()

""" GLOBAL VARIABLES """
INTEGRATION_NAME: str = "Threat Intel Export Service"
PAN_OS_MAX_URL_LEN = 255
APP: Flask = Flask("demisto-edl")
MAX_LIST_SIZE: int = 150000
DEFAULT_LIST_SIZE: int = 2500
MIN_REFRESH_RATE_SECONDS: int = 300
EDL_LIMIT_ERR_MSG: str = "Please provide a valid integer for List Size"
EDL_LIMIT_RANGE_ERR_MSG: str = f"List Size must be between 1 and {MAX_LIST_SIZE}."
EDL_MIN_REFRESH_ERR_MSG: str = "Refresh Rate must be at least 5 minutes."
REFRESH_RATE_UNIT_SECONDS: dict[str, int] = {
    "minute": 60,
    "minutes": 60,
    "hour": 3600,
    "hours": 3600,
    "day": 86400,
    "days": 86400,
    "month": 30 * 86400,
    "months": 30 * 86400,
    "year": 365 * 86400,
    "years": 365 * 86400,
}
EDL_COLLAPSE_ERR_MSG: str = "The IP Collapsing parameter can only get the following: Don't Collapse, To CIDRS, To Ranges"
EDL_MISSING_REFRESH_ERR_MSG: str = (
    'Refresh Rate must be "number date_range_unit", examples: (2 hours, 4 minutes, 6 months, 1 day, etc.)'
)
EDL_FORMAT_ERR_MSG: str = "Please provide a valid format from: PAN-OS (text), CSV, JSON"
EDL_CREDENTIALS_ERR_MSG: str = "If using credentials, both username and password should be provided."
EDL_INLINE_CREDENTIALS_ERR_MSG: str = (
    "Username and password can't be entered directly. Click 'Select from vault' and choose a saved credential, "
    "or leave the credentials empty."
)
EDL_AUTH_FAILED_MSG: str = "Basic authentication failed. Make sure you are using the right credentials."
EDL_ENGINE_ERR_MSG: str = f"{INTEGRATION_NAME} cannot run on an engine. Edit the instance and select no engine."
PAN_OS_TYPES: tuple[str, ...] = ("ip", "domain", "url")
PAN_OS_TYPE_REQUIRED_ERR_MSG: str = (
    "For PAN-OS (text) format, XTI Filter (JSON) must limit the list to one indicator type with the condition "
    '{"SEARCH_FIELD": "type", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": "ip", "domain" or "url"}, '
    'placed in the top "AND" connector (or in every branch of an "OR").'
)
PAN_OS_TYPE_INVALID_ERR_MSG: str = (
    "For PAN-OS (text) format, XTI Filter (JSON) must specify exactly one indicator type (ip, domain or url), "
    'using only the "EQ" search type.'
)

EDL_FULL_LOG_PATH: str = f"full_log_{demisto.uniqueFile()}"
EDL_FULL_LOG_PATH_WIP: str = f"wip_log_{demisto.uniqueFile()}"
LOGS_ZIP_FILE_PREFIX: str = "log_download"
MAX_DISPLAY_LOG_FILE_SIZE = 100000
LARGE_LOG_DISPLAY_MSG = "# Log exceeds max size. Refresh to download as file."
DEFAULT_TEST_PORT = "1111"

""" XTI API """
XTI_EDL_PATH: str = "/api/xti/v1/xsoar/edl/indicators"
XTI_API_TIMEOUT: int = 120  # seconds, per page (must stay within the NGINX read timeout)
XTI_MAX_PAGE_SIZE: int = 9999  # the API clamps larger values
XTI_PAGE_SIZE: int = XTI_MAX_PAGE_SIZE
XTI_RATE_LIMIT_STATUS: int = 429
XTI_RATE_LIMIT_MAX_RETRIES: int = 3
XTI_RATE_LIMIT_DEFAULT_WAIT: int = 2  # seconds, when the 429 response has no Retry-After
XTI_RATE_LIMIT_MAX_WAIT: int = 30  # seconds, upper bound for a single Retry-After wait
XTI_EXTRA_FIELDS: tuple[str, ...] = ("geo", "file_attributes", "associations")
XTI_TYPE_TO_FEED_TYPE: dict[str, str] = {
    "ip": FeedIndicatorType.IP,
    "domain": FeedIndicatorType.Domain,
    "url": FeedIndicatorType.URL,
    "filehash_sha256": FeedIndicatorType.File,
}

""" REFORMATTING REGEXES """
_PROTOCOL_REMOVAL = re.compile("^(?:[a-z]+:)*//")
_PORT_REMOVAL = re.compile(r"^((?:[a-z]+:)*//([a-z0-9\-\.]+)|([a-z0-9\-\.]+))(?:\:[0-9]+)*")
_URL_WITHOUT_PORT = r"\g<1>"
_INVALID_TOKEN_REMOVAL = re.compile(r"(?:[^\./+=\?&]+\*[^\./+=\?&]*)|(?:[^\./+=\?&]*\*[^\./+=\?&]+)")

DONT_COLLAPSE = "Don't Collapse"
COLLAPSE_TO_CIDR = "To CIDRS"
COLLAPSE_TO_RANGES = "To Ranges"

MIMETYPE_JSON: str = "application/json"
MIMETYPE_CSV: str = "text/csv"
MIMETYPE_TEXT: str = "text/plain"

FORMAT_CSV: str = "CSV"
FORMAT_TEXT: str = "PAN-OS (text)"
FORMAT_JSON: str = "JSON"
SUPPORTED_FORMATS = (FORMAT_TEXT, FORMAT_CSV, FORMAT_JSON)

DEFAULT_EXPORTED_FIELDS = "value,type"

INCREASE_LIMIT = 1.1

EXTENSIVE_LOGGING: bool = False
MODULE_HEALTH_HAS_ERROR: bool = False


class IndicatorAction(Enum):
    ADDED = "Added"
    MODIFIED = "Modified"
    DROPPED = "Dropped"


def debug_function(func):
    def wrapper(*args, **kwargs):
        if EXTENSIVE_LOGGING:
            demisto.debug(f"edl: Entering function {func.__name__}")
        results = func(*args, **kwargs)
        if EXTENSIVE_LOGGING:
            demisto.debug(f"edl: Exiting function {func.__name__}")
        return results

    return wrapper


"""Request Arguments Class"""


class RequestArguments:
    def __init__(
        self,
        xti_filter: Optional[dict] = None,
        out_format: str = FORMAT_TEXT,
        limit: int = 2500,
        url_port_stripping: bool = False,
        drop_invalids: bool = False,
        collapse_ips: str = DONT_COLLAPSE,
        add_comment_if_empty: bool = True,
        fields_to_present: str = "",
        csv_text: bool = False,
        url_protocol_stripping: bool = False,
        url_truncate: bool = False,
    ):
        self.xti_filter = xti_filter
        self.out_format = out_format
        self.limit = try_parse_integer(limit, EDL_LIMIT_ERR_MSG)
        self.url_port_stripping = url_port_stripping
        self.url_protocol_stripping = url_protocol_stripping
        self.drop_invalids = drop_invalids
        self.collapse_ips = collapse_ips
        self.add_comment_if_empty = add_comment_if_empty
        self.raw_fields_to_present = fields_to_present or ""
        self.fields_to_present = self.get_fields_to_present(self.raw_fields_to_present)
        self.csv_text = csv_text
        self.url_truncate = url_truncate

    def to_context_json(self) -> dict:
        return {
            "xti_filter": self.xti_filter,
            "out_format": self.out_format,
            "limit": self.limit,
            "drop_invalids": self.drop_invalids,
            "url_port_stripping": self.url_port_stripping,
            "collapse_ips": self.collapse_ips,
            "add_comment_if_empty": self.add_comment_if_empty,
            "fields_to_present": self.raw_fields_to_present,
            "csv_text": self.csv_text,
            "url_protocol_stripping": self.url_protocol_stripping,
            "url_truncate": self.url_truncate,
        }

    def get_fields_to_present(self, fields_to_present: str) -> str:
        """Resolves the fields exported for CSV/JSON. 'all' means every returned XTI field (empty string)."""
        if self.out_format in (FORMAT_CSV, FORMAT_JSON) and fields_to_present:
            if "all" in argToList(fields_to_present):
                return ""
            return ",".join(argToList(fields_to_present))
        return DEFAULT_EXPORTED_FIELDS

    def get_extra_fields(self) -> list[str]:
        """Returns the XTI `extra_fields` needed for the exported fields."""
        if self.out_format not in (FORMAT_CSV, FORMAT_JSON):
            return []
        if not self.fields_to_present:  # 'all'
            return list(XTI_EXTRA_FIELDS)
        roots = {field.split(".", 1)[0] for field in argToList(self.fields_to_present)}
        return [extra for extra in XTI_EXTRA_FIELDS if extra in roots]


""" XTI CLIENT """


def get_xti_context_header() -> str:
    """The X-XSOAR-CONTEXT header the XTI API uses for its metrics."""
    return json.dumps({"instance_name": demisto.integrationInstance(), "pack_version": get_pack_version()})


def parse_api_call_data(data: Any) -> Any:
    """`_apiCall` returns the body as a string; decode it when it is JSON."""
    if isinstance(data, str | bytes):
        try:
            return json.loads(data)
        except ValueError:
            return data
    return data


def get_retry_after_seconds(res: dict) -> int:
    """Seconds to wait before retrying a 429, from the body's retry_after_seconds or the Retry-After header."""
    candidates: list[Any] = []
    body = parse_api_call_data(res.get("data"))
    if isinstance(body, dict):
        candidates.append(body.get("retry_after_seconds"))
    headers = res.get("headers") or {}
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == "retry-after":
                candidates.append(value[0] if isinstance(value, list) and value else value)
    for candidate in candidates:
        try:
            seconds = int(float(candidate))
        except (TypeError, ValueError):
            continue
        return min(max(seconds, 1), XTI_RATE_LIMIT_MAX_WAIT)
    return XTI_RATE_LIMIT_DEFAULT_WAIT


def xti_api_call(body: dict, strict: bool = False) -> dict:
    """POST one page request to the XTI EDL endpoint.

    A 429 (RATE_LIMITED) is retried up to XTI_RATE_LIMIT_MAX_RETRIES times after the server's Retry-After.
    Any other non-2xx status, or a 429 that outlasts the retries, raises a DemistoException.

    Args:
        body (dict): The request body (filter, size, search_after, extra_fields).
        strict (bool): Used by the Test button: no 429 retry, and any status other than 200 raises.

    Returns:
        dict: The decoded response body.
    """
    data = json.dumps(body)
    headers = {"Content-Type": "application/json", "X-XSOAR-CONTEXT": get_xti_context_header()}
    max_retries = 0 if strict else XTI_RATE_LIMIT_MAX_RETRIES
    attempt = 0
    while True:
        if EXTENSIVE_LOGGING:
            demisto.debug(f"edl: XTI request attempt={attempt + 1} body={data}")
        res = demisto._apiCall(path=XTI_EDL_PATH, method="POST", data=data, headers=headers, timeout=XTI_API_TIMEOUT)
        status = res.get("status")
        if EXTENSIVE_LOGGING:
            demisto.debug(f"edl: XTI response status={status}")
        if strict and status != 200:
            raise DemistoException(f"apiCall failed [{status}]: {res.get('data')}")
        if status == XTI_RATE_LIMIT_STATUS and attempt < max_retries:
            wait = get_retry_after_seconds(res)
            attempt += 1
            demisto.info(f"edl: XTI API rate limited (429). Retry {attempt}/{XTI_RATE_LIMIT_MAX_RETRIES} in {wait}s.")
            time.sleep(wait)
            continue
        if not isinstance(status, int) or not 200 <= status < 300:
            raise DemistoException(f"apiCall failed [{status}]: {res.get('data')}")
        response = parse_api_call_data(res.get("data"))
        if not isinstance(response, dict) or not isinstance(response.get("indicators"), list):
            raise DemistoException(f"apiCall returned an unexpected body [{status}]: {res.get('data')}")
        return response


def to_feed_indicator_type(xti_type: str, value: str) -> str:
    """Maps an XTI type token to the FeedIndicatorType the formatters expect."""
    feed_type = XTI_TYPE_TO_FEED_TYPE.get(xti_type, xti_type)
    if feed_type == FeedIndicatorType.IP and ":" in value:
        return FeedIndicatorType.IPv6
    if feed_type == FeedIndicatorType.Domain and value.startswith("*."):
        return FeedIndicatorType.DomainGlob
    return feed_type


class XTIIndicatorsSearcher:
    """Pages through the XTI EDL endpoint with the same iteration interface as IndicatorsSearcher.

    Each iteration yields {"iocs": [...]}. Every indicator gets an `indicator_type` key with its FeedIndicatorType.
    Iteration stops when the response has no `search_after` cursor or `limit` indicators were returned.
    """

    def __init__(
        self,
        xti_filter: Optional[dict] = None,
        limit: int = 2500,
        page_size: Optional[int] = None,
        extra_fields: Optional[list[str]] = None,
    ):
        self.xti_filter = xti_filter
        self.limit = limit
        self.extra_fields = extra_fields or []
        self.page_size = max(1, min(page_size or XTI_PAGE_SIZE, XTI_MAX_PAGE_SIZE))
        self.total: Optional[int] = None
        self.total_is_exact: Optional[bool] = None
        self.pages = 0
        self.returned = 0

    def build_body(self, search_after: Any, size: int) -> dict:
        body: dict[str, Any] = {"size": size}
        if self.xti_filter:
            body["filter"] = self.xti_filter
        if self.extra_fields:
            body["extra_fields"] = self.extra_fields
        if search_after is not None:
            body["search_after"] = search_after
        return body

    def __iter__(self) -> Iterator[dict]:
        search_after: Any = None
        while self.returned < self.limit:
            size = min(self.page_size, self.limit - self.returned)
            response = xti_api_call(self.build_body(search_after, size))
            self.pages += 1
            self.total = response.get("total")
            self.total_is_exact = response.get("total_is_exact")
            iocs = response["indicators"][: self.limit - self.returned]
            for ioc in iocs:
                ioc["indicator_type"] = to_feed_indicator_type(str(ioc.get("type", "")), str(ioc.get("value") or ""))
            self.returned += len(iocs)
            yield {"iocs": iocs}
            search_after = response.get("search_after")
            if not search_after:
                break


""" HELPER FUNCTIONS """


def parse_xti_filter(raw_filter: Any) -> Optional[dict]:
    """Parses and validates the XTI Filter (JSON) parameter. Empty means all indicators."""
    if not raw_filter:
        return None
    if isinstance(raw_filter, dict):
        xti_filter = raw_filter
    else:
        if not str(raw_filter).strip():
            return None
        try:
            xti_filter = json.loads(raw_filter)
        except ValueError as e:
            raise DemistoException(f"XTI Filter (JSON) is not valid JSON: {e}")
    if not isinstance(xti_filter, dict) or len(xti_filter) != 1 or next(iter(xti_filter)) not in ("AND", "OR"):
        raise DemistoException(
            'XTI Filter (JSON) must be a single "AND" or "OR" connector, for example '
            '{"AND": [{"SEARCH_FIELD": "type", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": "ip"}]}'
        )
    if not isinstance(next(iter(xti_filter.values())), list):
        raise DemistoException('The "AND" / "OR" connector of XTI Filter (JSON) must hold a list of conditions.')
    return xti_filter


def get_field_value(indicator: dict, field: str) -> Any:
    """Returns a top-level or dotted (e.g. geo.country) field from an XTI indicator."""
    value: Any = indicator
    for part in field.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def strip_internal_keys(indicator: dict) -> dict:
    return {key: value for key, value in indicator.items() if key != "indicator_type"}


@debug_function
def log_iocs_file_data(formatted_indicators: str, max_length: int = 100) -> None:
    """Prints a debug log of the first `max_length` characters in the formatted indicators data."""
    if formatted_indicators:
        demisto.debug(f"Formatted IOC data (first {max_length} characters):\n{formatted_indicators[:max_length]}")
    else:
        demisto.debug("No data from IOC search.")


@debug_function
def create_new_edl(request_args: RequestArguments) -> tuple[str, int, dict]:
    """
    Retrieves indicators from XTI and formats them according to the request arguments.
    Applies optional cleanup (invalid removal, IP collapsing) and collects statistics on the changes.
    Any XTI failure raises, so a partial list is never returned.

    Returns:
        tuple[str, int, dict]: The formatted list, the number of indicators fetched from XTI, and the log stats.
    """
    limit = request_args.limit
    indicator_searcher = XTIIndicatorsSearcher(
        xti_filter=request_args.xti_filter, limit=limit, extra_fields=request_args.get_extra_fields()
    )
    demisto.debug(f"Creating a new EDL file in {request_args.out_format} format")
    formatted_indicators = ""
    new_log_stats: dict = {}
    if request_args.out_format == FORMAT_TEXT:
        if request_args.drop_invalids or request_args.collapse_ips != DONT_COLLAPSE:
            # Some indicators may be dropped or collapsed, so fetch a few more to fill the list.
            indicator_searcher.limit = max(limit, min(int(limit * INCREASE_LIMIT), MAX_LIST_SIZE))
        new_iocs_file, original_indicators_count = get_indicators_to_format(indicator_searcher, request_args)
        # all indicators are collected first because collapsing needs every IP
        new_iocs_file, new_log_stats = create_text_out_format(new_iocs_file, request_args)
        new_iocs_file.seek(0)
        iocs_set = set()
        for count, line in enumerate(new_iocs_file):
            if count + 1 > limit:
                break
            if line not in iocs_set:
                iocs_set.add(line)
                formatted_indicators += line
        demisto.debug(f"Finished formatting ioc. Count after collapse: {len(iocs_set)}")
    else:
        new_iocs_file, original_indicators_count = get_indicators_to_format(indicator_searcher, request_args)
        new_iocs_file.seek(0)
        formatted_indicators = new_iocs_file.read()
    new_iocs_file.close()
    if EXTENSIVE_LOGGING:
        log_iocs_file_data(formatted_indicators)
    return formatted_indicators, original_indicators_count, new_log_stats


@debug_function
def get_indicators_to_format(
    indicator_searcher: XTIIndicatorsSearcher, request_args: RequestArguments
) -> tuple[IO | IO[str], int]:
    """
    Pages through XTI and writes the indicators to a temporary file in the requested format.
    Errors are not caught here: the caller fails the request instead of serving a partial list.

    Returns:
        tuple[IO | IO[str], int]: The file with the formatted indicators and the number of indicators fetched.
    """
    f = tempfile.TemporaryFile(mode="w+t")
    list_fields = argToList(request_args.fields_to_present)
    headers_was_written = False
    ioc_counter = 0
    # Iterating a large list can hold the stdout lock longer than its 60s default and fail the heartbeat thread.
    # Raise the lock timeout to 10 minutes while iterating, when the server runtime injects it.
    stdout_lock_timeout_supported = hasattr(demisto, "_stdout_lock_timeout")
    original_stdout_lock_timeout = getattr(demisto, "_stdout_lock_timeout", 60)
    try:
        if stdout_lock_timeout_supported:
            demisto._stdout_lock_timeout = 600  # type: ignore[attr-defined]
        for ioc_res in indicator_searcher:
            for ioc in ioc_res.get("iocs") or []:
                if EXTENSIVE_LOGGING:
                    demisto.debug(f"Parsing the following indicator: {ioc.get('value')}")
                ioc_counter += 1
                if request_args.out_format == FORMAT_JSON:
                    f.write(create_json_out_format(list_fields, ioc, request_args, headers_was_written))
                    headers_was_written = True
                elif request_args.out_format == FORMAT_TEXT:
                    f.write(json.dumps({"value": ioc.get("value"), "indicator_type": ioc.get("indicator_type")}) + "\n")
                elif request_args.out_format == FORMAT_CSV:
                    f.write(create_csv_out_format(headers_was_written, list_fields, ioc, request_args))
                    headers_was_written = True
    except Exception:
        f.close()
        raise
    finally:
        if stdout_lock_timeout_supported:
            demisto._stdout_lock_timeout = original_stdout_lock_timeout  # type: ignore[attr-defined]
    demisto.debug(
        f"Completed XTI search & format: {ioc_counter} IOCs in {indicator_searcher.pages} page(s), "
        f"XTI total={indicator_searcher.total} (exact={indicator_searcher.total_is_exact})."
    )
    if request_args.out_format == FORMAT_JSON:
        f.write("]" if headers_was_written else "[]")
    return f, ioc_counter


def apply_url_handler(indicator: dict, request_args: RequestArguments) -> None:
    if (indicator_value := indicator.get("value")) and indicator.get("indicator_type") == FeedIndicatorType.URL:
        indicator["value"] = url_handler(
            indicator_value, request_args.url_protocol_stripping, request_args.url_port_stripping, request_args.url_truncate
        )


@debug_function
def create_json_out_format(list_fields: list, indicator: dict, request_args: RequestArguments, not_first_call=True) -> str:
    """Formats one indicator as a JSON array element. An empty list_fields exports every XTI field."""
    apply_url_handler(indicator, request_args)
    if list_fields:
        output = {field: get_field_value(indicator, field) for field in list_fields}
    else:
        output = strip_internal_keys(indicator)
    prefix = ", " if not_first_call else "["
    return prefix + json.dumps(output)


@debug_function
def create_csv_out_format(headers_was_writen: bool, list_fields: list, ioc: dict, request_args: RequestArguments) -> str:
    """Formats one indicator as a CSV row (with the header row first). An empty list_fields exports every XTI field."""
    apply_url_handler(ioc, request_args)
    if list_fields:
        headers = list_fields
        values = [get_field_value(ioc, field) for field in list_fields]
    else:
        exported = strip_internal_keys(ioc)
        headers = list(exported.keys())
        values = list(exported.values())
    row = list_to_str(values, map_func=lambda val: f'"{val}"')
    if not headers_was_writen:
        return list_to_str(headers) + "\n" + row
    return "\n" + row


@debug_function
def ip_groups_to_cidrs(ip_range_groups: Iterable[IPNetwork]) -> set[str]:
    """Collapse IP groups list to CIDRs."""
    ip_ranges: set[str] = set()
    for cidr in ip_range_groups:
        if cidr.size == 1:
            # CIDR with a single IP appears with "/32" suffix so handle them differently
            ip_ranges.add(str(cidr[0]))
            continue
        ip_ranges.add(str(cidr))
    return ip_ranges


@debug_function
def ip_groups_to_ranges(ip_range_groups: Iterable[IPRange]) -> set[str]:
    """Collapse IP groups to ranges."""
    ip_ranges: set[str] = set()
    for group in ip_range_groups:
        if group.size == 1:
            ip_ranges.add(str(group[0]))
            continue
        ip_ranges.add(str(group))
    return ip_ranges


@debug_function
def ips_to_ranges(ips: Iterable, collapse_ips: str) -> set[str]:
    """Collapse IPs to Ranges or CIDRs. Invalid entries are kept as they are."""
    invalid_ips = []
    valid_ips = []
    for ip_or_cidr in ips:
        if is_valid_cidr(ip_or_cidr) or is_valid_ip(ip_or_cidr):
            valid_ips.append(ip_or_cidr)
        else:
            invalid_ips.append(ip_or_cidr)

    if collapse_ips == COLLAPSE_TO_RANGES:
        collapsed_list = ip_groups_to_ranges(IPSet(valid_ips).iter_ipranges())
    else:
        collapsed_list = ip_groups_to_cidrs(IPSet(valid_ips).iter_cidrs())

    collapsed_list.update(invalid_ips)
    return collapsed_list


def is_valid_ip(ip: str) -> bool:
    """True if the string is an IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def is_valid_cidr(cidr: str) -> bool:
    """True if the string is an IPv4 or IPv6 network."""
    if "/" not in cidr:
        return False
    try:
        ipaddress.ip_network(cidr, strict=False)
        return True
    except ValueError:
        return False


@debug_function
def list_to_str(inp_list: list, delimiter: str = ",", map_func: Callable = str) -> str:
    """Transforms a list to an str, with a custom delimiter between each list item."""
    str_res = ""
    if inp_list:
        if isinstance(inp_list, list):
            str_res = delimiter.join(map(map_func, inp_list))
        else:
            raise AttributeError(f"Invalid inp_list provided to list_to_str: \n{inp_list}")
    return str_res


def log_indicator_line(raw_indicator: str, indicator: str, action: str, reason: str, log_stats: dict) -> dict:
    """Stores a /log line for the indicator and updates the stats."""
    append_log_edl_data(f"\n{action} | {indicator} | {raw_indicator} | {reason}")
    log_stats[action] = log_stats.get(action, 0) + 1
    return log_stats


def store_log_data(request_args: RequestArguments, created: datetime, log_stats: dict) -> None:
    """Finalizes the /log file: a summary header followed by the logged indicator actions."""
    log_file_wip = Path(EDL_FULL_LOG_PATH_WIP)
    if log_file_wip.exists():
        added_count = log_stats.get(IndicatorAction.ADDED.value, 0)
        dropped_count = log_stats.get(IndicatorAction.DROPPED.value, 0)
        modified_count = log_stats.get(IndicatorAction.MODIFIED.value, 0)
        total_count = added_count + dropped_count + modified_count

        header = (
            f"# Created new EDL at {created.isoformat()}\n\n"
            f"## Configuration Arguments: {request_args.to_context_json()}\n\n"
            f"## EDL stats: {total_count} indicators in total, {modified_count} modified, {dropped_count} dropped, "
            f"{added_count} added.\n"
            f"\nAction | Indicator | Raw Indicator | Reason"
        )

        with open(EDL_FULL_LOG_PATH, "w+") as new_full_log_file, log_file_wip.open("r") as log_file_data:
            new_full_log_file.write(header)
            for log_line in log_file_data:
                new_full_log_file.write(log_line)

        with open(EDL_FULL_LOG_PATH_WIP, "w+") as log_file_data:
            log_file_data.seek(0)


@debug_function
def create_text_out_format(iocs: IO, request_args: RequestArguments) -> tuple[Union[IO, IO[str]], dict]:
    """
    Formats a stream of indicators (JSON lines with "value" and "indicator_type") into the PAN-OS text list.
        * IP: if collapse_ips, collapse IPs.
        * URL / Domain / other: strip protocol and port, truncate, and with drop_invalids drop
          entries with invalid tokens, ports, or URLs over the PAN-OS length.
        * "*.domain" entries are also listed as "domain", because PAN-OS doesn't match one with the other.

    Returns:
        tuple: A temporary file with one indicator per line, and the /log stats.
    """
    enforce_ascii = argToBoolean(demisto.params().get("enforce_ascii", False))
    ipv4_formatted_indicators = set()
    ipv6_formatted_indicators = set()
    iocs.seek(0)
    formatted_indicators = tempfile.TemporaryFile(mode="w+t")
    log_stats: dict = {}
    new_line = ""  # no new line before the first entry
    for str_ioc in iocs:
        ioc = json.loads(str_ioc.rstrip())
        indicator_raw = ioc.get("value")
        if not indicator_raw:
            continue
        if enforce_ascii:
            try:
                indicator_raw.encode("ascii")
            except UnicodeEncodeError:
                continue
        ioc_type = ioc.get("indicator_type")
        indicator = indicator_raw

        if ioc_type not in [FeedIndicatorType.IP, FeedIndicatorType.IPv6, FeedIndicatorType.CIDR, FeedIndicatorType.IPv6CIDR]:
            indicator = url_handler(
                indicator_raw, request_args.url_protocol_stripping, request_args.url_port_stripping, request_args.url_truncate
            )

            if request_args.drop_invalids:
                if indicator != _PORT_REMOVAL.sub(_URL_WITHOUT_PORT, indicator) or indicator != _INVALID_TOKEN_REMOVAL.sub(
                    "*", indicator
                ):
                    log_stats = log_indicator_line(
                        raw_indicator=indicator_raw,
                        indicator=indicator,
                        action=IndicatorAction.DROPPED.value,
                        reason="Invalid tokens or port.",
                        log_stats=log_stats,
                    )
                    continue

                if ioc_type == FeedIndicatorType.URL and len(indicator) >= PAN_OS_MAX_URL_LEN:
                    log_stats = log_indicator_line(
                        raw_indicator=indicator_raw,
                        indicator=indicator,
                        action=IndicatorAction.DROPPED.value,
                        reason=f"URL exceeds max length {PAN_OS_MAX_URL_LEN}.",
                        log_stats=log_stats,
                    )
                    continue

            if indicator.startswith("*.") or ioc_type == FeedIndicatorType.DomainGlob:
                formatted_indicators.write(new_line + str(indicator.lstrip("*.")))
                new_line = "\n"

        if request_args.collapse_ips != DONT_COLLAPSE and ioc_type in (FeedIndicatorType.IP, FeedIndicatorType.CIDR):
            ipv4_formatted_indicators.add(indicator)

        elif request_args.collapse_ips != DONT_COLLAPSE and ioc_type in (FeedIndicatorType.IPv6, FeedIndicatorType.IPv6CIDR):
            ipv6_formatted_indicators.add(indicator)

        else:
            formatted_indicators.write(new_line + str(indicator))
            new_line = "\n"
            log_stats = log_indicator_line(
                raw_indicator=indicator_raw,
                indicator=indicator,
                action=IndicatorAction.ADDED.value,
                reason=f"Found new {ioc_type}.",
                log_stats=log_stats,
            )

    iocs.close()
    for version, ips in (("IPv4", ipv4_formatted_indicators), ("IPv6", ipv6_formatted_indicators)):
        if not ips:
            continue
        collapsed = ips_to_ranges(ips, request_args.collapse_ips)
        for ip in collapsed:
            formatted_indicators.write(new_line + str(ip))
            new_line = "\n"
        for ip in ips:
            if ip not in collapsed:
                log_stats = log_indicator_line(
                    raw_indicator=ip,
                    indicator=ip,
                    action=IndicatorAction.MODIFIED.value,
                    reason=f"Collapsed {version} {request_args.collapse_ips}.",
                    log_stats=log_stats,
                )
            else:
                log_stats = log_indicator_line(
                    raw_indicator=ip,
                    indicator=ip,
                    action=IndicatorAction.ADDED.value,
                    reason=f"Found new {version}.",
                    log_stats=log_stats,
                )
    return formatted_indicators, log_stats


def url_handler(indicator: str, url_protocol_stripping: bool, url_port_stripping: bool, url_truncate: bool) -> str:
    """Strips protocol and port, and truncates to the PAN-OS URL length, as configured."""
    if url_protocol_stripping:
        indicator = _PROTOCOL_REMOVAL.sub("", indicator)
    if url_port_stripping:
        # demisto.com:369/rest/of/path -> demisto.com/rest/of/path
        indicator = _PORT_REMOVAL.sub(_URL_WITHOUT_PORT, indicator)
    if url_truncate and len(indicator) >= PAN_OS_MAX_URL_LEN:
        indicator = indicator[0 : PAN_OS_MAX_URL_LEN - 1]
    return indicator


def get_outbound_mimetype(request_args: RequestArguments) -> str:
    """Returns the mimetype of the exported list."""
    if request_args.out_format == FORMAT_JSON:
        return MIMETYPE_JSON
    if request_args.out_format == FORMAT_CSV and not request_args.csv_text:
        return MIMETYPE_CSV
    return MIMETYPE_TEXT


def append_log_edl_data(log_edl_data: str) -> None:
    """Stores the generated log string in the WIP log file."""
    try:
        with open(EDL_FULL_LOG_PATH_WIP, "a") as last_full_log_file:
            last_full_log_file.write(log_edl_data)
    except Exception as e:
        demisto.debug(f"edl: Error in writing to log file: {e!s}")
        raise e


def report_fetch_failure(error: Exception) -> None:
    """Shows the XTI fetch failure in the instance's module health."""
    global MODULE_HEALTH_HAS_ERROR
    MODULE_HEALTH_HAS_ERROR = True
    demisto.updateModuleHealth(f"XTI fetch failed: {error}", is_error=True)


def clear_fetch_failure() -> None:
    """Clears a previously reported XTI fetch failure after a successful build."""
    global MODULE_HEALTH_HAS_ERROR
    if MODULE_HEALTH_HAS_ERROR:
        MODULE_HEALTH_HAS_ERROR = False
        demisto.updateModuleHealth("")


""" ROUTE FUNCTIONS """


def get_edl_log_file() -> str:
    """Returns the /log file contents, or LARGE_LOG_DISPLAY_MSG when it is too large to display."""
    edl_data_log = ""
    if os.path.exists(EDL_FULL_LOG_PATH):
        if os.path.getsize(EDL_FULL_LOG_PATH) > MAX_DISPLAY_LOG_FILE_SIZE:
            return LARGE_LOG_DISPLAY_MSG
        with open(EDL_FULL_LOG_PATH) as log_file:
            edl_data_log = log_file.read()
    return edl_data_log


def prepare_response_data(data: str, prepend_str: str, append_str: str) -> str:
    """Adds the configured prepend and append strings (\\n is a new line)."""
    if append_str:
        append_str = append_str.replace("\\n", "\n")
        data = f"{data}{append_str}"
    if prepend_str:
        prepend_str = prepend_str.replace("\\n", "\n")
        data = f"{prepend_str}\n{data}"
    return data


def get_request_id() -> str:
    """Return the per-request correlation id for log lines.

    Reuses the X-Request-ID header that nginx forwards, so one id can be grepped across NGINX -> WSGI -> EDL.
    Falls back to a fresh short uuid when the header is missing.
    """
    try:
        forwarded = request.headers.get("X-Request-ID")
    except RuntimeError:
        forwarded = None
    return forwarded if forwarded else uuid.uuid4().hex[:12]


def get_credentials(params: dict) -> tuple[str, str]:
    """Returns the configured (username, password); empty strings when credentials are not set."""
    credentials = params.get("credentials") or {}
    return credentials.get("identifier", "") or "", credentials.get("password", "") or ""


def validate_basic_authentication(headers: Any, username: str, password: str) -> bool:
    """True if the request's Basic Authorization header matches the configured username and password."""
    authorization: str = headers.get("Authorization", "") or ""
    if not authorization.startswith("Basic "):
        return False
    try:
        decoded = b64decode(authorization[len("Basic ") :]).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return False
    user, sep, pwd = decoded.partition(":")
    return bool(sep) and user == username and pwd == password


def authenticate_app(params: dict, request_headers: Any) -> Optional[Response]:
    """Returns a 401 response when credentials are configured and the request doesn't match them, otherwise None."""
    username, password = get_credentials(params)
    if not (username and password):
        return None
    if validate_basic_authentication(request_headers, username, password):
        return None
    demisto.debug(f"edl: rid={get_request_id()} {EDL_AUTH_FAILED_MSG}")
    return Response(
        EDL_AUTH_FAILED_MSG,
        status=401,
        mimetype=MIMETYPE_TEXT,
        headers=[("WWW-Authenticate", 'Basic realm="Login Required"')],
    )


def get_max_age(cache_refresh_rate: str) -> int:
    return ceil((datetime.now() - dateparser.parse(cache_refresh_rate)).total_seconds())  # type: ignore[operator]


@APP.route("/", methods=["GET"])
def route_edl() -> Response:
    """Builds the list from XTI. Any XTI failure returns HTTP 500, so NGINX keeps serving the last good list."""
    params = demisto.params()
    rid = get_request_id()
    start = datetime.now(timezone.utc)
    demisto.info(f"edl: rid={rid} route=/ start handling request")
    if auth_resp := authenticate_app(params, request.headers):
        return auth_resp
    request_args = get_request_args(params)

    created = datetime.now(timezone.utc)
    try:
        edl_data, original_indicators_count, edl_data_stats = create_new_edl(request_args)
    except Exception as e:
        demisto.error(f"edl: rid={rid} XTI fetch failed, returning 500: {e}")
        report_fetch_failure(e)
        resp = Response(
            f"# {INTEGRATION_NAME}: failed to fetch indicators from XTI.",
            status=500,
            mimetype=MIMETYPE_TEXT,
            headers=[("X-Request-ID", rid)],
        )
        resp.cache_control.no_store = True
        return resp
    clear_fetch_failure()
    store_log_data(request_args, created, edl_data_stats)

    query_time = (datetime.now(timezone.utc) - created).total_seconds()
    etag = f'"{hashlib.sha1(edl_data.encode()).hexdigest()}"'  # nosec
    edl_size = 0
    if edl_data.strip() and edl_data != "[]":
        edl_size = edl_data.count("\n") + 1  # the last line has no \n

    if original_indicators_count == 0 and request_args.add_comment_if_empty:
        edl_data = "# Empty List"
    elif request_args.out_format == FORMAT_TEXT:
        edl_data = prepare_response_data(
            data=edl_data, append_str=params.get("append_string"), prepend_str=params.get("prepend_string")
        )

    headers = [
        ("X-EDL-Created", created.isoformat()),
        ("X-EDL-Query-Time-Secs", f"{query_time:.3f}"),
        ("X-EDL-Size", str(edl_size)),
        ("X-EDL-Origin-Size", str(original_indicators_count)),
        ("ETag", etag),
        ("X-Request-ID", rid),
    ]
    demisto.debug(f'edl: rid={rid} Returning response with headers: {[f"{h[0]}: {h[1]}" for h in headers]}')

    resp = Response(edl_data, status=200, mimetype=get_outbound_mimetype(request_args), headers=headers)
    resp.cache_control.max_age = get_max_age(params.get("cache_refresh_rate"))
    # number of seconds we are willing to serve stale content when there is an error
    resp.cache_control["stale-if-error"] = "600"

    total_time = (datetime.now(timezone.utc) - start).total_seconds()
    demisto.info(
        f"edl: rid={rid} route=/ done status=200 edl_size={edl_size} "
        f"chars={len(edl_data)} query_time_secs={query_time:.3f} total_secs={total_time:.3f}"
    )
    return resp


def zip_log_file(created: datetime) -> Response:
    for previous_zip in glob.glob(f"{LOGS_ZIP_FILE_PREFIX}_*.zip"):
        os.remove(previous_zip)
    log_zip_filename = f'{LOGS_ZIP_FILE_PREFIX}_{created.strftime("%Y%m%d-%H%M%S")}.zip'
    with zipfile.ZipFile(log_zip_filename, "w", zipfile.ZIP_DEFLATED) as zipf:
        zipf.write(EDL_FULL_LOG_PATH)
    return send_file(log_zip_filename, mimetype="zip", download_name=log_zip_filename, as_attachment=True)


@APP.route("/log_download", methods=["GET"])
def log_download() -> Response:
    """Downloads the full /log file as a zip."""
    demisto.debug(f"edl: rid={get_request_id()} Starting EDL route/log_download handler")
    if auth_resp := authenticate_app(demisto.params(), request.headers):
        return auth_resp
    return zip_log_file(datetime.now(timezone.utc))


@APP.route("/log", methods=["GET"])
def route_edl_log() -> Response:
    """Serves the list-creation log. A log too large to display alternates between a message and a zip download."""
    params = demisto.params()
    demisto.debug(f"edl: rid={get_request_id()} Starting EDL route/log handler")
    if auth_resp := authenticate_app(params, request.headers):
        return auth_resp

    edl_data_log = get_edl_log_file() or "# Empty"
    request_args = get_request_args(params)
    created = datetime.now(timezone.utc)
    ctx = demisto.getIntegrationContext()

    if edl_data_log == LARGE_LOG_DISPLAY_MSG:
        if ctx.get("log_as_file", False):
            ctx["log_as_file"] = False
            set_integration_context(ctx)
            return zip_log_file(created)
        ctx["log_as_file"] = True
        set_integration_context(ctx)

    if request_args.out_format == FORMAT_TEXT and edl_data_log not in ["# Empty", LARGE_LOG_DISPLAY_MSG]:
        ctx["log_as_file"] = False
        set_integration_context(ctx)
        edl_data_log = prepare_response_data(
            data=edl_data_log, append_str=params.get("append_string"), prepend_str=params.get("prepend_string")
        )

    etag = f'"{hashlib.sha3_256(edl_data_log.encode()).hexdigest()}"'
    headers = [("X-EDL-LOG-Request-Created", created.isoformat()), ("ETag", etag)]
    max_age = get_max_age(params.get("cache_refresh_rate"))
    if edl_data_log == "# Empty":
        # The first list is not built yet: refresh within 15 seconds.
        max_age = min(ceil(max_age / 2), 15)
    if edl_data_log == LARGE_LOG_DISPLAY_MSG:
        max_age = 0

    resp = Response(edl_data_log, status=200, mimetype=get_outbound_mimetype(request_args), headers=headers)
    resp.cache_control.max_age = max_age
    resp.cache_control["stale-if-error"] = "600"
    return resp


def get_type_conditions(node: Any) -> list[dict]:
    """Returns every condition on the `type` field in the filter tree."""
    if not isinstance(node, dict):
        return []
    if node.get("SEARCH_FIELD") == "type":
        return [node]
    return [leaf for key in ("AND", "OR") for child in node.get(key) or [] for leaf in get_type_conditions(child)]


def is_limited_by_type(node: Any) -> bool:
    """True if every indicator matching the filter tree has to match a `type` EQ condition."""
    if not isinstance(node, dict):
        return False
    if "AND" in node:
        return any(is_limited_by_type(child) for child in node["AND"])
    if "OR" in node:
        return bool(node["OR"]) and all(is_limited_by_type(child) for child in node["OR"])
    return node.get("SEARCH_FIELD") == "type" and node.get("SEARCH_TYPE") == "EQ"


def validate_pan_os_filter(xti_filter: Optional[dict]) -> None:
    """A PAN-OS list holds one indicator type: IP, domain or URL."""
    conditions = get_type_conditions(xti_filter)
    if not conditions:
        raise DemistoException(PAN_OS_TYPE_REQUIRED_ERR_MSG)
    values = [condition.get("SEARCH_VALUE") for condition in conditions]
    if any(condition.get("SEARCH_TYPE") != "EQ" for condition in conditions) or any(
        value not in PAN_OS_TYPES or value != values[0] for value in values
    ):
        raise DemistoException(PAN_OS_TYPE_INVALID_ERR_MSG)
    if not is_limited_by_type(xti_filter):
        raise DemistoException(PAN_OS_TYPE_REQUIRED_ERR_MSG)


def get_request_args(params: dict) -> RequestArguments:
    """Builds the RequestArguments from the instance parameters."""
    out_format = params.get("format") or FORMAT_TEXT
    if out_format not in SUPPORTED_FORMATS:
        raise DemistoException(EDL_FORMAT_ERR_MSG)
    collapse_ips = params.get("collapse_ips") or DONT_COLLAPSE
    if collapse_ips not in (DONT_COLLAPSE, COLLAPSE_TO_CIDR, COLLAPSE_TO_RANGES):
        raise DemistoException(EDL_COLLAPSE_ERR_MSG)

    xti_filter = parse_xti_filter(params.get("xti_filter"))
    if out_format == FORMAT_TEXT:
        validate_pan_os_filter(xti_filter)

    request_args = RequestArguments(
        xti_filter=xti_filter,
        out_format=out_format,
        limit=parse_list_size(params.get("edl_size")),
        url_port_stripping=argToBoolean(params.get("url_port_stripping", False)),
        drop_invalids=argToBoolean(params.get("drop_invalids", False)),
        collapse_ips=collapse_ips,
        add_comment_if_empty=argToBoolean(params.get("add_comment_if_empty", True)),
        fields_to_present=params.get("fields_filter") or "",
        csv_text=argToBoolean(params.get("csv_text", False)),
        url_protocol_stripping=argToBoolean(params.get("url_protocol_stripping", False)),
        url_truncate=argToBoolean(params.get("url_truncate", False)),
    )
    if EXTENSIVE_LOGGING:
        demisto.debug(f"RequestArguments resolved: {request_args.to_context_json()}")
    return request_args


def parse_list_size(raw_size: Any) -> int:
    """Parses List Size: empty means the default; otherwise 1 to MAX_LIST_SIZE."""
    if raw_size in (None, ""):
        return DEFAULT_LIST_SIZE
    size = try_parse_integer(raw_size, EDL_LIMIT_ERR_MSG)
    if not 1 <= size <= MAX_LIST_SIZE:
        raise DemistoException(EDL_LIMIT_RANGE_ERR_MSG)
    return size


def parse_refresh_rate_seconds(cache_refresh_rate: Any) -> int:
    """Parses Refresh Rate ("<number> <unit>") to seconds and enforces the 5 minute minimum."""
    range_split = str(cache_refresh_rate or "").split()
    if len(range_split) != 2:
        raise DemistoException(EDL_MISSING_REFRESH_ERR_MSG)
    amount = try_parse_integer(range_split[0], "Invalid time value for the Refresh Rate. Must be a valid integer.")
    unit_seconds = REFRESH_RATE_UNIT_SECONDS.get(range_split[1].lower())
    if unit_seconds is None:
        raise DemistoException("Invalid time unit for the Refresh Rate. Must be minutes, hours, days, months, or years.")
    seconds = amount * unit_seconds
    if seconds < MIN_REFRESH_RATE_SECONDS:
        raise DemistoException(EDL_MIN_REFRESH_ERR_MSG)
    return seconds


def validate_credentials(params: dict) -> None:
    """Credentials are optional, but only a credential selected from the vault is accepted.

    A vault credential arrives with its name in `credential` (and the resolved identifier and password).
    Username and password typed into the instance arrive with an empty `credential`, and are rejected.
    """
    credentials = params.get("credentials") or {}
    username, password = get_credentials(params)
    if not (username or password):
        return
    if not credentials.get("credential"):
        raise DemistoException(EDL_INLINE_CREDENTIALS_ERR_MSG)
    if not (username and password):
        raise DemistoException(EDL_CREDENTIALS_ERR_MSG)


def validate_params(params: dict) -> RequestArguments:
    """Validates the configuration: no engine, credentials (both or neither), Refresh Rate (at least 5 minutes),
    List Size (1 to 150,000), format, IP collapsing and XTI Filter (JSON). Runs on Test and before the service starts."""
    if is_using_engine():
        raise DemistoException(EDL_ENGINE_ERR_MSG)
    validate_credentials(params)
    parse_refresh_rate_seconds(params.get("cache_refresh_rate"))
    return get_request_args(params)


""" COMMAND FUNCTIONS """


def validate_test_module_params(params: dict) -> RequestArguments:
    """Validates the port and the configuration parameters."""
    get_params_port(params)
    return validate_params(params)


def test_module(_: dict, params: dict) -> str:
    """
    1. Validates the configuration.
    2. Sends the list's XTI request (filter and extra fields, size 1) once; any status other than 200 fails.
    3. Runs the nginx test (passes when this instance's own long-running server already holds the ports).
    """
    if not params.get("longRunningPort"):
        # The port is assigned when the instance is saved; Test can run before that.
        params["longRunningPort"] = DEFAULT_TEST_PORT

    request_args = validate_test_module_params(params)
    searcher = XTIIndicatorsSearcher(xti_filter=request_args.xti_filter, extra_fields=request_args.get_extra_fields())
    try:
        xti_api_call(searcher.build_body(search_after=None, size=1), strict=True)
    except Exception as e:
        raise DemistoException(f"Failed to fetch indicators from XTI: {e}")

    test_long_running_with_running_instance_check(params)
    return "ok"


def xti_search_command(args: dict, params: dict) -> CommandResults:
    """Debug command: fetches up to `limit` indicators with the instance's XTI Filter (JSON)."""
    limit = arg_to_number(args.get("limit")) or 10
    if limit < 1:
        raise DemistoException("limit must be a positive integer.")
    searcher = XTIIndicatorsSearcher(xti_filter=parse_xti_filter(params.get("xti_filter")), limit=limit)
    indicators = [strip_internal_keys(ioc) for page in searcher for ioc in page["iocs"]]
    readable = tableToMarkdown(
        f"XTI indicators (showing {len(indicators)}, XTI total {searcher.total}, exact: {searcher.total_is_exact})",
        indicators,
        headers=["value", "type", "verdict", "expiration_status", "modified_on", "sources", "tags", "tlp"],
        removeNull=True,
    )
    return CommandResults(
        outputs_prefix="ThreatIntelExportService.XTIIndicator",
        outputs_key_field="id",
        outputs=indicators,
        readable_output=readable,
        raw_response=indicators,
    )


def main():  # pragma: no cover
    global EXTENSIVE_LOGGING
    params = demisto.params()
    EXTENSIVE_LOGGING = argToBoolean(params.get("extensive_logging", False))

    command = demisto.command()
    demisto.debug(f"Command being called is {command}")

    try:
        if command == "long-running-execution":
            validate_params(params)
            run_long_running(params)
        elif command == "test-module":
            return_results(test_module(demisto.args(), params))
        elif command == "threat-intel-export-xti-search":
            return_results(xti_search_command(demisto.args(), params))
        else:
            raise NotImplementedError(f'Command "{command}" is not implemented.')
    except Exception as e:
        return_error(f"Error in {INTEGRATION_NAME} Integration [{e}]")


from NGINXApiModule import *  # noqa: E402

if __name__ in ["__main__", "__builtin__", "builtins"]:
    register_signal_handler_profiling_dump(profiling_dump_rows_limit=PROFILING_DUMP_ROWS_LIMIT)
    main()
