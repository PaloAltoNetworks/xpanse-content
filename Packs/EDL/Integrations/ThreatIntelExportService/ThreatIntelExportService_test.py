import base64
import copy
import json
import os
import tempfile

import demistomock as demisto
import pytest
import ThreatIntelExportService as edl
from CommonServerPython import DemistoException, FeedIndicatorType
from ThreatIntelExportService import (
    COLLAPSE_TO_CIDR,
    COLLAPSE_TO_RANGES,
    DONT_COLLAPSE,
    FORMAT_CSV,
    FORMAT_JSON,
    FORMAT_TEXT,
    XTI_API_TIMEOUT,
    XTI_EDL_PATH,
    RequestArguments,
    XTIIndicatorsSearcher,
)

with open(os.path.join(os.path.dirname(__file__), "test_data", "xti_indicators.json")) as _f:
    XTI_INDICATORS: list[dict] = json.load(_f)

IP_FILTER = {"AND": [{"SEARCH_FIELD": "type", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": "ip"}]}

BASE_PARAMS = {
    "xti_filter": json.dumps(IP_FILTER),
    "edl_size": "2500",
    "cache_refresh_rate": "5 minutes",
    "format": FORMAT_TEXT,
    "longRunningPort": "1000",
}


def api_response(indicators: list[dict], search_after=None, status: int = 200, total=None) -> dict:
    body: dict = {
        "indicators": copy.deepcopy(indicators),
        "total": len(indicators) if total is None else total,
        "total_is_exact": True,
        "page_size": len(indicators),
    }
    if search_after is not None:
        body["search_after"] = search_after
    return {"status": status, "data": json.dumps(body)}


def error_response(status: int, error_code: str, headers: dict | None = None, extra: dict | None = None) -> dict:
    body = {"msg": f"{error_code} message", "error_code": error_code, **(extra or {})}
    return {"status": status, "data": json.dumps(body), "headers": headers or {}}


@pytest.fixture(autouse=True)
def isolated_logs(mocker, tmp_path):
    mocker.patch.object(edl, "EDL_FULL_LOG_PATH", str(tmp_path / "full_log"))
    mocker.patch.object(edl, "EDL_FULL_LOG_PATH_WIP", str(tmp_path / "wip_log"))
    mocker.patch.object(edl, "MODULE_HEALTH_HAS_ERROR", False)
    mocker.patch.object(demisto, "integrationInstance", return_value="tie_instance_1")
    mocker.patch.object(edl, "get_pack_version", return_value="3.5.0")
    mocker.patch.object(demisto, "params", return_value={})
    mocker.patch.object(edl, "is_using_engine", return_value=False)


VAULT_CREDENTIALS = {"credential": "edl_vault_cred", "identifier": "user", "password": "pass"}
INLINE_CREDENTIALS = {"credential": "", "identifier": "user", "password": "pass"}


def basic_auth(user: str, password: str) -> dict:
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


@pytest.fixture
def no_sleep(mocker):
    return mocker.patch.object(edl.time, "sleep")


""" xti_api_call """


def test_xti_api_call_sends_post_with_timeout_and_context_header(mocker):
    """
    Given:  a request body.
    When:   xti_api_call runs.
    Then:   _apiCall gets a POST to the EDL path with the 120s timeout, a JSON body,
            and the X-XSOAR-CONTEXT header with the instance name and pack version.
    """
    api_call = mocker.patch.object(demisto, "_apiCall", return_value=api_response(XTI_INDICATORS[:1]))

    response = edl.xti_api_call({"size": 1})

    assert response["indicators"][0]["value"] == "1.1.1.1"
    kwargs = api_call.call_args.kwargs
    assert kwargs["path"] == XTI_EDL_PATH == "/api/xti/v1/xsoar/edl/indicators"
    assert kwargs["method"] == "POST"
    assert kwargs["timeout"] == XTI_API_TIMEOUT == 120
    assert json.loads(kwargs["data"]) == {"size": 1}
    assert json.loads(kwargs["headers"]["X-XSOAR-CONTEXT"]) == {"instance_name": "tie_instance_1", "pack_version": "3.5.0"}


def test_xti_api_call_accepts_dict_data(mocker):
    """When _apiCall returns an already decoded body, it is used as is."""
    mocker.patch.object(demisto, "_apiCall", return_value={"status": 200, "data": {"indicators": []}})
    assert edl.xti_api_call({}) == {"indicators": []}


def test_xti_api_call_retries_429_then_succeeds(mocker, no_sleep):
    """
    Given:  the API answers 429 with retry_after_seconds=3, then 200.
    When:   xti_api_call runs.
    Then:   it waits 3 seconds and returns the 200 body.
    """
    api_call = mocker.patch.object(
        demisto,
        "_apiCall",
        side_effect=[
            error_response(429, "RATE_LIMITED", extra={"retry_after_seconds": 3}),
            api_response(XTI_INDICATORS[:2]),
        ],
    )

    response = edl.xti_api_call({})

    assert len(response["indicators"]) == 2
    assert api_call.call_count == 2
    no_sleep.assert_called_once_with(3)


def test_xti_api_call_429_retries_are_bounded(mocker, no_sleep):
    """
    Given:  the API always answers 429.
    When:   xti_api_call runs.
    Then:   it retries XTI_RATE_LIMIT_MAX_RETRIES times, then raises with the status.
    """
    api_call = mocker.patch.object(demisto, "_apiCall", return_value=error_response(429, "RATE_LIMITED"))

    with pytest.raises(DemistoException, match=r"apiCall failed \[429\]"):
        edl.xti_api_call({})

    assert api_call.call_count == edl.XTI_RATE_LIMIT_MAX_RETRIES + 1
    assert no_sleep.call_count == edl.XTI_RATE_LIMIT_MAX_RETRIES


@pytest.mark.parametrize("status,code", [(400, "INVALID_FILTER"), (500, "INTERNAL_ERROR"), (503, "ES_UNAVAILABLE")])
def test_xti_api_call_raises_on_non_2xx_without_retry(mocker, no_sleep, status, code):
    """Non-429 errors raise at once with the status and body."""
    api_call = mocker.patch.object(demisto, "_apiCall", return_value=error_response(status, code))

    with pytest.raises(DemistoException, match=rf"apiCall failed \[{status}\].*{code}"):
        edl.xti_api_call({})

    assert api_call.call_count == 1
    no_sleep.assert_not_called()


@pytest.mark.parametrize(
    "res",
    [
        {"status": 200, "data": "not json"},
        {"status": 200, "data": json.dumps({"total": 0})},
        {"status": 200, "data": json.dumps({"indicators": None})},
        {},
    ],
)
def test_xti_api_call_raises_on_unexpected_body(mocker, res):
    """A 2xx without an indicators list, or a missing status, is a failure and never an empty list."""
    mocker.patch.object(demisto, "_apiCall", return_value=res)
    with pytest.raises(DemistoException):
        edl.xti_api_call({})


@pytest.mark.parametrize(
    "res,expected",
    [
        ({"data": json.dumps({"retry_after_seconds": 4})}, 4),
        ({"data": "{}", "headers": {"Retry-After": "5"}}, 5),
        ({"data": "{}", "headers": {"retry-after": ["6"]}}, 6),
        ({"data": "{}", "headers": {"Retry-After": "1000"}}, edl.XTI_RATE_LIMIT_MAX_WAIT),
        ({"data": "{}", "headers": {"Retry-After": "0"}}, 1),
        ({"data": "{}", "headers": {"Retry-After": "soon"}}, edl.XTI_RATE_LIMIT_DEFAULT_WAIT),
        ({"data": "oops"}, edl.XTI_RATE_LIMIT_DEFAULT_WAIT),
    ],
)
def test_get_retry_after_seconds(res, expected):
    assert edl.get_retry_after_seconds(res) == expected


""" XTIIndicatorsSearcher """


def test_searcher_follows_cursor_until_absent(mocker):
    """
    Given:  two pages, the second without search_after.
    When:   iterating the searcher.
    Then:   it yields both pages as {"iocs": [...]}, sends the cursor back, and stops.
    """
    api_call = mocker.patch.object(
        demisto,
        "_apiCall",
        side_effect=[api_response(XTI_INDICATORS[:3], search_after=["t", "id3"]), api_response(XTI_INDICATORS[3:])],
    )
    searcher = XTIIndicatorsSearcher(xti_filter={"AND": []}, limit=100, page_size=3)

    pages = list(searcher)

    assert [len(page["iocs"]) for page in pages] == [3, 3]
    bodies = [json.loads(c.kwargs["data"]) for c in api_call.call_args_list]
    assert bodies[0] == {"size": 3, "filter": {"AND": []}}
    assert bodies[1] == {"size": 3, "filter": {"AND": []}, "search_after": ["t", "id3"]}
    assert searcher.pages == 2
    assert searcher.returned == 6


def test_searcher_stops_at_limit_and_shrinks_last_page(mocker):
    """The last request asks only for what is left, and extra returned rows are cut."""
    api_call = mocker.patch.object(
        demisto,
        "_apiCall",
        side_effect=[
            api_response(XTI_INDICATORS[:3], search_after=["c1"]),
            api_response(XTI_INDICATORS[3:], search_after=["c2"]),
        ],
    )

    pages = list(XTIIndicatorsSearcher(limit=4, page_size=3))

    assert sum(len(page["iocs"]) for page in pages) == 4
    assert [json.loads(c.kwargs["data"])["size"] for c in api_call.call_args_list] == [3, 1]


def test_searcher_empty_result_yields_one_empty_page(mocker):
    mocker.patch.object(demisto, "_apiCall", return_value=api_response([]))
    assert list(XTIIndicatorsSearcher(limit=10)) == [{"iocs": []}]


def test_searcher_maps_types(mocker):
    """Every XTI type gets its FeedIndicatorType in indicator_type."""
    mocker.patch.object(demisto, "_apiCall", return_value=api_response(XTI_INDICATORS))

    iocs = next(iter(XTIIndicatorsSearcher(limit=10)))["iocs"]

    assert [ioc["indicator_type"] for ioc in iocs] == [
        FeedIndicatorType.IP,
        FeedIndicatorType.IP,
        FeedIndicatorType.IPv6,
        FeedIndicatorType.Domain,
        FeedIndicatorType.URL,
        FeedIndicatorType.File,
    ]


def test_searcher_default_page_size_is_9999(mocker):
    """Pages default to 9999 (the API maximum), also with extra fields; larger values are capped."""
    api_call = mocker.patch.object(demisto, "_apiCall", return_value=api_response([]))

    list(XTIIndicatorsSearcher(limit=50000, extra_fields=["geo"]))
    assert json.loads(api_call.call_args.kwargs["data"]) == {"size": 9999, "extra_fields": ["geo"]}

    assert edl.XTI_PAGE_SIZE == edl.XTI_MAX_PAGE_SIZE == 9999
    assert XTIIndicatorsSearcher(page_size=100000).page_size == 9999
    assert XTIIndicatorsSearcher(limit=150000).page_size == 9999


def test_searcher_raises_mid_run(mocker):
    """A failure on page 2 propagates (fail closed)."""
    mocker.patch.object(
        demisto,
        "_apiCall",
        side_effect=[api_response(XTI_INDICATORS[:3], search_after=["c1"]), error_response(503, "ES_UNAVAILABLE")],
    )
    with pytest.raises(DemistoException, match="503"):
        list(XTIIndicatorsSearcher(limit=100, page_size=3))


@pytest.mark.parametrize(
    "xti_type,value,expected",
    [
        ("ip", "8.8.8.8", FeedIndicatorType.IP),
        ("ip", "::1", FeedIndicatorType.IPv6),
        ("domain", "a.com", FeedIndicatorType.Domain),
        ("domain", "*.a.com", FeedIndicatorType.DomainGlob),
        ("url", "http://a.com", FeedIndicatorType.URL),
        ("filehash_sha256", "abc", FeedIndicatorType.File),
        ("unknown", "x", "unknown"),
    ],
)
def test_to_feed_indicator_type(xti_type, value, expected):
    assert edl.to_feed_indicator_type(xti_type, value) == expected


""" parse_xti_filter """


@pytest.mark.parametrize("raw", [None, "", "   ", {}])
def test_parse_xti_filter_empty(raw):
    assert edl.parse_xti_filter(raw) is None


def test_parse_xti_filter_valid():
    raw = '{"OR": [{"SEARCH_FIELD": "type", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": "ip"}]}'
    assert edl.parse_xti_filter(raw) == json.loads(raw)


@pytest.mark.parametrize(
    "raw,match",
    [
        ("{not json", "not valid JSON"),
        ('{"SEARCH_FIELD": "type", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": "ip"}', "single"),
        ('{"AND": [], "OR": []}', "single"),
        ("[]", "single"),
        ('{"AND": {"SEARCH_FIELD": "type"}}', "list"),
    ],
)
def test_parse_xti_filter_invalid(raw, match):
    with pytest.raises(DemistoException, match=match):
        edl.parse_xti_filter(raw)


""" RequestArguments / get_request_args """


def test_get_request_args_defaults():
    request_args = edl.get_request_args({"xti_filter": json.dumps(IP_FILTER)})
    assert request_args.out_format == FORMAT_TEXT
    assert request_args.limit == 2500
    assert request_args.xti_filter == IP_FILTER
    assert request_args.collapse_ips == DONT_COLLAPSE
    assert request_args.add_comment_if_empty is True
    assert request_args.fields_to_present == "value,type"


def test_get_request_args_from_params():
    params = {
        "format": FORMAT_CSV,
        "edl_size": "10",
        "xti_filter": '{"AND": []}',
        "collapse_ips": COLLAPSE_TO_CIDR,
        "url_port_stripping": "true",
        "url_protocol_stripping": True,
        "drop_invalids": "false",
        "add_comment_if_empty": "false",
        "fields_filter": "value,verdict,geo.country",
        "csv_text": "true",
        "url_truncate": True,
    }
    request_args = edl.get_request_args(params)
    assert request_args.to_context_json() == {
        "xti_filter": {"AND": []},
        "out_format": FORMAT_CSV,
        "limit": 10,
        "drop_invalids": False,
        "url_port_stripping": True,
        "collapse_ips": COLLAPSE_TO_CIDR,
        "add_comment_if_empty": False,
        "fields_to_present": "value,verdict,geo.country",
        "csv_text": True,
        "url_protocol_stripping": True,
        "url_truncate": True,
    }
    assert request_args.get_extra_fields() == ["geo"]


@pytest.mark.parametrize(
    "params,match",
    [
        ({"format": "McAfee Web Gateway"}, "valid format"),
        ({"collapse_ips": "1"}, "IP Collapsing"),
        ({"edl_size": "many"}, "List Size"),
        ({"xti_filter": "{bad"}, "JSON"),
    ],
)
def test_get_request_args_invalid(params, match):
    with pytest.raises((DemistoException, ValueError), match=match):
        edl.get_request_args({"xti_filter": json.dumps(IP_FILTER), **params})


@pytest.mark.parametrize(
    "out_format,fields,expected_fields,expected_extra",
    [
        (FORMAT_TEXT, "value,geo.asn", "value,type", []),
        (FORMAT_JSON, "", "value,type", []),
        (FORMAT_JSON, "all", "", ["geo", "file_attributes", "associations"]),
        (
            FORMAT_CSV,
            "value, associations, file_attributes.md5",
            "value,associations,file_attributes.md5",
            ["file_attributes", "associations"],
        ),
    ],
)
def test_fields_and_extra_fields(out_format, fields, expected_fields, expected_extra):
    request_args = RequestArguments(out_format=out_format, fields_to_present=fields)
    assert request_args.fields_to_present == expected_fields
    assert request_args.get_extra_fields() == expected_extra


""" Formatting """


def mock_indicators(mocker, indicators: list[dict] | None = None):
    return mocker.patch.object(
        demisto, "_apiCall", return_value=api_response(XTI_INDICATORS if indicators is None else indicators)
    )


def test_create_new_edl_text(mocker):
    """PAN-OS text: one value per line, URL protocol and port stripped, counts reported."""
    mock_indicators(mocker)
    request_args = RequestArguments(out_format=FORMAT_TEXT, url_port_stripping=True, url_protocol_stripping=True)

    edl_data, original_count, stats = edl.create_new_edl(request_args)

    assert edl_data.split("\n") == [
        "1.1.1.1",
        "1.1.1.2",
        "2001:db8::1",
        "example.com",
        "bad.example.org/path?x=1",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ]
    assert original_count == 6
    assert stats == {"Added": 6}


@pytest.mark.parametrize(
    "values,collapse,expected_ips",
    [
        (["1.1.1.2", "1.1.1.3"], COLLAPSE_TO_CIDR, {"1.1.1.2/31"}),
        (["1.1.1.1", "1.1.1.2"], COLLAPSE_TO_RANGES, {"1.1.1.1-1.1.1.2"}),
    ],
)
def test_create_new_edl_text_collapse(mocker, values, collapse, expected_ips):
    """IPv4 neighbours collapse; the collapse widens the fetch by INCREASE_LIMIT."""
    api_call = mock_indicators(mocker, [dict(XTI_INDICATORS[0], value=value) for value in values])
    request_args = RequestArguments(out_format=FORMAT_TEXT, collapse_ips=collapse, limit=10)

    edl_data, original_count, stats = edl.create_new_edl(request_args)

    assert set(edl_data.split("\n")) == expected_ips
    assert original_count == 2
    assert stats.get("Modified") == 2
    assert json.loads(api_call.call_args.kwargs["data"])["size"] == 11


def test_create_new_edl_text_drop_invalids(mocker):
    """drop_invalids drops a URL with a port and a URL over the PAN-OS length."""
    long_url = dict(XTI_INDICATORS[4], value="a.com/" + "x" * 300)
    mock_indicators(mocker, [XTI_INDICATORS[3], XTI_INDICATORS[4], long_url])
    request_args = RequestArguments(out_format=FORMAT_TEXT, drop_invalids=True, url_protocol_stripping=True)

    edl_data, _, stats = edl.create_new_edl(request_args)

    assert edl_data == "example.com"
    assert stats == {"Added": 1, "Dropped": 2}


def test_create_new_edl_text_truncate(mocker):
    mock_indicators(mocker, [dict(XTI_INDICATORS[4], value="a.com/" + "x" * 300)])
    edl_data, _, _ = edl.create_new_edl(RequestArguments(out_format=FORMAT_TEXT, url_truncate=True))
    assert len(edl_data) == edl.PAN_OS_MAX_URL_LEN - 1


def test_create_new_edl_text_wildcard_domain_lists_both(mocker):
    mock_indicators(mocker, [dict(XTI_INDICATORS[3], value="*.example.com")])
    edl_data, _, _ = edl.create_new_edl(RequestArguments(out_format=FORMAT_TEXT))
    assert edl_data.split("\n") == ["example.com", "*.example.com"]


def test_create_new_edl_text_enforce_ascii(mocker):
    mocker.patch.object(demisto, "params", return_value={"enforce_ascii": True})
    mock_indicators(mocker, [XTI_INDICATORS[3], dict(XTI_INDICATORS[3], value="exämple.com")])
    edl_data, _, _ = edl.create_new_edl(RequestArguments(out_format=FORMAT_TEXT))
    assert edl_data == "example.com"


def test_create_new_edl_text_respects_limit(mocker):
    mock_indicators(mocker)
    edl_data, original_count, _ = edl.create_new_edl(RequestArguments(out_format=FORMAT_TEXT, limit=2))
    assert edl_data.split("\n") == ["1.1.1.1", "1.1.1.2"]
    assert original_count == 2


def test_create_new_edl_json_default_fields(mocker):
    mock_indicators(mocker, XTI_INDICATORS[:2])
    edl_data, _, _ = edl.create_new_edl(RequestArguments(out_format=FORMAT_JSON))
    assert json.loads(edl_data) == [{"value": "1.1.1.1", "type": "ip"}, {"value": "1.1.1.2", "type": "ip"}]


def test_create_new_edl_json_all_fields_and_dotted(mocker):
    """'all' exports every XTI field (without the internal indicator_type) and asks for every extra field."""
    with_geo = dict(XTI_INDICATORS[0], geo={"country": "US", "asn": 1})
    api_call = mock_indicators(mocker, [with_geo])

    edl_data, _, _ = edl.create_new_edl(RequestArguments(out_format=FORMAT_JSON, fields_to_present="all"))
    assert json.loads(edl_data) == [with_geo]
    assert json.loads(api_call.call_args.kwargs["data"])["extra_fields"] == list(edl.XTI_EXTRA_FIELDS)

    mock_indicators(mocker, [with_geo])
    edl_data, _, _ = edl.create_new_edl(RequestArguments(out_format=FORMAT_JSON, fields_to_present="value,geo.country,missing"))
    assert json.loads(edl_data) == [{"value": "1.1.1.1", "geo.country": "US", "missing": None}]


def test_create_new_edl_json_empty_is_valid_json(mocker):
    mock_indicators(mocker, [])
    edl_data, original_count, _ = edl.create_new_edl(RequestArguments(out_format=FORMAT_JSON))
    assert json.loads(edl_data) == []
    assert original_count == 0


def test_create_new_edl_csv(mocker):
    mock_indicators(mocker, [XTI_INDICATORS[0], XTI_INDICATORS[4]])
    request_args = RequestArguments(
        out_format=FORMAT_CSV, fields_to_present="value,verdict", url_protocol_stripping=True, url_port_stripping=True
    )

    edl_data, _, _ = edl.create_new_edl(request_args)

    assert edl_data == 'value,verdict\n"1.1.1.1","VERDICT_040_MALICIOUS"\n"bad.example.org/path?x=1","VERDICT_040_MALICIOUS"'


def test_create_new_edl_csv_all(mocker):
    mock_indicators(mocker, XTI_INDICATORS[:1])
    edl_data, _, _ = edl.create_new_edl(RequestArguments(out_format=FORMAT_CSV, fields_to_present="all"))
    header, row = edl_data.split("\n")
    assert header.split(",") == list(XTI_INDICATORS[0].keys())
    assert "indicator_type" not in header
    assert row.startswith('"indicator--ip1","1.1.1.1","ip"')


def test_create_new_edl_raises_on_failure(mocker):
    """A failure mid-run raises instead of returning the indicators fetched so far."""
    mocker.patch.object(
        demisto,
        "_apiCall",
        side_effect=[api_response(XTI_INDICATORS[:3], search_after=["c"]), error_response(500, "INTERNAL_ERROR")],
    )
    mocker.patch.object(edl, "XTI_PAGE_SIZE", 3)
    with pytest.raises(DemistoException, match="500"):
        edl.create_new_edl(RequestArguments(out_format=FORMAT_TEXT))


def test_get_indicators_to_format_restores_stdout_lock_timeout(mocker):
    mock_indicators(mocker, XTI_INDICATORS[:1])
    mocker.patch.object(demisto, "_stdout_lock_timeout", 60, create=True)
    f, _ = edl.get_indicators_to_format(XTIIndicatorsSearcher(limit=1), RequestArguments())
    f.close()
    assert demisto._stdout_lock_timeout == 60


@pytest.mark.parametrize(
    "ips,collapse,expected",
    [
        (["1.1.1.2", "1.1.1.3", "bad"], COLLAPSE_TO_CIDR, {"1.1.1.2/31", "bad"}),
        (["1.1.1.1", "1.1.1.2"], COLLAPSE_TO_CIDR, {"1.1.1.1", "1.1.1.2"}),
        (["1.1.1.1", "1.1.1.2"], COLLAPSE_TO_RANGES, {"1.1.1.1-1.1.1.2"}),
        (["10.0.0.0/24", "10.0.1.0/24"], COLLAPSE_TO_CIDR, {"10.0.0.0/23"}),
        (["2001:db8::1", "2001:db8::2"], COLLAPSE_TO_RANGES, {"2001:db8::1-2001:db8::2"}),
    ],
)
def test_ips_to_ranges(ips, collapse, expected):
    assert edl.ips_to_ranges(ips, collapse) == expected


@pytest.mark.parametrize(
    "url,protocol,port,truncate,expected",
    [
        ("https://a.com:8080/p", True, True, False, "a.com/p"),
        ("https://a.com:8080/p", False, True, False, "https://a.com/p"),
        ("https://a.com:8080/p", True, False, False, "a.com:8080/p"),
        ("https://a.com:8080/p", False, False, False, "https://a.com:8080/p"),
    ],
)
def test_url_handler(url, protocol, port, truncate, expected):
    assert edl.url_handler(url, protocol, port, truncate) == expected


def test_prepare_response_data():
    assert edl.prepare_response_data("a\nb", "# start\\nline", "\\n# end") == "# start\nline\na\nb\n# end"
    assert edl.prepare_response_data("a", "", "") == "a"


@pytest.mark.parametrize(
    "out_format,csv_text,expected",
    [
        (FORMAT_JSON, False, "application/json"),
        (FORMAT_CSV, False, "text/csv"),
        (FORMAT_CSV, True, "text/plain"),
        (FORMAT_TEXT, False, "text/plain"),
    ],
)
def test_get_outbound_mimetype(out_format, csv_text, expected):
    assert edl.get_outbound_mimetype(RequestArguments(out_format=out_format, csv_text=csv_text)) == expected


""" Routes """


def call_route(mocker, params: dict, path: str = "/", headers: dict | None = None):
    mocker.patch.object(demisto, "params", return_value=params)
    mocker.patch.object(demisto, "getIntegrationContext", return_value={})
    mocker.patch.object(edl, "set_integration_context")
    with edl.APP.test_client() as client:
        return client.get(path, headers=headers or {})


def test_route_edl_success_headers(mocker):
    """
    Given:  XTI returns 6 indicators.
    When:   GET /.
    Then:   200 with the list, the N8 headers, and a cache max-age from the Refresh Rate.
    """
    mock_indicators(mocker)
    health = mocker.patch.object(demisto, "updateModuleHealth")

    resp = call_route(mocker, BASE_PARAMS, headers={"X-Request-ID": "rid-1"})

    assert resp.status_code == 200
    assert resp.get_data(as_text=True).split("\n")[0] == "1.1.1.1"
    assert resp.headers["X-EDL-Size"] == "6"
    assert resp.headers["X-EDL-Origin-Size"] == "6"
    assert resp.headers["X-Request-ID"] == "rid-1"
    assert float(resp.headers["X-EDL-Query-Time-Secs"]) >= 0
    assert resp.headers["ETag"].startswith('"')
    assert resp.cache_control.max_age in (300, 301)
    health.assert_not_called()


def test_route_edl_prepend_append(mocker):
    mock_indicators(mocker, XTI_INDICATORS[:1])
    resp = call_route(mocker, dict(BASE_PARAMS, prepend_string="# head", append_string="\\n# tail"))
    assert resp.get_data(as_text=True) == "# head\n1.1.1.1\n# tail"


@pytest.mark.parametrize("out_format", [FORMAT_TEXT, FORMAT_JSON, FORMAT_CSV])
def test_route_edl_empty_list_comment(mocker, out_format):
    """Zero XTI matches returns '# Empty List' in every format when enabled."""
    mock_indicators(mocker, [])
    resp = call_route(mocker, dict(BASE_PARAMS, format=out_format, add_comment_if_empty=True))
    assert resp.status_code == 200
    assert resp.get_data(as_text=True) == "# Empty List"
    assert resp.headers["X-EDL-Size"] == "0"
    assert resp.headers["X-EDL-Origin-Size"] == "0"


def test_route_edl_empty_list_without_comment(mocker):
    mock_indicators(mocker, [])
    resp = call_route(mocker, dict(BASE_PARAMS, format=FORMAT_JSON, add_comment_if_empty=False))
    assert resp.get_data(as_text=True) == "[]"


def test_route_edl_fails_closed_and_reports_health(mocker):
    """
    Given:  XTI fails with 503.
    When:   GET /.
    Then:   500, never cached, never a list; module health shows the error.
            The next success clears the module health.
    """
    mocker.patch.object(demisto, "_apiCall", return_value=error_response(503, "ES_UNAVAILABLE"))
    health = mocker.patch.object(demisto, "updateModuleHealth")
    error_log = mocker.patch.object(demisto, "error")

    resp = call_route(mocker, BASE_PARAMS)
    assert "XTI fetch failed, returning 500" in error_log.call_args.args[0]

    assert resp.status_code == 500
    assert resp.cache_control.no_store
    assert "1.1.1.1" not in resp.get_data(as_text=True)
    health.assert_called_once()
    assert health.call_args.args[0].startswith("XTI fetch failed: apiCall failed [503]")
    assert health.call_args.kwargs == {"is_error": True}

    mock_indicators(mocker, XTI_INDICATORS[:1])
    resp = call_route(mocker, BASE_PARAMS)
    assert resp.status_code == 200
    assert health.call_args.args == ("",)

    health.reset_mock()
    call_route(mocker, BASE_PARAMS)
    health.assert_not_called()


def test_route_edl_log(mocker):
    """/log shows the configuration and per-indicator actions of the last build."""
    mock_indicators(mocker, XTI_INDICATORS[:2])
    call_route(mocker, BASE_PARAMS)

    resp = call_route(mocker, BASE_PARAMS, path="/log")

    body = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "## EDL stats: 2 indicators in total" in body
    assert "Added | 1.1.1.1 | 1.1.1.1 | Found new IP." in body


def test_route_edl_log_empty(mocker):
    resp = call_route(mocker, BASE_PARAMS, path="/log")
    assert resp.get_data(as_text=True) == "# Empty"
    assert resp.cache_control.max_age <= 15


""" Commands """


def test_validate_test_module_params_ok():
    request_args = edl.validate_test_module_params(dict(BASE_PARAMS))
    assert request_args.xti_filter == IP_FILTER


@pytest.mark.parametrize(
    "override,match",
    [
        ({"cache_refresh_rate": ""}, "Refresh Rate"),
        ({"cache_refresh_rate": "5"}, "Refresh Rate"),
        ({"cache_refresh_rate": "five minutes"}, "valid integer"),
        ({"cache_refresh_rate": "5 weeks"}, "time unit"),
        ({"cache_refresh_rate": "4 minutes"}, "at least 5 minutes"),
        ({"cache_refresh_rate": "1 minute"}, "at least 5 minutes"),
        ({"cache_refresh_rate": "0 hours"}, "at least 5 minutes"),
        ({"edl_size": "0"}, "between 1 and 150000"),
        ({"edl_size": "-5"}, "between 1 and 150000"),
        ({"edl_size": "150001"}, "between 1 and 150000"),
        ({"edl_size": "lots"}, "List Size"),
        ({"xti_filter": '{"value": 1}'}, "connector"),
    ],
)
def test_validate_test_module_params_invalid(override, match):
    with pytest.raises((DemistoException, ValueError), match=match):
        edl.validate_test_module_params(dict(BASE_PARAMS, **override))


@pytest.mark.parametrize(
    "rate,seconds",
    [("5 minutes", 300), ("6 Minutes", 360), ("1 hour", 3600), ("2 days", 172800), ("1 month", 2592000), ("1 year", 31536000)],
)
def test_parse_refresh_rate_seconds(rate, seconds):
    assert edl.parse_refresh_rate_seconds(rate) == seconds


@pytest.mark.parametrize("raw,expected", [(None, 2500), ("", 2500), ("1", 1), ("150000", 150000), (150000, 150000)])
def test_parse_list_size(raw, expected):
    assert edl.parse_list_size(raw) == expected


def test_route_edl_rejects_list_size_over_max(mocker):
    """A List Size over 150,000 fails the request instead of being capped silently."""
    api_call = mock_indicators(mocker)
    mocker.patch.object(demisto, "error")
    with pytest.raises(DemistoException, match="between 1 and 150000"):
        edl.get_request_args(dict(BASE_PARAMS, edl_size="200000"))
    api_call.assert_not_called()


@pytest.mark.parametrize("limit,expected_fetch", [(1000, 1100), (140000, 150000), (150000, 150000)])
def test_collapse_fetch_never_exceeds_max_list_size(mocker, limit, expected_fetch):
    """Collapsing fetches 10% more to fill the list, but never more than MAX_LIST_SIZE."""
    fetch_limits = []
    original_iter = XTIIndicatorsSearcher.__iter__

    def spy(self):
        fetch_limits.append(self.limit)
        return original_iter(self)

    mock_indicators(mocker, [])
    mocker.patch.object(XTIIndicatorsSearcher, "__iter__", spy)
    edl.create_new_edl(RequestArguments(out_format=FORMAT_TEXT, collapse_ips=COLLAPSE_TO_CIDR, limit=limit))
    assert fetch_limits == [expected_fetch]


def test_test_module_sends_the_list_query_then_runs_nginx_test(mocker):
    """
    Test sends the list's own XTI request (filter and extra fields) with size 1,
    then runs the nginx test with the default port.
    """
    api_call = mock_indicators(mocker, XTI_INDICATORS[:1])
    nginx_test = mocker.patch.object(edl, "test_long_running_with_running_instance_check")
    params = dict(BASE_PARAMS, longRunningPort="", xti_filter='{"AND": []}', format=FORMAT_JSON, fields_filter="value,geo.asn")

    assert edl.test_module({}, params) == "ok"

    api_call.assert_called_once()
    assert json.loads(api_call.call_args.kwargs["data"]) == {"size": 1, "filter": {"AND": []}, "extra_fields": ["geo"]}
    assert api_call.call_args.kwargs["timeout"] == 120
    nginx_test.assert_called_once()
    assert nginx_test.call_args.args[0]["longRunningPort"] == edl.DEFAULT_TEST_PORT


def test_test_module_empty_result_passes(mocker):
    """A valid query with no matches is a 200 and passes."""
    mock_indicators(mocker, [])
    mocker.patch.object(edl, "test_long_running_with_running_instance_check")
    assert edl.test_module({}, dict(BASE_PARAMS)) == "ok"


@pytest.mark.parametrize(
    "res",
    [
        error_response(400, "INVALID_FILTER"),
        error_response(429, "RATE_LIMITED", headers={"Retry-After": "1"}),
        error_response(500, "INTERNAL_ERROR"),
        error_response(503, "ES_UNAVAILABLE"),
        {"status": 201, "data": json.dumps({"indicators": []})},
        {"status": 204, "data": ""},
    ],
)
def test_test_module_fails_on_any_non_200(mocker, no_sleep, res):
    """Any status other than 200, including 429 and other 2xx, fails Test at once without retrying."""
    api_call = mocker.patch.object(demisto, "_apiCall", return_value=res)
    nginx_test = mocker.patch.object(edl, "test_long_running_with_running_instance_check")

    with pytest.raises(DemistoException, match=rf"Failed to fetch indicators from XTI: apiCall failed \[{res['status']}\]"):
        edl.test_module({}, dict(BASE_PARAMS))

    api_call.assert_called_once()
    no_sleep.assert_not_called()
    nginx_test.assert_not_called()


def test_test_module_validates_before_calling_xti(mocker):
    api_call = mock_indicators(mocker)
    with pytest.raises(DemistoException, match="at least 5 minutes"):
        edl.test_module({}, dict(BASE_PARAMS, cache_refresh_rate="1 minute"))
    api_call.assert_not_called()


""" PAN-OS type rule """


def type_leaf(value: str, search_type: str = "EQ") -> dict:
    return {"SEARCH_FIELD": "type", "SEARCH_TYPE": search_type, "SEARCH_VALUE": value}


VERDICT_LEAF = {"SEARCH_FIELD": "verdict", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": "VERDICT_040_MALICIOUS"}


@pytest.mark.parametrize(
    "xti_filter",
    [
        {"AND": [type_leaf("ip")]},
        {"AND": [type_leaf("domain"), VERDICT_LEAF]},
        {"OR": [type_leaf("url")]},
        {"AND": [{"OR": [VERDICT_LEAF]}, type_leaf("url")]},
        {"OR": [{"AND": [type_leaf("ip"), VERDICT_LEAF]}, {"AND": [type_leaf("ip")]}]},
    ],
)
def test_pan_os_filter_with_one_type(xti_filter):
    edl.validate_params(dict(BASE_PARAMS, xti_filter=json.dumps(xti_filter)))


@pytest.mark.parametrize(
    "xti_filter,match",
    [
        (None, "must limit the list"),
        ({"AND": []}, "must limit the list"),
        ({"AND": [VERDICT_LEAF]}, "must limit the list"),
        ({"OR": [type_leaf("ip"), VERDICT_LEAF]}, "must limit the list"),
        ({"OR": [type_leaf("ip"), type_leaf("domain")]}, "exactly one indicator type"),
        ({"AND": [type_leaf("ip"), {"OR": [type_leaf("url")]}]}, "exactly one indicator type"),
        ({"AND": [type_leaf("filehash_sha256")]}, "exactly one indicator type"),
        ({"AND": [type_leaf("ip", "NEQ")]}, "exactly one indicator type"),
        ({"AND": [type_leaf("ip"), type_leaf("url", "NEQ")]}, "exactly one indicator type"),
    ],
)
def test_pan_os_filter_rejected(xti_filter, match):
    params = dict(BASE_PARAMS, xti_filter=json.dumps(xti_filter) if xti_filter else "")
    with pytest.raises(DemistoException, match=match):
        edl.validate_params(params)


@pytest.mark.parametrize("out_format", [FORMAT_CSV, FORMAT_JSON])
def test_type_rule_applies_to_pan_os_only(out_format):
    assert edl.validate_params(dict(BASE_PARAMS, format=out_format, xti_filter="")).xti_filter is None


""" Credentials and engine """


@pytest.mark.parametrize("credentials", [None, {}, {"credential": "", "identifier": "", "password": ""}])
def test_validate_params_without_credentials(credentials):
    edl.validate_params(dict(BASE_PARAMS, credentials=credentials))


def test_validate_params_accepts_vault_credential():
    edl.validate_params(dict(BASE_PARAMS, credentials=VAULT_CREDENTIALS))


@pytest.mark.parametrize(
    "credentials",
    [INLINE_CREDENTIALS, {"identifier": "user", "password": "pass"}, {"identifier": "user"}, {"password": "pass"}],
)
def test_validate_params_rejects_inline_username_password(credentials):
    """Username and password typed into the instance (no vault credential) are rejected."""
    with pytest.raises(DemistoException, match="Select from vault"):
        edl.validate_params(dict(BASE_PARAMS, credentials=credentials))


def test_validate_params_rejects_vault_credential_without_password():
    with pytest.raises(DemistoException, match="both username and password"):
        edl.validate_params(dict(BASE_PARAMS, credentials={"credential": "c", "identifier": "user", "password": ""}))


def test_validate_params_rejects_engine(mocker):
    mocker.patch.object(edl, "is_using_engine", return_value=True)
    with pytest.raises(DemistoException, match="cannot run on an engine"):
        edl.validate_params(dict(BASE_PARAMS))


def test_test_module_rejects_inline_credentials_before_calling_xti(mocker):
    api_call = mock_indicators(mocker)
    with pytest.raises(DemistoException, match="Select from vault"):
        edl.test_module({}, dict(BASE_PARAMS, credentials=INLINE_CREDENTIALS))
    api_call.assert_not_called()


@pytest.mark.parametrize("path", ["/", "/log", "/log_download"])
@pytest.mark.parametrize(
    "headers",
    [
        {},
        basic_auth("user", "wrong"),
        basic_auth("other", "pass"),
        {"Authorization": "Basic !!notbase64"},
        {"Authorization": "Bearer x"},
    ],
)
def test_routes_require_basic_auth_when_credentials_set(mocker, path, headers):
    api_call = mock_indicators(mocker)
    resp = call_route(mocker, dict(BASE_PARAMS, credentials=VAULT_CREDENTIALS), path=path, headers=headers)
    assert resp.status_code == 401
    assert resp.headers["WWW-Authenticate"] == 'Basic realm="Login Required"'
    api_call.assert_not_called()


@pytest.mark.parametrize("path", ["/", "/log"])
def test_routes_accept_matching_basic_auth(mocker, path):
    mock_indicators(mocker, XTI_INDICATORS[:1])
    resp = call_route(mocker, dict(BASE_PARAMS, credentials=VAULT_CREDENTIALS), path=path, headers=basic_auth("user", "pass"))
    assert resp.status_code == 200


def test_password_with_colon_is_accepted():
    creds = {"credential": "c", "identifier": "user", "password": "pa:ss"}
    assert edl.authenticate_app({"credentials": creds}, basic_auth("user", "pa:ss")) is None


def test_route_edl_without_credentials_needs_no_auth(mocker):
    mock_indicators(mocker, XTI_INDICATORS[:1])
    assert call_route(mocker, BASE_PARAMS).status_code == 200


def test_xti_search_command(mocker):
    api_call = mock_indicators(mocker, XTI_INDICATORS[:2])

    result = edl.xti_search_command({"limit": "2"}, {"xti_filter": '{"OR": []}'})

    assert json.loads(api_call.call_args.kwargs["data"]) == {"size": 2, "filter": {"OR": []}}
    assert result.outputs == XTI_INDICATORS[:2]
    assert result.outputs_prefix == "ThreatIntelExportService.XTIIndicator"
    assert "1.1.1.1" in result.readable_output


def test_xti_search_command_invalid_limit():
    with pytest.raises(DemistoException, match="positive"):
        edl.xti_search_command({"limit": "-1"}, {})


""" Log helpers """


def test_get_edl_log_file_too_large(mocker, tmp_path):
    log = tmp_path / "big_log"
    log.write_text("x" * (edl.MAX_DISPLAY_LOG_FILE_SIZE + 1))
    mocker.patch.object(edl, "EDL_FULL_LOG_PATH", str(log))
    assert edl.get_edl_log_file() == edl.LARGE_LOG_DISPLAY_MSG


def test_list_to_str():
    assert edl.list_to_str(["a", 1]) == "a,1"
    assert edl.list_to_str([]) == ""
    with pytest.raises(AttributeError):
        edl.list_to_str("abc")  # type: ignore[arg-type]


def test_text_format_reads_jsonl():
    iocs = tempfile.TemporaryFile(mode="w+t")
    iocs.write(json.dumps({"value": "", "indicator_type": "IP"}) + "\n")
    iocs.write(json.dumps({"value": "8.8.8.8", "indicator_type": "IP"}) + "\n")
    out, stats = edl.create_text_out_format(iocs, RequestArguments())
    out.seek(0)
    assert out.read() == "8.8.8.8"
    assert stats == {"Added": 1}
    out.close()
