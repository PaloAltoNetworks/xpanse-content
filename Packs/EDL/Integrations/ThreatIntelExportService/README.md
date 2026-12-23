Use the Threat Intel Export Service integration to publish a list of XTI indicators that firewalls, proxies and other products can pull, for example as a PAN-OS External Dynamic List.

The integration is a long-running service. Each time the list is rebuilt it pages through the XTI EDL API (`POST /api/xti/v1/xsoar/edl/indicators`), 9,999 indicators per page, until it reaches **List Size**, formats the indicators and serves them. NGINX caches the list for the **Refresh Rate**.

## Configure Threat Intel Export Service in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| XTI Filter (JSON) | An XTI filter tree that selects the indicators. Required for PAN-OS (text), which must be limited to one type. For CSV and JSON, if empty, all active indicators are exported. See [XTI filter](#xti-filter). | False |
| Outbound Format | PAN-OS (text), CSV or JSON. | False |
| Exported Fields | For CSV and JSON. XTI fields to export, comma separated (for example `value,type,verdict,tags,geo.country`). `all` exports every field, including `geo`, `file_attributes` and `associations`. If empty, `value` and `type` are exported. | False |
| List Size | Maximum number of items in the list, from 1 to 150,000. Default is 2500. A larger value is an error. | False |
| Refresh Rate | How often the list is rebuilt, as `<number> <unit>` (minutes, hours, days, months, years). Default is 1 hour. The minimum is 5 minutes; a shorter value is an error. | False |
| Credentials | By default the list uses the username and password set on the **External Dynamic List Integration** page. To require a different credential for this instance, click **Select from vault** and choose a saved credential. Usernames and passwords can't be typed into the instance. | False |
| Cache 404 TTL | The TTL for 404 responses in the cache. | False |
| Cache Default TTL | The default TTL for responses in the cache. | False |
| Add comment to empty list | Returns `# Empty List` when XTI returns no indicators. | False |
| Strip ports from URLs | Removes ports from URLs. For example, `www.example.com:9999/path` becomes `www.example.com/path`. | False |
| Strip protocols from URLs | Removes the protocol (http/https) from URLs. | False |
| Truncate URL length | Truncates URLs to 254 characters. | False |
| Enforce ASCII only | For PAN-OS (text). Drops entries that are not ASCII. | False |
| Prepend string to list | For PAN-OS (text). Text added to the start of the list. Supports `\n`. | False |
| Append string to list | For PAN-OS (text). Text added to the end of the list. Supports `\n`. | False |
| IP Collapsing | For PAN-OS (text). Don't Collapse, To CIDRS or To Ranges. | False |
| PAN-OS: drop invalid URL entries | For PAN-OS (text). Drops URL entries that do not fit the PAN-OS URL format instead of rewriting them. | False |
| Show CSV format as Text | Shows CSV as a text page instead of a file download. | False |
| NGINX Global Directives | NGINX `-g` directives. Use only when instructed by Support. | False |
| NGINX Server Conf | Replaces the built-in NGINX server configuration. Use only when instructed by Support. | False |
| NGINX Read Timeout | NGINX read timeout in seconds. Keep it above 120, the timeout of each XTI page request. | False |
| Extensive Logging | Writes more detail to the logs, including XTI request bodies and response statuses. Use only when instructed by Support. | False |

The Listen Port is assigned automatically. Each instance uses three consecutive ports.

The integration can't run on an engine: the engine selector is hidden, and an instance on an engine fails Test and doesn't start.

## XTI filter

### PAN-OS (text) format

A PAN-OS list holds one indicator type. The filter must contain `{"SEARCH_FIELD": "type", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": "<type>"}` where `<type>` is `ip`, `domain` or `url`. The integration fails Test and doesn't start if:

- there is no such condition, or it doesn't limit the results (for example, it is one side of an `OR` with a non-type condition);
- more than one type is specified, or the type is `filehash_sha256`;
- a `type` condition uses `NEQ`.

To list several types, create one instance per type. CSV and JSON have no type restriction.

### Filter format

The filter is a tree with one `AND` or `OR` connector at the top. Every condition must be inside a connector, even a single one.

```json
{"AND": [
  {"SEARCH_FIELD": "type", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": "ip"},
  {"SEARCH_FIELD": "verdict", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": "VERDICT_040_MALICIOUS"}
]}
```

| **Field** | **Search types** | **Values** |
| --- | --- | --- |
| `type` | `EQ`, `NEQ` | `ip`, `domain`, `url`, `filehash_sha256` |
| `verdict` | `EQ`, `NEQ` | `VERDICT_040_MALICIOUS`, `VERDICT_030_SUSPICIOUS`, `VERDICT_020_BENIGN`, `VERDICT_010_UNKNOWN` |
| `expiration_status` | `EQ`, `NEQ` | `active`, `expired` |
| `tlp` | `EQ`, `NEQ` | `RED`, `AMBER`, `GREEN`, `WHITE` |
| `value` | `EQ`, `CONTAINS`, `NCONTAINS` | text |
| `tags`, `sources` | `CONTAINS`, `NCONTAINS` | text |
| `created_on`, `modified_on`, `first_seen`, `last_seen` | `RELATIVE_TIMESTAMP`, `RANGE` | timestamps |

Notes:

- Only active indicators are exported unless the filter has an `expiration_status` condition.
- There is no default verdict filter. To export only malicious indicators, add the `verdict` condition shown above.
- An unknown field, value or search type fails the **Test** button and the list rebuild; it never produces an empty list.

## Indicator types

| **XTI type** | **Listed as** |
| --- | --- |
| `ip` | IP (IPv6 when the value contains `:`) |
| `domain` | Domain (`*.` values are listed both with and without the `*.`) |
| `url` | URL |
| `filehash_sha256` | File (SHA-256) |

## Exported fields

Every indicator has `id`, `value`, `type`, `verdict`, `expiration_status`, `created_on`, `modified_on`, `first_seen`, `last_seen`, `expired_at`, `sources`, `tags` and `tlp`. Naming `geo.<field>`, `file_attributes.<field>` or `associations` in **Exported Fields** also requests that extra data from XTI:

- `geo`: `country`, `country_code`, `asn`, `as_org` (IP only).
- `file_attributes`: `md5`, `sha1`, `ssdeep`, `imphash`, `file_type`, `file_size` (files only).
- `associations`: a list of `{id, type, value}`.

## Access the list

1. Set the **username** and **password** on the **External Dynamic List Integration** page (**Settings** > **Configurations** > **Integrations** > **External Dynamic List Integration**). If your tenant has a default password, you do not need to set one. If you also select a vault credential in the instance's **Credentials**, `/`, `/log` and `/log_download` return `401` unless the request sends that credential's username and password.
2. The list is at `https://ext-<tenant-address>/xsoar/instance/execute/<instance-name>`. Replace `xdr` in the tenant address with `crtx`. Write each space in the instance name as `%20`.

```
curl -v -u user:password https://ext-my-tenant.crtx.us.paloaltonetworks.com/xsoar/instance/execute/Threat%20Intel%20Export%20Service_instance_1
```

The list is not accessible from a web browser; a browser request returns an unauthorized error.

Each response has the headers `X-EDL-Size` (entries in the list), `X-EDL-Origin-Size` (indicators returned by XTI), `X-EDL-Query-Time-Secs`, `ETag` and `X-Request-ID`.

## Test button

**Test** checks the settings (including the List Size and Refresh Rate limits, the credentials, and that the instance isn't on an engine), then sends the list's own XTI request (the XTI Filter and any extra fields from **Exported Fields**) once, asking for one indicator. Any response other than HTTP 200 fails the test, including `429`, which is not retried here. A valid filter with no matches passes.

## Errors and rate limits

- If XTI answers `429 RATE_LIMITED`, the integration waits for the `Retry-After` time (at most 30 seconds) and retries, up to 3 times.
- Any other XTI error, a timeout (120 seconds per page), or a 429 that outlasts the retries fails the whole rebuild with HTTP 500. NGINX keeps serving the last good list, and the error is shown in the instance's health until the next successful rebuild. A partial or empty list is never published because of an error.

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.

### threat-intel-export-xti-search

***
Fetches indicators from XTI with the instance's XTI Filter (JSON). Use it to check the filter and what the list will contain.

#### Base Command

`threat-intel-export-xti-search`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| limit | The maximum number of indicators to return. Default is 10. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| ThreatIntelExportService.XTIIndicator.id | String | The XTI indicator ID. |
| ThreatIntelExportService.XTIIndicator.value | String | The indicator value. |
| ThreatIntelExportService.XTIIndicator.type | String | The XTI indicator type (ip, domain, url, filehash_sha256). |
| ThreatIntelExportService.XTIIndicator.verdict | String | The indicator verdict. |
| ThreatIntelExportService.XTIIndicator.expiration_status | String | The indicator expiration status (active or expired). |
| ThreatIntelExportService.XTIIndicator.modified_on | Date | When the indicator was last modified. |
| ThreatIntelExportService.XTIIndicator.sources | Unknown | The indicator sources. |
| ThreatIntelExportService.XTIIndicator.tags | Unknown | The indicator tags. |
| ThreatIntelExportService.XTIIndicator.tlp | String | The indicator TLP. |

## Troubleshoot

Add `/log` to the list URL to see how the last list was built and which indicators were added, modified or dropped:

`https://ext-<tenant-address>/xsoar/instance/execute/<instance-name>/log`
