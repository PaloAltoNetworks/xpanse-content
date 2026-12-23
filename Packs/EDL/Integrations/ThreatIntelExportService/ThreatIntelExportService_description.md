## Threat Intel Export Service

Publishes a list of XTI indicators that firewalls, proxies and other products can pull, for example as a PAN-OS External Dynamic List.

The list is built from XTI. Set **XTI Filter (JSON)** to choose the indicators. For PAN-OS (text) it must contain exactly one `type` condition (`ip`, `domain` or `url`). For CSV and JSON an empty filter exports every active indicator. Add a `verdict` condition to export only malicious indicators. Use the ***threat-intel-export-xti-search*** command to check what a filter returns.

If XTI can't be reached while the list is rebuilt, the integration returns an error instead of a partial or empty list, the last good list keeps being served, and the error appears in the instance's health.

### Access the list

1. Set the **username** and **password** on the **External Dynamic List Integration** page (**Settings** > **Configurations** > **Integrations** > **External Dynamic List Integration**). If your tenant has a default password, you do not need to set one.
2. The list is at `https://ext-<tenant-address>/xsoar/instance/execute/<instance-name>`. Replace `xdr` in the tenant address with `crtx`. Write each space in the instance name as `%20`. For example, for `https://my-tenant.xdr.us.paloaltonetworks.com/` and instance `TIES_instance_1`:

```
curl -v -u user:password https://ext-my-tenant.crtx.us.paloaltonetworks.com/xsoar/instance/execute/TIES_instance_1
```

**Note**: The list is not accessible from a web browser; a browser request returns an unauthorized error. Use curl or the consuming product.

### Troubleshoot

Add `/log` to the list URL to see how the last list was built and which indicators were added, modified or dropped.
