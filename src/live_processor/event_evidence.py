
import re


def extract_network_evidence(event_data: dict) -> dict:
    """Extract only network fields actually present in a Windows 5156/5157 event."""
    details = event_data.get("details") or {}
    evidence = {}
    for key in (
        "application",
        "process_id",
        "protocol",
        "direction",
        "source_address",
        "source_port",
        "destination_address",
        "destination_port",
        "connection_action",
        "interface_index",
        "filter_origin",
        "filter_run_time_id",
        "layer_name",
        "remote_user_id",
        "remote_machine_id",
        "is_loopback",
        "is_remote_dynamic_keyword_address",
        "user_attribution",
    ):
        value = details.get(key)
        if value is not None and value != "":
            evidence[key] = value

    message = str(details.get("message") or "")
    if "blocked" in message.casefold():
        evidence.setdefault("connection_action", "BLOCKED")
    elif "permitted" in message.casefold() or "allowed" in message.casefold():
        evidence.setdefault("connection_action", "PERMITTED")

    return evidence


def extract_service_evidence(message: str) -> dict:
    """
    Extract structured service evidence from Windows System event messages.

    Supports:
    - Event ID 7045: Service installation
    - Event ID 7040: Service start-type modification
    """

    text = (message or "").replace("\r\n", "\n").replace("\r", "\n")
    evidence = {}

    field_patterns = {
        "service_name": r"^\s*Service Name:\s*(.*?)\s*$",
        "service_file_name": r"^\s*Service File Name:\s*(.*?)\s*$",
        "service_type": r"^\s*Service Type:\s*(.*?)\s*$",
        "service_start_type": r"^\s*Service Start Type:\s*(.*?)\s*$",
        "service_account": r"^\s*Service Account:\s*(.*?)\s*$",
    }

    for field, pattern in field_patterns.items():
        match = re.search(
            pattern,
            text,
            re.IGNORECASE | re.MULTILINE
        )

        if match:
            value = match.group(1).strip().strip('"')
            if value:
                evidence[field] = value

    start_type_pattern = (
        r"The start type of the\s+(.+?)\s+service was changed "
        r"from\s+(.+?)\s+to\s+(.+?)(?:\.|$)"
    )

    start_type_change = re.search(
        start_type_pattern,
        text,
        re.IGNORECASE | re.DOTALL
    )

    if start_type_change:
        evidence["service_name"] = start_type_change.group(1).strip()
        evidence["previous_start_type"] = start_type_change.group(2).strip()
        evidence["new_start_type"] = start_type_change.group(3).strip()

    return evidence


def extract_device_evidence(event_data: dict) -> dict:
    """
    Extract structured device evidence from Windows DriverFrameworks,
    Kernel-PnP, or DeviceSetupManager events.

    Distinguishes:
    - device_type: USB, USB_STORAGE, or UNKNOWN
    - device_action: CONNECTED, DISCONNECTED, SERVICED, USB_OPERATION
    - vendor_id, product_id, device_vendor, device_product, serial
    - instance_id or container name
    """
    details = event_data.get("details") or {}
    evidence = {}

    for key in (
        "device_type",
        "device_action",
        "device_vendor",
        "device_product",
        "vendor_id",
        "product_id",
        "device_serial",
        "instance_id",
        "device_container_name",
        "user_attribution",
    ):
        val = details.get(key)
        if val:
            evidence[key] = val

    # Fallback parsing on message if not pre-populated in details
    message = str(details.get("message") or "")
    if not evidence.get("device_action"):
        if re.search(r"surprise removed|has been removed", message, re.IGNORECASE):
            evidence["device_action"] = "DISCONNECTED"
        elif re.search(r"was configured|was started|arrived", message, re.IGNORECASE):
            evidence["device_action"] = "CONNECTED"
        elif re.search(r"has been serviced", message, re.IGNORECASE):
            evidence["device_action"] = "SERVICED"

    if not evidence.get("device_type"):
        if "USBSTOR" in message or "USB_STORAGE" in str(evidence.get("instance_id")):
            evidence["device_type"] = "USB_STORAGE"
        elif "USB" in message:
            evidence["device_type"] = "USB"

    return evidence


def extract_file_evidence(event_data: dict) -> dict:
    """
    Extract structured file operation evidence from Windows Object Access (4663, 4656)
    or simulated / monitored file telemetry.

    Distinguishes:
    - file_path: target file path
    - destination_path: target copy or destination path if available
    - file_operation: CREATED, COPIED, DOWNLOADED, MODIFIED, DELETED, READ
    - is_browser_download: True only for a write/download in a download location
    - is_removable_drive: True if target or destination is on a non-C drive / removable media
    """
    details = event_data.get("details") or {}
    evidence = {}

    for key in (
        "file_path",
        "destination_path",
        "file_operation",
        "access_mask",
        "access_list",
        "process_name",
        "is_browser_download",
        "is_removable_drive",
        "user_attribution",
    ):
        val = details.get(key)
        if val is not None:
            evidence[key] = val

    file_path = str(evidence.get("file_path") or details.get("ObjectName") or "")
    dest_path = str(evidence.get("destination_path") or "")
    msg = str(details.get("message") or "")

    if file_path:
        evidence["file_path"] = file_path

    # A download path alone does not establish a write or download operation.
    download_indicators = (
        r"[\\/](?:Downloads|Incoming|Temporary Internet Files)[\\/]",
        r"\.(?:crdownload|tmp|part|download)$",
    )
    download_path = any(
        re.search(pattern, file_path, re.IGNORECASE)
        for pattern in download_indicators
    )

    access_mask = evidence.get("access_mask")
    try:
        access_mask_value = int(str(access_mask).strip(), 0)
    except (TypeError, ValueError):
        access_mask_value = 0
    access_list = str(evidence.get("access_list") or "")
    write_access = bool(access_mask_value & (0x2 | 0x4 | 0x40000000)) or bool(
        re.search(r"\b(?:WriteData|AppendData|AddFile|Generic Write)\b", access_list, re.IGNORECASE)
    )

    # Check for removable drive destination (e.g., D:\, E:\, F:\, USBSTOR, Volume)
    removable_indicators = (
        r"^[D-Z]:[\\/]",
        r"[\\/]Volumes?[\\/]",
        r"USBSTOR",
    )
    if "is_removable_drive" not in evidence:
        check_path = dest_path or file_path
        is_removable = any(re.search(pat, check_path, re.IGNORECASE) for pat in removable_indicators)
        evidence["is_removable_drive"] = is_removable

    # Determine file operation if not already supplied
    if not evidence.get("file_operation"):
        if download_path and write_access:
            evidence["file_operation"] = "DOWNLOADED"
        elif write_access or re.search(r"File written|created", msg, re.IGNORECASE):
            evidence["file_operation"] = "MODIFIED"
        elif re.search(r"ReadData|File read|accessed", f"{access_list} {msg}", re.IGNORECASE):
            evidence["file_operation"] = "READ"
        elif re.search(r"copied|transfer", msg, re.IGNORECASE):
            evidence["file_operation"] = "COPIED"
        else:
            evidence["file_operation"] = "ACCESSED"

    evidence["file_operation"] = str(evidence["file_operation"]).strip().upper()

    if "is_browser_download" in evidence:
        value = evidence["is_browser_download"]
        if isinstance(value, str):
            browser_download = value.strip().casefold() in (
                "true",
                "1",
                "yes",
            )
        else:
            browser_download = bool(value)
        evidence["is_browser_download"] = (
            browser_download
            and evidence["file_operation"] in ("DOWNLOADED", "CREATED", "MODIFIED")
        )
    else:
        evidence["is_browser_download"] = (
            download_path and evidence["file_operation"] == "DOWNLOADED"
        )

    return evidence
