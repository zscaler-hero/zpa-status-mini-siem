"""Configuration loader for ZPA Status Mini-SIEM.

Reads config.ini and provides typed access to all settings with fallback defaults.
"""

import configparser
import os
from typing import Optional
from zoneinfo import ZoneInfo

DEFAULT_CONFIG_PATH = "/opt/zpa-siem/config.ini"

# Report uploaded to the share when site enrichment is on.
SHARE_REPORT_VARIANTS = ("standard", "sites")

DEFAULTS = {
    "general": {
        "timezone": "UTC",
        "max_client_version": "10",
        "trim_stale_end": "true",
    },
    "syslog": {
        "port": "514",
        "protocol": "tcp",
        "log_dir": "/var/log/zpa",
    },
    "reports": {
        "output_dir": "/opt/zpa-siem/reports",
        "schedule": "06:00",
        "retention_days": "180",
        "filename_pattern": "zpa-report-{date}",
    },
    "dashboard": {
        "enabled": "true",
        "port": "8443",
        "username": "admin",
        "password_hash": "",
        "session_timeout": "30",
        "enable_on_demand": "true",
        "on_demand_cutoff": "23:45",
        "enable_log_trace": "true",
    },
    "logging": {
        "log_dir": "/var/log/zpa-siem",
        "log_file": "app.log",
    },
    "share": {
        "enabled": "false",
        "method": "smb",
        "format": "xlsx",
        "smb_share": "",
        "smb_username": "",
        "smb_password": "",
        "smb_domain": "",
        "scp_host": "",
        "scp_port": "",
        "scp_path": "",
        "scp_username": "",
        "scp_password": "",
    },
    "sites": {
        "enabled": "false",
        "sites_dir": "/opt/zpa-siem/sites",
        "sftp_host": "",
        "sftp_port": "22",
        "sftp_username": "",
        "sftp_remote_path": "",
        "sftp_remote_pattern": "",
        "max_file_mb": "20",
        "fetch_retries": "3",
        "fetch_retry_delay_seconds": "300",
        "sftp_auth": "key",
        "sftp_key_file": "/opt/zpa-siem/sites/id_sites",
        "sftp_password": "",
        "sftp_host_key_mode": "pinned",
        "sftp_host_key_fingerprint": "",
        "sftp_timeout": "60",
        "fetch_schedule": "23:30",
        "encoding": "cp1252",
        "delimiter": ",",
        "col_networks": "networks, networks_extra",
        "col_site_name": "site_name",
        "col_site_type": "site_type, site_category",
        "col_status": "status",
        "col_city": "city",
        "col_region": "region",
        "col_address": "address",
        "col_gateway": "default_gateway",
        "col_mask": "subnet_mask",
        "use_gateway_subnet": "true",
        "active_status_values": "Attiva",
        "min_prefix_length": "16",
        "site_type_map": (
            "filiale:Filiale, filiali:Filiale, sede:Sede, "
            "sede direzionale:Sede Direzionale, recapito:Recapito, "
            "atm remoto:ATM, atm:ATM"
        ),
        "trusted_networks": "",
        "min_sites": "50",
        "max_drop_pct": "30",
        "max_age_days": "7",
        "archive_retention_days": "30",
        "report_enrichment": "true",
        "share_report": "standard",
    },
}


def _split_list(value: str) -> list:
    """Comma-separated setting -> list of stripped, non-empty items."""
    return [item.strip() for item in value.split(",") if item.strip()]


class Config:
    """Configuration wrapper with typed accessors."""

    def __init__(self, path: Optional[str] = None):
        self._parser = configparser.ConfigParser()
        # Set defaults for all sections
        for section, values in DEFAULTS.items():
            if not self._parser.has_section(section):
                self._parser.add_section(section)
            for key, val in values.items():
                self._parser.set(section, key, val)

        # Load config file if it exists
        if path is None:
            path = os.getenv("ZPA_SIEM_CONFIG", DEFAULT_CONFIG_PATH)
        if os.path.exists(path):
            self._parser.read(path)
        self.path = path

    def _get(self, section: str, key: str) -> str:
        return self._parser.get(section, key)

    def _getint(self, section: str, key: str) -> int:
        return self._parser.getint(section, key)

    def _getbool(self, section: str, key: str) -> bool:
        return self._parser.getboolean(section, key)

    # --- general ---
    @property
    def timezone(self) -> ZoneInfo:
        return ZoneInfo(self._get("general", "timezone"))

    @property
    def timezone_name(self) -> str:
        return self._get("general", "timezone")

    @property
    def max_client_version(self) -> int:
        return self._getint("general", "max_client_version")

    @property
    def trim_stale_end(self) -> bool:
        """End a stale tunnel row at its Last Activity instead of the logged
        DISCONNECTED (the JSON keeps the logged end in `logged_end`)."""
        return self._getbool("general", "trim_stale_end")

    # --- syslog ---
    @property
    def syslog_port(self) -> int:
        return self._getint("syslog", "port")

    @property
    def syslog_protocol(self) -> str:
        return self._get("syslog", "protocol")

    @property
    def log_dir(self) -> str:
        return self._get("syslog", "log_dir")

    # --- reports ---
    @property
    def output_dir(self) -> str:
        return self._get("reports", "output_dir")

    @property
    def schedule(self) -> str:
        return self._get("reports", "schedule")

    @property
    def retention_days(self) -> int:
        return self._getint("reports", "retention_days")

    @property
    def filename_pattern(self) -> str:
        return self._get("reports", "filename_pattern")

    # --- logging ---
    @property
    def app_log_dir(self) -> str:
        return self._get("logging", "log_dir")

    @property
    def app_log_file(self) -> str:
        return self._get("logging", "log_file")

    # --- dashboard ---
    @property
    def dashboard_enabled(self) -> bool:
        return self._getbool("dashboard", "enabled")

    @property
    def dashboard_port(self) -> int:
        return self._getint("dashboard", "port")

    @property
    def dashboard_username(self) -> str:
        return self._get("dashboard", "username")

    @property
    def dashboard_password_hash(self) -> str:
        return self._get("dashboard", "password_hash")

    @property
    def dashboard_session_timeout(self) -> int:
        return self._getint("dashboard", "session_timeout")

    @property
    def dashboard_enable_on_demand(self) -> bool:
        return self._getbool("dashboard", "enable_on_demand")

    @property
    def dashboard_on_demand_cutoff(self) -> str:
        """HH:MM cutoff (local timezone). After this, on-demand is blocked
        to avoid colliding with the midnight cron run."""
        return self._get("dashboard", "on_demand_cutoff")

    @property
    def dashboard_enable_log_trace(self) -> bool:
        """Show the log trace drawer ("Trace" buttons) on report and search pages."""
        return self._getbool("dashboard", "enable_log_trace")

    # --- share ---
    @property
    def share_enabled(self) -> bool:
        return self._getbool("share", "enabled")

    @property
    def share_method(self) -> str:
        return self._get("share", "method")

    @property
    def share_format(self) -> str:
        return self._get("share", "format")

    @property
    def smb_share(self) -> str:
        return self._get("share", "smb_share")

    @property
    def smb_username(self) -> str:
        return self._get("share", "smb_username")

    @property
    def smb_password(self) -> str:
        return self._get("share", "smb_password")

    @property
    def smb_domain(self) -> str:
        return self._get("share", "smb_domain")

    @property
    def scp_host(self) -> str:
        return self._get("share", "scp_host")

    @property
    def scp_port(self) -> str:
        return self._get("share", "scp_port")

    @property
    def scp_path(self) -> str:
        return self._get("share", "scp_path")

    @property
    def scp_username(self) -> str:
        return self._get("share", "scp_username")

    @property
    def scp_password(self) -> str:
        return self._get("share", "scp_password")

    # --- sites (site enrichment from the network catalog) ---
    def _sites(self, key: str) -> str:
        return self._get("sites", key).strip()

    def _sites_int(self, key: str) -> int:
        """Integer [sites] setting; an invalid value falls back to the default.

        A typo must not take the nightly report down: the fallback keeps
        every caller working and `sites_config_errors` reports the value.
        """
        try:
            return self._getint("sites", key)
        except ValueError:
            return int(DEFAULTS["sites"][key])

    def _sites_bool(self, key: str) -> bool:
        try:
            return self._getbool("sites", key)
        except ValueError:
            return DEFAULTS["sites"][key] == "true"

    def sites_config_errors(self) -> list:
        """Human-readable problems in [sites] values that cannot be used as written."""
        errors = []
        for key, default in DEFAULTS["sites"].items():
            if default.isdigit():
                try:
                    self._getint("sites", key)
                except ValueError:
                    errors.append(f"{key} must be a whole number (got {self._get('sites', key)!r})")
            elif default in ("true", "false"):
                try:
                    self._getbool("sites", key)
                except ValueError:
                    errors.append(f"{key} must be true or false (got {self._get('sites', key)!r})")
        if len(self.sites_delimiter) != 1:
            errors.append(f"delimiter must be one character or 'tab' "
                          f"(got {self._get('sites', 'delimiter')!r})")
        share = self._sites("share_report").lower()
        if share not in SHARE_REPORT_VARIANTS:
            errors.append(f"share_report must be standard or sites (got {share!r})")
        if not self.sites_col_site_name or not self.sites_col_networks:
            errors.append("col_site_name and col_networks are required")
        return errors

    @property
    def sites_enabled(self) -> bool:
        return self._sites_bool("enabled")

    @property
    def sites_report_enrichment(self) -> bool:
        """Initial state of the dashboard enrichment switch (sites/options.json wins)."""
        return self._sites_bool("report_enrichment")

    @property
    def sites_share_report(self) -> str:
        """Initial report variant for the share: standard or sites."""
        value = self._sites("share_report").lower()
        return value if value in SHARE_REPORT_VARIANTS else DEFAULTS["sites"]["share_report"]

    @property
    def sites_dir(self) -> str:
        return self._sites("sites_dir")

    @property
    def sites_sftp_host(self) -> str:
        return self._sites("sftp_host")

    @property
    def sites_sftp_port(self) -> int:
        return self._sites_int("sftp_port")

    @property
    def sites_sftp_username(self) -> str:
        return self._sites("sftp_username")

    @property
    def sites_sftp_remote_path(self) -> str:
        """Exact remote file, or the directory searched with sftp_remote_pattern."""
        return self._sites("sftp_remote_path")

    @property
    def sites_sftp_remote_pattern(self) -> str:
        return self._sites("sftp_remote_pattern")

    @property
    def sites_max_file_bytes(self) -> int:
        return self._sites_int("max_file_mb") * 1024 * 1024

    @property
    def sites_fetch_retries(self) -> int:
        return min(10, max(0, self._sites_int("fetch_retries")))

    @property
    def sites_fetch_retry_delay(self) -> int:
        return min(1800, max(0, self._sites_int("fetch_retry_delay_seconds")))

    @property
    def sites_sftp_auth(self) -> str:
        return self._sites("sftp_auth").lower()

    @property
    def sites_sftp_key_file(self) -> str:
        return self._sites("sftp_key_file")

    @property
    def sites_sftp_password(self) -> str:
        # Raw: a password may contain "%", which interpolation would reject.
        return self._parser.get("sites", "sftp_password", raw=True)

    @property
    def sites_host_key_mode(self) -> str:
        return self._sites("sftp_host_key_mode").lower()

    @property
    def sites_host_key_fingerprint(self) -> str:
        return self._sites("sftp_host_key_fingerprint")

    @property
    def sites_sftp_timeout(self) -> int:
        # Bounded so the worst-case retry budget fits the systemd unit timeout.
        return min(300, max(5, self._sites_int("sftp_timeout")))

    @property
    def sites_fetch_schedule(self) -> str:
        return self._sites("fetch_schedule")

    @property
    def sites_encoding(self) -> str:
        return self._sites("encoding") or "cp1252"

    @property
    def sites_delimiter(self) -> str:
        # Not stripped: a tab delimiter must survive. Empty means comma.
        value = self._get("sites", "delimiter")
        if value.lower() in ("tab", "\\t"):
            return "\t"
        return value.strip() or ","

    @property
    def sites_col_networks(self) -> list:
        return _split_list(self._get("sites", "col_networks"))

    @property
    def sites_col_site_name(self) -> str:
        return self._sites("col_site_name")

    @property
    def sites_col_site_type(self) -> list:
        return _split_list(self._get("sites", "col_site_type"))

    @property
    def sites_col_status(self) -> str:
        return self._sites("col_status")

    @property
    def sites_col_city(self) -> str:
        return self._sites("col_city")

    @property
    def sites_col_region(self) -> str:
        return self._sites("col_region")

    @property
    def sites_col_address(self) -> str:
        return self._sites("col_address")

    @property
    def sites_col_gateway(self) -> str:
        return self._sites("col_gateway")

    @property
    def sites_col_mask(self) -> str:
        return self._sites("col_mask")

    @property
    def sites_use_gateway_subnet(self) -> bool:
        return self._sites_bool("use_gateway_subnet")

    @property
    def sites_active_status_values(self) -> list:
        return _split_list(self._get("sites", "active_status_values"))

    @property
    def sites_min_prefix_length(self) -> int:
        return self._sites_int("min_prefix_length")

    @property
    def sites_type_map(self) -> list:
        """Ordered (source_casefold, display) pairs from `site_type_map`."""
        pairs = []
        for item in _split_list(self._get("sites", "site_type_map")):
            if ":" not in item:
                continue
            src, display = item.split(":", 1)
            if src.strip() and display.strip():
                pairs.append((" ".join(src.split()).casefold(), display.strip()))
        return pairs

    @property
    def sites_trusted_networks(self) -> list:
        return _split_list(self._get("sites", "trusted_networks"))

    @property
    def sites_min_sites(self) -> int:
        return self._sites_int("min_sites")

    @property
    def sites_max_drop_pct(self) -> int:
        return self._sites_int("max_drop_pct")

    @property
    def sites_max_age_days(self) -> int:
        return self._sites_int("max_age_days")

    @property
    def sites_archive_retention_days(self) -> int:
        return self._sites_int("archive_retention_days")
