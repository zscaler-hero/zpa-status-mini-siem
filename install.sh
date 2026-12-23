#!/usr/bin/env bash
# install.sh — ZPA Status Mini-SIEM installer for RHEL 9/10
#
# Interactive installer that configures:
#   - rsyslog drop-in config for ZPA syslog reception
#   - logrotate policy (raw log retention asked, default 30 days; daily rotation, gzip)
#   - Firewall rules
#   - Python venv + application in /opt/zpa-siem/
#   - systemd timer for daily report generation
#   - HTTPS certificate for web dashboard (CA-issued or self-signed)
#   - systemd service for web dashboard
#   - optional site enrichment: daily SFTP fetch of the network catalog
#
# Usage:
#   sudo bash install.sh              # Full interactive install
#   sudo bash install.sh --configure  # Reconfigure only
#   sudo bash install.sh --install-cert  # Replace the HTTPS certificate with a CA-issued one
#   sudo bash install.sh --status     # Show service status
#   sudo bash install.sh --uninstall  # Remove installation
#
# This script is idempotent — safe to run multiple times.

set -euo pipefail

# ---------- constants ----------

INSTALL_DIR="/opt/zpa-siem"
CONFIG_FILE="$INSTALL_DIR/config.ini"
CERT_DIR="$INSTALL_DIR/certs"
VENV_DIR="$INSTALL_DIR/venv"
REPORTS_DIR="$INSTALL_DIR/reports"
SITES_DIR="$INSTALL_DIR/sites"

# ---------- colors ----------

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m' # No Color

header()  { echo -e "\n${BLUE}${BOLD}═══ $1 ═══${NC}\n"; }
info()    { echo -e "  ${CYAN}▸${NC} $1"; }
success() { echo -e "  ${GREEN}✓${NC} $1"; }
warn()    { echo -e "  ${YELLOW}⚠${NC} $1"; }
error()   { echo -e "  ${RED}✗${NC} $1" >&2; }

# ---------- checks ----------

if [[ "${1:-}" = "--help" || "${1:-}" = "-h" ]]; then
    cat <<'USAGE'
Usage: sudo bash install.sh [OPTION]

  (no option)      Install or upgrade (interactive, safe to run again)
  --configure      Change the configuration only (same prompts, current values as defaults)
  --install-cert   Replace the dashboard HTTPS certificate with a CA-issued one
  --status         Services, site catalog, configuration (passwords hidden), app log tail
  --uninstall      Remove services, application, config and reports (asks to confirm; can keep the site catalog)
  --help, -h       This help

After installing, `zpa-siem-ctl help` lists every management command.
USAGE
    exit 0
fi

if [[ $EUID -ne 0 ]]; then
    error "This script must be run as root."
    echo "  Usage: sudo bash install.sh"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ---------- validation functions (T020) ----------

validate_timezone() {
    local tz="$1"
    TZ_INPUT="$tz" python3 -c "import os; from zoneinfo import ZoneInfo; ZoneInfo(os.environ['TZ_INPUT'])" 2>/dev/null
}

validate_port() {
    local port="$1"
    [[ "$port" =~ ^[0-9]+$ ]] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ]
}

validate_schedule() {
    local schedule="$1"
    [[ "$schedule" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]]
}

# Whole number within [min, max].
validate_int_range() {
    local value="$1" min="$2" max="$3"
    [[ "$value" =~ ^[0-9]+$ ]] && [ "$value" -ge "$min" ] && [ "$value" -le "$max" ]
}

# SFTP host or user: positional arguments of sftp/ssh-keyscan, so no
# leading "-" (option injection), no whitespace, no "@".
validate_ssh_word() {
    local value="$1"
    [[ -n "$value" && "$value" != -* && ! "$value" =~ [[:space:]@] ]]
}

# Dashboard password policy: at least 12 characters and at least 3 of the
# 4 character classes (lowercase, uppercase, digits, symbols).
validate_password_strength() {
    local pw="$1"
    local classes=0
    [ "${#pw}" -ge 12 ] || return 1
    [[ "$pw" =~ [a-z] ]] && classes=$((classes + 1))
    [[ "$pw" =~ [A-Z] ]] && classes=$((classes + 1))
    [[ "$pw" =~ [0-9] ]] && classes=$((classes + 1))
    [[ "$pw" =~ [^a-zA-Z0-9] ]] && classes=$((classes + 1))
    [ "$classes" -ge 3 ]
}

# SFTP host key fingerprints (SHA256) offered by host:port, one per line.
scan_host_fingerprints() {
    local host="$1" port="$2"
    ssh-keyscan -T 10 -t ed25519,ecdsa,rsa -p "$port" "$host" 2>/dev/null \
        | ssh-keygen -E sha256 -lf - 2>/dev/null
}

# sshpass is needed for password authentication (SCP share, SFTP catalog).
ensure_sshpass() {
    if command -v sshpass &>/dev/null; then
        success "sshpass already installed."
    elif command -v dnf &>/dev/null; then
        info "Installing sshpass (required for password authentication)..."
        if dnf install -y sshpass &>/dev/null; then
            success "sshpass installed."
        elif dnf install -y epel-release &>/dev/null && dnf install -y sshpass &>/dev/null; then
            success "sshpass installed (via EPEL)."
        else
            warn "Could not install sshpass automatically."
            warn "Install manually: dnf install epel-release && dnf install sshpass"
            warn "Until then, password authentication will fail at runtime."
        fi
    else
        warn "dnf not found: install sshpass manually for password authentication."
    fi
}

# ---------- HTTPS certificate helpers ----------

# Self-signed certificate with proper server extensions (SAN, keyUsage,
# extendedKeyUsage). Still untrusted by browsers and scanners: use
# install_ca_certificate for a certificate issued by the company CA.
generate_self_signed_cert() {
    local fqdn
    fqdn=$(hostname -f 2>/dev/null || hostname)
    local san="DNS:${fqdn},DNS:localhost"
    local ip
    for ip in $(hostname -I 2>/dev/null); do
        san="${san},IP:${ip}"
    done
    openssl req -x509 -newkey rsa:2048 \
        -keyout "$CERT_DIR/key.pem" \
        -out "$CERT_DIR/cert.pem" \
        -days 3650 -nodes \
        -subj "/CN=${fqdn}/O=ZPA-SIEM" \
        -addext "subjectAltName=${san}" \
        -addext "basicConstraints=critical,CA:FALSE" \
        -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
        -addext "extendedKeyUsage=serverAuth" 2>/dev/null
    chmod 600 "$CERT_DIR/key.pem"
    chmod 644 "$CERT_DIR/cert.pem"
}

cert_is_self_signed() {
    local subject issuer
    subject=$(openssl x509 -in "$CERT_DIR/cert.pem" -noout -subject 2>/dev/null | sed 's/^subject=//')
    issuer=$(openssl x509 -in "$CERT_DIR/cert.pem" -noout -issuer 2>/dev/null | sed 's/^issuer=//')
    [ -n "$subject" ] && [ "$subject" = "$issuer" ]
}

# Interactively install a certificate issued by a CA (company PKI or public).
# Validates the files before replacing the current certificate, keeping a
# backup of the previous pair. Returns 1 (current certificate untouched) on
# any validation failure.
install_ca_certificate() {
    local cert_src key_src chain_src
    info "Provide PEM files. The certificate file may already contain the"
    info "intermediate CA chain; otherwise give the chain file separately."
    read -rp "  Certificate file (PEM): " cert_src
    read -rp "  Private key file (PEM, unencrypted): " key_src
    read -rp "  Intermediate chain file (PEM, Enter if none): " chain_src

    if [ ! -f "$cert_src" ] || ! openssl x509 -in "$cert_src" -noout 2>/dev/null; then
        error "Not a valid PEM certificate: $cert_src"
        return 1
    fi
    if [ ! -f "$key_src" ] || ! openssl pkey -in "$key_src" -noout -passin pass: 2>/dev/null; then
        error "Not a valid unencrypted PEM private key: $key_src"
        return 1
    fi
    if [ -n "$chain_src" ] && { [ ! -f "$chain_src" ] || ! openssl x509 -in "$chain_src" -noout 2>/dev/null; }; then
        error "Not a valid PEM chain file: $chain_src"
        return 1
    fi

    local cert_pub key_pub
    cert_pub=$(openssl x509 -in "$cert_src" -noout -pubkey 2>/dev/null)
    key_pub=$(openssl pkey -in "$key_src" -pubout 2>/dev/null)
    if [ "$cert_pub" != "$key_pub" ]; then
        error "The private key does not match the certificate."
        return 1
    fi
    if ! openssl x509 -in "$cert_src" -noout -checkend 0 >/dev/null 2>&1; then
        error "The certificate is expired."
        return 1
    fi

    mkdir -p "$CERT_DIR"
    if [ -f "$CERT_DIR/cert.pem" ]; then
        local stamp
        stamp=$(date '+%Y%m%d-%H%M%S')
        cp -p "$CERT_DIR/cert.pem" "$CERT_DIR/cert.pem.bak-$stamp"
        cp -p "$CERT_DIR/key.pem" "$CERT_DIR/key.pem.bak-$stamp" 2>/dev/null || true
        info "Previous certificate backed up (*.bak-$stamp)."
    fi

    # Server certificate first, then the chain: what the TLS stack expects.
    if [ -n "$chain_src" ]; then
        cat "$cert_src" "$chain_src" > "$CERT_DIR/cert.pem"
    else
        cp "$cert_src" "$CERT_DIR/cert.pem"
    fi
    cp "$key_src" "$CERT_DIR/key.pem"
    chmod 600 "$CERT_DIR/key.pem"
    chmod 644 "$CERT_DIR/cert.pem"

    success "CA certificate installed:"
    openssl x509 -in "$CERT_DIR/cert.pem" -noout -subject -issuer -enddate 2>/dev/null | sed 's/^/    /'
    return 0
}

# ---------- raw log size hint ----------

# Average size of the compressed daily files already on disk and free space,
# shown before asking how many days to keep.
raw_log_estimate() {
    local dir=/var/log/zpa n avg
    n=$(find "$dir" -maxdepth 1 -name 'zpa.log-*.gz' 2>/dev/null | wc -l)
    if [ "$n" -gt 0 ]; then
        avg=$(find "$dir" -maxdepth 1 -name 'zpa.log-*.gz' -printf '%s\n' 2>/dev/null \
              | awk '{t+=$1} END {printf "%.0f", t/NR/1048576}')
        info "Raw logs now: $n compressed days, ~${avg} MB per day (plus yesterday uncompressed)."
    fi
    if [ -d "$dir" ]; then
        info "Free space for $dir: $(df -h --output=avail "$dir" 2>/dev/null | tail -1 | tr -d ' ')"
    fi
}

# ---------- prompt helper ----------

prompt() {
    local var_name="$1"
    local prompt_text="$2"
    local default="$3"
    local value

    read -rp "  ${prompt_text} [${default}]: " value
    value="${value:-$default}"
    printf -v "$var_name" '%s' "$value"
}

prompt_password() {
    local var_name="$1"
    local prompt_text="$2"
    local has_existing="$3"    # "true" if an existing hash can be kept
    local value

    while true; do
        if [ "$has_existing" = "true" ]; then
            read -rsp "  ${prompt_text} (Enter to keep current): " value
        else
            read -rsp "  ${prompt_text}: " value
        fi
        echo
        if [ -z "$value" ]; then
            if [ "$has_existing" = "true" ]; then
                printf -v "$var_name" '%s' ""
                return
            fi
            warn "Password cannot be empty."
            continue
        fi
        if ! validate_password_strength "$value"; then
            warn "Password too weak: use at least 12 characters and at least 3 of"
            warn "lowercase, uppercase, digits, symbols."
            continue
        fi
        local confirm
        read -rsp "  Confirm password: " confirm
        echo
        if [ "$value" != "$confirm" ]; then
            warn "Passwords do not match. Try again."
            continue
        fi
        break
    done
    printf -v "$var_name" '%s' "$value"
}

prompt_yesno() {
    local var_name="$1"
    local prompt_text="$2"
    local default="$3"
    local value

    read -rp "  ${prompt_text} [${default}]: " value
    value="${value:-$default}"
    value=$(echo "$value" | tr '[:upper:]' '[:lower:]')
    if [[ "$value" == "y" || "$value" == "yes" || "$value" == "true" ]]; then
        printf -v "$var_name" '%s' "true"
    else
        printf -v "$var_name" '%s' "false"
    fi
}

# ---------- load existing config ----------

# Reads EXISTING_<SECTION>_<KEY> values from an INI file (default: the
# installed config). An optional second argument limits it to one section.
load_existing_config() {
    local file="${1:-$CONFIG_FILE}" only="${2:-}"
    if [ -f "$file" ]; then
        # Read values from existing config using python, safely via while-read
        while IFS='=' read -r key val; do
            printf -v "$key" '%s' "$val"
        done < <(INI_FILE="$file" INI_ONLY="$only" python3 -c "
import configparser, os, re
c = configparser.RawConfigParser()
c.read(os.environ['INI_FILE'])
for section in c.sections():
    if os.environ['INI_ONLY'] and section != os.environ['INI_ONLY']:
        continue
    for key, val in c.items(section):
        if re.fullmatch(r'[a-z0-9_]+', key) and re.fullmatch(r'[a-z0-9_]+', section):
            print(f'EXISTING_{section.upper()}_{key.upper()}={val}')
" 2>/dev/null || true)
        return 0
    fi
    return 1
}

# ---------- mode dispatch ----------

case "${1:-}" in
    --status)
        header "ZPA Status Mini-SIEM — Status"
        echo
        info "Services:"
        echo -e "  rsyslog:        $(systemctl is-active rsyslog 2>/dev/null || echo 'not found')"
        echo -e "  zpa-report.timer: $(systemctl is-active zpa-report.timer 2>/dev/null || echo 'not found')"
        echo -e "  zpa-dashboard:  $(systemctl is-active zpa-dashboard 2>/dev/null || echo 'not found')"
        echo -e "  zpa-sites-fetch.timer: $(systemctl is-active zpa-sites-fetch.timer 2>/dev/null || echo 'not installed')"
        echo
        if systemctl is-enabled --quiet zpa-sites-fetch.timer 2>/dev/null && command -v zpa-siem-ctl &>/dev/null; then
            info "Site catalog:"
            zpa-siem-ctl sites status 2>/dev/null | head -n 6 | sed 's/^/    /' || true
            echo
        fi
        if [ -f "$CONFIG_FILE" ]; then
            info "Configuration ($CONFIG_FILE):"
            INI_FILE="$CONFIG_FILE" python3 -c "
import configparser, os
c = configparser.RawConfigParser()
c.read(os.environ['INI_FILE'])
for section in c.sections():
    print(f'  [{section}]')
    for key, val in c.items(section):
        if 'password' in key.lower():
            val = '****'
        print(f'    {key} = {val}')
" 2>/dev/null || warn "Could not read config."
        else
            warn "Config file not found: $CONFIG_FILE"
        fi
        echo
        if command -v zpa-siem-ctl &>/dev/null; then
            success "CLI tool: zpa-siem-ctl installed"
            if [ ! -x /usr/bin/zpa-siem-ctl ]; then
                warn "  not in sudo's PATH: use sudo /usr/local/bin/zpa-siem-ctl, or rerun install.sh"
            fi
        else
            warn "CLI tool: zpa-siem-ctl not found in PATH"
        fi
        echo
        if [ -d "$REPORTS_DIR" ]; then
            local_count=$(find "$REPORTS_DIR" -name "*.xlsx" 2>/dev/null | wc -l)
            info "Reports: $local_count Excel files in $REPORTS_DIR"
        fi
        echo
        if [ -f /var/log/zpa-siem/app.log ]; then
            log_size=$(stat -c '%s' /var/log/zpa-siem/app.log 2>/dev/null || echo "?")
            log_mtime=$(stat -c '%y' /var/log/zpa-siem/app.log 2>/dev/null | cut -d. -f1 || echo "?")
            info "App log: /var/log/zpa-siem/app.log (${log_size} bytes, last write ${log_mtime})"
            echo "  Last 5 lines:"
            tail -n 5 /var/log/zpa-siem/app.log 2>/dev/null | sed 's/^/    /'
        else
            warn "App log /var/log/zpa-siem/app.log not yet created (no run executed)."
        fi
        exit 0
        ;;
    --uninstall)
        header "ZPA Status Mini-SIEM — Uninstall"
        echo
        warn "This will remove:"
        echo "    - $INSTALL_DIR (application, config, reports, certs)"
        echo "    - systemd units (zpa-report, zpa-dashboard, zpa-sites-fetch)"
        echo "    - /etc/rsyslog.d/10-zpa.conf"
        echo "    - /etc/logrotate.d/zpa"
        echo "    - /etc/logrotate.d/zpa-siem-app"
        echo
        read -rp "  Are you sure? Type 'yes' to confirm: " confirm
        if [ "$confirm" != "yes" ]; then
            info "Uninstall cancelled."
            exit 0
        fi
        echo
        KEEP_SITES=false
        if [ -d "$SITES_DIR" ]; then
            read -rp "  Keep the site catalog and its history in $SITES_DIR? [yes]: " keep_sites
            keep_sites="${keep_sites:-yes}"
            [[ "$keep_sites" == "yes" || "$keep_sites" == "y" ]] && KEEP_SITES=true
        fi
        systemctl stop zpa-report.timer 2>/dev/null || true
        systemctl stop zpa-dashboard 2>/dev/null || true
        systemctl stop zpa-sites-fetch.timer 2>/dev/null || true
        systemctl disable zpa-report.timer 2>/dev/null || true
        systemctl disable zpa-dashboard 2>/dev/null || true
        systemctl disable zpa-sites-fetch.timer 2>/dev/null || true
        rm -f /etc/systemd/system/zpa-report.service
        rm -f /etc/systemd/system/zpa-report.timer
        rm -f /etc/systemd/system/zpa-dashboard.service
        rm -f /etc/systemd/system/zpa-sites-fetch.service
        rm -f /etc/systemd/system/zpa-sites-fetch.timer
        systemctl daemon-reload
        rm -f /etc/rsyslog.d/10-zpa.conf
        rm -f /etc/logrotate.d/zpa
        rm -f /etc/logrotate.d/zpa-siem-app
        rm -f /usr/local/bin/zpa-siem-ctl
        if [ "$(readlink /usr/bin/zpa-siem-ctl 2>/dev/null)" = /usr/local/bin/zpa-siem-ctl ]; then
            rm -f /usr/bin/zpa-siem-ctl
        fi
        if [ "$KEEP_SITES" = true ]; then
            find "$INSTALL_DIR" -mindepth 1 -maxdepth 1 ! -name sites -exec rm -rf {} +
            info "Site catalog kept in $SITES_DIR."
        else
            rm -rf "$INSTALL_DIR"
        fi
        success "ZPA Status Mini-SIEM uninstalled."
        info "Syslog logs in /var/log/zpa/ and application logs in /var/log/zpa-siem/ were preserved."
        exit 0
        ;;
    --install-cert)
        header "ZPA Status Mini-SIEM: install HTTPS certificate"
        if [ ! -d "$INSTALL_DIR" ]; then
            error "No installation found in $INSTALL_DIR. Run a full install first."
            exit 1
        fi
        if ! install_ca_certificate; then
            error "Certificate not installed; the current one is unchanged."
            exit 1
        fi
        if systemctl is-enabled --quiet zpa-dashboard 2>/dev/null; then
            systemctl restart zpa-dashboard
            success "Dashboard restarted with the new certificate."
        fi
        exit 0
        ;;
    --configure)
        CONFIGURE_ONLY=true
        ;;
    "")
        CONFIGURE_ONLY=false
        ;;
    *)
        error "Unknown option: $1"
        echo "  Usage: sudo bash install.sh [--configure|--install-cert|--status|--uninstall|--help]"
        exit 1
        ;;
esac

# ---------- banner ----------

header "ZPA Status Mini-SIEM — Installer"

if [ "$CONFIGURE_ONLY" = true ]; then
    info "Reconfiguration mode — updating settings only."
    if [ ! -f "$CONFIG_FILE" ]; then
        error "No existing config found. Run a full install first."
        exit 1
    fi
fi

# ---------- load existing config for defaults ----------

EXISTING_GENERAL_TIMEZONE="UTC"
EXISTING_GENERAL_MAX_CLIENT_VERSION="10"
EXISTING_GENERAL_TRIM_STALE_END="true"
EXISTING_SYSLOG_PORT="514"
EXISTING_SYSLOG_PROTOCOL="tcp"
EXISTING_SYSLOG_RAW_RETENTION_DAYS="30"
EXISTING_REPORTS_SCHEDULE="06:00"
EXISTING_REPORTS_RETENTION_DAYS="180"
EXISTING_REPORTS_FILENAME_PATTERN="zpa-report-{date}"
EXISTING_DASHBOARD_ENABLED="true"
EXISTING_DASHBOARD_PORT="8443"
EXISTING_DASHBOARD_USERNAME="admin"
EXISTING_DASHBOARD_SESSION_TIMEOUT="30"
EXISTING_SHARE_ENABLED="false"
EXISTING_SHARE_METHOD="smb"
EXISTING_SHARE_FORMAT="xlsx"
EXISTING_SHARE_SMB_SHARE=""
EXISTING_SHARE_SMB_USERNAME=""
EXISTING_SHARE_SMB_PASSWORD=""
EXISTING_SHARE_SMB_DOMAIN=""
EXISTING_SHARE_SCP_HOST=""
EXISTING_SHARE_SCP_PORT=""
EXISTING_SHARE_SCP_PATH=""
EXISTING_SHARE_SCP_USERNAME=""
EXISTING_SHARE_SCP_PASSWORD=""
EXISTING_SITES_ENABLED="false"
EXISTING_SITES_SFTP_HOST=""
EXISTING_SITES_SFTP_PORT="22"
EXISTING_SITES_SFTP_USERNAME=""
EXISTING_SITES_SFTP_REMOTE_PATH=""
EXISTING_SITES_SFTP_REMOTE_PATTERN=""
EXISTING_SITES_SFTP_AUTH="key"
EXISTING_SITES_SFTP_KEY_FILE="$SITES_DIR/id_sites"
EXISTING_SITES_SFTP_PASSWORD=""
EXISTING_SITES_SFTP_HOST_KEY_MODE="pinned"
EXISTING_SITES_SFTP_HOST_KEY_FINGERPRINT=""
EXISTING_SITES_SFTP_TIMEOUT="60"
EXISTING_SITES_FETCH_SCHEDULE="23:30"
EXISTING_SITES_MAX_FILE_MB="20"
EXISTING_SITES_FETCH_RETRIES="3"
EXISTING_SITES_FETCH_RETRY_DELAY_SECONDS="300"
EXISTING_SITES_ENCODING="cp1252"
EXISTING_SITES_DELIMITER=","
EXISTING_SITES_COL_NETWORKS="networks, networks_extra"
EXISTING_SITES_COL_SITE_NAME="site_name"
EXISTING_SITES_COL_SITE_TYPE="site_type, site_category"
EXISTING_SITES_COL_STATUS="status"
EXISTING_SITES_COL_CITY="city"
EXISTING_SITES_COL_REGION="region"
EXISTING_SITES_COL_ADDRESS="address"
EXISTING_SITES_COL_GATEWAY="default_gateway"
EXISTING_SITES_COL_MASK="subnet_mask"
EXISTING_SITES_USE_GATEWAY_SUBNET="true"
EXISTING_SITES_ACTIVE_STATUS_VALUES="Attiva"
EXISTING_SITES_MIN_PREFIX_LENGTH="16"
EXISTING_SITES_SITE_TYPE_MAP="filiale:Filiale, filiali:Filiale, sede:Sede, sede direzionale:Sede Direzionale, recapito:Recapito, atm remoto:ATM, atm:ATM"
EXISTING_SITES_TRUSTED_NETWORKS=""
EXISTING_SITES_MIN_SITES="50"
EXISTING_SITES_MAX_DROP_PCT="30"
EXISTING_SITES_MAX_AGE_DAYS="7"
EXISTING_SITES_ARCHIVE_RETENTION_DAYS="30"
EXISTING_SITES_REPORT_ENRICHMENT="true"
EXISTING_SITES_SHARE_REPORT="standard"

SITES_PROFILE_LOADED=false
# Optional catalog profile shipped next to install.sh (never in the git
# repository): the customer's column mapping and status/type values, so the
# installer proposes them as defaults. The installed config still wins.
if [ -f "$SCRIPT_DIR/sites-profile.ini" ]; then
    load_existing_config "$SCRIPT_DIR/sites-profile.ini" sites 2>/dev/null || true
    SITES_PROFILE_LOADED=true
fi

load_existing_config 2>/dev/null || true

# ---------- interactive prompts ----------

header "General Settings"

while true; do
    prompt CFG_TIMEZONE "Timezone (e.g., Europe/Rome, America/New_York)" "$EXISTING_GENERAL_TIMEZONE"
    if validate_timezone "$CFG_TIMEZONE"; then
        break
    fi
    warn "Invalid timezone: $CFG_TIMEZONE"
done

prompt CFG_MAX_CLIENT_VERSION "Max client version major (ignore logs with major version above this, 0=disabled)" "$EXISTING_GENERAL_MAX_CLIENT_VERSION"

header "Syslog Settings"

while true; do
    prompt CFG_SYSLOG_PORT "Syslog port" "$EXISTING_SYSLOG_PORT"
    if validate_port "$CFG_SYSLOG_PORT"; then
        break
    fi
    warn "Invalid port: $CFG_SYSLOG_PORT (must be 1-65535)"
done

prompt CFG_SYSLOG_PROTOCOL "Syslog protocol (tcp/udp)" "$EXISTING_SYSLOG_PROTOCOL"

header "Report Settings"

CFG_SCHEDULE="00:05"
info "Report generation: daily at 00:05 (covers previous day, midnight to midnight)"

prompt CFG_RETENTION "Report retention (days)" "$EXISTING_REPORTS_RETENTION_DAYS"

# Raw syslog files: the log trace and the debug commands read them, so a
# report older than this can still be opened but no longer traced.
raw_log_estimate
while true; do
    prompt CFG_RAW_RETENTION "Raw ZPA log retention (days, log trace and debug)" \
        "$EXISTING_SYSLOG_RAW_RETENTION_DAYS"
    # Day D needs the files of D+1 and D+2 (sessions open at the rotation).
    if [[ "$CFG_RAW_RETENTION" =~ ^[0-9]+$ ]] && [ "$CFG_RAW_RETENTION" -ge 3 ] \
            && [ "$CFG_RAW_RETENTION" -le 3650 ]; then
        break
    fi
    warn "Invalid value: $CFG_RAW_RETENTION (a number of days, 3-3650)"
done
if [ "$CFG_RAW_RETENTION" -lt "$CFG_RETENTION" ]; then
    info "Reports older than $CFG_RAW_RETENTION days stay browsable but cannot be traced."
fi
prompt CFG_FILENAME "Report filename pattern ({date} = YYYY-MM-DD)" "$EXISTING_REPORTS_FILENAME_PATTERN"

header "Web Dashboard"

prompt_yesno CFG_DASHBOARD_ENABLED "Enable web dashboard? (yes/no)" \
    "$([ "$EXISTING_DASHBOARD_ENABLED" = "true" ] && echo "yes" || echo "no")"

if [ "$CFG_DASHBOARD_ENABLED" = true ]; then
    while true; do
        prompt CFG_DASHBOARD_PORT "Dashboard HTTPS port" "$EXISTING_DASHBOARD_PORT"
        if validate_port "$CFG_DASHBOARD_PORT"; then
            break
        fi
        warn "Invalid port: $CFG_DASHBOARD_PORT"
    done

    prompt CFG_DASHBOARD_USERNAME "Dashboard username" "$EXISTING_DASHBOARD_USERNAME"

    # Check if an existing password hash is available (re-install / reconfigure)
    HAS_EXISTING_HASH="false"
    if [ -n "$EXISTING_DASHBOARD_PASSWORD_HASH" ] && [ "$EXISTING_DASHBOARD_PASSWORD_HASH" != '""' ]; then
        HAS_EXISTING_HASH="true"
    fi

    prompt_password CFG_DASHBOARD_PASSWORD "Dashboard password" "$HAS_EXISTING_HASH"
    prompt CFG_DASHBOARD_TIMEOUT "Session timeout (minutes, 0=no timeout)" "$EXISTING_DASHBOARD_SESSION_TIMEOUT"

    if [ -z "$CFG_DASHBOARD_PASSWORD" ] && [ "$HAS_EXISTING_HASH" = "true" ]; then
        # Keep existing hash — no re-hashing needed
        CFG_DASHBOARD_HASH="$EXISTING_DASHBOARD_PASSWORD_HASH"
    else
        # New password — will be hashed after venv is created (bcrypt not available in system Python)
        CFG_DASHBOARD_HASH="__PENDING__"
    fi
else
    CFG_DASHBOARD_PORT="$EXISTING_DASHBOARD_PORT"
    CFG_DASHBOARD_USERNAME="$EXISTING_DASHBOARD_USERNAME"
    CFG_DASHBOARD_HASH=""
    CFG_DASHBOARD_TIMEOUT="$EXISTING_DASHBOARD_SESSION_TIMEOUT"
fi

header "File Share Upload"

prompt_yesno CFG_SHARE_ENABLED "Enable report upload to file share? (yes/no)" \
    "$([ "$EXISTING_SHARE_ENABLED" = "true" ] && echo "yes" || echo "no")"

CFG_SHARE_METHOD="$EXISTING_SHARE_METHOD"
CFG_SHARE_FORMAT="$EXISTING_SHARE_FORMAT"
CFG_SMB_SHARE="$EXISTING_SHARE_SMB_SHARE"
CFG_SMB_USERNAME="$EXISTING_SHARE_SMB_USERNAME"
CFG_SMB_PASSWORD="$EXISTING_SHARE_SMB_PASSWORD"
CFG_SMB_DOMAIN="$EXISTING_SHARE_SMB_DOMAIN"
CFG_SCP_HOST="$EXISTING_SHARE_SCP_HOST"
CFG_SCP_PORT="$EXISTING_SHARE_SCP_PORT"
CFG_SCP_PATH="$EXISTING_SHARE_SCP_PATH"
CFG_SCP_USERNAME="$EXISTING_SHARE_SCP_USERNAME"
CFG_SCP_PASSWORD="$EXISTING_SHARE_SCP_PASSWORD"

if [ "$CFG_SHARE_ENABLED" = true ]; then
    prompt CFG_SHARE_METHOD "Upload method (smb/scp)" "$EXISTING_SHARE_METHOD"
    prompt CFG_SHARE_FORMAT "Upload file format (xlsx/csv)" "$EXISTING_SHARE_FORMAT"

    if [ "$CFG_SHARE_METHOD" = "smb" ]; then
        prompt CFG_SMB_SHARE "SMB share path (e.g., //server/share)" "$EXISTING_SHARE_SMB_SHARE"
        prompt CFG_SMB_USERNAME "SMB username" "$EXISTING_SHARE_SMB_USERNAME"
        read -rsp "  SMB password: " CFG_SMB_PASSWORD
        echo
        prompt CFG_SMB_DOMAIN "SMB domain (leave empty if not needed)" "$EXISTING_SHARE_SMB_DOMAIN"
    elif [ "$CFG_SHARE_METHOD" = "scp" ]; then
        info "Auth: leave username/password empty to use SSH key authentication."
        prompt CFG_SCP_HOST "SCP host or IP (e.g., 10.0.0.10 or files.example.com)" "$EXISTING_SHARE_SCP_HOST"
        prompt CFG_SCP_PORT "SCP port (leave empty for default 22)" "$EXISTING_SHARE_SCP_PORT"
        prompt CFG_SCP_PATH "SCP remote path (e.g., /var/share/zpa)" "$EXISTING_SHARE_SCP_PATH"
        prompt CFG_SCP_USERNAME "SCP username (optional)" "$EXISTING_SHARE_SCP_USERNAME"

        scp_pass_hint=""
        [ -n "$EXISTING_SHARE_SCP_PASSWORD" ] && scp_pass_hint=" (Enter to keep current)"
        read -rsp "  SCP password${scp_pass_hint} (leave empty for SSH key auth): " CFG_SCP_PASSWORD
        echo
        if [ -z "$CFG_SCP_PASSWORD" ] && [ -n "$EXISTING_SHARE_SCP_PASSWORD" ]; then
            CFG_SCP_PASSWORD="$EXISTING_SHARE_SCP_PASSWORD"
        fi
    fi
fi

header "Site Enrichment (network catalog)"

info "Adds site name, type, city and region to report rows, looked up by the"
info "private IP in the customer network catalog (CSV fetched daily via SFTP)."
prompt_yesno CFG_SITES_ENABLED "Enable site enrichment? (yes/no)" \
    "$([ "$EXISTING_SITES_ENABLED" = "true" ] && echo "yes" || echo "no")"

# Every [sites] key starts from the current value so a re-run keeps it.
for key in SFTP_HOST SFTP_PORT SFTP_USERNAME SFTP_REMOTE_PATH SFTP_REMOTE_PATTERN \
           SFTP_AUTH SFTP_KEY_FILE SFTP_PASSWORD SFTP_HOST_KEY_MODE SFTP_HOST_KEY_FINGERPRINT \
           SFTP_TIMEOUT FETCH_SCHEDULE MAX_FILE_MB FETCH_RETRIES FETCH_RETRY_DELAY_SECONDS \
           ENCODING DELIMITER COL_NETWORKS COL_SITE_NAME COL_SITE_TYPE COL_STATUS COL_CITY \
           COL_REGION COL_ADDRESS COL_GATEWAY COL_MASK USE_GATEWAY_SUBNET ACTIVE_STATUS_VALUES \
           MIN_PREFIX_LENGTH SITE_TYPE_MAP TRUSTED_NETWORKS MIN_SITES MAX_DROP_PCT MAX_AGE_DAYS \
           ARCHIVE_RETENTION_DAYS REPORT_ENRICHMENT SHARE_REPORT; do
    existing_var="EXISTING_SITES_${key}"
    printf -v "CFG_SITES_${key}" '%s' "${!existing_var}"
done
CFG_SITES_GENERATE_KEY=false

# The dashboard and `sites options` keep their choices in options.json, which
# wins over config.ini: propose those values, so a re-run keeps what is in use.
SITES_OPTIONS_FILE="$SITES_DIR/options.json"
if [ -f "$SITES_OPTIONS_FILE" ]; then
    while IFS='=' read -r opt_key opt_val; do
        case "$opt_key" in
            enrich) CFG_SITES_REPORT_ENRICHMENT="$opt_val" ;;
            share_report) CFG_SITES_SHARE_REPORT="$opt_val" ;;
        esac
    done < <(python3 - "$SITES_OPTIONS_FILE" <<'PYEOF' 2>/dev/null
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        data = json.load(f)
except (OSError, ValueError):
    sys.exit(0)
if isinstance(data, dict):
    if isinstance(data.get("enrich"), bool):
        print("enrich=" + ("true" if data["enrich"] else "false"))
    if data.get("share_report") in ("standard", "sites"):
        print("share_report=" + data["share_report"])
PYEOF
)
fi

if [ "$CFG_SITES_ENABLED" = true ]; then
    [ "$SITES_PROFILE_LOADED" = true ] && info "Catalog column mapping proposed from sites-profile.ini."
    info "Answer none (or leave empty) to load the catalog only by hand (zpa-siem-ctl sites import)."
    while true; do
        prompt CFG_SITES_SFTP_HOST "SFTP host (name or IP; none = manual import only)" "$EXISTING_SITES_SFTP_HOST"
        [ "$CFG_SITES_SFTP_HOST" = "none" ] && CFG_SITES_SFTP_HOST=""
        [ -z "$CFG_SITES_SFTP_HOST" ] && break
        validate_ssh_word "$CFG_SITES_SFTP_HOST" && break
        warn "Invalid host: no spaces, no '@', not starting with '-'."
    done
    if [ -n "$CFG_SITES_SFTP_HOST" ]; then
        while true; do
            prompt CFG_SITES_SFTP_PORT "SFTP port" "$EXISTING_SITES_SFTP_PORT"
            validate_port "$CFG_SITES_SFTP_PORT" && break
            warn "Invalid port: $CFG_SITES_SFTP_PORT (must be 1-65535)"
        done
        while true; do
            prompt CFG_SITES_SFTP_USERNAME "SFTP username" "$EXISTING_SITES_SFTP_USERNAME"
            validate_ssh_word "$CFG_SITES_SFTP_USERNAME" && break
            warn "The username is required: no spaces, no '@', not starting with '-'."
        done
        while true; do
            prompt CFG_SITES_SFTP_REMOTE_PATH "Remote file path (or directory, when a file name pattern is used)" "$EXISTING_SITES_SFTP_REMOTE_PATH"
            prompt CFG_SITES_SFTP_REMOTE_PATTERN "File name pattern, newest match is used (e.g. Network*.csv; empty = exact path)" "$EXISTING_SITES_SFTP_REMOTE_PATTERN"
            if [[ -z "$CFG_SITES_SFTP_REMOTE_PATH" || "$CFG_SITES_SFTP_REMOTE_PATH$CFG_SITES_SFTP_REMOTE_PATTERN" == *['"\\']* || "$CFG_SITES_SFTP_REMOTE_PATTERN" == */* ]]; then
                warn "A remote path is required; no double quotes or backslashes; the pattern is a file name without '/'."
                continue
            fi
            break
        done
        while true; do
            prompt CFG_SITES_SFTP_AUTH "Authentication (key/password)" "$EXISTING_SITES_SFTP_AUTH"
            [[ "$CFG_SITES_SFTP_AUTH" == "key" || "$CFG_SITES_SFTP_AUTH" == "password" ]] && break
            warn "Answer key or password."
        done
        if [ "$CFG_SITES_SFTP_AUTH" = "key" ]; then
            prompt CFG_SITES_SFTP_KEY_FILE "Private key file" "$EXISTING_SITES_SFTP_KEY_FILE"
            if [ ! -f "$CFG_SITES_SFTP_KEY_FILE" ]; then
                prompt_yesno CFG_SITES_GENERATE_KEY "Key not found. Generate a new ed25519 key pair there? (yes/no)" "yes"
                [ "$CFG_SITES_GENERATE_KEY" = true ] || warn "Copy the private key to $CFG_SITES_SFTP_KEY_FILE (mode 0600) before the first fetch."
            fi
            CFG_SITES_SFTP_PASSWORD=""
        else
            sites_pass_hint=""
            [ -n "$EXISTING_SITES_SFTP_PASSWORD" ] && sites_pass_hint=" (Enter to keep current)"
            read -rsp "  SFTP password${sites_pass_hint}: " CFG_SITES_SFTP_PASSWORD
            echo
            if [ -z "$CFG_SITES_SFTP_PASSWORD" ] && [ -n "$EXISTING_SITES_SFTP_PASSWORD" ]; then
                CFG_SITES_SFTP_PASSWORD="$EXISTING_SITES_SFTP_PASSWORD"
            fi
        fi
        while true; do
            prompt CFG_SITES_SFTP_HOST_KEY_MODE "Host key check: pinned (fingerprint from the customer) or tofu (trust on first use)" "$EXISTING_SITES_SFTP_HOST_KEY_MODE"
            [[ "$CFG_SITES_SFTP_HOST_KEY_MODE" == "pinned" || "$CFG_SITES_SFTP_HOST_KEY_MODE" == "tofu" ]] && break
            warn "Answer pinned or tofu."
        done
        if [ "$CFG_SITES_SFTP_HOST_KEY_MODE" = "pinned" ]; then
            while true; do
                prompt CFG_SITES_SFTP_HOST_KEY_FINGERPRINT "Host key fingerprint SHA256:... (Enter on empty to scan the server)" "$CFG_SITES_SFTP_HOST_KEY_FINGERPRINT"
                if [ -n "$CFG_SITES_SFTP_HOST_KEY_FINGERPRINT" ]; then
                    break
                fi
                info "Keys offered by ${CFG_SITES_SFTP_HOST}:${CFG_SITES_SFTP_PORT}:"
                if ! scan_host_fingerprints "$CFG_SITES_SFTP_HOST" "$CFG_SITES_SFTP_PORT" | sed 's/^/      /'; then
                    warn "Could not scan the server."
                fi
                warn "Paste the fingerprint ONLY if it matches the one given by the server owner."
                prompt_yesno SITES_PIN_LATER "No fingerprint yet: continue and set it later with --configure? (yes/no)" "no"
                if [ "$SITES_PIN_LATER" = true ]; then
                    warn "The daily fetch fails (bad_config) until the fingerprint is set."
                    break
                fi
            done
        else
            CFG_SITES_SFTP_HOST_KEY_FINGERPRINT=""
        fi
        while true; do
            prompt CFG_SITES_FETCH_SCHEDULE "Daily fetch time (HH:MM, before the 00:05 report)" "$EXISTING_SITES_FETCH_SCHEDULE"
            validate_schedule "$CFG_SITES_FETCH_SCHEDULE" && break
            warn "Invalid time: $CFG_SITES_FETCH_SCHEDULE (HH:MM)"
        done
    fi
    prompt CFG_SITES_TRUSTED_NETWORKS "Trusted Network names that enable the lookup (comma separated, empty = any)" "$EXISTING_SITES_TRUSTED_NETWORKS"

    info "Report options. The standard report never changes; with enrichment on, every"
    info "run also writes the \"+ sites\" files (<report>.sites.xlsx/.sites.csv)."
    prompt_yesno CFG_SITES_REPORT_ENRICHMENT "Write the report with sites (enrichment) too? (yes/no)" \
        "$([ "$CFG_SITES_REPORT_ENRICHMENT" = "true" ] && echo "yes" || echo "no")"
    if [ "$CFG_SITES_REPORT_ENRICHMENT" = true ]; then
        while true; do
            prompt CFG_SITES_SHARE_REPORT "Report sent to the share: standard (unchanged) or sites" "$CFG_SITES_SHARE_REPORT"
            [[ "$CFG_SITES_SHARE_REPORT" == "standard" || "$CFG_SITES_SHARE_REPORT" == "sites" ]] && break
            warn "Answer standard or sites."
        done
    fi

    prompt_yesno SITES_ADVANCED "Review catalog columns and thresholds? (yes/no)" "no"
    if [ "$SITES_ADVANCED" = true ]; then
        prompt CFG_SITES_ENCODING "File encoding" "$CFG_SITES_ENCODING"
        while true; do
            prompt CFG_SITES_DELIMITER "Field delimiter (, ; or tab)" "$CFG_SITES_DELIMITER"
            [[ ${#CFG_SITES_DELIMITER} -eq 1 || "$CFG_SITES_DELIMITER" == "tab" ]] && break
            warn "One character, or the word tab."
        done
        prompt CFG_SITES_COL_NETWORKS "Network columns (comma separated)" "$CFG_SITES_COL_NETWORKS"
        prompt CFG_SITES_COL_SITE_NAME "Site name column" "$CFG_SITES_COL_SITE_NAME"
        prompt CFG_SITES_COL_SITE_TYPE "Site type columns (first non-empty wins)" "$CFG_SITES_COL_SITE_TYPE"
        prompt CFG_SITES_COL_STATUS "Status column" "$CFG_SITES_COL_STATUS"
        prompt CFG_SITES_ACTIVE_STATUS_VALUES "Status values of active sites (comma separated)" "$CFG_SITES_ACTIVE_STATUS_VALUES"
        prompt CFG_SITES_COL_CITY "City column" "$CFG_SITES_COL_CITY"
        prompt CFG_SITES_COL_REGION "Region column" "$CFG_SITES_COL_REGION"
        prompt CFG_SITES_COL_GATEWAY "Default gateway column" "$CFG_SITES_COL_GATEWAY"
        prompt CFG_SITES_COL_MASK "Subnet mask column" "$CFG_SITES_COL_MASK"
        prompt_yesno CFG_SITES_USE_GATEWAY_SUBNET "Also use the gateway + mask subnet? (yes/no)" \
            "$([ "$CFG_SITES_USE_GATEWAY_SUBNET" = "true" ] && echo "yes" || echo "no")"
        while true; do
            prompt CFG_SITES_MIN_PREFIX_LENGTH "Shortest accepted prefix (e.g. 16 = /16)" "$CFG_SITES_MIN_PREFIX_LENGTH"
            validate_int_range "$CFG_SITES_MIN_PREFIX_LENGTH" 8 32 && break
            warn "Enter a whole number between 8 and 32."
        done
        while true; do
            prompt CFG_SITES_MIN_SITES "Reject a catalog with fewer sites than" "$CFG_SITES_MIN_SITES"
            validate_int_range "$CFG_SITES_MIN_SITES" 1 1000000 && break
            warn "Enter a whole number between 1 and 1000000."
        done
        while true; do
            prompt CFG_SITES_MAX_DROP_PCT "Reject a catalog losing more than this % of sites" "$CFG_SITES_MAX_DROP_PCT"
            validate_int_range "$CFG_SITES_MAX_DROP_PCT" 0 100 && break
            warn "Enter a whole number between 0 and 100."
        done
        while true; do
            prompt CFG_SITES_MAX_AGE_DAYS "Warn when no successful catalog check for (days)" "$CFG_SITES_MAX_AGE_DAYS"
            validate_int_range "$CFG_SITES_MAX_AGE_DAYS" 1 365 && break
            warn "Enter a whole number between 1 and 365."
        done
    fi
fi

# ---------- confirm ----------

header "Configuration Summary"

echo -e "  Timezone:       ${BOLD}$CFG_TIMEZONE${NC}"
echo -e "  Max version:    ${BOLD}$CFG_MAX_CLIENT_VERSION${NC} (0=disabled)"
echo -e "  Syslog:         ${BOLD}$CFG_SYSLOG_PROTOCOL/$CFG_SYSLOG_PORT${NC}"
echo -e "  Report time:    ${BOLD}00:05 (midnight-to-midnight)${NC}"
echo -e "  Retention:      ${BOLD}$CFG_RETENTION days${NC}"
echo -e "  Raw logs:       ${BOLD}$CFG_RAW_RETENTION days${NC}"
echo -e "  Filename:       ${BOLD}$CFG_FILENAME${NC}"
echo -e "  Dashboard:      ${BOLD}$CFG_DASHBOARD_ENABLED${NC}"
if [ "$CFG_DASHBOARD_ENABLED" = true ]; then
    echo -e "  Dashboard port: ${BOLD}$CFG_DASHBOARD_PORT${NC}"
    echo -e "  Dashboard user: ${BOLD}$CFG_DASHBOARD_USERNAME${NC}"
fi
echo -e "  Share upload:   ${BOLD}$CFG_SHARE_ENABLED${NC}"
if [ "$CFG_SHARE_ENABLED" = true ]; then
    echo -e "  Share method:   ${BOLD}$CFG_SHARE_METHOD${NC}"
    echo -e "  Share format:   ${BOLD}$CFG_SHARE_FORMAT${NC}"
    if [ "$CFG_SHARE_METHOD" = "scp" ]; then
        scp_port_disp="${CFG_SCP_PORT:-22}"
        echo -e "  SCP target:     ${BOLD}${CFG_SCP_USERNAME:+${CFG_SCP_USERNAME}@}${CFG_SCP_HOST}:${scp_port_disp}${CFG_SCP_PATH}${NC}"
        if [ -n "$CFG_SCP_PASSWORD" ]; then
            echo -e "  SCP auth:       ${BOLD}password (sshpass)${NC}"
        else
            echo -e "  SCP auth:       ${BOLD}SSH key${NC}"
        fi
    fi
fi
echo -e "  Site enrichment: ${BOLD}$CFG_SITES_ENABLED${NC}"
if [ "$CFG_SITES_ENABLED" = true ]; then
  if [ -z "$CFG_SITES_SFTP_HOST" ]; then
    echo -e "  Catalog source: ${BOLD}manual import only${NC} (zpa-siem-ctl sites import FILE)"
  else
    sites_src="${CFG_SITES_SFTP_REMOTE_PATH}"
    [ -n "$CFG_SITES_SFTP_REMOTE_PATTERN" ] && sites_src="${sites_src%/}/${CFG_SITES_SFTP_REMOTE_PATTERN} (newest)"
    echo -e "  Catalog SFTP:   ${BOLD}${CFG_SITES_SFTP_USERNAME}@${CFG_SITES_SFTP_HOST}:${CFG_SITES_SFTP_PORT} ${sites_src}${NC}"
    echo -e "  Catalog auth:   ${BOLD}${CFG_SITES_SFTP_AUTH}${NC}, host key ${BOLD}${CFG_SITES_SFTP_HOST_KEY_MODE}${NC}"
    echo -e "  Catalog fetch:  ${BOLD}daily at ${CFG_SITES_FETCH_SCHEDULE}${NC}"
  fi
  if [ "$CFG_SITES_REPORT_ENRICHMENT" = true ]; then
    echo -e "  Site report:    ${BOLD}on${NC} (standard + \"+ sites\" files), share gets ${BOLD}$CFG_SITES_SHARE_REPORT${NC}"
  else
    echo -e "  Site report:    ${BOLD}off${NC} (standard report only)"
  fi
  echo -e "  (later: dashboard Sites page or zpa-siem-ctl sites options)"
  echo -e "                  (standard report always written; share sends the standard one by default)"
fi
echo

read -rp "  Proceed with installation? [yes]: " proceed
proceed="${proceed:-yes}"
if [[ "$proceed" != "yes" && "$proceed" != "y" ]]; then
    info "Installation cancelled."
    exit 0
fi

# ============================================================
# INSTALLATION
# ============================================================

if [ "$CONFIGURE_ONLY" = false ]; then

    # ---------- 1. rsyslog ----------

    header "Configuring rsyslog"

    mkdir -p /var/log/zpa
    chmod 750 /var/log/zpa

    cp "$SCRIPT_DIR/config/rsyslog-zpa.conf" /etc/rsyslog.d/10-zpa.conf
    chmod 644 /etc/rsyslog.d/10-zpa.conf

    # Enabled explicitly: syslog reception must survive a reboot even if the
    # image ships rsyslog disabled.
    systemctl enable --quiet rsyslog
    systemctl restart rsyslog
    success "rsyslog configured, enabled at boot and restarted."

    # ---------- 2. logrotate ----------

    header "Configuring logrotate"

    # /etc/logrotate.d/zpa (raw syslog) is written after config.ini, in
    # --configure mode too, with the chosen retention.

    # Application log dir + its logrotate policy
    mkdir -p /var/log/zpa-siem
    chmod 750 /var/log/zpa-siem
    cp "$SCRIPT_DIR/config/logrotate-zpa-siem-app" /etc/logrotate.d/zpa-siem-app
    chmod 644 /etc/logrotate.d/zpa-siem-app

    success "logrotate configured (syslog + application log)."

    # ---------- 3. firewall ----------

    header "Configuring firewall"

    if command -v firewall-cmd &>/dev/null; then
        # Syslog port
        if firewall-cmd --query-port="${CFG_SYSLOG_PORT}/${CFG_SYSLOG_PROTOCOL}" --quiet 2>/dev/null; then
            info "${CFG_SYSLOG_PROTOCOL^^}/${CFG_SYSLOG_PORT} already open."
        else
            firewall-cmd --add-port="${CFG_SYSLOG_PORT}/${CFG_SYSLOG_PROTOCOL}" --permanent --quiet
            success "${CFG_SYSLOG_PROTOCOL^^}/${CFG_SYSLOG_PORT} opened."
        fi
        # Dashboard port
        if [ "$CFG_DASHBOARD_ENABLED" = true ]; then
            if firewall-cmd --query-port="${CFG_DASHBOARD_PORT}/tcp" --quiet 2>/dev/null; then
                info "TCP/${CFG_DASHBOARD_PORT} (dashboard) already open."
            else
                firewall-cmd --add-port="${CFG_DASHBOARD_PORT}/tcp" --permanent --quiet
                success "TCP/${CFG_DASHBOARD_PORT} (dashboard) opened."
            fi
        fi
        firewall-cmd --reload --quiet
    else
        warn "firewall-cmd not found — skipping firewall configuration."
    fi

    # ---------- 4. python venv + application ----------

    header "Installing application"

    mkdir -p "$INSTALL_DIR"
    mkdir -p "$REPORTS_DIR"

    if [ ! -d "$VENV_DIR" ]; then
        python3 -m venv "$VENV_DIR"
        success "Python virtual environment created."
    else
        info "Virtual environment already exists."
    fi

    "$VENV_DIR/bin/pip" install --quiet --upgrade pip

    # Vendored deps (T018)
    if [ -d "$SCRIPT_DIR/vendor" ] && ls "$SCRIPT_DIR/vendor"/*.whl 1>/dev/null 2>&1; then
        info "Installing from vendored dependencies..."
        "$VENV_DIR/bin/pip" install --quiet --no-index --find-links "$SCRIPT_DIR/vendor" -r "$SCRIPT_DIR/requirements.txt"
        success "Dependencies installed (offline)."
    else
        info "Installing dependencies from PyPI..."
        "$VENV_DIR/bin/pip" install --quiet -r "$SCRIPT_DIR/requirements.txt"
        success "Dependencies installed (online)."
    fi

    # Copy application files
    # Every module in src/: a fixed list once left a new module behind
    # (site_options.py), so the installed tools failed on import.
    for pyfile in "$SCRIPT_DIR"/src/*.py; do
        cp "$pyfile" "$INSTALL_DIR/$(basename "$pyfile")"
    done

    # Copy templates directory (remove old first to avoid nested copy)
    if [ -d "$SCRIPT_DIR/src/templates" ]; then
        rm -rf "$INSTALL_DIR/templates"
        cp -r "$SCRIPT_DIR/src/templates" "$INSTALL_DIR/templates"
    fi

    # Copy static assets (dashboard CSS/JS, served by Flask from ./static)
    if [ -d "$SCRIPT_DIR/src/static" ]; then
        rm -rf "$INSTALL_DIR/static"
        cp -r "$SCRIPT_DIR/src/static" "$INSTALL_DIR/static"
    fi

    success "Application files installed to $INSTALL_DIR."

    # CLI tool: zpa-siem-ctl → /usr/local/bin
    cat > /usr/local/bin/zpa-siem-ctl <<'CTLEOF'
#!/usr/bin/env bash
exec /opt/zpa-siem/venv/bin/python3 /opt/zpa-siem/zpa_siem_ctl.py "$@"
CTLEOF
    chmod +x /usr/local/bin/zpa-siem-ctl
    # sudo on RHEL resets PATH to secure_path (/sbin:/bin:/usr/sbin:/usr/bin),
    # without /usr/local/bin: the link makes `sudo zpa-siem-ctl` work.
    if [ -e /usr/bin/zpa-siem-ctl ] && [ ! -L /usr/bin/zpa-siem-ctl ]; then
        warn "/usr/bin/zpa-siem-ctl exists and is not a link: left untouched."
        warn "  With sudo use the full path: sudo /usr/local/bin/zpa-siem-ctl"
    else
        ln -sfn /usr/local/bin/zpa-siem-ctl /usr/bin/zpa-siem-ctl
    fi
    success "CLI tool installed: zpa-siem-ctl"

    # ---------- 5. HTTPS certificates (T017) ----------

    header "HTTPS Certificates"

    mkdir -p "$CERT_DIR"

    if [ -f "$CERT_DIR/cert.pem" ] && [ -f "$CERT_DIR/key.pem" ]; then
        if cert_is_self_signed; then
            warn "The dashboard uses a self-signed certificate (flagged by vulnerability scanners)."
            prompt_yesno USE_CA_CERT "Replace it with a CA-issued certificate now? (yes/no)" "no"
            if [ "$USE_CA_CERT" = true ]; then
                install_ca_certificate || warn "Keeping the current certificate. Retry later with: install.sh --install-cert"
            fi
        else
            info "CA-issued certificate already installed, keeping it."
        fi
    else
        prompt_yesno USE_CA_CERT "Install a CA-issued certificate (recommended)? (yes/no, no = self-signed)" "no"
        if [ "$USE_CA_CERT" = true ] && install_ca_certificate; then
            :
        else
            generate_self_signed_cert
            success "Self-signed certificate generated (valid 10 years)."
            info "Replace it later with: install.sh --install-cert"
        fi
    fi

fi  # end if not configure-only

# ---------- sshpass for SCP password auth ----------

if { [ "$CFG_SHARE_ENABLED" = true ] && [ "$CFG_SHARE_METHOD" = "scp" ] && [ -n "$CFG_SCP_PASSWORD" ]; } \
   || { [ "$CFG_SITES_ENABLED" = true ] && [ -n "$CFG_SITES_SFTP_HOST" ] && [ "$CFG_SITES_SFTP_AUTH" = "password" ]; }; then
    header "Password authentication (sshpass)"
    ensure_sshpass
fi

# ---------- site catalog state directory and SFTP key ----------

if [ "$CFG_SITES_ENABLED" = true ]; then
    mkdir -p "$SITES_DIR"
    chmod 750 "$SITES_DIR"
    if [ "$CFG_SITES_GENERATE_KEY" = true ] && [ ! -f "$CFG_SITES_SFTP_KEY_FILE" ]; then
        mkdir -p "$(dirname "$CFG_SITES_SFTP_KEY_FILE")"
        ssh-keygen -q -t ed25519 -N "" -C "zpa-siem-sites@$(hostname -s 2>/dev/null || echo host)" \
            -f "$CFG_SITES_SFTP_KEY_FILE"
        chmod 600 "$CFG_SITES_SFTP_KEY_FILE"
        success "SFTP key pair generated: $CFG_SITES_SFTP_KEY_FILE"
        info "Send this PUBLIC key to the SFTP server owner (authorized_keys of ${CFG_SITES_SFTP_USERNAME}):"
        echo
        sed 's/^/    /' "${CFG_SITES_SFTP_KEY_FILE}.pub"
        echo
    fi
fi

# ---------- hash dashboard password (needs venv with bcrypt) ----------

if [ "$CFG_DASHBOARD_HASH" = "__PENDING__" ]; then
    if [ ! -f "$VENV_DIR/bin/python3" ]; then
        # In configure mode, venv should already exist
        error "Python venv not found at $VENV_DIR. Run a full install first."
        exit 1
    fi
    CFG_DASHBOARD_HASH=$(printf '%s' "$CFG_DASHBOARD_PASSWORD" | "$VENV_DIR/bin/python3" -c "import sys,bcrypt; print(bcrypt.hashpw(sys.stdin.buffer.read(),bcrypt.gensalt()).decode())")
    unset CFG_DASHBOARD_PASSWORD
fi

# ---------- 6. generate config.ini (T015) ----------

header "Generating configuration"

cat > "$CONFIG_FILE" <<CFGEOF
# ZPA Status Mini-SIEM Configuration
# Generated by install.sh on $(date '+%Y-%m-%d %H:%M:%S')
# Edit manually or re-run: install.sh --configure

[general]
# IANA timezone for report timestamps (e.g., Europe/Rome, America/New_York, UTC)
timezone = $CFG_TIMEZONE
# Ignore logs from clients with major version above this value (0 = no filter)
# Useful to filter out VM noise (e.g., version 25.x) while keeping real clients (e.g., 4.x)
max_client_version = $CFG_MAX_CLIENT_VERSION
# Stale tunnels: after a network change the old tunnel stays open until the
# broker's dead-peer timeout (~16 min, longer on some Private Service Edges),
# so its row overlaps the new one ("Stale Tunnel" = yes). true (default) ends
# the row at its Last Activity, the real end of the user's activity (the
# logged end stays in the JSON report as logged_end); false keeps the logged
# DISCONNECTED as Session End.
trim_stale_end = $EXISTING_GENERAL_TRIM_STALE_END

[syslog]
# Syslog reception port
port = $CFG_SYSLOG_PORT
# Protocol: tcp or udp
protocol = $CFG_SYSLOG_PROTOCOL
# Directory where rsyslog writes ZPA log files
log_dir = /var/log/zpa
# Days of raw ZPA log files kept by logrotate (/etc/logrotate.d/zpa, written
# by install.sh from this value: change it with install.sh --configure). The
# log trace and the debug commands only work on days still in these files.
raw_retention_days = $CFG_RAW_RETENTION

[logging]
# Application log directory (managed by /etc/logrotate.d/zpa-siem-app)
log_dir = /var/log/zpa-siem
# File name inside log_dir
log_file = app.log

[reports]
# Directory for generated Excel and JSON reports
output_dir = $REPORTS_DIR
# Daily report generation time (HH:MM, 24-hour format)
schedule = $CFG_SCHEDULE
# Days to keep generated reports (older reports auto-deleted)
retention_days = $CFG_RETENTION
# Report filename template ({date} replaced with YYYY-MM-DD)
filename_pattern = $CFG_FILENAME

[dashboard]
# Enable web dashboard (true/false)
enabled = $CFG_DASHBOARD_ENABLED
# HTTPS port
port = $CFG_DASHBOARD_PORT
# Login username
username = $CFG_DASHBOARD_USERNAME
# Bcrypt-hashed password (change via: install.sh --configure)
password_hash = $CFG_DASHBOARD_HASH
# Session timeout in minutes (0 = no timeout)
session_timeout = $CFG_DASHBOARD_TIMEOUT

[share]
# Enable report upload to file share (true/false)
enabled = $CFG_SHARE_ENABLED
# Upload method: smb or scp
method = $CFG_SHARE_METHOD
# File format to upload: xlsx or csv
format = $CFG_SHARE_FORMAT
# SMB settings
smb_share = $CFG_SMB_SHARE
smb_username = $CFG_SMB_USERNAME
smb_password = $CFG_SMB_PASSWORD
smb_domain = $CFG_SMB_DOMAIN
# SCP settings (host, port, path are split into discrete fields)
# Hostname or IP of the remote SSH/SCP server
scp_host = $CFG_SCP_HOST
# SSH port (leave empty for default 22)
scp_port = $CFG_SCP_PORT
# Remote directory where files will be placed
scp_path = $CFG_SCP_PATH
# Optional username (omit to use the runtime user / SSH config)
scp_username = $CFG_SCP_USERNAME
# Optional password — when set, sshpass is used for password authentication.
# Leave empty to use SSH key authentication (recommended for production).
scp_password = $CFG_SCP_PASSWORD

[sites]
# Site enrichment: add Site, Site Type, Site City, Site Region, Site Match and
# Other Sites to every report row, looked up by private IP in the customer
# network catalog. Disabled = reports exactly as before. See README.
enabled = $CFG_SITES_ENABLED
# State directory: current.csv, status.json, archive/, known_hosts
sites_dir = $SITES_DIR
# --- SFTP source (fetched daily by zpa-sites-fetch.timer) ---
# Empty sftp_host = manual mode: no daily fetch, load with
# `zpa-siem-ctl sites import FILE`.
sftp_host = $CFG_SITES_SFTP_HOST
sftp_port = $CFG_SITES_SFTP_PORT
sftp_username = $CFG_SITES_SFTP_USERNAME
# Exact remote file, or the directory searched with sftp_remote_pattern
sftp_remote_path = $CFG_SITES_SFTP_REMOTE_PATH
# Optional file name pattern (e.g. Network*.csv): the newest match is used
sftp_remote_pattern = $CFG_SITES_SFTP_REMOTE_PATTERN
# key (recommended) or password (needs sshpass)
sftp_auth = $CFG_SITES_SFTP_AUTH
sftp_key_file = $CFG_SITES_SFTP_KEY_FILE
sftp_password = $CFG_SITES_SFTP_PASSWORD
# pinned: only the host key with this SHA256 fingerprint is trusted.
# tofu: the first key seen is trusted, a later change fails the fetch.
sftp_host_key_mode = $CFG_SITES_SFTP_HOST_KEY_MODE
sftp_host_key_fingerprint = $CFG_SITES_SFTP_HOST_KEY_FINGERPRINT
# Seconds per SFTP operation (connection + transfer timeout is twice this)
sftp_timeout = $CFG_SITES_SFTP_TIMEOUT
# Daily fetch time (HH:MM, local); keep it before the 00:05 report
fetch_schedule = $CFG_SITES_FETCH_SCHEDULE
# Transport errors are retried this many times, this many seconds apart
fetch_retries = $CFG_SITES_FETCH_RETRIES
fetch_retry_delay_seconds = $CFG_SITES_FETCH_RETRY_DELAY_SECONDS
# Larger files are refused
max_file_mb = $CFG_SITES_MAX_FILE_MB
# --- File format and column mapping (columns are matched by header name) ---
encoding = $CFG_SITES_ENCODING
# , ; or tab
delimiter = $CFG_SITES_DELIMITER
# Every IPv4 network found in these columns belongs to the site
col_networks = $CFG_SITES_COL_NETWORKS
col_site_name = $CFG_SITES_COL_SITE_NAME
# First non-empty column wins
col_site_type = $CFG_SITES_COL_SITE_TYPE
col_status = $CFG_SITES_COL_STATUS
col_city = $CFG_SITES_COL_CITY
col_region = $CFG_SITES_COL_REGION
col_address = $CFG_SITES_COL_ADDRESS
col_gateway = $CFG_SITES_COL_GATEWAY
col_mask = $CFG_SITES_COL_MASK
# Also use the subnet of default gateway + mask (true/false)
use_gateway_subnet = $CFG_SITES_USE_GATEWAY_SUBNET
# Rows whose status is one of these (case-insensitive) are loaded
active_status_values = $CFG_SITES_ACTIVE_STATUS_VALUES
# Networks wider than this prefix are discarded (catches truncated values)
min_prefix_length = $CFG_SITES_MIN_PREFIX_LENGTH
# Display names for site types: source:Display, ...
site_type_map = $CFG_SITES_SITE_TYPE_MAP
# Lookup only for rows whose Trusted Network is one of these (empty = any non-empty)
trusted_networks = $CFG_SITES_TRUSTED_NETWORKS
# --- Acceptance and history ---
# A new file is rejected with fewer sites than min_sites, or when it loses
# more than max_drop_pct % of the current sites (the current one stays)
min_sites = $CFG_SITES_MIN_SITES
max_drop_pct = $CFG_SITES_MAX_DROP_PCT
# health/selftest/dashboard warn when no fetch or import succeeded (changed or
# unchanged file) for this many days
max_age_days = $CFG_SITES_MAX_AGE_DAYS
# Archived catalog versions kept (days)
archive_retention_days = $CFG_SITES_ARCHIVE_RETENTION_DAYS
# --- Report options (set by install.sh; the dashboard Sites page and
#     `zpa-siem-ctl sites options` change them in $SITES_DIR/options.json,
#     which wins over these values until the next install.sh run) ---
# true: every run also writes <report>.sites.xlsx/.sites.csv with the site
# columns; the standard report never changes
report_enrichment = $CFG_SITES_REPORT_ENRICHMENT
# Report the share upload sends: standard or sites
share_report = $CFG_SITES_SHARE_REPORT
CFGEOF

chmod 600 "$CONFIG_FILE"
success "Configuration saved to $CONFIG_FILE"

# The report options just answered are the ones in use: drop the runtime
# override (options.json), whose values were proposed as defaults above.
if [ -f "$SITES_OPTIONS_FILE" ]; then
    rm -f "$SITES_OPTIONS_FILE"
    info "Report options from config.ini apply (previous dashboard choices were the defaults)."
fi

# ---------- raw syslog retention (logrotate) ----------

sed "s/^\([[:space:]]*rotate[[:space:]][[:space:]]*\)[0-9][0-9]*/\1$CFG_RAW_RETENTION/" \
    "$SCRIPT_DIR/config/logrotate-zpa" > /etc/logrotate.d/zpa
chmod 644 /etc/logrotate.d/zpa
success "Raw ZPA logs kept $CFG_RAW_RETENTION days (/etc/logrotate.d/zpa)."

# ---------- 7. systemd units (T019) ----------

header "Configuring systemd"

# Report service — finds all log files covering yesterday and date-filters
cat > /etc/systemd/system/zpa-report.service <<'EOF'
[Unit]
Description=ZPA Status Mini-SIEM — daily report generator
After=network.target

[Service]
Type=oneshot
ExecStart=/opt/zpa-siem/venv/bin/python3 /opt/zpa-siem/report_generator.py
WorkingDirectory=/opt/zpa-siem
EOF

# Report timer — fixed at 00:05, covers previous day midnight-to-midnight
cat > /etc/systemd/system/zpa-report.timer <<'EOF'
[Unit]
Description=Run ZPA report generator daily after midnight

[Timer]
OnCalendar=*-*-* 00:05:00
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --quiet zpa-report.timer
systemctl restart zpa-report.timer
success "Report timer set to daily at 00:05 (midnight-to-midnight coverage)."

# Dashboard service
if [ "$CFG_DASHBOARD_ENABLED" = true ]; then
    cat > /etc/systemd/system/zpa-dashboard.service <<EOF
[Unit]
Description=ZPA Status Mini-SIEM — web dashboard
After=network.target

[Service]
Type=simple
ExecStart=$VENV_DIR/bin/python3 $INSTALL_DIR/web_dashboard.py
WorkingDirectory=$INSTALL_DIR
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable --quiet zpa-dashboard
    systemctl restart zpa-dashboard 2>/dev/null || warn "Dashboard service not started (web_dashboard.py may not exist yet)."
    success "Dashboard service enabled on port $CFG_DASHBOARD_PORT."
else
    systemctl stop zpa-dashboard 2>/dev/null || true
    systemctl disable zpa-dashboard 2>/dev/null || true
    rm -f /etc/systemd/system/zpa-dashboard.service
    systemctl daemon-reload
    info "Dashboard disabled."
fi

# Site catalog fetch timer (only when site enrichment has an SFTP source)
if [ "$CFG_SITES_ENABLED" = true ] && [ -n "$CFG_SITES_SFTP_HOST" ]; then
    # Unit timeout = worst-case retry budget (same bounds as config.py):
    # lock wait 300 s + per try (keyscan 30 s + ls and get, 2 x timeout each)
    # + delays between tries, plus 10 minutes of margin.
    st=${CFG_SITES_SFTP_TIMEOUT:-60}; [[ "$st" =~ ^[0-9]+$ ]] || st=60
    sr=${CFG_SITES_FETCH_RETRIES:-3}; [[ "$sr" =~ ^[0-9]+$ ]] || sr=3
    sd=${CFG_SITES_FETCH_RETRY_DELAY_SECONDS:-300}; [[ "$sd" =~ ^[0-9]+$ ]] || sd=300
    (( st < 5 )) && st=5; (( st > 300 )) && st=300
    (( sr > 10 )) && sr=10; (( sd > 1800 )) && sd=1800
    fetch_timeout=$(( 300 + (sr + 1) * (30 + 4 * st) + sr * sd + 600 ))
    sed "s/__TIMEOUT_SECONDS__/${fetch_timeout}/" "$SCRIPT_DIR/config/zpa-sites-fetch.service" \
        > /etc/systemd/system/zpa-sites-fetch.service
    sed "s/__FETCH_SCHEDULE__/${CFG_SITES_FETCH_SCHEDULE}/" "$SCRIPT_DIR/config/zpa-sites-fetch.timer" \
        > /etc/systemd/system/zpa-sites-fetch.timer
    chmod 644 /etc/systemd/system/zpa-sites-fetch.service /etc/systemd/system/zpa-sites-fetch.timer
    systemctl daemon-reload
    systemctl enable --quiet zpa-sites-fetch.timer
    systemctl restart zpa-sites-fetch.timer
    success "Site catalog fetch timer set to daily at $CFG_SITES_FETCH_SCHEDULE."
    if [ -f "$SITES_DIR/current.csv" ] && [ -x /usr/local/bin/zpa-siem-ctl ]; then
        if /usr/local/bin/zpa-siem-ctl sites validate "$SITES_DIR/current.csv" >/dev/null 2>&1; then
            success "Current site catalog still valid with these settings."
        else
            warn "The current site catalog does NOT pass with these settings:"
            warn "  zpa-siem-ctl sites validate $SITES_DIR/current.csv"
        fi
    else
        info "No catalog yet. First load: zpa-siem-ctl sites test-connection && zpa-siem-ctl sites fetch"
    fi
else
    if [ -f /etc/systemd/system/zpa-sites-fetch.timer ]; then
        systemctl stop zpa-sites-fetch.timer 2>/dev/null || true
        systemctl disable zpa-sites-fetch.timer 2>/dev/null || true
        rm -f /etc/systemd/system/zpa-sites-fetch.service /etc/systemd/system/zpa-sites-fetch.timer
        systemctl daemon-reload
        info "Daily catalog fetch removed (catalog kept in $SITES_DIR)."
    fi
    if [ "$CFG_SITES_ENABLED" = true ]; then
        info "Manual catalog mode: zpa-siem-ctl sites import FILE (validated before use)."
    fi
fi

# ---------- done ----------

header "Installation Complete"

echo -e "  ${GREEN}Syslog:${NC}    rsyslog listening on ${CFG_SYSLOG_PROTOCOL^^}/${CFG_SYSLOG_PORT} → /var/log/zpa/"
echo -e "  ${GREEN}Rotate:${NC}    daily, ${CFG_RAW_RETENTION}-day retention, gzip"
echo -e "  ${GREEN}App log:${NC}   /var/log/zpa-siem/app.log (rotated daily, 30-day retention)"
echo -e "  ${GREEN}Reports:${NC}   daily at $CFG_SCHEDULE → $REPORTS_DIR"
echo -e "  ${GREEN}Retention:${NC} $CFG_RETENTION days"
if [ "$CFG_DASHBOARD_ENABLED" = true ]; then
    echo -e "  ${GREEN}Dashboard:${NC} https://$(hostname -I 2>/dev/null | awk '{print $1}' || echo 'localhost'):$CFG_DASHBOARD_PORT"
fi
if [ "$CFG_SHARE_ENABLED" = true ]; then
    echo -e "  ${GREEN}Share:${NC}     $CFG_SHARE_METHOD upload enabled ($CFG_SHARE_FORMAT format)"
fi
if [ "$CFG_SITES_ENABLED" = true ]; then
    echo -e "  ${GREEN}Sites:${NC}     catalog fetched daily at $CFG_SITES_FETCH_SCHEDULE → $SITES_DIR (zpa-siem-ctl sites status)"
fi
echo -e "  ${GREEN}Config:${NC}    $CONFIG_FILE"
echo
echo -e "  Manage:    ${BOLD}install.sh --status${NC} | ${BOLD}--configure${NC} | ${BOLD}--uninstall${NC}"
echo -e "  Smoketest: ${BOLD}zpa-siem-ctl selftest${NC}  (config + log writability + dry-run report + share check)"
echo
