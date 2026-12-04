#!/usr/bin/env python3
"""Configurable nftables firewall for one host.

Commands:
  configure  menu: one port table (pick a number or N), trusted-IP whitelist, save firewall.yaml
  apply      load the ruleset built from firewall.yaml in one transaction; roll back after 60 s unless confirmed
  disable    remove this firewall's table
  update     take lists/ from git when the remote has a newer commit, then load it into the running sets
             (the lists themselves are generated at release by cidr_update.py)
  ssh-ban    ban IPs with repeated failed SSH logins (run every minute by firewall-sshban.timer)
  report     drops and bans, from the ban sets and the kernel log
  install    first install or re-install on this server: firewall.yaml, configure, apply, systemd units
             (run by install.sh: curl -fsSL https://raw.githubusercontent.com/nicholasykp88/firewall/main/install.sh | bash)

Design, rules and traps: .cursor/docs/ARCHITECTURE.md. Who calls what: .cursor/docs/FLOW.md.
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import logging
import os
import re
import select
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import yaml

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "firewall.yaml"
EXAMPLE_PATH = BASE_DIR / "firewall.example.yaml"
UNITS_DIR = Path("/etc/systemd/system")
LISTS_DIR = BASE_DIR / "lists"
STATE_DIR = BASE_DIR / "state"

TABLE = "firewall"  # always family inet
CONFIRM_SECONDS = 60
LOG_RATE = "10/second"
GIT_TIMEOUT = 60

LOG = logging.getLogger("firewall")

Proto = Literal["tcp", "udp"]
Access = Literal["public", "trusted", "cdn"]
Source = Literal["url", "api", "file"]
Choice = Literal["public", "trusted", "cdn", "block"]

# Provider name -> the key group in config.yaml that signs its API calls (used by cidr_update.py).
API_PROVIDERS: dict[str, str] = {
    "aliyun": "aliyun",
    "byteplus": "byteplus",
}
# Providers removed from the code; servers installed earlier still name them in firewall.yaml, so parsing
# skips them instead of refusing the whole file (which would stop ssh-ban, update and apply --boot).
RETIRED_PROVIDERS = ("alibaba_cdn", "alibaba_esa", "cdnetworks")
# A trusted address reaches every port and is never banned, so only private (LAN) ranges may be trusted.
LAN_NETWORKS = tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))

# Tables whose name or chains contain one of these belong to containers or VMs; deleting them breaks networking.
CONTAINER_MARKERS = ("docker", "podman", "netavark", "cni", "kube", "libvirt")
# CentOS: firewalld, iptables/ip6tables (iptables-services), csf/lfd (ConfigServer). Ubuntu: ufw,
# netfilter-persistent (iptables-persistent). Both: nftables, fail2ban, shorewall, an older firewall.service.
OTHER_FIREWALL_UNITS = (
    "firewalld", "ufw", "iptables", "ip6tables", "nftables", "netfilter-persistent", "fail2ban", "csf", "lfd",
    "shorewall", "firewall",
)

# One failed SSH connection ends with exactly one of these lines (measured: one per attempt, never doubled).
SSH_FAIL_RE = re.compile(
    r"(?:Connection closed by|Disconnected from) (?:invalid|authenticating) user .*?"
    r"(\d+\.\d+\.\d+\.\d+) port \d+ \[preauth\]"
)


class ConfigError(Exception):
    """firewall.yaml, config.yaml or a list file says something this program cannot use."""


# --- types --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class TrustedEntry:
    ip: str
    name: str


@dataclass(frozen=True)
class PortRule:
    port: int
    proto: Proto
    open: Access
    name: str
    providers: tuple[str, ...] = ()
    clients: tuple[str, ...] = ()


@dataclass(frozen=True)
class Provider:
    name: str
    source: Source
    urls: tuple[str, ...] = ()
    domains: tuple[str, ...] = ()
    endpoint: str = ""


@dataclass(frozen=True)
class Limits:
    new_per_second: int
    burst: int
    open_per_ip: int


@dataclass(frozen=True)
class Bans:
    scanner_hours: int
    ssh_failures: int
    ssh_within_minutes: int
    ssh_hours: int


@dataclass(frozen=True)
class Config:
    ssh_port: int
    trusted: tuple[TrustedEntry, ...]
    ports: tuple[PortRule, ...]
    providers: tuple[Provider, ...]
    limits: Limits
    bans: Bans
    ignored_trusted: tuple[TrustedEntry, ...] = ()  # internet addresses in trusted: not loaded, dropped on save


ProviderLists = dict[str, list[ipaddress.IPv4Network]]


# --- config parsing -----------------------------------------------------------------------------


def _dict(value: object, where: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: expected a mapping")
    result: dict[str, object] = {}
    for key, item in value.items():
        if not isinstance(key, str):
            raise ConfigError(f"{where}: key {key!r} is not text")
        result[key] = item
    return result


def _list(value: object, where: str) -> list[object]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(f"{where}: expected a list")
    return list(value)


def _str(value: object, where: str, default: str | None = None) -> str:
    if value is None and default is not None:
        return default
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ConfigError(f"{where}: expected text")
    return str(value)


def _int(value: object, where: str, low: int = 1, high: int = 1_000_000) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{where}: expected a whole number")
    if not low <= value <= high:
        raise ConfigError(f"{where}: {value} is outside {low}..{high}")
    return value


def _str_tuple(value: object, where: str) -> tuple[str, ...]:
    return tuple(_str(item, f"{where}[{index}]") for index, item in enumerate(_list(value, where)))


def _ipv4_network(text: str, where: str) -> ipaddress.IPv4Network:
    try:
        network = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError as error:
        raise ConfigError(f"{where}: {text!r} is not an IP address or CIDR") from error
    if not isinstance(network, ipaddress.IPv4Network):
        raise ConfigError(f"{where}: {text!r} is IPv6; IPv6 is disabled on this host")
    return network


def _is_lan(network: ipaddress.IPv4Network) -> bool:
    return any(network.subnet_of(lan) for lan in LAN_NETWORKS)


def _proto(text: str) -> Proto:
    return "udp" if text == "udp" else "tcp"


def _access(text: str) -> Access:
    return "public" if text == "public" else "trusted" if text == "trusted" else "cdn"


def _parse_port(raw: object, where: str, provider_names: set[str]) -> PortRule:
    data = _dict(raw, where)
    port = _int(data.get("port"), f"{where}.port", 1, 65535)
    proto = _str(data.get("proto"), f"{where}.proto", "tcp")
    if proto not in ("tcp", "udp"):
        raise ConfigError(f"{where}.proto: must be tcp or udp")
    access = _str(data.get("open"), f"{where}.open")
    if access not in ("public", "trusted", "cdn"):
        raise ConfigError(f"{where}.open: must be public, trusted or cdn")
    providers = tuple(
        name for name in _str_tuple(data.get("providers"), f"{where}.providers") if name not in RETIRED_PROVIDERS
    )
    if access == "cdn" and not providers:
        raise ConfigError(f"{where}: open: cdn needs a providers list")
    if access != "cdn" and providers:
        raise ConfigError(f"{where}: providers only apply to open: cdn")
    for name in providers:
        if name not in provider_names:
            raise ConfigError(f"{where}.providers: {name!r} is not defined under providers")
    clients = _str_tuple(data.get("clients"), f"{where}.clients")
    for index, client in enumerate(clients):
        _ipv4_network(client, f"{where}.clients[{index}]")
    return PortRule(
        port=port,
        proto=_proto(proto),
        open=_access(access),
        name=_str(data.get("name"), f"{where}.name", ""),
        providers=providers,
        clients=clients,
    )


def _parse_provider(name: str, raw: object) -> Provider:
    where = f"providers.{name}"
    if not re.fullmatch(r"[a-z0-9_]+", name):
        raise ConfigError(f"{where}: name may only use a-z, 0-9 and _")
    data = _dict(raw, where)
    source = _str(data.get("source"), f"{where}.source")
    if source not in ("url", "api", "file"):
        raise ConfigError(f"{where}.source: must be url, api or file")
    if source == "api" and name not in API_PROVIDERS:
        raise ConfigError(f"{where}: source api is only known for {', '.join(sorted(API_PROVIDERS))}")
    urls = _str_tuple(data.get("urls"), f"{where}.urls")
    # Empty urls are allowed: cidr_update may take the URL from config.yaml (wangsu whitelist).
    return Provider(
        name=name,
        source="url" if source == "url" else "api" if source == "api" else "file",
        urls=urls,
        domains=_str_tuple(data.get("domains"), f"{where}.domains"),
        endpoint=_str(data.get("endpoint"), f"{where}.endpoint", ""),
    )


def parse_config(raw: object) -> Config:
    data = _dict(raw, "firewall.yaml")
    providers_raw = _dict(data.get("providers") or {}, "providers")
    providers = tuple(
        _parse_provider(name, item) for name, item in providers_raw.items() if name not in RETIRED_PROVIDERS
    )
    provider_names = {provider.name for provider in providers}

    trusted: list[TrustedEntry] = []
    ignored_trusted: list[TrustedEntry] = []
    for index, item in enumerate(_list(data.get("trusted"), "trusted")):
        entry = _dict(item, f"trusted[{index}]")
        ip = _str(entry.get("ip"), f"trusted[{index}].ip")
        parsed = TrustedEntry(ip=ip, name=_str(entry.get("name"), f"trusted[{index}].name", ""))
        if _is_lan(_ipv4_network(ip, f"trusted[{index}].ip")):
            trusted.append(parsed)
        else:
            ignored_trusted.append(parsed)

    ports = tuple(
        _parse_port(item, f"ports[{index}]", provider_names)
        for index, item in enumerate(_list(data.get("ports"), "ports"))
    )
    seen: set[tuple[int, str]] = set()
    for rule in ports:
        if (rule.port, rule.proto) in seen:
            raise ConfigError(f"ports: {rule.port}/{rule.proto} is listed twice")
        seen.add((rule.port, rule.proto))

    ssh_port = _int(data.get("ssh_port"), "ssh_port", 1, 65535)
    if (ssh_port, "tcp") not in seen:
        raise ConfigError(f"ssh_port {ssh_port} must be listed under ports, or apply would lock you out")

    limits_raw = _dict(data.get("limits"), "limits")
    bans_raw = _dict(data.get("ban"), "ban")
    scanner_raw = _dict(bans_raw.get("scanner"), "ban.scanner")
    ssh_raw = _dict(bans_raw.get("ssh"), "ban.ssh")
    return Config(
        ssh_port=ssh_port,
        trusted=tuple(trusted),
        ports=ports,
        providers=providers,
        limits=Limits(
            new_per_second=_int(limits_raw.get("new_per_second"), "limits.new_per_second"),
            burst=_int(limits_raw.get("burst"), "limits.burst"),
            open_per_ip=_int(limits_raw.get("open_per_ip"), "limits.open_per_ip"),
        ),
        bans=Bans(
            scanner_hours=_int(scanner_raw.get("hours"), "ban.scanner.hours", 1, 8760),
            ssh_failures=_int(ssh_raw.get("failures"), "ban.ssh.failures", 1, 1000),
            ssh_within_minutes=_int(ssh_raw.get("within_minutes"), "ban.ssh.within_minutes", 1, 10080),
            ssh_hours=_int(ssh_raw.get("hours"), "ban.ssh.hours", 1, 8760),
        ),
        ignored_trusted=tuple(ignored_trusted),
    )


def load_config(path: Path = CONFIG_PATH) -> Config:
    if not path.exists():
        raise ConfigError(f"{path} does not exist")
    return parse_config(yaml.safe_load(path.read_text()))


# --- provider lists -----------------------------------------------------------------------------


def list_path(name: str) -> Path:
    return LISTS_DIR / f"{name}.txt"


def collapse(networks: list[ipaddress.IPv4Network]) -> list[ipaddress.IPv4Network]:
    return list(ipaddress.collapse_addresses(networks))


def parse_cidr_lines(text: str, where: str) -> list[ipaddress.IPv4Network]:
    """One address or CIDR per line; `#` comments and IPv6 lines are skipped, anything else is an error."""
    networks: list[ipaddress.IPv4Network] = []
    for number, line in enumerate(text.splitlines(), start=1):
        token = line.split("#", 1)[0].strip()
        if not token:
            continue
        token = token.split()[0]
        if ":" in token:
            continue
        networks.append(_ipv4_network(token, f"{where}:{number}"))
    return networks


def read_list(name: str) -> list[ipaddress.IPv4Network]:
    path = list_path(name)
    if not path.exists():
        return []
    return collapse(parse_cidr_lines(path.read_text(), str(path)))


def load_lists(cfg: Config) -> ProviderLists:
    return {provider.name: read_list(provider.name) for provider in cfg.providers}


# --- running commands ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Runner:
    """Runs nft on the host, or inside a network namespace for testing (`--netns`)."""

    netns: str = ""

    def command(self, args: list[str]) -> list[str]:
        return (["ip", "netns", "exec", self.netns] if self.netns else []) + args

    def run(self, args: list[str], input_text: str | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(self.command(args), input=input_text, capture_output=True, text=True)
        if check and result.returncode != 0:
            raise RuntimeError(f"{' '.join(args)} failed: {result.stderr.strip() or result.stdout.strip()}")
        return result

    def nft(self, script: str, check_only: bool = False) -> None:
        self.run(["nft", "-c", "-f", "-"] if check_only else ["nft", "-f", "-"], input_text=script)

    def nft_json(self, args: list[str]) -> list[dict[str, object]]:
        result = self.run(["nft", "-j", *args], check=False)
        if result.returncode != 0 or not result.stdout.strip():
            return []
        document = _dict(json.loads(result.stdout), "nft json")
        return [_dict(item, "nft json item") for item in _list(document.get("nftables"), "nftables")]


def host_run(args: list[str], timeout: int | None = None) -> subprocess.CompletedProcess[str]:
    """Commands that only make sense on the host (ss, systemctl, journalctl, sshd, git)."""
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return subprocess.CompletedProcess(args, 127, "", f"{args[0]} not found")
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 124, "", f"{args[0]} gave no answer in {timeout} s")


def table_exists(runner: Runner) -> bool:
    for item in runner.nft_json(["list", "tables"]):
        if "table" in item:
            table = _dict(item["table"], "table")
            if table.get("family") == "inet" and table.get("name") == TABLE:
                return True
    return False


def table_set_names(runner: Runner) -> set[str]:
    names: set[str] = set()
    for item in runner.nft_json(["list", "table", "inet", TABLE]):
        if "set" in item:
            names.add(_str(_dict(item["set"], "set").get("name"), "set.name"))
    return names


# --- ruleset ------------------------------------------------------------------------------------


def _elements(networks: list[str]) -> str:
    rows = [", ".join(networks[index : index + 8]) for index in range(0, len(networks), 8)]
    return ",\n\t\t\t".join(rows)


def _interval_set(name: str, networks: list[str]) -> str:
    text = f"\tset {name} {{\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge\n"
    if networks:
        text += f"\t\telements = {{ {_elements(networks)} }}\n"
    return text + "\t}\n"


def _timeout_set(name: str, flags: str, timeout: str) -> str:
    text = f"\tset {name} {{\n\t\ttype ipv4_addr\n\t\tflags {flags}\n\t\tsize 65535\n"
    if timeout:
        text += f"\t\ttimeout {timeout}\n"
    return text + "\t}\n"


def _ports(ports: list[int]) -> str:
    return "{ " + ", ".join(str(port) for port in sorted(ports)) + " }"


def _chain(name: str, lines: list[str]) -> str:
    return f"\tchain {name} {{\n" + "".join(f"\t\t{line}\n" for line in lines) + "\t}\n"


def _log_drop(prefix: str) -> list[str]:
    return [f'limit rate {LOG_RATE} log prefix "{prefix} " level info', "drop"]


def build_ruleset(cfg: Config, lists: ProviderLists) -> str:
    """The whole `table inet firewall`, in the packet order ARCHITECTURE.md documents."""
    trusted = collapse([_ipv4_network(entry.ip, "trusted") for entry in cfg.trusted])
    all_provider_networks = [network for networks in lists.values() for network in networks]

    sets = [_interval_set("trusted", [str(n) for n in trusted])]
    for provider in cfg.providers:
        sets.append(_interval_set(f"p_{provider.name}", [str(n) for n in lists.get(provider.name, [])]))
    sets.append(_interval_set("cdn_all", [str(n) for n in collapse(all_provider_networks)]))
    sets.append(_timeout_set("scanners", "timeout", f"{cfg.bans.scanner_hours}h"))
    sets.append(_timeout_set("sshban", "timeout", f"{cfg.bans.ssh_hours}h"))
    sets.append(_timeout_set("newconn", "dynamic, timeout", "1m"))
    sets.append(_timeout_set("connlimit", "dynamic", ""))

    rules = [
        "type filter hook input priority filter; policy drop;",
        "ct state established,related accept",
        "ct state invalid drop",
        'iif "lo" accept',
        "meta nfproto ipv6 drop",
        "meta l4proto tcp tcp flags & (fin|syn|rst|ack) != syn drop",
        "ip saddr @trusted accept",
    ]

    cdn_ports: dict[tuple[str, Proto], list[int]] = {}
    for rule in cfg.ports:
        for provider_name in rule.providers:
            cdn_ports.setdefault((provider_name, rule.proto), []).append(rule.port)
    for (provider_name, proto), ports in cdn_ports.items():
        rules.append(f"ip saddr @p_{provider_name} {proto} dport {_ports(ports)} accept")

    for rule in cfg.ports:
        if rule.clients:
            rules.append(f"ip saddr {{ {', '.join(rule.clients)} }} {rule.proto} dport {rule.port} accept")

    rules += ["ip saddr @scanners drop", "ip saddr @sshban drop"]

    public_tcp = [rule.port for rule in cfg.ports if rule.open == "public" and rule.proto == "tcp"]
    public_udp = [rule.port for rule in cfg.ports if rule.open == "public" and rule.proto == "udp"]
    if public_tcp:
        rules.append(f"tcp dport {_ports(public_tcp)} jump public_tcp")
    if public_udp:
        rules.append(f"udp dport {_ports(public_udp)} accept")

    configured_tcp = [rule.port for rule in cfg.ports if rule.proto == "tcp"]
    rules.append(
        f"meta l4proto tcp tcp dport != {_ports(configured_tcp)} ip saddr != @cdn_all"
        " add @scanners { ip saddr } jump scanner_drop"
    )
    rules += ["meta l4proto icmp drop", f'limit rate {LOG_RATE} log prefix "FW-DROP " level info']

    limits = cfg.limits
    public_chain = [
        "ip saddr @cdn_all accept",
        f"add @connlimit {{ ip saddr ct count over {limits.open_per_ip} }} jump limit_conn_drop",
        f"add @newconn {{ ip saddr limit rate over {limits.new_per_second}/second burst {limits.burst} packets }}"
        " jump limit_rate_drop",
        "accept",
    ]
    return (
        f"table inet {TABLE} {{\n"
        + "".join(sets)
        + _chain("input", rules)
        + _chain("public_tcp", public_chain)
        + _chain("limit_conn_drop", _log_drop("FW-LIMIT-CONN"))
        + _chain("limit_rate_drop", _log_drop("FW-LIMIT-RATE"))
        + _chain("scanner_drop", _log_drop("FW-SCANNER"))
        + "}\n"
    )


# --- bans ---------------------------------------------------------------------------------------


def read_set_elements(runner: Runner, set_name: str) -> list[tuple[str, int]]:
    """(ip, seconds left) for each element of a timeout set; empty when the table is absent."""
    elements: list[tuple[str, int]] = []
    for item in runner.nft_json(["list", "set", "inet", TABLE, set_name]):
        if "set" not in item:
            continue
        for element in _list(_dict(item["set"], "set").get("elem"), "elem"):
            if isinstance(element, str):
                elements.append((element, 0))
                continue
            inner = _dict(_dict(element, "elem").get("elem"), "elem.elem")
            expires = inner.get("expires")
            seconds = expires if isinstance(expires, int) and not isinstance(expires, bool) else 0
            elements.append((_str(inner.get("val"), "elem.val"), seconds))
    return elements


def add_bans(runner: Runner, set_name: str, bans: list[tuple[str, int]]) -> None:
    """Add (ip, seconds) to a ban set; 0 seconds means the set's own timeout."""
    if not bans:
        return
    parts = [f"{ip} timeout {seconds}s" if seconds > 0 else ip for ip, seconds in bans]
    runner.nft(f"add element inet {TABLE} {set_name} {{ {', '.join(parts)} }}\n")


# --- other firewalls ----------------------------------------------------------------------------


@dataclass(frozen=True)
class ForeignTable:
    family: str
    name: str
    container: bool


def foreign_tables(runner: Runner) -> list[ForeignTable]:
    chains: dict[tuple[str, str], list[str]] = {}
    tables: list[tuple[str, str]] = []
    for item in runner.nft_json(["list", "ruleset"]):
        if "table" in item:
            table = _dict(item["table"], "table")
            tables.append((_str(table.get("family"), "family"), _str(table.get("name"), "name")))
        elif "chain" in item:
            chain = _dict(item["chain"], "chain")
            key = (_str(chain.get("family"), "family"), _str(chain.get("table"), "table"))
            chains.setdefault(key, []).append(_str(chain.get("name"), "name"))
    result: list[ForeignTable] = []
    for family, name in tables:
        if (family, name) == ("inet", TABLE):
            continue
        words = [name.lower()] + [chain_name.lower() for chain_name in chains.get((family, name), [])]
        container = any(marker in word for word in words for marker in CONTAINER_MARKERS)
        result.append(ForeignTable(family=family, name=name, container=container))
    return result


@dataclass(frozen=True)
class UnitState:
    name: str
    enabled: bool
    active: bool
    package: str  # uninstalled after `yes`; "" for a hand-made unit and for nftables (this firewall needs it)


def unit_package(unit_file: str) -> str:
    """The package that installed a unit file (rpm on CentOS, dpkg on Ubuntu), or "" if none did."""
    if not unit_file:
        return ""
    rpm = host_run(["rpm", "-qf", "--queryformat", "%{NAME}", unit_file])
    if rpm.returncode == 0:
        return rpm.stdout.strip()
    # Ubuntu may record /lib/systemd/... while systemd reports /usr/lib/systemd/...; dpkg -S matches a substring.
    tail = unit_file[unit_file.find("/systemd/"):] if "/systemd/" in unit_file else unit_file
    dpkg = host_run(["dpkg", "-S", tail])
    for line in dpkg.stdout.splitlines() if dpkg.returncode == 0 else []:
        if not line.startswith("diversion"):
            return line.split(": ", 1)[0].strip()
    return ""


def other_firewall_units() -> list[UnitState]:
    """Firewall services other than this one, running or only installed; a `firewall.service` running this
    script is ours."""
    found: list[UnitState] = []
    for unit in OTHER_FIREWALL_UNITS:
        result = host_run(
            ["systemctl", "show", f"{unit}.service", "-p", "LoadState", "-p", "UnitFileState",
             "-p", "ActiveState", "-p", "ExecStart", "-p", "FragmentPath"]
        )
        props = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        if props.get("LoadState") != "loaded":
            continue
        if unit == "firewall" and str(BASE_DIR / "firewall.py") in props.get("ExecStart", ""):
            continue
        enabled = props.get("UnitFileState", "") in ("enabled", "enabled-runtime")
        active = props.get("ActiveState", "") in ("active", "activating", "reloading")
        package = unit_package(props.get("FragmentPath", ""))
        if package == "nftables":
            package = ""
        if enabled or active or package:
            found.append(UnitState(name=f"{unit}.service", enabled=enabled, active=active, package=package))
    return found


def legacy_iptables_rule_count() -> int:
    if not shutil.which("iptables-legacy-save"):
        return 0
    result = host_run(["iptables-legacy-save"])
    return sum(1 for line in result.stdout.splitlines() if line.startswith("-A "))


def remove_other_firewalls(runner: Runner) -> None:
    """Stop and disable other firewall services, uninstall their packages, clear legacy iptables, then delete
    the tables they left (last: a package's remove script may still touch iptables)."""
    if not runner.netns:
        units = other_firewall_units()
        for unit in units:
            host_run(["systemctl", "disable", "--now", "--no-block", unit.name])
            LOG.info("FW apply disabled-unit unit=%s", unit.name)
        for package in sorted({unit.package for unit in units if unit.package}):
            # One package, never its dependencies: `dnf remove iptables-nft` would also take nftables and podman.
            if host_run(["rpm", "-q", package]).returncode == 0:
                result = host_run(["rpm", "-e", package])
            else:
                result = host_run(["dpkg", "--purge", package])
            if result.returncode == 0:
                LOG.info("FW apply removed-package package=%s", package)
                print(f"Uninstalled {package}.")
            else:
                reason = (result.stderr.strip() or result.stdout.strip()).replace("\n", " ")
                LOG.warning("FW apply package-not-removed package=%s reason=%s", package, reason)
                print(f"Could not uninstall {package} (it stays disabled): {reason}")
        if legacy_iptables_rule_count():
            for args in (["-F"], ["-X"], ["-t", "nat", "-F"], ["-t", "mangle", "-F"], ["-P", "INPUT", "ACCEPT"]):
                host_run(["iptables-legacy", *args])
            LOG.info("FW apply cleared iptables-legacy rules")
    leftovers = [table for table in foreign_tables(runner) if not table.container]
    if leftovers:
        runner.nft("".join(f"delete table {t.family} {t.name}\n" for t in leftovers))
        LOG.info("FW apply deleted-tables tables=%s", ",".join(f"{t.family}/{t.name}" for t in leftovers))


# --- apply / disable ----------------------------------------------------------------------------


def wait_for_yes(seconds: int) -> bool:
    if not sys.stdin.isatty():
        print("No terminal to confirm on; rolling back. From systemd use: firewall.py apply --boot")
        return False
    print(f"\nRules loaded. Type 'yes' within {seconds} s to keep them (anything else, or silence, rolls back).")
    ready, _, _ = select.select([sys.stdin], [], [], seconds)
    return bool(ready) and sys.stdin.readline().strip().lower() == "yes"


def ssh_client_ip() -> str:
    parts = os.environ.get("SSH_CONNECTION", "").split()
    return parts[0] if parts else ""


def apply_problems(cfg: Config, lists: ProviderLists) -> list[str]:
    problems: list[str] = []
    for rule in cfg.ports:
        if rule.open == "cdn" and not any(lists.get(name) for name in rule.providers):
            problems.append(
                f"port {rule.port}/{rule.proto} is cdn-only but {', '.join(rule.providers)} have no list yet: "
                "it would be closed to everyone (run: firewall.py update)"
            )
    ssh_rule = next(rule for rule in cfg.ports if rule.port == cfg.ssh_port and rule.proto == "tcp")
    client = ssh_client_ip()
    if client and ssh_rule.open != "public" and ":" not in client:
        address = ipaddress.ip_address(client)
        allowed = [_ipv4_network(entry.ip, "trusted") for entry in cfg.trusted]
        allowed += [_ipv4_network(ip, "clients") for ip in ssh_rule.clients]
        for name in ssh_rule.providers:
            allowed += lists.get(name, [])
        if not any(address in network for network in allowed):
            problems.append(f"your SSH session comes from {client}, which port {cfg.ssh_port} would not allow")
    return problems


def cmd_apply(cfg: Config, runner: Runner, boot: bool) -> int:
    for entry in cfg.ignored_trusted:
        LOG.warning(
            "FW apply trusted-ignored ip=%s name=%s reason=internet address; add it to the clients of the ports it needs",
            entry.ip,
            entry.name,
        )
    lists = load_lists(cfg)
    problems = apply_problems(cfg, lists)
    if problems:
        for problem in problems:
            print(f"REFUSED: {problem}")
        LOG.error("FW apply refused problems=%d", len(problems))
        return 1

    previous = runner.run(["nft", "list", "table", "inet", TABLE], check=False)
    previous_table = previous.stdout if previous.returncode == 0 else ""
    saved_bans = {name: read_set_elements(runner, name) for name in ("scanners", "sshban")}
    tables = foreign_tables(runner)
    to_delete = [table for table in tables if not table.container]
    kept = [table for table in tables if table.container]
    deleted_texts = [runner.run(["nft", "list", "table", t.family, t.name]).stdout for t in to_delete]

    transaction = (
        f"table inet {TABLE}\ndelete table inet {TABLE}\n"
        + build_ruleset(cfg, lists)
        + "".join(f"delete table {t.family} {t.name}\n" for t in to_delete)
    )
    runner.nft(transaction, check_only=True)
    runner.nft(transaction)
    for name, bans in saved_bans.items():
        add_bans(runner, name, [(ip, seconds) for ip, seconds in bans if seconds > 0])
    LOG.info(
        "FW apply loaded ports=%d trusted=%d providers-with-list=%d deleted-tables=%s kept-container-tables=%s "
        "restored-bans=%d",
        len(cfg.ports),
        len(cfg.trusted),
        sum(1 for networks in lists.values() if networks),
        ",".join(f"{t.family}/{t.name}" for t in to_delete) or "-",
        ",".join(f"{t.family}/{t.name}" for t in kept) or "-",
        sum(len(bans) for bans in saved_bans.values()),
    )

    if not boot and not wait_for_yes(CONFIRM_SECONDS):
        rollback(runner, previous_table, deleted_texts)
        return 1

    remove_other_firewalls(runner)
    LOG.info("FW apply kept boot=%s", boot)
    print("Kept. This firewall is now the only one (container tables left alone).")
    return 0


def rollback(runner: Runner, previous_table: str, deleted_texts: list[str]) -> None:
    """Two steps, so a foreign table that cannot be re-created never keeps the new rules in place."""
    try:
        runner.nft(f"table inet {TABLE}\ndelete table inet {TABLE}\n{previous_table}")
    except RuntimeError as error:
        runner.nft(f"table inet {TABLE}\ndelete table inet {TABLE}\n")
        LOG.error("FW apply rollback previous-table-not-restored error=%s", error)
        print("Rolled back the new rules, but the previous firewall table could not be restored: host is OPEN.")
    for text in deleted_texts:
        try:
            runner.nft(text)
        except RuntimeError as error:
            LOG.error("FW apply rollback foreign-table-not-restored error=%s", error)
    LOG.warning("FW apply rolled-back")
    print("Rolled back.")


def cmd_disable(runner: Runner) -> int:
    if table_exists(runner):
        runner.nft(f"delete table inet {TABLE}\n")
    LOG.info("FW disable table-deleted")
    print("Firewall table removed. The host now accepts everything unless another firewall runs.")
    return 0


# --- update -------------------------------------------------------------------------------------


def refresh_sets(runner: Runner, cfg: Config, lists: ProviderLists) -> list[str]:
    """Replace provider set contents in the loaded table; returns providers whose set is missing (needs apply)."""
    if not table_exists(runner):
        return []
    existing = table_set_names(runner)
    missing = [p.name for p in cfg.providers if f"p_{p.name}" not in existing]
    script: list[str] = []
    all_networks: list[ipaddress.IPv4Network] = []
    for provider in cfg.providers:
        networks = lists.get(provider.name, [])
        all_networks.extend(networks)
        if provider.name in missing:
            continue
        script.append(f"flush set inet {TABLE} p_{provider.name}\n")
        if networks:
            script.append(f"add element inet {TABLE} p_{provider.name} {{ {', '.join(str(n) for n in networks)} }}\n")
    script.append(f"flush set inet {TABLE} cdn_all\n")
    merged = collapse(all_networks)
    if merged:
        script.append(f"add element inet {TABLE} cdn_all {{ {', '.join(str(n) for n in merged)} }}\n")
    runner.nft("".join(script))
    return missing


def cmd_update(cfg: Config, runner: Runner) -> int:
    """Take lists/ from the git remote when it has a newer commit, then load lists/ into the running sets.

    Only lists/ is taken, never the code: new code arrives when the reader installs again (`git pull`).
    "Newer" means commits ahead of HEAD, so lists generated here and not pushed yet are never overwritten.
    """
    old_lists = load_lists(cfg)
    git = ["git", "-C", str(BASE_DIR)]
    newer = "0"
    failed: subprocess.CompletedProcess[str] | None = None
    fetched = host_run([*git, "fetch", "--quiet"], timeout=GIT_TIMEOUT)
    if fetched.returncode != 0:
        failed = fetched
    else:
        ahead = host_run([*git, "rev-list", "--count", "HEAD..@{upstream}"])
        newer = ahead.stdout.strip()
        if ahead.returncode != 0:
            failed = ahead
        elif newer != "0":
            taken = host_run([*git, "checkout", "@{upstream}", "--", "lists"])
            if taken.returncode != 0:
                failed = taken
    if failed:
        lines = (failed.stderr or failed.stdout).strip().splitlines()
        reason = lines[0] if lines else f"git exited {failed.returncode}"
        print(f"git: could not take the latest lists ({reason}); the lists already here are loaded")
        LOG.error("FW update git=failed reason=%s", reason)
    elif newer == "0":
        print("git: lists/ is already the latest")
        LOG.info("FW update git=current")
    else:
        print(f"git: took lists/ from {newer} newer commit(s)")
        LOG.info("FW update git=taken newer_commits=%s", newer)

    lists = load_lists(cfg)
    for provider in cfg.providers:
        old, new = set(old_lists.get(provider.name, [])), set(lists.get(provider.name, []))
        print(f"  {provider.name:16} {len(new)} ranges (+{len(new - old)} -{len(old - new)})")
        LOG.info("FW update provider=%s ranges=%d added=%d removed=%d", provider.name, len(new), len(new - old), len(old - new))
    missing = refresh_sets(runner, cfg, lists)
    if missing:
        print(f"Loaded table has no set for {', '.join(missing)}: run firewall.py apply")
    return 1 if failed else 0


# --- ssh-ban ------------------------------------------------------------------------------------


def parse_ssh_failures(lines: list[str]) -> list[tuple[float, str]]:
    """(unix time, ip) per failed connection, from `journalctl -o short-unix` lines."""
    failures: list[tuple[float, str]] = []
    for line in lines:
        match = SSH_FAIL_RE.search(line)
        if not match:
            continue
        try:
            stamp = float(line.split(" ", 1)[0])
        except ValueError:
            continue
        failures.append((stamp, match.group(1)))
    return failures


def pick_ssh_bans(
    history: dict[str, list[float]],
    failures: list[tuple[float, str]],
    cfg: Config,
    protected: list[ipaddress.IPv4Network],
    now: float,
) -> tuple[list[str], dict[str, list[float]]]:
    """IPs to ban and the history still inside the window; trusted and provider IPs are never banned."""
    window = cfg.bans.ssh_within_minutes * 60
    merged: dict[str, list[float]] = {ip: list(stamps) for ip, stamps in history.items()}
    for stamp, ip in failures:
        merged.setdefault(ip, []).append(stamp)
    to_ban: list[str] = []
    remaining: dict[str, list[float]] = {}
    for ip, stamps in merged.items():
        recent = [stamp for stamp in stamps if stamp >= now - window]
        if not recent or any(ipaddress.ip_address(ip) in network for network in protected):
            continue
        if len(recent) >= cfg.bans.ssh_failures:
            to_ban.append(ip)
        else:
            remaining[ip] = recent
    return to_ban, remaining


def cmd_ssh_ban(cfg: Config, runner: Runner) -> int:
    STATE_DIR.mkdir(exist_ok=True)
    cursor = STATE_DIR / "sshd.cursor"
    history_path = STATE_DIR / "ssh-failures.json"
    # The OpenSSH unit is sshd.service on CentOS and ssh.service on Ubuntu.
    args = ["journalctl", "-u", "sshd", "-u", "ssh", "-o", "short-unix", "--no-pager", "-q", f"--cursor-file={cursor}"]
    if not cursor.exists():
        args += ["--since", f"-{cfg.bans.ssh_within_minutes}min"]
    lines = host_run(args).stdout.splitlines()
    failures = parse_ssh_failures(lines)

    history: dict[str, list[float]] = {}
    if history_path.exists():
        for ip, stamps in _dict(json.loads(history_path.read_text()), "ssh-failures.json").items():
            history[ip] = [float(s) for s in _list(stamps, ip) if isinstance(s, (int, float))]

    protected = [_ipv4_network(entry.ip, "trusted") for entry in cfg.trusted]
    for networks in load_lists(cfg).values():
        protected.extend(networks)
    to_ban, remaining = pick_ssh_bans(history, failures, cfg, protected, time.time())
    history_path.write_text(json.dumps(remaining))

    if to_ban and not table_exists(runner):
        LOG.warning("FW sshban not-applied would-ban=%d reason=firewall table not loaded", len(to_ban))
        return 0
    add_bans(runner, "sshban", [(ip, 0) for ip in to_ban])
    for ip in to_ban:
        LOG.info("FW sshban added ip=%s hours=%d", ip, cfg.bans.ssh_hours)
    LOG.info(
        "FW sshban run lines=%d failures=%d banned=%d watching=%d", len(lines), len(failures), len(to_ban), len(remaining)
    )
    return 0


# --- report -------------------------------------------------------------------------------------


def cmd_report(runner: Runner, hours: int) -> int:
    scanners = read_set_elements(runner, "scanners")
    sshban = read_set_elements(runner, "sshban")
    lines = host_run(["journalctl", "-k", "--since", f"-{hours}h", "-o", "cat", "--no-pager", "-q"]).stdout.splitlines()
    reasons: Counter[str] = Counter()
    sources: Counter[str] = Counter()
    ports: Counter[str] = Counter()
    for line in lines:
        match = re.search(r"(FW-[A-Z-]+) ", line)
        if not match:
            continue
        reasons[match.group(1)] += 1
        source = re.search(r"SRC=(\S+)", line)
        port = re.search(r"DPT=(\d+)", line)
        if source:
            sources[source.group(1)] += 1
        if port:
            ports[port.group(1)] += 1
    print(f"Firewall report, last {hours} h")
    print(f"  banned now: {len(scanners)} scanners, {len(sshban)} SSH brute force")
    print("  drops logged (the log is capped at 10 per second, so these are lower bounds):")
    for reason, count in reasons.most_common():
        print(f"    {reason:16} {count}")
    print("  top sources:  " + (", ".join(f"{ip} ({n})" for ip, n in sources.most_common(10)) or "-"))
    print("  top ports:    " + (", ".join(f"{port} ({n})" for port, n in ports.most_common(10)) or "-"))
    LOG.info("FW report hours=%d scanners=%d sshban=%d drops=%d", hours, len(scanners), len(sshban), sum(reasons.values()))
    return 0


# --- configure ----------------------------------------------------------------------------------


@dataclass
class PortInfo:
    proto: Proto
    port: int
    addresses: set[str] = field(default_factory=set)
    processes: dict[int, str] = field(default_factory=dict)
    unit: str = ""
    description: str = ""
    command: str = ""
    by_hand: bool = False
    helper: bool = False
    peers: list[ipaddress.IPv4Address] = field(default_factory=list)
    http: str = ""

    @property
    def outside(self) -> bool:
        return any(not (address.startswith("127.") or address == "[::1]") for address in self.addresses)


@dataclass(frozen=True)
class Advice:
    choice: Choice
    providers: tuple[str, ...]
    reason: str


def _systemctl_value(unit: str, prop: str) -> str:
    return host_run(["systemctl", "show", unit, "-p", prop, "--value"]).stdout.strip()


def _pid_unit(pid: int) -> str:
    try:
        lines = Path(f"/proc/{pid}/cgroup").read_text().strip().splitlines()
    except OSError:
        return ""
    return lines[-1].split(":", 2)[-1].rsplit("/", 1)[-1] if lines else ""


def _pid_command(pid: int) -> str:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        cwd = os.readlink(f"/proc/{pid}/cwd")
    except OSError:
        return ""
    command = raw.replace(b"\0", b" ").decode(errors="replace").strip()
    return f"{command} (in {cwd})"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> None:
        return None


def probe_http(port: int) -> str:
    """One GET / to 127.0.0.1: what a stranger would get. Read-only."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=context))
    for scheme in ("http", "https"):
        try:
            with opener.open(f"{scheme}://127.0.0.1:{port}/", timeout=2) as response:
                code = response.status
        except urllib.error.HTTPError as error:
            code = error.code
        except TimeoutError:
            return ""  # accepts the connection but stays silent: not a web server, HTTPS would only wait again
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError):
            continue
        if code == 200:
            return "answers WITHOUT login (200)"
        if code in (401, 403):
            return f"needs a login or key ({code})"
        if 300 <= code < 400:
            return f"redirects ({code}), usually to a login page"
        return f"answers {code}"
    return ""


def gather_ports() -> list[PortInfo]:
    ports: dict[tuple[str, int], PortInfo] = {}
    for line in host_run(["ss", "-tulnpH"]).stdout.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0] not in ("tcp", "udp"):
            continue
        address, _, port_text = fields[4].rpartition(":")
        if not port_text.isdigit():
            continue
        info = ports.setdefault((fields[0], int(port_text)), PortInfo(proto=_proto(fields[0]), port=int(port_text)))
        info.addresses.add(address.split("%", 1)[0])
        for name, pid in re.findall(r'\("([^"]+)",pid=(\d+)', " ".join(fields[6:])):
            info.processes[int(pid)] = name

    peers: dict[int, list[ipaddress.IPv4Address]] = {}
    for line in host_run(["ss", "-tnH", "state", "established"]).stdout.splitlines():
        fields = line.split()
        if len(fields) < 4 or not fields[2].rpartition(":")[2].isdigit():
            continue
        peer = fields[3].rpartition(":")[0].strip("[]").removeprefix("::ffff:")
        try:
            address = ipaddress.ip_address(peer)
        except ValueError:
            continue
        if isinstance(address, ipaddress.IPv4Address) and not address.is_loopback:
            peers.setdefault(int(fields[2].rpartition(":")[2]), []).append(address)

    for info in ports.values():
        info.peers = peers.get(info.port, []) if info.proto == "tcp" else []
        pid = min(info.processes) if info.processes else 0
        if pid:
            info.unit = _pid_unit(pid)
            info.by_hand = not info.unit.endswith(".service")
            if not info.by_hand:
                info.description = _systemctl_value(info.unit, "Description")
                main_pid = _systemctl_value(info.unit, "MainPID")
                info.helper = main_pid.isdigit() and int(main_pid) not in info.processes
            info.command = _pid_command(pid)
        if info.proto == "tcp" and info.outside and not info.helper:
            info.http = probe_http(info.port)
    return sorted(ports.values(), key=lambda p: (p.proto, p.port))


def _services_name(port: int, proto: str) -> str:
    try:
        return socket.getservbyport(port, proto)
    except OSError:
        return ""


def usage(info: PortInfo, rule: PortRule | None) -> str:
    if rule and rule.name:
        return rule.name
    if info.description:
        return info.description
    names = ", ".join(sorted(set(info.processes.values())))
    return _services_name(info.port, info.proto) or info.command or names or "?"


def _contains(networks: list[ipaddress.IPv4Network], address: ipaddress.IPv4Address) -> bool:
    return any(address in network for network in networks)


def advise(info: PortInfo, rule: PortRule | None, cfg: Config, lists: ProviderLists) -> Advice:
    """The recommendation rules, in order; every reason names the evidence it used."""
    known = [_ipv4_network(entry.ip, "trusted") for entry in cfg.trusted]
    known += [_ipv4_network(client, "clients") for client in (rule.clients if rule else ())]
    outside = [peer for peer in info.peers if not _contains(known, peer)]
    by_provider = {name: [p for p in outside if _contains(nets, p)] for name, nets in lists.items() if nets}
    strangers = [p for p in outside if not any(p in hits for hits in by_provider.values())]
    names = set(info.processes.values())

    if info.port == cfg.ssh_port or "sshd" in names:
        return Advice("public", (), "SSH; admins log in from addresses outside the trusted list, the SSH ban protects it")
    if info.helper:
        return Advice("block", (), f"internal helper port of {info.unit}, not its main process")
    if strangers and info.http.startswith("answers WITHOUT"):
        return Advice(
            "trusted", (), f"{len(strangers)} outside addresses use it, but it has no login: choose p only if intended"
        )
    if strangers:
        return Advice("public", (), f"{len(strangers)} connections from outside addresses right now")
    users = tuple(name for name, hits in by_provider.items() if hits)
    if users:
        return Advice("cdn", users, f"every outside connection comes from {', '.join(users)}")
    if info.peers:
        return Advice("trusted", (), "only trusted addresses and this port's named clients are connected")
    if info.by_hand:
        return Advice("block", (), "started by hand, nobody connected; likely a leftover")
    if info.proto == "udp":
        return Advice("block", (), "UDP with no evidence it must accept incoming traffic; replies still pass")
    if info.http.startswith("answers WITHOUT"):
        return Advice("trusted", (), "answers without login and nobody outside uses it")
    return Advice("trusted", (), "nobody outside uses it now; trusted keeps admin access")


def _describe(choice: Choice, providers: tuple[str, ...]) -> str:
    labels = {"public": "EVERYONE", "trusted": "OUR IPs ONLY", "cdn": "VIA CDN ONLY", "block": "CLOSED"}
    return labels[choice] + (f": {', '.join(providers)}" if providers else "")


def _ask(prompt: str, default: str) -> str:
    return input(prompt).strip().lower() or default


def _ask_providers(cfg: Config, lists: ProviderLists, port: int, suggested: tuple[str, ...]) -> tuple[str, ...]:
    print(f"    Which providers may reach {port}?")
    chosen: list[str] = []
    for provider in cfg.providers:
        networks = lists.get(provider.name, [])
        status = f"{len(networks)} ranges" if networks else "no list yet"
        default = "y" if provider.name in suggested else "n"
        hint = "[Y/n]" if default == "y" else "[y/N]"
        if _ask(f"      {provider.name:16} ({status:>12})  let in? {hint} > ", default).startswith("y"):
            chosen.append(provider.name)
    if chosen and not any(lists.get(name) for name in chosen):
        print("      ! none of these has a list yet: apply will refuse this port until one does (firewall.py update)")
    return tuple(chosen)


def _wrap_cell(text: str, width: int) -> list[str]:
    """Split text onto lines that fit `width`, breaking on spaces when possible — never a hard mid-word cut."""
    width = max(width, 8)
    text = " ".join(text.split())
    if len(text) <= width:
        return [text]
    lines: list[str] = []
    while text:
        if len(text) <= width:
            lines.append(text)
            break
        cut = text.rfind(" ", 0, width + 1)
        if cut < width // 2:
            cut = width
        lines.append(text[:cut].rstrip())
        text = text[cut:].lstrip()
    return lines or [""]


def _print_table(headers: tuple[str, ...], rows: list[tuple[str, ...]]) -> None:
    """Boxed table across the full terminal width; nothing is truncated.

    Spare width is shared equally by Description and Permission (or goes to the last column if neither
    exists). When the terminal is too narrow, the wider of the two shrinks first, so both wrap evenly.
    """
    if not rows:
        print("(none)")
        return
    term = max(shutil.get_terminal_size((100, 24)).columns, 60)
    widths = [max(len(header), *(len(row[i]) for row in rows)) for i, header in enumerate(headers)]
    # Each row is "│ " + cells joined by " │ " + " │".
    overflow = sum(widths) + 3 * len(headers) + 1 - term
    shrinkable = [headers.index(name) for name in ("Description", "Permission") if name in headers]
    while overflow > 0 and shrinkable:
        widest = max(shrinkable, key=lambda i: widths[i])
        if widths[widest] <= 16:
            break
        widths[widest] -= 1
        overflow -= 1
    if overflow < 0:
        takers = shrinkable or [len(headers) - 1]
        spare = -overflow
        for n, i in enumerate(takers):
            widths[i] += spare // len(takers) + (1 if n < spare % len(takers) else 0)

    def border(left: str, middle: str, right: str) -> None:
        print(left + middle.join("─" * (width + 2) for width in widths) + right)

    def emit(cells: tuple[str, ...]) -> None:
        wrapped = [_wrap_cell(cell, widths[i]) for i, cell in enumerate(cells)]
        for line_no in range(max(len(lines) for lines in wrapped)):
            pieces = [f"{lines[line_no] if line_no < len(lines) else '':<{widths[i]}}" for i, lines in enumerate(wrapped)]
            print("│ " + " │ ".join(pieces) + " │")

    border("┌", "┬", "┐")
    emit(headers)
    border("├", "┼", "┤")
    for row in rows:
        emit(row)
    border("└", "┴", "┘")


def _ask_choice(default: Choice, default_label: str, trusted_short: str, is_ssh: bool, listed: bool) -> Choice:
    """Permission menu for one port; asks again until the answer is one of the choices."""
    choices: dict[str, Choice] = {"p": "public", "t": "trusted", "c": "cdn", "b": "block"}
    print("────────────────────────────────────────────────────────")
    print("  Who may connect to this port?")
    print(f"    [Enter]  {default_label}")
    print("    [p]      EVERYONE        anyone on the internet")
    print(f"    [t]      {trusted_short}")
    print("    [c]      VIA CDN ONLY    only through a CDN, plus our IPs")
    print("    [b]      CLOSED          nobody from outside")
    print("────────────────────────────────────────────────────────")
    while True:
        letter = input("  > ").strip().lower()
        if not letter:
            return default
        if letter not in choices:
            print("  please press Enter, or type p, t, c or b")
            continue
        choice = choices[letter]
        if is_ssh and choice in ("cdn", "block"):
            print("  SSH must stay reachable, or apply would lock everyone out: choose p or t")
            continue
        if is_ssh and choice == "trusted":
            print("  warning: only OUR IPs can log in by SSH; apply refuses if your own session would be cut")
        if listed and choice == "block":
            print("  warning: once CLOSED, anyone who tries this port is banned for 48 h from every port")
            if _ask("  close it anyway? [y/N] > ", "n") != "y":
                continue
        return choice


def _trusted_short(trusted: list[TrustedEntry] | tuple[TrustedEntry, ...]) -> str:
    ips = [entry.ip for entry in trusted]
    if not ips:
        return "(none yet — use [t] on the main menu)"
    return ", ".join(ips[:3]) + (f", +{len(ips) - 3}" if len(ips) > 3 else "")


def _manage_trusted(trusted: list[TrustedEntry]) -> list[TrustedEntry]:
    """Whitelist submenu: add / delete / rename; [b] returns to the port table."""
    while True:
        print("\n── Trusted LAN ranges: 10.x, 172.16-31.x, 192.168.x only (reach every port, never banned) ──")
        if not trusted:
            print("  (none)")
        for index, entry in enumerate(trusted, start=1):
            print(f"  {index}. {entry.ip:<18} {entry.name or '(no name)'}")
        print("  [a] add   [d] delete number   [n] rename number   [b] back")
        raw = input("  > ").strip().lower()
        if raw in ("b", ""):
            return trusted
        if raw == "a":
            line = input("  IP-or-CIDR [name] > ").strip()
            if not line:
                continue
            ip, _, name = line.partition(" ")
            try:
                network = _ipv4_network(ip, "trusted")
            except ConfigError as error:
                print(f"  {error}")
                continue
            if not _is_lan(network):
                print(f"  {ip} is an internet address: trusted is for LAN ranges only — add it to the ports it needs")
                continue
            if any(entry.ip == ip for entry in trusted):
                print(f"  {ip} is already in the list")
                continue
            trusted.append(TrustedEntry(ip=ip, name=name.strip()))
            continue
        if raw in ("d", "n"):
            number = input("  number > ").strip()
            if not number.isdigit() or not 1 <= int(number) <= len(trusted):
                print("  no such number")
                continue
            index = int(number) - 1
            if raw == "d":
                removed = trusted.pop(index)
                print(f"  removed {removed.ip}")
                continue
            new_name = input(f"  new name for {trusted[index].ip} > ").strip()
            trusted[index] = TrustedEntry(ip=trusted[index].ip, name=new_name)
            continue
        print("  please type a, d, n or b")


def findings(cfg: Config, lists: ProviderLists, runner: Runner) -> list[str]:
    """Everything outside the port list that weakens the firewall, each with the fix."""
    found: list[str] = []
    wanted = {
        "net/ipv4/conf/all/accept_redirects": ("0", "a forged ICMP redirect could reroute traffic"),
        "net/ipv4/conf/default/accept_redirects": ("0", "same, for new interfaces"),
        "net/ipv4/conf/all/log_martians": ("1", "impossible source addresses are not logged"),
        "net/ipv4/tcp_syncookies": ("1", "no SYN-flood protection"),
        "net/ipv6/conf/all/disable_ipv6": ("1", "IPv6 is enabled; this firewall drops it, but it should stay off"),
        "net/ipv6/conf/default/disable_ipv6": ("1", "IPv6 is enabled on new interfaces"),
    }
    for key, (value, why) in wanted.items():
        path = Path("/proc/sys") / key
        name = key.replace("/", ".")
        if path.exists() and path.read_text().strip() != value:
            current = path.read_text().strip()
            found.append(f"sysctl {name} is {current} ({why}): add `{name} = {value}` to /etc/sysctl.conf, then `sysctl -p`")
    rp_filter = Path("/proc/sys/net/ipv4/conf/all/rp_filter")
    if rp_filter.exists() and rp_filter.read_text().strip() == "0":
        found.append(
            "sysctl net.ipv4.conf.all.rp_filter is 0 (forged source addresses accepted): "
            "add `net.ipv4.conf.all.rp_filter = 2` (loose, safe with VPNs) to /etc/sysctl.conf"
        )

    sshd = host_run(["sshd", "-T"]).stdout
    if re.search(r"^permitrootlogin yes$", sshd, re.M):
        found.append("sshd allows root login with a password: set `PermitRootLogin prohibit-password` in /etc/ssh/sshd_config")
    if re.search(r"^passwordauthentication yes$", sshd, re.M):
        found.append("sshd accepts passwords (brute-force target): set `PasswordAuthentication no` once keys work for every admin")

    for unit in other_firewall_units():
        state = " and ".join(word for word, on in (("enabled", unit.enabled), ("running", unit.active)) if on)
        removal = f" and uninstall {unit.package}" if unit.package else ""
        found.append(f"other firewall {unit.name} is {state or 'installed'}: apply will stop and disable it{removal}")
    for table in foreign_tables(runner):
        if table.container:
            found.append(f"nft table {table.family} {table.name} belongs to containers/VMs: apply leaves it alone")
        else:
            found.append(f"nft table {table.family} {table.name} belongs to another firewall: apply will delete it")
    if legacy_iptables_rule_count():
        found.append("iptables-legacy has rules: apply will clear them")

    count_path = Path("/proc/sys/net/netfilter/nf_conntrack_count")
    max_path = Path("/proc/sys/net/netfilter/nf_conntrack_max")
    if count_path.exists() and max_path.exists():
        count, maximum = int(count_path.read_text()), int(max_path.read_text())
        if count > maximum * 0.7:
            found.append(f"connection tracking is {count}/{maximum} full: raise net.netfilter.nf_conntrack_max")

    used = {name for rule in cfg.ports for name in rule.providers}
    no_list = [p.name for p in cfg.providers if not lists.get(p.name)]
    unused = [p.name for p in cfg.providers if p.name not in used]
    if no_list:
        found.append(f"providers with no list yet (generated at release by cidr_update.py): {', '.join(no_list)}")
    if unused:
        found.append(f"providers not used by any port: {', '.join(unused)}")
    return found


def render_config(cfg: Config) -> str:
    """firewall.yaml in the layout ARCHITECTURE.md documents; `configure` rewrites the file with this."""

    def text(value: str) -> str:
        return json.dumps(value)

    out = [
        "# firewall.yaml: what this host lets in. Written by `firewall.py configure`; edit by hand freely.",
        "# Layout and rules: .cursor/docs/ARCHITECTURE.md. Load it with: python3 firewall.py apply",
        "",
        f"ssh_port: {cfg.ssh_port}",
        "",
        "# Trusted LAN ranges reach every port and are never banned. Only 10.x, 172.16-31.x and 192.168.x are",
        "# loaded; an internet address here is ignored — put it in the clients of the ports it needs.",
        "trusted:",
    ]
    out += [f"  - {{ip: {text(e.ip)}, name: {text(e.name)}}}" for e in cfg.trusted] or ["  []"]
    out += [
        "",
        "# open: public (anyone) | trusted (trusted only) | cdn (only the listed providers, plus trusted).",
        "# clients: extra addresses allowed on that one port. A port not listed here is closed.",
        "ports:",
    ]
    for rule in cfg.ports:
        extra = f", providers: [{', '.join(rule.providers)}]" if rule.providers else ""
        extra += f", clients: [{', '.join(text(c) for c in rule.clients)}]" if rule.clients else ""
        out.append(f"  - {{port: {rule.port}, proto: {rule.proto}, open: {rule.open}{extra}, name: {text(rule.name)}}}")
    out += [
        "",
        "# Where cidr_update.py (release server only) gets each provider's IPs. source: url (public list) |",
        "# api (keys in config.yaml) | file (lists/<name>.txt written by hand, one CIDR per line).",
        "# Firewalls take lists/ from git with: python3 firewall.py update",
        "# wangsu = Wangsu / CDNetworks (one network; URL in config.yaml keys.wangsu.url).",
        "providers:",
    ]
    for p in cfg.providers:
        fields = [f"source: {p.source}"]
        if p.urls:
            fields.append(f"urls: [{', '.join(text(u) for u in p.urls)}]")
        if p.source == "api":
            fields.append(f"domains: [{', '.join(text(d) for d in p.domains)}]")
        if p.endpoint:
            fields.append(f"endpoint: {text(p.endpoint)}")
        out.append(f"  {p.name}: {{{', '.join(fields)}}}")
    limits, bans = cfg.limits, cfg.bans
    out += [
        "",
        "# Per source IP on public ports; trusted and provider IPs are exempt. Over the limit is dropped, not banned.",
        f"limits: {{new_per_second: {limits.new_per_second}, burst: {limits.burst}, open_per_ip: {limits.open_per_ip}}}",
        "",
        "ban:",
        f"  scanner: {{hours: {bans.scanner_hours}}}   # a NEW connection to a port not listed above",
        f"  ssh: {{failures: {bans.ssh_failures}, within_minutes: {bans.ssh_within_minutes}, hours: {bans.ssh_hours}}}",
        "",
    ]
    return "\n".join(out)


def cmd_configure(cfg: Config, runner: Runner) -> int:
    """Port-table menu: pick a number or N, manage trusted IPs, save. No forced walk."""
    interactive = sys.stdin.isatty()
    lists = load_lists(cfg)
    original_rules = {(rule.port, rule.proto): rule for rule in cfg.ports}
    new_rules: dict[tuple[int, str], PortRule] = dict(original_rules)
    trusted = list(cfg.trusted)
    infos = gather_ports()
    info_by_key = {(info.port, info.proto): info for info in infos if info.outside}
    loopback_only = sum(1 for info in infos if not info.outside)

    def current_cfg() -> Config:
        ordered = tuple(sorted(new_rules.values(), key=lambda r: (r.port != cfg.ssh_port, r.proto, r.port)))
        return Config(cfg.ssh_port, tuple(trusted), ordered, cfg.providers, cfg.limits, cfg.bans)

    def table_rows() -> list[tuple[tuple[int, str], PortInfo | None, PortRule | None, str, str, str]]:
        rows: list[tuple[tuple[int, str], PortInfo | None, PortRule | None, str, str, str]] = []
        for key in sorted(set(new_rules) | set(info_by_key), key=lambda item: (item[1], item[0])):
            info, rule = info_by_key.get(key), new_rules.get(key)
            name = usage(info, rule) if info else (rule.name if rule else "?")
            if rule:
                permission = _describe(rule.open, rule.providers)
                if rule.clients:
                    if rule.open == "trusted":
                        permission = "OUR IPs"
                    tagged = [
                        f"{'LAN' if _is_lan(ipaddress.IPv4Network(client, strict=False)) else 'PUBLIC'} {client}"
                        for client in rule.clients
                    ]
                    permission += f" + {', '.join(tagged)}"
            else:
                permission = "CLOSED — outsiders blocked"
            status = "listening" if info else "no listener"
            rows.append((key, info, rule, name, permission, status))
        return rows

    def print_table() -> None:
        ready = [f"{p.name} ({len(lists[p.name])})" for p in cfg.providers if lists.get(p.name)]
        empty = [p.name for p in cfg.providers if not lists.get(p.name)]
        inner = max(shutil.get_terminal_size((100, 24)).columns, 60) - 2
        print("\n╔" + "═" * inner + "╗")
        print("║" + f" FIREWALL CONFIGURE · {socket.gethostname()}".ljust(inner) + "║")
        print("╚" + "═" * inner + "╝")
        print(f" CDN lists ready : {' · '.join(ready) or 'none'}")
        if empty:
            print(f" CDN lists empty : {' · '.join(empty)}")
        if loopback_only:
            print(f" Local-only      : {loopback_only} ports on 127.0.0.1 (not reachable from outside, not shown)")
        print()
        table: list[tuple[str, ...]] = []
        for index, (key, _info, _rule, name, permission, status) in enumerate(table_rows(), start=1):
            table.append((str(index), f"{key[0]}/{key[1]}", name, permission, status))
        _print_table(("#", "Port", "Description", "Permission", "Status"), table)
        if trusted:
            _print_table(
                ("#", "Trusted LAN range", "Name"),
                [(str(index), entry.ip, entry.name or "(no name)") for index, entry in enumerate(trusted, start=1)],
            )
        else:
            print(" Trusted LAN ranges: none — add with [t]")
        for entry in cfg.ignored_trusted:
            print(
                f" IGNORED trusted {entry.ip} {entry.name}: internet address, reaches only public ports"
                " — add it to the ports it needs; save removes it from trusted"
            )
        print(" [number] edit port   [N] new port   [t] trusted LAN   [f] findings")
        print(" [s] save only        [a] save and apply               [q] quit")

    def edit_port(key: tuple[int, str], info: PortInfo | None, rule: PortRule | None, name: str) -> None:
        port, proto = key
        live = current_cfg()
        if info:
            advice = advise(info, rule, live, lists)
            processes = ", ".join(sorted(set(info.processes.values()))) or "?"
            print(f"\n── {port}/{proto}  {name} ──")
            print(
                f"  Program      {processes} · {info.unit or 'started by hand'}"
                f" · outside now: {len(info.peers)}" + (f" · {info.http}" if info.http else "")
            )
            if info.by_hand and info.command:
                print(f"  Command      {info.command}")
        else:
            advice = Advice(
                rule.open if rule else "block",
                rule.providers if rule else (),
                "nothing listens now; keeping it listed means a visitor is not banned",
            )
            print(f"\n── {port}/{proto}  {name} ──")
            print("  Program      (nothing listens on it now)")
        today = _describe(rule.open, rule.providers) if rule else "CLOSED — outsiders blocked"
        if rule and rule.clients:
            today += f" (also allowed: {', '.join(rule.clients)})"
        print(f"  Today        {today}")
        print(f"  Advice       {_describe(advice.choice, advice.providers)} ({advice.reason})")
        if info and advice.choice in ("trusted", "block") and info.addresses & {"0.0.0.0", "*", "[::]"}:
            print("  Tip          bind to 127.0.0.1 if outside access is not needed")
        if rule:
            default: Choice = rule.open
            default_label = f"keep {_describe(rule.open, rule.providers)}"
        else:
            default = advice.choice
            default_label = f"recommended: {_describe(advice.choice, advice.providers)}"
        choice = _ask_choice(
            default, default_label, _trusted_short(trusted), port == cfg.ssh_port, rule is not None
        )
        providers: tuple[str, ...] = ()
        if choice == "cdn":
            suggested = rule.providers if rule and rule.providers else advice.providers
            providers = _ask_providers(cfg, lists, port, suggested)
            if not providers:
                print(f"  no provider chosen: keeping {default_label.removeprefix('keep ')}")
                choice = default
                providers = rule.providers if rule else advice.providers
        if choice == "block":
            new_rules.pop(key, None)
            return
        clients = rule.clients if rule else ()
        extra = input("  Extra IP/CIDR for this port only, several separated by spaces (Enter = keep/none) > ").split()
        try:
            for ip in extra:
                _ipv4_network(ip, f"ports[{port}].clients")
            clients = tuple(dict.fromkeys((*clients, *extra)))
        except ConfigError as error:
            print(f"  {error} (clients unchanged)")
        new_rules[key] = PortRule(
            port=port,
            proto=_proto(proto),
            open=_access(choice),
            name=name,
            providers=providers if choice == "cdn" else (),
            clients=clients,
        )

    def add_port() -> None:
        raw_port = input("  port number > ").strip()
        if not raw_port.isdigit() or not 1 <= int(raw_port) <= 65535:
            print("  need a port from 1 to 65535")
            return
        port = int(raw_port)
        raw_proto = input("  proto tcp/udp [tcp] > ").strip().lower() or "tcp"
        if raw_proto not in ("tcp", "udp"):
            print("  proto must be tcp or udp")
            return
        key = (port, raw_proto)
        if key in new_rules:
            print(f"  {port}/{raw_proto} is already in the list — pick its number to edit")
            return
        name = input("  description (optional) > ").strip() or (
            usage(info_by_key[key], None) if key in info_by_key else f"port {port}"
        )
        info = info_by_key.get(key)
        advice = advise(info, None, current_cfg(), lists) if info else Advice("trusted", (), "new port")
        choice = _ask_choice(
            advice.choice,
            f"recommended: {_describe(advice.choice, advice.providers)}",
            _trusted_short(trusted),
            port == cfg.ssh_port,
            False,
        )
        providers: tuple[str, ...] = ()
        if choice == "cdn":
            providers = _ask_providers(cfg, lists, port, advice.providers)
            if not providers:
                print("  no provider chosen: not added")
                return
        if choice == "block":
            print("  CLOSED with nothing to remove: not added")
            return
        extra = input("  Extra IP/CIDR for this port only, several separated by spaces (Enter = none) > ").split()
        try:
            for ip in extra:
                _ipv4_network(ip, f"ports[{port}].clients")
        except ConfigError as error:
            print(f"  {error} (not added)")
            return
        clients = tuple(dict.fromkeys(extra))
        new_rules[key] = PortRule(
            port=port,
            proto=_proto(raw_proto),
            open=_access(choice),
            name=name,
            providers=providers,
            clients=clients,
        )

    baseline_rules = dict(original_rules)
    baseline_trusted = list(cfg.trusted)

    def change_lines() -> list[str]:
        lines: list[str] = []
        if tuple(trusted) != tuple(baseline_trusted):
            before = ", ".join(e.ip for e in baseline_trusted) or "(none)"
            after = ", ".join(e.ip for e in trusted) or "(none)"
            lines.append(f"  trusted  {before} → {after}")
        for key in sorted(set(baseline_rules) | set(new_rules)):
            before, after = baseline_rules.get(key), new_rules.get(key)
            if before == after:
                continue
            old = _describe(before.open, before.providers) if before else "CLOSED"
            new = _describe(after.open, after.providers) if after else "CLOSED"
            lines.append(f"  {key[0]}/{key[1]}  {old} → {new}")
        return lines

    def save(*, for_apply: bool = False) -> bool:
        changes = change_lines()
        if not changes:
            print("No changes to write.")
            return False
        print("\nChanges to firewall.yaml:\n" + "\n".join(changes))
        if not _ask("Write firewall.yaml? (old one kept as firewall.yaml.bak) [y/N] > ", "n").startswith("y"):
            print("Nothing written.")
            return False
        updated = current_cfg()
        parse_config(yaml.safe_load(render_config(updated)))
        if CONFIG_PATH.exists():
            shutil.copy2(CONFIG_PATH, CONFIG_PATH.with_suffix(".yaml.bak"))
        CONFIG_PATH.write_text(render_config(updated))
        LOG.info("FW configure wrote file=%s changes=%d", CONFIG_PATH, len(changes))
        baseline_rules.clear()
        baseline_rules.update(new_rules)
        baseline_trusted[:] = list(trusted)
        if for_apply:
            print("Saved.")
        else:
            print("Saved. Press [a] to apply, or run: python3 firewall.py apply")
        return True

    if not interactive:
        print_table()
        print("\nFindings:")
        for line in findings(current_cfg(), lists, runner) or ["none"]:
            print(f"  - {line}")
        print("\n(No terminal: table only, nothing written.)")
        return 0

    while True:
        print_table()
        raw = input("\n> ").strip()
        low = raw.lower()
        if low == "q":
            if change_lines():
                print("Quit. Unsaved changes discarded.")
            else:
                print("Quit.")
            return 0
        if low == "s":
            save()
            continue
        if low == "a":
            if change_lines():
                if not save(for_apply=True):
                    continue
            else:
                print("No file changes; applying the current firewall.yaml.")
            if cmd_apply(load_config(CONFIG_PATH), runner, boot=False) == 0:
                return 0
            print("Apply was not kept. You are still in the menu.")
            continue
        if low == "t":
            trusted = _manage_trusted(trusted)
            continue
        if low == "f":
            print("\nFindings:")
            for line in findings(current_cfg(), lists, runner) or ["none"]:
                print(f"  - {line}")
            input("\n  Enter to continue > ")
            continue
        if low == "n":
            add_port()
            continue
        if raw.isdigit():
            rows = table_rows()
            index = int(raw)
            if not 1 <= index <= len(rows):
                print("  no such number")
                continue
            key, info, rule, name, _permission, _status = rows[index - 1]
            edit_port(key, info, rule, name)
            continue
        print("  type a row number, or N, t, f, s, a, q")


# --- install ------------------------------------------------------------------------------------


def sshd_listen_port() -> int:
    """Effective SSH listen port from `sshd -T` (sshd_config). Never guesses 22."""
    result = host_run(["sshd", "-T"])
    if result.returncode != 0:
        raise ConfigError(
            f"sshd -T failed (exit {result.returncode}): cannot learn the SSH port — "
            "fix sshd / sshd_config, then run install again"
        )
    found = re.search(r"^port (\d+)$", result.stdout, re.M)
    if not found:
        raise ConfigError(
            "sshd -T did not report `port N`: cannot learn the SSH port — fix sshd_config, then run install again"
        )
    return int(found.group(1))


def ensure_ssh_public(cfg: Config, ssh_port: int) -> Config:
    """Guarantee ssh_port is listed as public TCP (EVERYONE). Install must not lock SSH out."""
    ports: list[PortRule] = []
    seen = False
    for rule in cfg.ports:
        if rule.port == ssh_port and rule.proto == "tcp":
            ports.append(
                PortRule(
                    port=ssh_port,
                    proto="tcp",
                    open="public",
                    name=rule.name or "SSH",
                    providers=(),
                    clients=rule.clients,
                )
            )
            seen = True
        else:
            ports.append(rule)
    if not seen:
        ports.insert(0, PortRule(port=ssh_port, proto="tcp", open="public", name="SSH"))
    ordered = tuple(sorted(ports, key=lambda r: (r.port != ssh_port, r.proto, r.port)))
    return Config(ssh_port, cfg.trusted, ordered, cfg.providers, cfg.limits, cfg.bans, cfg.ignored_trusted)


def cmd_install(runner: Runner) -> int:
    """First install or re-install: SSH from sshd -T always public, optional configure, apply, units.

    Nothing is removed and no unit is installed unless the reader types `yes` at apply.
    """
    others = [f"{u.name} (uninstall {u.package})" if u.package else u.name for u in other_firewall_units()]
    others += [f"nft table {t.family} {t.name}" for t in foreign_tables(runner) if not t.container]
    if legacy_iptables_rule_count():
        others.append("iptables-legacy rules")
    print(f"Other firewalls here (removed only after you type yes at apply): {', '.join(others) or 'none'}")

    try:
        ssh_port = sshd_listen_port()
    except ConfigError as error:
        print(error)
        LOG.info("FW install stopped reason=sshd port unknown")
        return 1

    if CONFIG_PATH.exists():
        print(f"Keeping this server's {CONFIG_PATH}")
    else:
        example = load_config(EXAMPLE_PATH)
        print(f"\nNew {CONFIG_PATH.name}: SSH port {ssh_port} (from sshd -T), EVERYONE — no guessing 22.")
        cfg = Config(
            ssh_port=ssh_port,
            trusted=(),
            ports=(PortRule(port=ssh_port, proto="tcp", open="public", name="SSH"),),
            providers=example.providers,
            limits=example.limits,
            bans=example.bans,
        )
        CONFIG_PATH.write_text(render_config(cfg))
        LOG.info("FW install created file=%s ssh_port=%d trusted=0", CONFIG_PATH, ssh_port)

    if sys.stdin.isatty():
        if _ask("Open configure menu now? [y/N] > ", "n").startswith("y"):
            if cmd_configure(load_config(CONFIG_PATH), runner) != 0:
                return 1
    else:
        print("(No terminal: skipping configure.)")

    before = load_config(CONFIG_PATH)
    cfg = ensure_ssh_public(before, ssh_port)
    if cfg != before:
        CONFIG_PATH.write_text(render_config(cfg))
        LOG.info("FW install ensured ssh_port=%d public", ssh_port)
        print(f"SSH port {ssh_port} set to EVERYONE (from sshd -T).")
    else:
        print(f"SSH port {ssh_port} (from sshd -T) is EVERYONE — will stay reachable.")

    if cmd_apply(cfg, runner, boot=False) != 0:
        print("Not kept: no service installed. Run python3 firewall.py install again when ready.")
        LOG.info("FW install stopped reason=apply not kept")
        return 1
    if runner.netns:
        print("Test namespace: systemd units not installed.")
        return 0

    for unit in other_firewall_units():
        if unit.active:
            host_run(["systemctl", "stop", unit.name])
    units = sorted(path.name for path in (BASE_DIR / "systemd").iterdir())
    for name in units:
        shutil.copy(BASE_DIR / "systemd" / name, UNITS_DIR / name)
    host_run(["systemctl", "daemon-reload"])
    host_run(["systemctl", "enable", "--now", "firewall.service"])
    host_run(["systemctl", "enable", "--now", "firewall-sshban.timer", "firewall-update.timer"])
    print("\nServices:")
    for name in ("firewall.service", "firewall-sshban.timer", "firewall-update.timer"):
        enabled = host_run(["systemctl", "is-enabled", name]).stdout.strip()
        active = host_run(["systemctl", "is-active", name]).stdout.strip()
        print(f"  {name:24} {enabled}, {active}")
    LOG.info("FW install done units=%d ssh_port=%d", len(units), ssh_port)
    print("\nDone. CDN lists update daily at 04:00 from git; new versions: git pull --ff-only && python3 firewall.py apply")
    return 0


# --- main ---------------------------------------------------------------------------------------


def main(argv: list[str]) -> int:
    logging.basicConfig(format="%(message)s", level=logging.INFO, stream=sys.stderr)
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--netns", default="", help="run nft inside this network namespace (testing only)")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("configure", help="port-table menu: edit ports and trusted IPs, write firewall.yaml")
    apply_parser = commands.add_parser("apply", help="load the rules; roll back after 60 s unless confirmed")
    apply_parser.add_argument("--boot", action="store_true", help="no confirmation (used by firewall.service)")
    commands.add_parser("disable", help="remove this firewall's rules")
    commands.add_parser("update", help="take the latest lists/ from git and load them")
    commands.add_parser("ssh-ban", help="ban IPs with repeated failed SSH logins")
    report_parser = commands.add_parser("report", help="drops and bans")
    report_parser.add_argument("--hours", type=int, default=24)
    commands.add_parser("install", help="first install or re-install: firewall.yaml, configure, apply, services")
    args = parser.parse_args(argv)

    if os.geteuid() != 0:
        print("Run as root: nft, ss -p and journalctl need it.")
        return 1
    runner = Runner(netns=args.netns)
    try:
        if args.command == "disable":
            return cmd_disable(runner)
        if args.command == "report":
            return cmd_report(runner, args.hours)
        if args.command == "install":
            return cmd_install(runner)
        cfg = load_config()
        if args.command == "configure":
            return cmd_configure(cfg, runner)
        if args.command == "apply":
            return cmd_apply(cfg, runner, args.boot)
        if args.command == "update":
            return cmd_update(cfg, runner)
        return cmd_ssh_ban(cfg, runner)
    except ConfigError as error:
        print(f"Config error: {error}")
        LOG.error("FW config-error error=%s", error)
        return 2
    except RuntimeError as error:
        print(f"Error: {error}")
        LOG.error("FW error command=%s error=%s", args.command, error)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
