#!/usr/bin/env python3
"""Proxmark3 helper for macOS.

This script wraps the RRG/Iceman Proxmark3 tooling with dependency checks,
source synchronization, diagnostics, firmware flashing, and guided workflows for
owned/authorized test cards.
"""

from __future__ import annotations

import argparse
import datetime as dt
import glob
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence


APP_NAME = "pm3mini"
UPSTREAM_URL = "https://github.com/RfidResearchGroup/proxmark3.git"
UPSTREAM_MATCH = "rfidresearchgroup/proxmark3"
BREW_FORMULA = "rfidresearchgroup/proxmark3/proxmark3"
BREW_TAP = "rfidresearchgroup/proxmark3"
DEFAULT_FLASH_START = 0x00100000
DEFAULT_FLASH_WINDOW_END = 0x00200000
DESTRUCTIVE_CONFIRM = {
    "flash firmware": "FLASH",
    "write tag": "WRITE",
    "wipe tag": "WIPE",
    "restore tag": "RESTORE",
}


@dataclass(frozen=True)
class FirmwareBundle:
    name: str
    bootrom: Path
    fullimage: Path
    source: str
    version: str = "unknown"
    profile: str = "unknown"


@dataclass(frozen=True)
class HardwareProfile:
    name: str
    platform: str
    flash_start: int | None = None
    flash_end: int | None = None
    confidence: str = "low"
    evidence: str = "not detected"

    @property
    def flash_size_kb(self) -> int | None:
        if self.flash_start is None or self.flash_end is None:
            return None
        return (self.flash_end - self.flash_start) // 1024


@dataclass(frozen=True)
class FirmwareProfile:
    key: str
    label: str
    description: str
    make_args: tuple[str, ...]


@dataclass(frozen=True)
class Pm3CommandResult:
    command: str
    port: str | None
    stdout: str
    stderr: str
    returncode: int
    log_file: Path | None
    status: str
    next_action: str


@dataclass(frozen=True)
class CardScanResult:
    status: str
    family: str = "unknown"
    protocol: str = "unknown"
    uid: str | None = None
    mifare_size: str | None = None
    card_id: str | None = None
    raw: str | None = None
    facility_code: str | None = None
    card_number: str | None = None
    format_length: str | None = None
    magic: str | None = None
    prng: str | None = None
    clone_hint: str = "No clone workflow selected."


GENERIC_256_LF_ARGS = (
    "PLATFORM=PM3GENERIC",
    "PLATFORM_SIZE=256",
    "STANDALONE=",
    "SKIP_HF=1",
    "SKIP_HITAG=1",
    "SKIP_EM4x50=1",
    "SKIP_EM4x70=1",
    "SKIP_ZX8211=1",
    "SKIP_ISO15693=1",
    "SKIP_LEGICRF=1",
    "SKIP_ISO14443b=1",
    "SKIP_ISO14443a=1",
    "SKIP_ICLASS=1",
    "SKIP_SEOS=1",
    "SKIP_FELICA=1",
    "SKIP_HFSNIFF=1",
    "SKIP_HFPLOT=1",
    "SKIP_NFCBARCODE=1",
)


GENERIC_256_HF_MF_ARGS = (
    "PLATFORM=PM3GENERIC",
    "PLATFORM_SIZE=256",
    "STANDALONE=",
    "SKIP_LF=1",
    "SKIP_HITAG=1",
    "SKIP_EM4x50=1",
    "SKIP_EM4x70=1",
    "SKIP_ZX8211=1",
    "SKIP_ISO15693=1",
    "SKIP_LEGICRF=1",
    "SKIP_ISO14443b=1",
    "SKIP_ICLASS=1",
    "SKIP_SEOS=1",
    "SKIP_FELICA=1",
    "SKIP_HFSNIFF=1",
    "SKIP_HFPLOT=1",
    "SKIP_NFCBARCODE=1",
)


FIRMWARE_PROFILES = {
    "generic-256-lf": FirmwareProfile(
        key="generic-256-lf",
        label="Generic 256 KB LF",
        description="PM3 generic 256 KB image for LF identify/clone work.",
        make_args=GENERIC_256_LF_ARGS,
    ),
    "generic-256-hf-mf": FirmwareProfile(
        key="generic-256-hf-mf",
        label="Generic 256 KB HF MIFARE",
        description="PM3 generic 256 KB image for ISO14443A/MIFARE work.",
        make_args=GENERIC_256_HF_MF_ARGS,
    ),
}


class CommandError(RuntimeError):
    """Raised when a command fails and the caller asked to enforce success."""


class Runner:
    def __init__(self, workspace: Path, dry_run: bool = False, yes: bool = False) -> None:
        self.workspace = workspace
        self.data_dir = workspace / "data"
        if not dry_run:
            try:
                self.data_dir.mkdir(parents=True, exist_ok=True)
            except OSError:
                self.data_dir = Path.home() / ".pm3mini" / workspace.name
                self.data_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir = self.data_dir / "logs"
        self.dry_run = dry_run
        self.yes = yes
        self.log_file = self._create_log_file()

    def _create_log_file(self) -> Path:
        if self.dry_run:
            return self.workspace / "data" / "logs" / "dry-run.log"
        try:
            self.logs_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            self.data_dir = Path.home() / ".pm3mini" / self.workspace.name
            self.logs_dir = self.data_dir / "logs"
            self.logs_dir.mkdir(parents=True, exist_ok=True)
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        return self.logs_dir / f"{APP_NAME}-{stamp}.log"

    def log(self, message: str) -> None:
        line = f"[{dt.datetime.now().isoformat(timespec='seconds')}] {message}"
        if not self.dry_run:
            with self.log_file.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")

    def print(self, message: str = "") -> None:
        print(message)
        self.log(message)

    def command_text(self, cmd: Sequence[str] | str) -> str:
        if isinstance(cmd, str):
            return cmd
        return " ".join(subprocess.list2cmdline([part]) for part in cmd)

    def confirm_destructive(self, action: str) -> bool:
        expected = DESTRUCTIVE_CONFIRM[action]
        if self.yes:
            self.print(f"[confirm] --yes supplied for {action}.")
            return True
        prompt = (
            f"This will {action}. Type {expected} to continue, "
            "or press Enter to cancel: "
        )
        answer = input(prompt).strip()
        allowed = answer == expected
        self.log(f"destructive confirmation for {action}: {'accepted' if allowed else 'cancelled'}")
        if not allowed:
            self.print("Cancelled.")
        return allowed

    def run(
        self,
        cmd: Sequence[str] | str,
        *,
        cwd: Path | None = None,
        capture: bool = False,
        check: bool = False,
        timeout: int | None = None,
        shell: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        cwd = cwd or self.workspace
        command_display = self.command_text(cmd)
        self.print(f"$ {command_display}")
        if self.dry_run:
            return subprocess.CompletedProcess(cmd, 0, "", "")

        try:
            env = os.environ.copy()
            env["PATH"] = "/opt/homebrew/bin:/usr/local/bin:" + env.get("PATH", "")
            completed = subprocess.run(
                cmd,
                cwd=str(cwd),
                env=env,
                text=True,
                capture_output=capture,
                timeout=timeout,
                shell=shell,
            )
        except subprocess.TimeoutExpired as exc:
            self.log(f"timeout after {timeout}s: {command_display}")
            raise CommandError(f"Command timed out: {command_display}") from exc

        if capture:
            if completed.stdout:
                self.log(completed.stdout.rstrip())
            if completed.stderr:
                self.log(completed.stderr.rstrip())

        if check and completed.returncode != 0:
            raise CommandError(f"Command failed ({completed.returncode}): {command_display}")
        return completed


def workspace_default() -> Path:
    return Path(__file__).resolve().parent


def which(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for prefix in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"]:
        candidate = Path(prefix) / name
        if candidate.exists() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def ask_yes_no(question: str, default: bool = False) -> bool:
    suffix = "Y/n" if default else "y/N"
    answer = input(f"{question} [{suffix}] ").strip().lower()
    if not answer:
        return default
    return answer in {"y", "yes"}


def validate_macos(runner: Runner) -> None:
    if platform.system() != "Darwin":
        runner.print("Warning: this helper is designed for macOS. Some install steps may not work here.")


def ensure_homebrew(runner: Runner, autonomous: bool) -> bool:
    if which("brew"):
        return True
    runner.print("Homebrew is missing.")
    if not autonomous and not runner.yes:
        if not ask_yes_no("Install Homebrew using the official installer?"):
            return False
    runner.run(
        [
            "/bin/bash",
            "-c",
            "curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh | /bin/bash",
        ],
        check=True,
    )
    return which("brew") is not None or runner.dry_run


def ensure_xcode_cli(runner: Runner, autonomous: bool) -> bool:
    result = runner.run(["xcode-select", "-p"], capture=True)
    if result.returncode == 0:
        return True
    runner.print("Xcode Command Line Tools are missing.")
    runner.run(["xcode-select", "--install"])
    runner.print("macOS opened the Command Line Tools installer. Finish it, then rerun this app.")
    return False


def brew_install_if_missing(runner: Runner, command: str, package: str) -> None:
    if which(command):
        return
    runner.run(["brew", "install", package], check=True)


def install_tools(runner: Runner, autonomous: bool, skip_upgrade: bool = False) -> None:
    validate_macos(runner)
    if not ensure_homebrew(runner, autonomous):
        runner.print("Cannot install dependencies without Homebrew.")
        return
    if not ensure_xcode_cli(runner, autonomous):
        return

    brew_install_if_missing(runner, "git", "git")
    brew_install_if_missing(runner, "python3", "python")

    runner.run(["brew", "tap", BREW_TAP], check=False)
    if which("proxmark3") and which("pm3"):
        runner.print("Proxmark3 tools are installed.")
        if not skip_upgrade:
            runner.run(["brew", "upgrade", BREW_FORMULA], check=False)
    else:
        runner.run(["brew", "install", BREW_FORMULA], check=True)

    required = ["proxmark3", "pm3", "pm3-flash-all", "pm3-flash-bootrom", "pm3-flash-fullimage"]
    missing = [tool for tool in required if not which(tool)]
    if missing:
        runner.print(f"Missing after install attempt: {', '.join(missing)}")
    else:
        runner.print("Dependency check complete.")


def sha256_short(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()[:16]


def firmware_profile_hash(profile: FirmwareProfile) -> str:
    encoded = "\n".join(profile.make_args).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def read_json_file(path: Path) -> dict[str, object]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def command_catalog(workspace: Path) -> dict[str, dict[str, object]]:
    catalog_path = workspace / "vendor" / "proxmark3" / "doc" / "commands.json"
    data = read_json_file(catalog_path)
    catalog: dict[str, dict[str, object]] = {}

    def walk(value: object) -> None:
        if isinstance(value, dict):
            command = value.get("command")
            if isinstance(command, str):
                catalog[command] = value
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(data)
    return catalog


def command_usage(workspace: Path, command: str) -> str:
    entry = command_catalog(workspace).get(command, {})
    usage = entry.get("usage")
    description = entry.get("description")
    if isinstance(usage, str) and isinstance(description, str):
        return f"{usage} — {description}"
    if isinstance(usage, str):
        return usage
    return command


def write_profile_metadata(out_dir: Path, profile: FirmwareProfile, source_ref: str) -> None:
    metadata = {
        "profile": profile.key,
        "label": profile.label,
        "source_ref": source_ref,
        "make_args": list(profile.make_args),
        "make_args_sha256": firmware_profile_hash(profile),
        "created_at": dt.datetime.now().isoformat(timespec="seconds"),
    }
    (out_dir / "profile.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")


def profile_metadata_matches(profile_dir: Path, profile: FirmwareProfile, source_ref: str) -> bool:
    metadata = read_json_file(profile_dir / "profile.json")
    return (
        metadata.get("profile") == profile.key
        and metadata.get("source_ref") == source_ref
        and metadata.get("make_args_sha256") == firmware_profile_hash(profile)
    )


def parse_int(value: str) -> int:
    return int(value, 16) if value.lower().startswith("0x") else int(value)


def first_regex(patterns: Sequence[str], text: str, flags: int = re.IGNORECASE) -> str | None:
    for pattern in patterns:
        match = re.search(pattern, text, flags)
        if match:
            return match.group(1).replace(" ", "").upper()
    return None


def first_decimal(patterns: Sequence[str], text: str) -> str | None:
    value = first_regex(patterns, text)
    return str(int(value)) if value and value.isdecimal() else value


def detect_mifare_size_option(output: str) -> str | None:
    lower = output.lower()
    if "mifare classic mini" in lower or re.search(r"\bmini\b|\bs20\b", lower):
        return "--mini"
    if "mifare classic 4k" in lower or re.search(r"\b4k\b|\bs70\b", lower):
        return "--4k"
    if "mifare classic 2k" in lower or re.search(r"\b2k\b", lower):
        return "--2k"
    if "mifare classic 1k" in lower or re.search(r"\b1k\b|\bs50\b", lower):
        return "--1k"
    return None


def parse_session_log_path(text: str) -> Path | None:
    match = re.search(r"Session log\s+(.+?)(?:\r?\n|$)", text)
    if not match:
        return None
    return Path(match.group(1).strip())


def classify_pm3_output(command: str, output: str, returncode: int) -> tuple[str, str]:
    lower = output.lower()
    if "no port found" in lower or "no proxmark3 serial ports detected" in lower:
        return "device:no_port", "Connect the Proxmark3, then retry detection."
    if "invalid serial port" in lower or "could not find proxmark3" in lower:
        return "device:stale_port", "Rediscover the USB serial port before retrying."
    if "cannot communicate with the proxmark3" in lower or "unknown command::" in lower:
        return "device:mismatch", "Run firmware repair; client and firmware are not speaking the same protocol."
    if "waiting for proxmark3 to appear" in lower and "bootloader" in lower:
        return "device:bootloader", "Wait for re-enumeration or hold the button while plugging USB in."
    if "firmware is probably too big" in lower or "does not fit" in lower:
        return "flash:image_too_large", "Select a smaller firmware profile for this hardware."
    if "permitted flash range" in lower and "all done" in lower and "bootrom" in command.lower():
        return "flash:bootrom_done", "Wait for the serial port to reappear, then flash fullimage."
    if "permitted flash range" in lower and "all done" in lower:
        return "flash:fullimage_done", "Run hw version, hw status, and hw tune to verify."
    if ("can't find" in lower or "cannot find" in lower) and ("key" in lower or "key.bin" in lower):
        return (
            "mifare:missing_key_file",
            "Run the recommended auto dump flow first: hf mf fchk <size> --dump, then hf mf dump with -k <keyfile>.",
        )
    if "aborted on error" in lower or "[!!]" in output and "error" in lower or returncode != 0:
        return "command:failed", "Read the error, correct placement/port/options, and retry."
    if not output.strip():
        return "command:ok", "Dry-run or empty PM3 output; no parser decision made."
    card = classify_card_output(command, output)
    if card.status != "card:unknown":
        return card.status, card.clone_hint
    if "communicating with pm3 over usb-cdc" in lower or "embedded flash memory" in lower:
        return "device:healthy", "Device is responding normally."
    return "command:ok", "No specific next action detected."


def classify_card_output(command: str, output: str) -> CardScanResult:
    if not output.strip():
        return CardScanResult(status="card:unknown")
    read_like = (
        command in {"hf search", "lf search", "hf 14a reader", "hf mf info", "lf t55xx detect"}
        or " reader" in command
    )
    lower = output.lower()
    no_card_markers = [
        "couldn't identify a chipset",
        "no known/supported",
        "no known",
        "no tag found",
        "no card found",
        "timeout while waiting",
    ]
    if read_like and any(marker in lower for marker in no_card_markers):
        return CardScanResult(
            status="card:no_card",
            clone_hint="Move one card closer to the correct antenna and scan again.",
        )
    if "collision" in lower or "multiple" in lower:
        return CardScanResult(
            status="card:noisy_or_multiple",
            clone_hint="Present one card only and keep it still on the antenna.",
        )
    if re.search(r"\b(t55xx|t5577|t5555|q5)\b", output, re.IGNORECASE):
        return CardScanResult(
            status="card:blank_writable",
            family="T55xx/Q5",
            protocol="LF writable blank",
            clone_hint="Writable LF blank detected; continue with LF clone write.",
        )
    if re.search(r"\bEM\s*4?10[02]x?\b|EM TAG ID|EM410x", output, re.IGNORECASE):
        card_id = first_regex(
            [
                r"EM TAG ID\s*[:=]\s*([0-9A-F ]{10,})",
                r"\bEM(?:410x|4100|4102)?\b.*?\bID\s*[:=]?\s*([0-9A-F ]{10,})",
                r"\bID\s*[:=]\s*([0-9A-F]{10})\b",
            ],
            output,
        )
        return CardScanResult(
            status="card:lf_em410x",
            family="EM410x",
            protocol="LF 125 kHz",
            card_id=card_id,
            clone_hint="Can clone to T5577/Q5/EM4305 with lf em 410x clone after WRITE confirmation.",
        )
    if "hid prox" in lower or re.search(r"\bH10301\b|\bHID\b", output):
        raw = first_regex([r"\braw\s*[:=]\s*([0-9A-F ]{8,})", r"\bHID\s*[:=]\s*([0-9A-F ]{8,})"], output)
        facility_code = first_decimal([r"\bFC\s*[:=]\s*(\d+)", r"facility(?: code)?\s*[:=]\s*(\d+)"], output)
        card_number = first_decimal([r"\bCN\s*[:=]\s*(\d+)", r"card(?: number)?\s*[:=]\s*(\d+)"], output)
        return CardScanResult(
            status="card:lf_hid",
            family="HID Prox",
            protocol="LF 125 kHz",
            raw=raw,
            facility_code=facility_code,
            card_number=card_number,
            clone_hint="Can clone HID Prox to T5577/Q5/EM4305 after WRITE confirmation.",
        )
    if "awid" in lower:
        return CardScanResult(
            status="card:lf_awid",
            family="AWID",
            protocol="LF 125 kHz",
            format_length=first_decimal([r"\bfmt\s*[:=]\s*(\d+)", r"format(?: len| length)?\s*[:=]\s*(\d+)"], output),
            facility_code=first_decimal([r"\bFC\s*[:=]\s*(\d+)", r"facility(?: code)?\s*[:=]\s*(\d+)"], output),
            card_number=first_decimal([r"\bCN\s*[:=]\s*(\d+)", r"card(?: number)?\s*[:=]\s*(\d+)"], output),
            clone_hint="Can clone AWID to T5577/Q5/EM4305 after WRITE confirmation.",
        )
    lf_known_protocols = [
        (r"\bindala\b", "card:lf_indala", "Indala"),
        (r"\bio\s*prox\b|\bioprox\b", "card:lf_ioprox", "ioProx"),
        (r"\bnexwatch\b", "card:lf_nexwatch", "NexWatch"),
        (r"\bnoralsy\b", "card:lf_noralsy", "Noralsy"),
        (r"\bviking\b", "card:lf_viking", "Viking"),
        (r"\bjablotron\b", "card:lf_jablotron", "Jablotron"),
        (r"\bparadox\b", "card:lf_paradox", "Paradox"),
        (r"\bpac\b|\bstanley\b", "card:lf_pac", "PAC/Stanley"),
        (r"\bsecurakey\b", "card:lf_securakey", "Securakey"),
        (r"\bgallagher\b", "card:lf_gallagher", "Gallagher"),
        (r"\bg-prox\b|\bguardall\b", "card:lf_guardall", "Guardall G-Prox"),
        (r"\bvisa2000\b", "card:lf_visa2000", "Visa2000"),
        (r"\bpresco\b", "card:lf_presco", "Presco"),
        (r"\bnedap\b", "card:lf_nedap", "Nedap"),
    ]
    for pattern, status, family in lf_known_protocols:
        if re.search(pattern, lower, re.IGNORECASE):
            return CardScanResult(
                status=status,
                family=family,
                protocol="LF 125/134 kHz",
                card_id=first_regex([r"\bID\s*[:=]\s*([0-9A-F ]{4,})"], output),
                clone_hint=f"{family} detected. No one-click clone workflow is exposed in v1; use raw PM3 only for authorized lab work.",
            )
    if command.startswith("hf mf") or "mifare classic" in lower or re.search(r"\bMFC\b", output):
        return CardScanResult(
            status="card:hf_mifare_classic",
            family="MIFARE Classic",
            protocol="HF ISO14443A",
            uid=first_regex([r"\bUID\s*[:=]\s*([0-9A-F ]{4,})"], output),
            mifare_size=detect_mifare_size_option(output),
            magic=first_regex([r"Magic capabilities\.*\s*[:=]?\s*([A-Za-z0-9 _-]+)"], output, flags=re.IGNORECASE),
            prng=first_regex([r"Prng(?: detection)?\.*\s*[:=]?\s*([A-Za-z0-9 _-]+)"], output, flags=re.IGNORECASE),
            clone_hint="Recommended: run key check, save key file, then dump card data.",
        )
    hf_known_protocols = [
        (r"\bntag\d*\b|mifare ultralight|ultralight", "card:hf_ntag_ultralight", "NTAG / MIFARE Ultralight", "HF ISO14443A"),
        (r"\bdesfire\b|mifare desfire", "card:hf_desfire", "MIFARE DESFire", "HF ISO14443A"),
        (r"\biso15693\b|\bicode\b|\bvicinity\b", "card:hf_iso15693", "ISO15693 / ICODE", "HF 13.56 MHz"),
        (r"\biclass\b", "card:hf_iclass", "HID iCLASS", "HF 13.56 MHz"),
        (r"\bfelica\b", "card:hf_felica", "FeliCa", "HF 13.56 MHz"),
        (r"\blegic\b", "card:hf_legic", "LEGIC", "HF 13.56 MHz"),
    ]
    for pattern, status, family, protocol in hf_known_protocols:
        if re.search(pattern, lower, re.IGNORECASE):
            return CardScanResult(
                status=status,
                family=family,
                protocol=protocol,
                uid=first_regex([r"\bUID\s*[:=]\s*([0-9A-F ]{4,})", r"\bID\s*[:=]\s*([0-9A-F ]{4,})"], output),
                clone_hint=f"{family} detected. v1 summarizes it but does not offer one-click cloning for this type.",
            )
    if "iso14443a" in lower or re.search(r"\bATQA\b|\bSAK\b", output):
        return CardScanResult(
            status="card:hf_iso14443a",
            family="ISO14443A",
            protocol="HF 13.56 MHz",
            uid=first_regex([r"\bUID\s*[:=]\s*([0-9A-F ]{4,})"], output),
            clone_hint="Run hf search or protocol-specific info command for details.",
        )
    if read_like and command.startswith("hf "):
        return CardScanResult(
            status="card:hf_detected",
            family="HF",
            protocol="HF 13.56 MHz",
            clone_hint="Run hf search / hf 14a reader for more details.",
        )
    if read_like and command.startswith("lf "):
        return CardScanResult(
            status="card:lf_detected",
            family="LF",
            protocol="LF 125/134 kHz",
            clone_hint="Run a protocol-specific LF reader for clone details.",
        )
    return CardScanResult(status="card:unknown")


def summarize_card_scan(scan: CardScanResult) -> list[str]:
    lines = [f"Card status: {scan.status}"]
    if scan.family != "unknown":
        lines.append(f"Family: {scan.family}")
    if scan.protocol != "unknown":
        lines.append(f"Protocol: {scan.protocol}")
    if scan.uid:
        lines.append(f"UID: {scan.uid}")
    if scan.mifare_size:
        lines.append(f"MIFARE size: {scan.mifare_size}")
    if scan.card_id:
        lines.append(f"ID: {scan.card_id}")
    if scan.raw:
        lines.append(f"Raw: {scan.raw}")
    if scan.format_length:
        lines.append(f"Format: {scan.format_length}")
    if scan.facility_code:
        lines.append(f"Facility code: {scan.facility_code}")
    if scan.card_number:
        lines.append(f"Card number: {scan.card_number}")
    if scan.magic:
        lines.append(f"Magic capability: {scan.magic}")
    if scan.prng:
        lines.append(f"PRNG: {scan.prng}")
    lines.append(scan.clone_hint)
    return lines


def readelf_load_segments(
    path: Path,
    flash_start: int = DEFAULT_FLASH_START,
    flash_end: int = DEFAULT_FLASH_WINDOW_END,
) -> list[tuple[int, int]]:
    if not which("arm-none-eabi-readelf") or not path.exists():
        return []
    result = subprocess.run(
        ["arm-none-eabi-readelf", "-l", str(path)],
        text=True,
        capture_output=True,
        env={**os.environ, "PATH": "/opt/homebrew/bin:/usr/local/bin:" + os.environ.get("PATH", "")},
    )
    segments: list[tuple[int, int]] = []
    if result.returncode != 0:
        return []
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[0] == "LOAD":
            try:
                phys_addr = int(parts[3], 16)
                file_size = int(parts[4], 16)
            except ValueError:
                continue
            if flash_start <= phys_addr < flash_end and file_size > 0:
                segments.append((phys_addr, file_size))
    return segments


def elf_flash_end(path: Path, profile: HardwareProfile | None = None) -> int | None:
    flash_start = profile.flash_start if profile and profile.flash_start is not None else DEFAULT_FLASH_START
    flash_end = profile.flash_end if profile and profile.flash_end is not None else DEFAULT_FLASH_WINDOW_END
    segments = readelf_load_segments(path, flash_start, flash_end)
    if not segments:
        return None
    return max(address + size for address, size in segments)


def bundle_fits_hardware(bundle: FirmwareBundle, profile: HardwareProfile | None) -> bool | None:
    if profile is None or profile.flash_start is None or profile.flash_end is None:
        return None
    boot_end = elf_flash_end(bundle.bootrom, profile)
    full_end = elf_flash_end(bundle.fullimage, profile)
    if boot_end is None or full_end is None:
        return None
    return boot_end <= profile.flash_end and full_end <= profile.flash_end


def latest_flash_range_from_logs() -> tuple[int, int, Path] | None:
    logs_dir = Path.home() / ".proxmark3" / "logs"
    if not logs_dir.exists():
        return None
    logs = sorted(logs_dir.glob("log_*.txt"), key=lambda path: path.stat().st_mtime, reverse=True)
    pattern = re.compile(r"Permitted flash range:\s*(0x[0-9a-fA-F]+)-(0x[0-9a-fA-F]+)")
    for log_file in logs[:25]:
        text = log_file.read_text(encoding="utf-8", errors="ignore")
        match = pattern.search(text)
        if match:
            return int(match.group(1), 16), int(match.group(2), 16), log_file
    return None


def flash_size_from_hw_version(output: str) -> int | None:
    match = re.search(r"Embedded flash memory\s+(\d+)\s*K\s*bytes", output, re.IGNORECASE)
    if match:
        return int(match.group(1))
    match = re.search(r"Available memory on this board:\s*(\d+)\s*K\s*bytes", output, re.IGNORECASE)
    if match:
        return int(match.group(1))
    return None


def detect_hardware_profile(runner: Runner, port: str | None = None) -> HardwareProfile:
    selected_port = choose_port(runner, port)
    if selected_port:
        result = pm3_command(runner, "hw version", selected_port, capture=True, timeout=25)
        combined = f"{result.stdout}\n{result.stderr}"
        lower = combined.lower()
        if result.returncode == 0 and "cannot communicate" not in lower and "invalid serial port" not in lower:
            if "rdv4" in lower:
                return HardwareProfile(
                    name="Proxmark3 RDV4",
                    platform="PM3RDV4",
                    flash_start=0x00100000,
                    flash_end=0x00180000,
                    confidence="high",
                    evidence="hw version reported RDV4",
                )
            if "generic" in lower or "proxmark3" in lower:
                flash_kb = flash_size_from_hw_version(combined)
                if flash_kb:
                    return HardwareProfile(
                        name=f"Proxmark3 generic {flash_kb} KB",
                        platform="PM3GENERIC",
                        flash_start=0x00100000,
                        flash_end=0x00100000 + (flash_kb * 1024),
                        confidence="high",
                        evidence="hw version reported generic platform and flash size",
                    )
                return HardwareProfile(
                    name="Proxmark3 generic",
                    platform="PM3GENERIC",
                    confidence="medium",
                    evidence="hw version responded but did not report RDV4",
                )

    flash_range = latest_flash_range_from_logs()
    if flash_range:
        start, end, log_file = flash_range
        size_kb = (end - start) // 1024
        if size_kb <= 256:
            return HardwareProfile(
                name="Proxmark3 generic 256 KB",
                platform="PM3GENERIC",
                flash_start=start,
                flash_end=end,
                confidence="high",
                evidence=f"bootloader flash range {hex(start)}-{hex(end)} in {log_file.name}",
            )
        return HardwareProfile(
            name=f"Proxmark3 flash {size_kb} KB",
            platform="PM3GENERIC",
            flash_start=start,
            flash_end=end,
            confidence="medium",
            evidence=f"bootloader flash range {hex(start)}-{hex(end)} in {log_file.name}",
        )

    return HardwareProfile(
        name="Unknown Proxmark3",
        platform="unknown",
        confidence="low",
        evidence="no hw version response and no bootloader flash range found",
    )


def print_hardware_profile(runner: Runner, profile: HardwareProfile) -> None:
    runner.print("Detected hardware profile:")
    runner.print(f"  name: {profile.name}")
    runner.print(f"  platform: {profile.platform}")
    runner.print(f"  confidence: {profile.confidence}")
    runner.print(f"  evidence: {profile.evidence}")
    if profile.flash_start is not None and profile.flash_end is not None:
        runner.print(f"  flash range: {hex(profile.flash_start)}-{hex(profile.flash_end)}")
        runner.print(f"  flash size: {profile.flash_size_kb} KB")


def brew_prefix(runner: Runner) -> Path | None:
    if not which("brew"):
        return None
    result = runner.run(["brew", "--prefix", BREW_FORMULA], capture=True)
    text = (result.stdout or "").strip()
    if result.returncode == 0 and text:
        return Path(text)
    fallback = Path("/opt/homebrew/opt/proxmark3")
    if fallback.exists():
        return fallback
    return None


def brew_formula_version(runner: Runner) -> str:
    if not which("brew"):
        return "unknown"
    result = runner.run(["brew", "list", "--versions", BREW_FORMULA], capture=True)
    text = (result.stdout or "").strip()
    if not text:
        return "unknown"
    parts = text.split()
    return parts[-1] if len(parts) > 1 else text


def homebrew_firmware_bundle(runner: Runner) -> FirmwareBundle | None:
    prefix = brew_prefix(runner)
    candidates: list[Path] = []
    if prefix:
        candidates.append(prefix / "share" / "proxmark3" / "firmware")
    candidates.extend(
        [
            Path("/opt/homebrew/share/proxmark3/firmware"),
            Path("/usr/local/share/proxmark3/firmware"),
        ]
    )
    for firmware_dir in candidates:
        bootrom = firmware_dir / "bootrom.elf"
        fullimage = firmware_dir / "fullimage.elf"
        if bootrom.exists() and fullimage.exists():
            return FirmwareBundle(
                name="Homebrew RRG/Iceman stable",
                bootrom=bootrom,
                fullimage=fullimage,
                source=str(firmware_dir),
                version=brew_formula_version(runner),
                profile="homebrew",
            )
    return None


def local_firmware_bundles(runner: Runner) -> list[FirmwareBundle]:
    bundles: list[FirmwareBundle] = []
    firmware_root = runner.workspace / "data" / "firmware"
    if not firmware_root.exists():
        return bundles
    for profile_dir in sorted(firmware_root.iterdir()):
        if not profile_dir.is_dir():
            continue
        bootrom = profile_dir / "bootrom.elf"
        fullimage = profile_dir / "fullimage.elf"
        if bootrom.exists() and fullimage.exists():
            profile = profile_dir.name
            definition = FIRMWARE_PROFILES.get(profile)
            name = definition.label if definition else f"Local {profile}"
            metadata = read_json_file(profile_dir / "profile.json")
            version = str(metadata.get("source_ref") or brew_formula_version(runner))
            bundles.append(
                FirmwareBundle(
                    name=name,
                    bootrom=bootrom,
                    fullimage=fullimage,
                    source=str(profile_dir),
                    version=version,
                    profile=profile,
                )
            )
    return bundles


def source_firmware_bundle(runner: Runner) -> FirmwareBundle | None:
    repo = search_source_repo(runner)
    if repo is None:
        return None
    bootrom_candidates = sorted(repo.glob("**/bootrom.elf"))
    fullimage_candidates = sorted(repo.glob("**/fullimage.elf"))
    if not bootrom_candidates or not fullimage_candidates:
        return None
    commit = git_capture(runner, repo, ["rev-parse", "--short", "HEAD"]) or "unknown"
    return FirmwareBundle(
        name="Local built source",
        bootrom=bootrom_candidates[0],
        fullimage=fullimage_candidates[0],
        source=str(repo),
        version=commit,
        profile="source",
    )


def discover_firmware_bundles(runner: Runner) -> list[FirmwareBundle]:
    bundles: list[FirmwareBundle] = []
    bundles.extend(local_firmware_bundles(runner))
    homebrew_bundle = homebrew_firmware_bundle(runner)
    if homebrew_bundle:
        bundles.append(homebrew_bundle)
    source_bundle = source_firmware_bundle(runner)
    if source_bundle:
        bundles.append(source_bundle)
    return bundles


def print_firmware_bundle(
    runner: Runner,
    bundle: FirmwareBundle,
    index: int | None = None,
    hardware: HardwareProfile | None = None,
) -> None:
    prefix = f"{index}. " if index is not None else ""
    runner.print(f"{prefix}{bundle.name}")
    runner.print(f"   profile: {bundle.profile}")
    runner.print(f"   version: {bundle.version}")
    runner.print(f"   source: {bundle.source}")
    runner.print(f"   bootrom: {bundle.bootrom}")
    runner.print(f"   bootrom sha256: {sha256_short(bundle.bootrom)}")
    runner.print(f"   fullimage: {bundle.fullimage}")
    runner.print(f"   fullimage sha256: {sha256_short(bundle.fullimage)}")
    boot_end = elf_flash_end(bundle.bootrom, hardware)
    full_end = elf_flash_end(bundle.fullimage, hardware)
    if boot_end is not None:
        runner.print(f"   bootrom flash end: {hex(boot_end)}")
    if full_end is not None:
        runner.print(f"   fullimage flash end: {hex(full_end)}")
    fits = bundle_fits_hardware(bundle, hardware)
    if fits is not None:
        runner.print(f"   fits detected hardware: {'yes' if fits else 'no'}")


def firmware_bundle_rank(bundle: FirmwareBundle, hardware: HardwareProfile | None) -> tuple[int, str]:
    if hardware and hardware.platform == "PM3GENERIC" and hardware.flash_size_kb and hardware.flash_size_kb <= 256:
        order = {
            "generic-256-lf": 0,
            "generic-256-hf-mf": 1,
            "source": 2,
            "homebrew": 9,
        }
        return order.get(bundle.profile, 5), bundle.name
    if hardware and (
        hardware.platform == "PM3RDV4"
        or (hardware.platform == "PM3GENERIC" and hardware.flash_size_kb and hardware.flash_size_kb >= 512)
    ):
        order = {
            "homebrew": 0,
            "source": 1,
            "generic-256-lf": 8,
            "generic-256-hf-mf": 8,
        }
        return order.get(bundle.profile, 5), bundle.name
    return 5, bundle.name


def choose_firmware_bundle(runner: Runner, hardware: HardwareProfile | None = None) -> FirmwareBundle | None:
    bundles = discover_firmware_bundles(runner)
    if hardware and hardware.flash_end is not None:
        fitting = [bundle for bundle in bundles if bundle_fits_hardware(bundle, hardware)]
        if fitting:
            bundles = fitting
    bundles = sorted(bundles, key=lambda bundle: firmware_bundle_rank(bundle, hardware))
    if not bundles:
        runner.print("No firmware bundle found. Run ./pm3mini --install-tools first.")
        return None
    runner.print("Available firmware bundles:")
    for index, bundle in enumerate(bundles, start=1):
        print_firmware_bundle(runner, bundle, index, hardware)
    if len(bundles) == 1 or not sys.stdin.isatty():
        runner.print(f"Using firmware bundle: {bundles[0].name}")
        return bundles[0]
    choice = input("Select firmware bundle, or press Enter for 1: ").strip()
    if not choice:
        return bundles[0]
    try:
        return bundles[max(0, min(len(bundles), int(choice)) - 1)]
    except ValueError:
        return bundles[0]


def git_remote_matches(remote_output: str) -> bool:
    normalized = remote_output.lower().replace(":", "/")
    return UPSTREAM_MATCH in normalized


def git_capture(runner: Runner, repo: Path, args: Sequence[str]) -> str:
    result = runner.run(["git", *args], cwd=repo, capture=True)
    return (result.stdout or "").strip()


def is_proxmark_repo(runner: Runner, repo: Path) -> bool:
    if not (repo / ".git").exists():
        return False
    result = runner.run(["git", "remote", "-v"], cwd=repo, capture=True)
    return result.returncode == 0 and git_remote_matches(result.stdout)


def search_source_repo(runner: Runner) -> Path | None:
    root = runner.workspace
    if is_proxmark_repo(runner, root):
        return root

    skip_names = {".git", "data", "__pycache__", "node_modules", ".venv", "venv"}
    for current, dirs, _files in os.walk(root):
        current_path = Path(current)
        depth = len(current_path.relative_to(root).parts)
        dirs[:] = [name for name in dirs if name not in skip_names]
        if depth > 5:
            dirs[:] = []
            continue
        for dirname in list(dirs):
            candidate = current_path / dirname
            if (candidate / ".git").exists() and is_proxmark_repo(runner, candidate):
                return candidate
    return None


def source_snapshot(runner: Runner, repo: Path) -> None:
    branch = git_capture(runner, repo, ["rev-parse", "--abbrev-ref", "HEAD"])
    commit = git_capture(runner, repo, ["rev-parse", "HEAD"])
    status = git_capture(runner, repo, ["status", "--porcelain"])
    remote = git_capture(runner, repo, ["remote", "get-url", "origin"])
    runner.print("Source snapshot:")
    runner.print(f"  path: {repo}")
    runner.print(f"  branch: {branch or 'unknown'}")
    runner.print(f"  commit: {commit or 'unknown'}")
    runner.print(f"  remote: {remote or 'unknown'}")
    runner.print(f"  dirty: {'yes' if status else 'no'}")


def sync_source(runner: Runner, source_ref: str = "master") -> Path:
    repo = search_source_repo(runner)
    if repo is None:
        repo = runner.workspace / "vendor" / "proxmark3"
        if runner.dry_run:
            runner.print(f"Would create {repo.parent}")
        else:
            repo.parent.mkdir(parents=True, exist_ok=True)
        runner.run(["git", "clone", UPSTREAM_URL, str(repo)], check=True)
        if source_ref:
            runner.run(["git", "checkout", source_ref], cwd=repo, check=False)
        source_snapshot(runner, repo)
        return repo

    runner.print(f"Found Proxmark3 source repo: {repo}")
    runner.run(["git", "fetch", "--all", "--prune"], cwd=repo, check=False)
    dirty = bool(git_capture(runner, repo, ["status", "--porcelain"]))
    branch = git_capture(runner, repo, ["rev-parse", "--abbrev-ref", "HEAD"])
    if source_ref and source_ref != branch and not dirty:
        runner.run(["git", "checkout", source_ref], cwd=repo, check=False)
        branch = git_capture(runner, repo, ["rev-parse", "--abbrev-ref", "HEAD"])
    if branch and branch != "HEAD":
        if dirty and not runner.yes:
            runner.print("Repo has local changes; fetched updates but skipped pull. Use --yes to allow git pull --autostash.")
        elif dirty:
            runner.run(["git", "pull", "--ff-only", "--autostash"], cwd=repo, check=False)
        else:
            runner.run(["git", "pull", "--ff-only"], cwd=repo, check=False)
    else:
        runner.print("Repo is detached; fetched updates but skipped pull.")
    source_snapshot(runner, repo)
    return repo


def stable_source_ref(runner: Runner) -> str:
    version = brew_formula_version(runner)
    if re.fullmatch(r"\d+\.\d+", version):
        return f"v{version}"
    return "v4.21611"


def build_firmware_profile(runner: Runner, profile_key: str) -> FirmwareBundle | None:
    profile = FIRMWARE_PROFILES.get(profile_key)
    if profile is None:
        runner.print(f"Unknown firmware profile: {profile_key}")
        return None
    source_ref = stable_source_ref(runner)
    if runner.dry_run:
        repo = runner.workspace / "vendor" / "proxmark3"
        runner.print(f"Would sync source ref {source_ref}.")
        runner.print(f"Would build firmware profile: {profile.label}")
        runner.print(f"Would run: git checkout {source_ref}")
        runner.print(f"Would run: make clean {' '.join(profile.make_args)}")
        runner.print(f"Would run: make bootrom fullimage {' '.join(profile.make_args)}")
        runner.print(f"Would cache firmware under: {runner.workspace / 'data' / 'firmware' / profile.key}")
        if repo.exists():
            runner.print(f"Existing source repo: {repo}")
        return None
    repo = sync_source(runner, source_ref)
    runner.print(f"Building firmware profile: {profile.label}")
    runner.print(f"Description: {profile.description}")
    runner.run(["git", "checkout", source_ref], cwd=repo, check=False)
    runner.run(["make", "clean", *profile.make_args], cwd=repo, check=True)
    runner.run(["make", "bootrom", "fullimage", *profile.make_args], cwd=repo, check=True)

    bootrom = repo / "bootrom" / "obj" / "bootrom.elf"
    fullimage = repo / "armsrc" / "obj" / "fullimage.elf"
    if not bootrom.exists() or not fullimage.exists():
        runner.print("Build finished but expected firmware files were not found.")
        return None

    out_dir = runner.workspace / "data" / "firmware" / profile.key
    out_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(bootrom, out_dir / "bootrom.elf")
    shutil.copy2(fullimage, out_dir / "fullimage.elf")
    write_profile_metadata(out_dir, profile, source_ref)
    bundle = FirmwareBundle(
        name=profile.label,
        bootrom=out_dir / "bootrom.elf",
        fullimage=out_dir / "fullimage.elf",
        source=str(out_dir),
        version=source_ref,
        profile=profile.key,
    )
    runner.print("Built firmware bundle:")
    print_firmware_bundle(runner, bundle)
    return bundle


def ensure_profile_firmware(runner: Runner, profile_key: str, hardware: HardwareProfile | None = None) -> FirmwareBundle | None:
    profile = FIRMWARE_PROFILES.get(profile_key)
    source_ref = stable_source_ref(runner)
    for bundle in local_firmware_bundles(runner):
        if bundle.profile == profile_key:
            profile_dir = Path(bundle.source)
            if profile and not profile_metadata_matches(profile_dir, profile, source_ref):
                runner.print(f"Cached firmware profile {profile_key} is stale or missing metadata; rebuilding.")
                continue
            fits = bundle_fits_hardware(bundle, hardware)
            if fits is not False:
                return bundle
    bundle = build_firmware_profile(runner, profile_key)
    if bundle and hardware and bundle_fits_hardware(bundle, hardware) is False:
        runner.print("Built firmware does not fit detected hardware. Refusing to use it.")
        return None
    return bundle


def parse_pm3_ports(output: str) -> list[str]:
    ports: list[str] = []
    for line in output.splitlines():
        match = re.match(r"\s*\d+:\s+(.+?)\s*$", line)
        if match:
            ports.append(match.group(1))
    return ports


def detect_ports(runner: Runner) -> list[str]:
    if which("pm3"):
        result = runner.run(["pm3", "--list"], capture=True)
        ports = parse_pm3_ports(result.stdout or "")
        if ports:
            return ports
    return sorted(glob.glob("/dev/tty.usbmodem*") + glob.glob("/dev/cu.usbmodem*"))


def choose_port(runner: Runner, explicit_port: str | None = None) -> str | None:
    if explicit_port:
        return explicit_port
    ports = detect_ports(runner)
    if not ports:
        runner.print("No Proxmark3 serial ports detected.")
        return None
    if len(ports) == 1 or not sys.stdin.isatty():
        runner.print(f"Using Proxmark3 port: {ports[0]}")
        return ports[0]
    runner.print("Detected Proxmark3 ports:")
    for index, port in enumerate(ports, start=1):
        runner.print(f"  {index}. {port}")
    choice = input("Select port number, or press Enter for 1: ").strip()
    if not choice:
        return ports[0]
    try:
        return ports[max(0, min(len(ports), int(choice)) - 1)]
    except ValueError:
        return ports[0]


def wait_for_port(runner: Runner, preferred_port: str | None = None, timeout: int = 60) -> str | None:
    if runner.dry_run:
        runner.print(f"Would wait up to {timeout} seconds for Proxmark serial port.")
        return preferred_port
    deadline = time.monotonic() + timeout
    last_ports: list[str] = []
    while time.monotonic() < deadline:
        ports = detect_ports(runner)
        if ports:
            if preferred_port in ports:
                return preferred_port
            if ports != last_ports:
                runner.print(f"Detected Proxmark port after reset: {ports[0]}")
            return ports[0]
        last_ports = ports
        time.sleep(1)
    runner.print(f"No Proxmark serial port appeared within {timeout} seconds.")
    return None


def serial_port_exists(port: str | None) -> bool:
    return bool(port) and Path(port).exists()


def pm3_command(
    runner: Runner,
    command: str,
    port: str | None = None,
    capture: bool = False,
    timeout: int = 120,
) -> subprocess.CompletedProcess[str]:
    args = ["pm3"]
    if port:
        args.extend(["-p", port])
    args.extend(["-c", command])
    if not runner.dry_run:
        runner.data_dir.mkdir(parents=True, exist_ok=True)
    return runner.run(args, cwd=runner.data_dir, capture=capture, timeout=timeout)


class Pm3CommandRunner:
    def __init__(self, runner: Runner) -> None:
        self.runner = runner

    def run(
        self,
        command: str,
        port: str | None,
        *,
        timeout: int = 120,
        display: bool = True,
    ) -> Pm3CommandResult:
        try:
            completed = pm3_command(self.runner, command, port, capture=True, timeout=timeout)
            stdout = completed.stdout or ""
            stderr = completed.stderr or ""
            combined = f"{stdout}\n{stderr}"
            status, next_action = classify_pm3_output(command, combined, completed.returncode)
            result = Pm3CommandResult(
                command=command,
                port=port,
                stdout=stdout,
                stderr=stderr,
                returncode=completed.returncode,
                log_file=parse_session_log_path(combined),
                status=status,
                next_action=next_action,
            )
        except CommandError as exc:
            result = Pm3CommandResult(
                command=command,
                port=port,
                stdout="",
                stderr=str(exc),
                returncode=124,
                log_file=None,
                status="command:timeout",
                next_action="Stop any stuck PM3 command, reposition the card, and retry.",
            )
        if display:
            print_pm3_result(self.runner, result)
        return result


def print_pm3_result(runner: Runner, result: Pm3CommandResult) -> None:
    output = "\n".join(part.strip() for part in [result.stdout, result.stderr] if part.strip())
    if output:
        runner.print(output)
    runner.print(f"Status: {result.status}")
    runner.print(f"Next: {result.next_action}")
    if result.log_file:
        runner.print(f"PM3 log: {result.log_file}")


def run_pm3_and_parse_card(
    runner: Runner,
    command: str,
    port: str | None,
    *,
    timeout: int = 120,
) -> tuple[Pm3CommandResult, CardScanResult]:
    result = Pm3CommandRunner(runner).run(command, port, timeout=timeout)
    scan = classify_card_output(command, f"{result.stdout}\n{result.stderr}")
    for line in summarize_card_scan(scan):
        runner.print(line)
    return result, scan


def usb_descriptor(runner: Runner) -> None:
    if platform.system() != "Darwin":
        return
    cmd = (
        "ioreg -r -c IOUSBHostDevice -l | "
        "awk 'BEGIN{hit=0} "
        "/USB Vendor Name/ && /proxmark.org/{hit=1; print; next} "
        "hit && /USB Product Name|idVendor|idProduct|IODialinDevice|USB Serial Number|locationID/{print} "
        "hit && /}/{hit=0}'"
    )
    result = runner.run(["bash", "-lc", cmd], capture=True)
    text = (result.stdout or "").strip()
    if text:
        runner.print("USB descriptor:")
        runner.print(text)


def diagnose(runner: Runner, port: str | None = None, tune: bool = True) -> bool:
    runner.print("Diagnostics")
    runner.print(f"  workspace: {runner.workspace}")
    runner.print(f"  log: {runner.log_file}")
    for tool in ["brew", "git", "python3", "proxmark3", "pm3", "pm3-flash-all"]:
        runner.print(f"  {tool}: {which(tool) or 'missing'}")

    if which("proxmark3"):
        version = runner.run(["proxmark3", "--version"], capture=True)
        if version.stdout.strip():
            runner.print(version.stdout.strip())
        if version.stderr.strip():
            runner.print(version.stderr.strip())
    ports = detect_ports(runner)
    runner.print(f"  ports: {', '.join(ports) if ports else 'none'}")
    usb_descriptor(runner)

    selected_port = choose_port(runner, port)
    if not selected_port:
        return False

    hw_version = pm3_command(runner, "hw version", selected_port, capture=True)
    if hw_version.returncode != 0 or "cannot communicate" in (hw_version.stdout + hw_version.stderr).lower():
        if hw_version.stdout.strip():
            runner.print(hw_version.stdout.strip())
        if hw_version.stderr.strip():
            runner.print(hw_version.stderr.strip())
        runner.print("Proxmark USB is visible, but the client handshake failed.")
        runner.print("Likely causes: firmware/client mismatch, bootloader mode, or a stale serial endpoint.")
        runner.print("Use the firmware menu or run ./pm3mini --flash-firmware after putting the device in bootloader mode if needed.")
        return False
    if hw_version.stdout.strip():
        runner.print(hw_version.stdout.strip())
    if hw_version.stderr.strip():
        runner.print(hw_version.stderr.strip())

    pm3_command(runner, "hw status", selected_port)
    if tune:
        pm3_command(runner, "hw tune", selected_port)
    return True


def firmware_info(runner: Runner, hardware: HardwareProfile | None = None) -> None:
    bundles = sorted(discover_firmware_bundles(runner), key=lambda bundle: firmware_bundle_rank(bundle, hardware))
    if not bundles:
        runner.print("No firmware bundle found.")
        runner.print("Default expected source after install: /opt/homebrew/share/proxmark3/firmware")
        return
    runner.print("Firmware selection is based on installed/synced files, not photos.")
    if hardware and hardware.platform == "PM3GENERIC" and hardware.flash_size_kb and hardware.flash_size_kb <= 256:
        runner.print("Detected 256 KB generic hardware; repair defaults to a fitting generic source build.")
    else:
        runner.print("Default choice is the Homebrew RRG/Iceman stable bundle when it fits the detected hardware.")
    for index, bundle in enumerate(bundles, start=1):
        print_firmware_bundle(runner, bundle, index, hardware)


def flash_firmware(
    runner: Runner,
    port: str | None = None,
    timeout: int = 0,
    bundle: FirmwareBundle | None = None,
    mode: str = "all",
    hardware: HardwareProfile | None = None,
) -> None:
    bundle = bundle or choose_firmware_bundle(runner, hardware)
    if bundle is None:
        return
    if hardware and bundle_fits_hardware(bundle, hardware) is False:
        runner.print("Selected firmware does not fit detected hardware. Refusing to flash.")
        print_firmware_bundle(runner, bundle, hardware=hardware)
        return
    runner.print("Firmware to flash:")
    print_firmware_bundle(runner, bundle, hardware=hardware)
    selected_port = choose_port(runner, port)
    if not selected_port:
        runner.print("No Proxmark port selected; flash cancelled.")
        return
    if not runner.confirm_destructive("flash firmware"):
        return
    images: list[str] = []
    if mode in {"all", "bootrom"}:
        images.extend(["--unlock-bootloader", "--image", str(bundle.bootrom)])
    if mode in {"all", "fullimage"}:
        images.extend(["--image", str(bundle.fullimage)])
    runner.print("If the device does not respond, put it in bootloader mode before rerunning this option.")
    flash_result = runner.run(
        [
            "proxmark3",
            "--port",
            selected_port,
            "--flash",
            *images,
        ],
        timeout=timeout or None,
        check=False,
    )
    if flash_result.returncode != 0:
        runner.print("Flash command failed; verification was not run.")
        return
    runner.print("Flash command finished. Running verification.")
    diagnose(runner, selected_port, tune=True)


def recommended_profile_for_hardware(profile: HardwareProfile) -> str:
    if profile.platform == "PM3GENERIC" and profile.flash_size_kb and profile.flash_size_kb <= 256:
        return "generic-256-lf"
    if profile.platform in {"PM3RDV4", "PM3GENERIC"} and profile.flash_size_kb and profile.flash_size_kb >= 512:
        return "homebrew"
    return "generic-256-lf"


def repair_firmware(runner: Runner, port: str | None = None, firmware_profile: str | None = None) -> None:
    hardware = detect_hardware_profile(runner, port)
    print_hardware_profile(runner, hardware)
    profile_key = firmware_profile or recommended_profile_for_hardware(hardware)
    if profile_key == "homebrew":
        bundle = choose_firmware_bundle(runner, hardware)
    else:
        bundle = ensure_profile_firmware(runner, profile_key, hardware)
    if bundle is None:
        return
    if bundle_fits_hardware(bundle, hardware) is False:
        runner.print("Repair bundle does not fit detected hardware. Aborting.")
        return
    selected_port = choose_port(runner, port)
    if not selected_port:
        runner.print("No Proxmark port is currently visible.")
        runner.print("Waiting for bootloader recovery. Hold the Proxmark button while plugging USB in.")
        selected_port = wait_for_port(runner, None, timeout=90)
    if selected_port and not serial_port_exists(selected_port):
        runner.print(f"Selected port is not present: {selected_port}")
        runner.print("Waiting for Proxmark to appear. For bootloader recovery, hold the button while plugging in USB.")
        selected_port = wait_for_port(runner, None, timeout=75)
    if not selected_port:
        runner.print("No Proxmark port selected; repair cancelled.")
        return

    runner.print("Repair plan:")
    runner.print("  1. Flash bootrom only")
    runner.print("  2. Flash fullimage only")
    runner.print("  3. Run hw version")
    runner.print("Selected repair firmware:")
    print_firmware_bundle(runner, bundle, hardware=hardware)
    if not runner.confirm_destructive("flash firmware"):
        return

    boot_result = runner.run(
        [
            "proxmark3",
            "--port",
            selected_port,
            "--flash",
            "--unlock-bootloader",
            "--image",
            str(bundle.bootrom),
        ],
        timeout=None,
        check=False,
    )
    if boot_result.returncode != 0:
        runner.print("Bootrom flash failed. Fullimage flash was not attempted.")
        return
    runner.print("Bootrom flash command finished. Waiting for device to re-enumerate before fullimage.")
    selected_port = wait_for_port(runner, selected_port, timeout=75)
    if not selected_port:
        runner.print("Recovery needed: unplug USB, hold the Proxmark button, plug USB back in, then rerun repair.")
        return
    full_result = runner.run(
        [
            "proxmark3",
            "--port",
            selected_port,
            "--flash",
            "--image",
            str(bundle.fullimage),
        ],
        timeout=None,
        check=False,
    )
    if full_result.returncode != 0:
        runner.print("Fullimage flash failed. Keep the device in bootloader mode and rerun repair.")
        return
    runner.print("Fullimage flash command finished. Running verification.")
    selected_port = wait_for_port(runner, selected_port, timeout=75) or selected_port
    diagnose(runner, selected_port, tune=True)


def target_option_menu() -> str:
    print("Target blank type:")
    print("  1. T5577 / default")
    print("  2. Q5 / T5555")
    print("  3. EM4305 / EM4469")
    choice = input("Select target, or press Enter for 1: ").strip()
    return {"2": "--q5", "3": "--em"}.get(choice, "")


def require_hex(prompt: str, bytes_len: int | None = None) -> str:
    while True:
        value = input(prompt).strip().replace(" ", "")
        if re.fullmatch(r"[0-9a-fA-F]+", value):
            if bytes_len is None or len(value) == bytes_len * 2:
                return value.upper()
        suffix = f" with exactly {bytes_len * 2} hex characters" if bytes_len else ""
        print(f"Enter a hex value{suffix}.")


def pm3_arg(value: str) -> str:
    if not value:
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"' if re.search(r"\s", value) else escaped


def pm3_data_path_arg(runner: Runner, path: Path) -> str:
    try:
        return path.relative_to(runner.data_dir).as_posix()
    except ValueError:
        return pm3_arg(str(path))


def build_em410x_clone_command(tag_id: str, target: str = "") -> str:
    return f"lf em 410x clone --id {tag_id.upper()} {target}".strip()


def build_hid_clone_command(
    *,
    raw: str | None = None,
    facility_code: str | None = None,
    card_number: str | None = None,
    binary: str | None = None,
    new_pacs: str | None = None,
    target: str = "",
) -> str:
    if raw:
        return f"lf hid clone -r {raw.upper()} {target}".strip()
    if facility_code and card_number:
        return f"lf hid clone -w H10301 --fc {facility_code} --cn {card_number} {target}".strip()
    if binary:
        return f"lf hid clone --bin {binary} {target}".strip()
    if new_pacs:
        return f"lf hid clone --new {new_pacs.upper()} {target}".strip()
    raise ValueError("HID clone requires raw, facility/card, binary, or new PACS input")


def build_awid_clone_command(format_length: str, facility_code: str, card_number: str, target: str = "") -> str:
    return f"lf awid clone --fmt {format_length} --fc {facility_code} --cn {card_number} {target}".strip()


def build_mifare_dump_command(size: str, key_file: str = "", output_prefix: str = "") -> str:
    parts = ["hf mf dump", size]
    if key_file:
        parts.extend(["-k", pm3_arg(key_file)])
    if output_prefix:
        parts.extend(["-f", pm3_arg(output_prefix)])
    return " ".join(parts)


def build_mifare_keycheck_command(size: str) -> str:
    return f"hf mf fchk {size} --dump"


def build_mifare_restore_command(size: str, dump_file: str, key_file: str = "") -> str:
    parts = ["hf mf restore", size, "-f", pm3_arg(dump_file)]
    if key_file:
        parts.extend(["-k", pm3_arg(key_file), "--ka"])
    return " ".join(parts)


def card_session_dir(runner: Runner) -> Path:
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    path = runner.data_dir / "cards" / stamp
    if not runner.dry_run:
        path.mkdir(parents=True, exist_ok=True)
    return path


def newest_matching_file(root: Path, pattern: str, *, after: float | None = None) -> Path | None:
    matches = [
        path
        for path in root.glob(pattern)
        if path.is_file() and (after is None or path.stat().st_mtime >= after)
    ]
    if not matches:
        return None
    return max(matches, key=lambda path: path.stat().st_mtime)


def locate_mifare_key_file(runner: Runner, uid: str | None = None, *, after: float | None = None) -> Path | None:
    candidates: list[Path] = []
    if uid:
        cleaned_uid = uid.replace(" ", "").upper()
        candidates.extend(
            [
                runner.data_dir / f"hf-mf-{cleaned_uid}-key.bin",
                runner.data_dir / f"hf-mf-{cleaned_uid}-key.eml",
                runner.data_dir / f"hf-mf-{cleaned_uid}-key.json",
                runner.data_dir / f"hf-mf-{cleaned_uid.lower()}-key.bin",
                runner.data_dir / f"hf-mf-{cleaned_uid.lower()}-key.eml",
                runner.data_dir / f"hf-mf-{cleaned_uid.lower()}-key.json",
            ]
        )
    for candidate in candidates:
        if candidate.exists() and (after is None or candidate.stat().st_mtime >= after):
            return candidate
    return newest_matching_file(runner.data_dir, "hf-mf-*-key.*", after=after)


def write_card_summary(session_dir: Path, summary: dict[str, object], runner: Runner) -> None:
    if runner.dry_run:
        runner.print(f"Would write card summary: {session_dir / 'summary.json'}")
        return
    (session_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


def mifare_dump_defaults(runner: Runner) -> tuple[Path, str]:
    session_dir = card_session_dir(runner)
    prefix = pm3_data_path_arg(runner, session_dir / "hf-mf-dump")
    return session_dir, prefix


def mifare_auto_keycheck_and_dump(
    runner: Runner,
    port: str | None,
    scan: CardScanResult | None = None,
) -> Pm3CommandResult | None:
    runner.print("MIFARE auto dump plan:")
    runner.print("  1. Check default/dictionary keys and save found keys")
    runner.print("  2. Use saved key file to dump card data")
    runner.print("  3. Save a summary under data/cards/")
    runner.print("No writes are performed by this workflow.")

    size = scan.mifare_size if scan and scan.mifare_size else "--1k"
    if scan and scan.mifare_size is None:
        runner.print("Could not infer exact MIFARE size; using --1k default.")
    session_dir, dump_prefix = mifare_dump_defaults(runner)
    runner.print(f"Output prefix: {dump_prefix}")

    if not ask_yes_no("Run key check and dump now?", default=True):
        runner.print("Cancelled.")
        return None

    pm3 = Pm3CommandRunner(runner)
    keycheck_command = build_mifare_keycheck_command(size)
    started_at = time.time() - 1
    keycheck_result = pm3.run(keycheck_command, port, timeout=240)
    key_file = locate_mifare_key_file(runner, scan.uid if scan else None, after=started_at)
    if key_file is None:
        runner.print("Could not find a generated key file after key check.")
        runner.print("If you already have keys, use MIFARE menu > manual dump with a key file.")
        write_card_summary(
            session_dir,
            {
                "workflow": "mifare_auto_dump",
                "size": size,
                "keycheck_command": keycheck_command,
                "keycheck_status": keycheck_result.status,
                "dump_attempted": False,
            },
            runner,
        )
        return keycheck_result

    key_file_arg = pm3_data_path_arg(runner, key_file)
    runner.print(f"Using generated key file: {key_file_arg}")
    dump_command = build_mifare_dump_command(size, key_file_arg, dump_prefix)
    dump_result = pm3.run(dump_command, port, timeout=240)
    write_card_summary(
        session_dir,
        {
            "workflow": "mifare_auto_dump",
            "uid": scan.uid if scan else None,
            "size": size,
            "keycheck_command": keycheck_command,
            "key_file": key_file_arg,
            "dump_command": dump_command,
            "dump_status": dump_result.status,
            "next_action": dump_result.next_action,
            "pm3_log": str(dump_result.log_file) if dump_result.log_file else None,
            "output_prefix": dump_prefix,
        },
        runner,
    )
    if dump_result.returncode == 0 and dump_result.status != "command:failed":
        runner.print("Dump workflow finished. Check the data/cards folder for files and summary.json.")
    return dump_result


def mifare_manual_dump_menu(runner: Runner, port: str | None) -> None:
    runner.print("Manual MIFARE dump uses a key file you already have.")
    size = mifare_size_option()
    keys = input("Key file path: ").strip()
    if not keys:
        runner.print("No key file entered. Use auto key-check + dump instead.")
        return
    session_dir, default_prefix = mifare_dump_defaults(runner)
    runner.print(f"Default dump prefix: {default_prefix}")
    prefix = input(f"Output file prefix/name, or Enter for {default_prefix}: ").strip() or default_prefix
    command = build_mifare_dump_command(size, keys, prefix)
    result = Pm3CommandRunner(runner).run(command, port, timeout=240)
    write_card_summary(
        session_dir,
        {
            "workflow": "mifare_manual_dump",
            "command": command,
            "status": result.status,
            "next_action": result.next_action,
            "log_file": str(result.log_file) if result.log_file else None,
            "output_prefix": prefix,
        },
        runner,
    )


def run_tag_write(runner: Runner, command: str, port: str | None) -> Pm3CommandResult | None:
    if runner.confirm_destructive("write tag"):
        return Pm3CommandRunner(runner).run(command, port, timeout=180)
    return None


def lf_clone_menu(runner: Runner, port: str | None) -> None:
    while True:
        print()
        print("Clone LF Card")
        print("  1. Detect T55xx/Q5 writable blank")
        print("  2. Read then clone EM410x")
        print("  3. Read then clone HID Prox")
        print("  4. Read then clone AWID")
        print("  0. Back")
        choice = input("Select: ").strip()
        if choice == "0":
            return
        if choice == "1":
            run_pm3_and_parse_card(runner, "lf t55xx detect", port)
        elif choice == "2":
            print("Place the source EM410x card on the LF antenna, then press Enter.")
            input()
            _result, scan = run_pm3_and_parse_card(runner, "lf em 410x reader", port)
            tag_id = scan.card_id or require_hex("EM410x ID (5 bytes, e.g. 0F0368568B): ", 5)
            target = target_option_menu()
            print("Place the writable LF blank on the LF antenna.")
            if ask_yes_no("Detect blank before writing?", default=True):
                run_pm3_and_parse_card(runner, "lf t55xx detect", port)
            command = build_em410x_clone_command(tag_id, target)
            write_result = run_tag_write(runner, command, port)
            if write_result:
                runner.print("Read back the clone and compare the ID.")
                _verify_result, verify_scan = run_pm3_and_parse_card(runner, "lf em 410x reader", port)
                if verify_scan.card_id == tag_id.upper():
                    runner.print("Clone verification: ID matches.")
                else:
                    runner.print("Clone verification: ID did not match or could not be parsed.")
        elif choice == "3":
            print("Place the source HID Prox card on the LF antenna, then press Enter.")
            input()
            _result, scan = run_pm3_and_parse_card(runner, "lf hid reader", port)
            target = target_option_menu()
            if scan.raw:
                command = build_hid_clone_command(raw=scan.raw, target=target)
            elif scan.facility_code and scan.card_number:
                command = build_hid_clone_command(
                    facility_code=scan.facility_code,
                    card_number=scan.card_number,
                    target=target,
                )
            else:
                print("HID source format:")
                print("  1. Raw HID hex")
                print("  2. H10301 facility/card")
                print("  3. Binary payload")
                print("  4. New ASN.1 PACS hex")
                mode = input("Select: ").strip()
                if mode == "1":
                    command = build_hid_clone_command(raw=require_hex("Raw HID hex: "), target=target)
                elif mode == "2":
                    fc = input("Facility code: ").strip()
                    cn = input("Card number: ").strip()
                    command = build_hid_clone_command(facility_code=fc, card_number=cn, target=target)
                elif mode == "3":
                    binary = input("Binary payload: ").strip()
                    command = build_hid_clone_command(binary=binary, target=target)
                elif mode == "4":
                    command = build_hid_clone_command(new_pacs=require_hex("New ASN.1 PACS hex: "), target=target)
                else:
                    print("Invalid choice.")
                    continue
            print("Place the writable LF blank on the LF antenna.")
            if ask_yes_no("Detect blank before writing?", default=True):
                run_pm3_and_parse_card(runner, "lf t55xx detect", port)
            write_result = run_tag_write(runner, command, port)
            if write_result:
                runner.print("Read back the clone and compare the displayed HID values.")
                run_pm3_and_parse_card(runner, "lf hid reader", port)
        elif choice == "4":
            print("Place the source AWID card on the LF antenna, then press Enter.")
            input()
            _result, scan = run_pm3_and_parse_card(runner, "lf awid reader", port)
            target = target_option_menu()
            fmt = scan.format_length or input("AWID format length (26/34/37/50): ").strip()
            fc = scan.facility_code or input("Facility code: ").strip()
            cn = scan.card_number or input("Card number: ").strip()
            print("Place the writable LF blank on the LF antenna.")
            if ask_yes_no("Detect blank before writing?", default=True):
                run_pm3_and_parse_card(runner, "lf t55xx detect", port)
            write_result = run_tag_write(runner, build_awid_clone_command(fmt, fc, cn, target), port)
            if write_result:
                runner.print("Read back the clone and compare the displayed AWID values.")
                run_pm3_and_parse_card(runner, "lf awid reader", port)
        else:
            print("Invalid choice.")


def mifare_size_option() -> str:
    print("MIFARE Classic size:")
    print("  1. 1K / S50")
    print("  2. 2K")
    print("  3. 4K / S70")
    print("  4. Mini")
    choice = input("Select, or press Enter for 1: ").strip()
    return {"2": "--2k", "3": "--4k", "4": "--mini"}.get(choice, "--1k")


def hf_mifare_menu(runner: Runner, port: str | None) -> None:
    while True:
        print()
        print("MIFARE Classic Lab Copy")
        print("  1. Identify / card info")
        print("  2. Auto key-check + dump (recommended)")
        print("  3. Restore dump to card")
        print("  4. Advanced: load dump to magic Gen1a card")
        print("  5. Manual dump with existing key file")
        print("  0. Back")
        choice = input("Select: ").strip()
        if choice == "0":
            return
        if choice == "1":
            runner.print("Place the MIFARE Classic card on the HF antenna.")
            _search_result, search_scan = run_pm3_and_parse_card(runner, "hf search", port)
            run_pm3_and_parse_card(runner, "hf 14a reader", port, timeout=30)
            run_pm3_and_parse_card(runner, "hf mf info", port)
            if search_scan.status == "card:hf_mifare_classic":
                runner.print("Recommended next step: choose option 2 to auto key-check and dump.")
        elif choice == "2":
            runner.print("Place the MIFARE Classic card on the HF antenna.")
            _search_result, search_scan = run_pm3_and_parse_card(runner, "hf search", port)
            if search_scan.status != "card:hf_mifare_classic":
                runner.print("MIFARE Classic was not confirmed. Reposition the card and try identify again.")
                continue
            mifare_auto_keycheck_and_dump(runner, port, search_scan)
        elif choice == "3":
            runner.print("Restore writes a dump to a card you own or are authorized to test.")
            size = mifare_size_option()
            dump_file = input("Dump file path: ").strip()
            key_file = input("Optional key file path, or Enter to omit: ").strip()
            command = build_mifare_restore_command(size, dump_file, key_file)
            if runner.confirm_destructive("restore tag"):
                Pm3CommandRunner(runner).run(command, port, timeout=240)
        elif choice == "4":
            runner.print("Advanced lab-only flow for magic Gen1a cards with writable block 0.")
            size = mifare_size_option()
            dump_file = input("Dump file path: ").strip()
            if runner.confirm_destructive("write tag"):
                Pm3CommandRunner(runner).run(f"hf mf cload {size} -f {pm3_arg(dump_file)}", port, timeout=240)
        elif choice == "5":
            mifare_manual_dump_menu(runner, port)
        else:
            print("Invalid choice.")


def scan_card_wizard(runner: Runner, port: str | None, mode: str | None = None) -> list[CardScanResult]:
    scans: list[CardScanResult] = []
    if mode is None:
        print()
        print("Scan Card")
        print("  1. HF card on square HF antenna")
        print("  2. LF card on round LF antenna")
        print("  3. Unsure / try both")
        print("  0. Back")
        choice = input("Select: ").strip()
        if choice == "0":
            return scans
        mode = {"1": "hf", "2": "lf", "3": "both"}.get(choice, "both")

    pm3 = Pm3CommandRunner(runner)
    runner.print("Running antenna tune first. This is informative; it does not change hardware.")
    pm3.run("hw tune", port, timeout=45)

    if mode in {"hf", "both"}:
        runner.print("")
        runner.print("HF scan: keep one card still on the square HF antenna.")
        runner.print(command_usage(runner.workspace, "hf search"))
        _, search_scan = run_pm3_and_parse_card(runner, "hf search", port, timeout=60)
        scans.append(search_scan)
        if search_scan.status in {"card:hf_mifare_classic", "card:hf_iso14443a", "card:hf_detected", "card:unknown"}:
            runner.print(command_usage(runner.workspace, "hf 14a reader"))
            _reader_result, reader_scan = run_pm3_and_parse_card(runner, "hf 14a reader", port, timeout=30)
            scans.append(reader_scan)

    if mode in {"lf", "both"}:
        runner.print("")
        runner.print("LF scan: keep one card still on the round LF antenna.")
        runner.print(command_usage(runner.workspace, "lf search"))
        _lf_result, lf_scan = run_pm3_and_parse_card(runner, "lf search", port, timeout=60)
        scans.append(lf_scan)

    if scans and all(scan.status in {"card:unknown", "card:no_card"} for scan in scans):
        runner.print("")
        runner.print("No supported LF/HF tag was detected.")
        runner.print("If this is a long-range garage/parking card, it is likely UHF/active RFID and outside Proxmark3/Flipper LF-HF support.")
        runner.print("Next hardware to check: EPC Gen2 UHF reader or SDR/spectrum analyzer.")
    return scans


def best_card_scan(scans: Sequence[CardScanResult]) -> CardScanResult | None:
    priority = [
        "card:hf_mifare_classic",
        "card:lf_em410x",
        "card:lf_hid",
        "card:lf_awid",
        "card:hf_iso14443a",
        "card:hf_ntag_ultralight",
        "card:hf_desfire",
        "card:hf_iso15693",
        "card:hf_iclass",
        "card:hf_felica",
        "card:hf_legic",
        "card:lf_indala",
        "card:lf_ioprox",
        "card:lf_nexwatch",
        "card:lf_noralsy",
        "card:lf_viking",
        "card:lf_jablotron",
        "card:lf_paradox",
        "card:lf_pac",
        "card:lf_securakey",
        "card:lf_gallagher",
        "card:lf_guardall",
        "card:lf_visa2000",
        "card:lf_presco",
        "card:lf_nedap",
        "card:blank_writable",
        "card:hf_detected",
        "card:lf_detected",
    ]
    for status in priority:
        for scan in scans:
            if scan.status == status:
                return scan
    return None


def start_here_assistant(runner: Runner, port: str | None) -> None:
    selected_port = choose_port(runner, port)
    runner.print("Start Here: put exactly one card/tag on the likely antenna.")
    runner.print("If unsure, choose both; the app will explain what it found.")
    scans = scan_card_wizard(runner, selected_port)
    best = best_card_scan(scans)
    if best is None:
        return
    runner.print("")
    runner.print("Recommended next step:")
    if best.status == "card:hf_mifare_classic":
        runner.print("This is MIFARE Classic. The safe read path is automatic: key-check, save key file, dump data.")
        mifare_auto_keycheck_and_dump(runner, selected_port, best)
    elif best.status in {"card:lf_em410x", "card:lf_hid", "card:lf_awid"}:
        runner.print(f"This looks like {best.family}. Open the LF clone menu if you own the card and blank.")
        if ask_yes_no("Open LF clone menu now?", default=True):
            lf_clone_menu(runner, selected_port)
    elif best.status == "card:hf_iso14443a":
        runner.print("This is an HF ISO14443A card. If it is MIFARE Classic, use the MIFARE Classic lab menu; otherwise use raw PM3 protocol commands.")
    else:
        runner.print(best.clone_hint)


def identify_menu(runner: Runner, port: str | None) -> None:
    while True:
        print()
        print("Scan Card")
        print("  1. Guided scan")
        print("  2. LF search only")
        print("  3. HF search only")
        print("  0. Back")
        choice = input("Select: ").strip()
        if choice == "0":
            return
        if choice == "1":
            scan_card_wizard(runner, port)
        elif choice == "2":
            scan_card_wizard(runner, port, "lf")
        elif choice == "3":
            scan_card_wizard(runner, port, "hf")
        else:
            print("Invalid choice.")


def raw_pm3_shell(runner: Runner, port: str | None) -> None:
    args = ["pm3"]
    if port:
        args.extend(["-p", port])
    if not runner.dry_run:
        runner.data_dir.mkdir(parents=True, exist_ok=True)
    runner.run(args, cwd=runner.data_dir)


def setup_wizard(runner: Runner, source_ref: str, skip_upgrade: bool, port: str | None, flash_timeout: int) -> str | None:
    runner.print("Troubleshoot / Repair")
    install_tools(runner, autonomous=False, skip_upgrade=skip_upgrade)
    hardware = detect_hardware_profile(runner, port)
    print_hardware_profile(runner, hardware)
    firmware_info(runner, hardware)
    if ask_yes_no("Sync official Proxmark3 source repo now?", default=True):
        sync_source(runner, source_ref)
    selected_port = choose_port(runner, port)
    if selected_port:
        pm3 = Pm3CommandRunner(runner)
        version = pm3.run("hw version", selected_port, timeout=30)
        status = pm3.run("hw status", selected_port, timeout=30)
        tune = pm3.run("hw tune", selected_port, timeout=45)
        runner.print("")
        runner.print("Health report:")
        runner.print(f"  port: {selected_port}")
        runner.print(f"  hardware: {hardware.name} ({hardware.confidence})")
        runner.print(f"  hw version: {version.status}")
        runner.print(f"  hw status: {status.status}")
        runner.print(f"  hw tune: {tune.status}")
        if version.status in {"device:mismatch", "device:stale_port", "device:no_port", "command:failed", "command:timeout"}:
            runner.print("The device is visible but not healthy enough for normal commands.")
            if ask_yes_no("Open firmware repair/flash flow now?", default=False):
                repair_firmware(runner, selected_port)
        else:
            runner.print("Device is ready for scan/clone workflows.")
    return selected_port


def firmware_menu(runner: Runner, port: str | None, flash_timeout: int) -> str | None:
    selected_port = port
    while True:
        print()
        print("Firmware / repair")
        print("  1. Detect Proxmark hardware profile")
        print("  2. Show firmware files and fit check")
        print("  3. Build exact 256 KB firmware profile")
        print("  4. Repair firmware from detected profile")
        print("  5. Diagnose firmware/client handshake")
        print("  6. Flash selected firmware bundle manually")
        print("  0. Back")
        choice = input("Select: ").strip()
        if choice == "0":
            return selected_port
        if choice == "1":
            selected_port = choose_port(runner, selected_port)
            print_hardware_profile(runner, detect_hardware_profile(runner, selected_port))
        elif choice == "2":
            selected_port = choose_port(runner, selected_port)
            hardware = detect_hardware_profile(runner, selected_port)
            print_hardware_profile(runner, hardware)
            firmware_info(runner, hardware)
        elif choice == "3":
            print("Firmware profile:")
            print("  1. Generic 256 KB LF")
            print("  2. Generic 256 KB HF MIFARE")
            subchoice = input("Select, or press Enter for 1: ").strip()
            profile_key = "generic-256-hf-mf" if subchoice == "2" else "generic-256-lf"
            hardware = detect_hardware_profile(runner, selected_port)
            ensure_profile_firmware(runner, profile_key, hardware)
        elif choice == "4":
            selected_port = choose_port(runner, selected_port)
            repair_firmware(runner, selected_port)
        elif choice == "5":
            selected_port = choose_port(runner, selected_port)
            diagnose(runner, selected_port)
        elif choice == "6":
            selected_port = choose_port(runner, selected_port)
            hardware = detect_hardware_profile(runner, selected_port)
            flash_firmware(runner, selected_port, timeout=flash_timeout, hardware=hardware)
        else:
            print("Invalid choice.")


def maintenance_menu(runner: Runner, source_ref: str, skip_upgrade: bool, port: str | None) -> str | None:
    selected_port = port
    while True:
        print()
        print("Advanced / Raw PM3")
        print("  1. Install/update local tools")
        print("  2. Sync official Proxmark3 Git source")
        print("  3. Tune antennas")
        print("  4. Open raw pm3 shell")
        print("  5. Firmware details / manual flash")
        print("  0. Back")
        choice = input("Select: ").strip()
        if choice == "0":
            return selected_port
        if choice == "1":
            install_tools(runner, autonomous=False, skip_upgrade=skip_upgrade)
        elif choice == "2":
            sync_source(runner, source_ref)
        elif choice == "3":
            selected_port = choose_port(runner, selected_port)
            pm3_command(runner, "hw tune", selected_port)
        elif choice == "4":
            selected_port = choose_port(runner, selected_port)
            raw_pm3_shell(runner, selected_port)
        elif choice == "5":
            selected_port = firmware_menu(runner, selected_port, flash_timeout=0)
        else:
            print("Invalid choice.")


def interactive_menu(
    runner: Runner,
    source_ref: str,
    skip_upgrade: bool,
    port: str | None,
    flash_timeout: int,
) -> None:
    selected_port = port
    while True:
        print()
        print("Proxmark3 Mini App")
        print("  1. Start here: scan card and guide me")
        print("  2. Scan only")
        print("  3. Clone LF card")
        print("  4. MIFARE Classic lab copy")
        print("  5. Troubleshoot / firmware repair")
        print("  6. Advanced / Raw PM3")
        print("  0. Exit")
        choice = input("Select: ").strip()
        if choice == "0":
            return
        if choice == "1":
            start_here_assistant(runner, selected_port)
        elif choice == "2":
            selected_port = choose_port(runner, selected_port)
            identify_menu(runner, selected_port)
        elif choice == "3":
            selected_port = choose_port(runner, selected_port)
            lf_clone_menu(runner, selected_port)
        elif choice == "4":
            selected_port = choose_port(runner, selected_port)
            hf_mifare_menu(runner, selected_port)
        elif choice == "5":
            selected_port = setup_wizard(runner, source_ref, skip_upgrade, selected_port, flash_timeout)
        elif choice == "6":
            selected_port = maintenance_menu(runner, source_ref, skip_upgrade, selected_port)
        else:
            print("Invalid choice.")


def autonomous(runner: Runner, source_ref: str, skip_upgrade: bool, port: str | None) -> None:
    install_tools(runner, autonomous=True, skip_upgrade=skip_upgrade)
    sync_source(runner, source_ref)
    hardware = detect_hardware_profile(runner, port)
    print_hardware_profile(runner, hardware)
    firmware_info(runner, hardware)
    diagnose(runner, port)


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Proxmark3 mini app")
    parser.add_argument("--autonomous", action="store_true", help="install/update tools, sync source, and diagnose without prompts")
    parser.add_argument("--sync-source", action="store_true", help="find, clone, fetch, and pull official Proxmark3 source")
    parser.add_argument("--install-tools", action="store_true", help="install missing dependencies and Proxmark3 tooling")
    parser.add_argument("--diagnose", action="store_true", help="check tools, ports, USB descriptor, firmware, and antenna tuning")
    parser.add_argument("--detect-hardware", action="store_true", help="detect Proxmark hardware profile from hw version or bootloader evidence")
    parser.add_argument("--firmware-info", action="store_true", help="show exact firmware files selected for flashing")
    parser.add_argument("--build-firmware-profile", choices=sorted(FIRMWARE_PROFILES), help="build a local firmware profile and verify its ELF layout")
    parser.add_argument("--repair-firmware", action="store_true", help="detect hardware, choose/build fitting firmware, then flash bootrom and fullimage separately")
    parser.add_argument("--firmware-profile", choices=sorted(FIRMWARE_PROFILES), help="profile to use with --repair-firmware")
    parser.add_argument("--flash-firmware", action="store_true", help="flash stable Homebrew firmware after confirmation")
    parser.add_argument("--scan-card", choices=["hf", "lf", "both"], help="run guided card scan commands for HF, LF, or both")
    parser.add_argument("--flash-timeout", type=int, default=0, help="seconds before killing flash command; 0 means no timeout")
    parser.add_argument("--dry-run", action="store_true", help="print commands without changing system, firmware, or tags")
    parser.add_argument("--yes", action="store_true", help="skip confirmation prompts, including destructive actions")
    parser.add_argument("--port", help="explicit Proxmark serial port")
    parser.add_argument("--workspace", type=Path, default=workspace_default(), help="workspace directory")
    parser.add_argument("--source-ref", default="master", help="Git branch/ref for official source checkout")
    parser.add_argument("--skip-upgrade", action="store_true", help="install missing tools but skip brew upgrade")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    workspace = args.workspace.expanduser().resolve()
    runner = Runner(workspace, dry_run=args.dry_run, yes=args.yes)
    runner.print(f"{APP_NAME} started")

    try:
        if args.autonomous:
            autonomous(runner, args.source_ref, args.skip_upgrade, args.port)
            return 0
        ran_action = False
        if args.install_tools:
            install_tools(runner, autonomous=args.yes, skip_upgrade=args.skip_upgrade)
            ran_action = True
        if args.sync_source:
            sync_source(runner, args.source_ref)
            ran_action = True
        if args.diagnose:
            diagnose(runner, args.port)
            ran_action = True
        if args.detect_hardware:
            print_hardware_profile(runner, detect_hardware_profile(runner, args.port))
            ran_action = True
        if args.firmware_info:
            hardware = detect_hardware_profile(runner, args.port)
            print_hardware_profile(runner, hardware)
            firmware_info(runner, hardware)
            ran_action = True
        if args.build_firmware_profile:
            hardware = detect_hardware_profile(runner, args.port)
            print_hardware_profile(runner, hardware)
            ensure_profile_firmware(runner, args.build_firmware_profile, hardware)
            ran_action = True
        if args.repair_firmware:
            repair_firmware(runner, args.port, args.firmware_profile)
            ran_action = True
        if args.flash_firmware:
            hardware = detect_hardware_profile(runner, args.port)
            flash_firmware(runner, args.port, timeout=args.flash_timeout, hardware=hardware)
            ran_action = True
        if args.scan_card:
            selected_port = choose_port(runner, args.port)
            scan_card_wizard(runner, selected_port, args.scan_card)
            ran_action = True
        if not ran_action:
            interactive_menu(runner, args.source_ref, args.skip_upgrade, args.port, args.flash_timeout)
        return 0
    except KeyboardInterrupt:
        runner.print("Interrupted.")
        return 130
    except CommandError as exc:
        runner.print(str(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
