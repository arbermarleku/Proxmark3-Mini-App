import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pm3mini  # noqa: E402


HW_VERSION_512 = """
[+] Communicating with PM3 over USB-CDC
[usb|script] pm3 --> hw version
 [ Model ]
  Firmware.................. PM3 GENERIC
 [ Hardware ]
  --= uC: AT91SAM7S512 Rev A
  --= Embedded flash memory 512K bytes ( 73% used )
"""

OLD_MISMATCH = """
[+] Using UART port /dev/tty.usbmodem101
unknown command:: 0x61334d50
[!!] ERROR: cannot communicate with the Proxmark3
"""

BOOTROM_OK = """
[+] Loading ELF file /path/bootrom.elf
[=] Permitted flash range: 0x00100000-0x00180000
[+] Flashing...
[+] All done
"""

FULLIMAGE_OK = """
[+] Loading ELF file /path/fullimage.elf
[=] Permitted flash range: 0x00102000-0x00180000
[+] Flashing...
[+] All done
"""

INVALID_PORT = """
[!] ERROR: invalid serial port /dev/tty.usbmodem101
[!!] Could not find Proxmark3 on /dev/tty.usbmodem101.
"""

NO_PORT = "[!!] No port found\n"

MIFARE_SEARCH_MAGIC = """
[+] UID : 29 6B F6 39
[+] MIFARE Classic 1K
[=] Magic capabilities... Gen 1a
[=] Prng detection....... weak
"""

LF_NO_CARD = """
[-] Couldn't identify a chipset
[=] Try again with more/different samples
"""

MIFARE_MISSING_KEY = "[-] Error - can't find `hf-mf-296BF639-key.bin`\n"


class ParserTests(unittest.TestCase):
    def test_hw_version_flash_size(self) -> None:
        self.assertEqual(pm3mini.flash_size_from_hw_version(HW_VERSION_512), 512)
        status, next_action = pm3mini.classify_pm3_output("hw version", HW_VERSION_512, 0)
        self.assertEqual(status, "device:healthy")
        self.assertIn("responding", next_action)

    def test_device_error_classification(self) -> None:
        self.assertEqual(pm3mini.classify_pm3_output("hw version", OLD_MISMATCH, 1)[0], "device:mismatch")
        self.assertEqual(pm3mini.classify_pm3_output("pm3 --list", NO_PORT, 1)[0], "device:no_port")
        self.assertEqual(pm3mini.classify_pm3_output("hw version", INVALID_PORT, 1)[0], "device:stale_port")

    def test_flash_classification(self) -> None:
        self.assertEqual(
            pm3mini.classify_pm3_output("proxmark3 --flash --image bootrom.elf", BOOTROM_OK, 0)[0],
            "flash:bootrom_done",
        )
        self.assertEqual(
            pm3mini.classify_pm3_output("proxmark3 --flash --image fullimage.elf", FULLIMAGE_OK, 0)[0],
            "flash:fullimage_done",
        )

    def test_card_parsers(self) -> None:
        em = pm3mini.classify_card_output("lf em 410x reader", "[+] EM TAG ID : 0F0368568B")
        self.assertEqual(em.status, "card:lf_em410x")
        self.assertEqual(em.card_id, "0F0368568B")

        hid = pm3mini.classify_card_output("lf hid reader", "[+] HID Prox H10301 FC: 118 CN: 1603 raw: 2006ABCD")
        self.assertEqual(hid.status, "card:lf_hid")
        self.assertEqual(hid.raw, "2006ABCD")
        self.assertEqual(hid.facility_code, "118")
        self.assertEqual(hid.card_number, "1603")

        awid = pm3mini.classify_card_output("lf awid reader", "[+] AWID Format Len: 26 FC: 12 CN: 345")
        self.assertEqual(awid.status, "card:lf_awid")
        self.assertEqual(awid.format_length, "26")

        mf = pm3mini.classify_card_output("hf search", "[+] UID : 04 A1 B2 C3\n[+] MIFARE Classic 1K")
        self.assertEqual(mf.status, "card:hf_mifare_classic")
        self.assertEqual(mf.uid, "04A1B2C3")
        self.assertEqual(mf.mifare_size, "--1k")

        mf_info = pm3mini.classify_card_output("hf mf info", "[+] UID: 29 6B F6 39\n[=] --- Keys Information")
        self.assertEqual(mf_info.status, "card:hf_mifare_classic")

    def test_no_card_and_mifare_details(self) -> None:
        lf = pm3mini.classify_card_output("lf search", LF_NO_CARD)
        self.assertEqual(lf.status, "card:no_card")

        mf = pm3mini.classify_card_output("hf search", MIFARE_SEARCH_MAGIC)
        self.assertEqual(mf.status, "card:hf_mifare_classic")
        self.assertEqual(mf.uid, "296BF639")
        self.assertEqual(mf.mifare_size, "--1k")
        self.assertEqual(mf.magic, "GEN1A")
        self.assertEqual(mf.prng, "WEAK")

    def test_missing_mifare_key_classification(self) -> None:
        status, next_action = pm3mini.classify_pm3_output("hf mf dump --1k -f cards/x", MIFARE_MISSING_KEY, 1)
        self.assertEqual(status, "mifare:missing_key_file")
        self.assertIn("hf mf fchk", next_action)

    def test_mifare_size_detection(self) -> None:
        self.assertEqual(pm3mini.detect_mifare_size_option("MIFARE Classic 4K / S70"), "--4k")
        self.assertEqual(pm3mini.detect_mifare_size_option("MIFARE Classic Mini"), "--mini")
        self.assertIsNone(pm3mini.detect_mifare_size_option("ISO14443A unknown"))

    def test_common_non_clone_scan_classification(self) -> None:
        ntag = pm3mini.classify_card_output("hf search", "[+] UID : 04 AA BB CC DD EE FF\n[+] NTAG213")
        self.assertEqual(ntag.status, "card:hf_ntag_ultralight")
        self.assertEqual(ntag.uid, "04AABBCCDDEEFF")
        self.assertIn("does not offer one-click cloning", ntag.clone_hint)

        desfire = pm3mini.classify_card_output("hf search", "[+] MIFARE DESFire\n[+] UID : 04 11 22 33")
        self.assertEqual(desfire.status, "card:hf_desfire")

        indala = pm3mini.classify_card_output("lf search", "[+] Indala ID: 12345678")
        self.assertEqual(indala.status, "card:lf_indala")
        self.assertIn("No one-click clone", indala.clone_hint)


class CommandBuilderTests(unittest.TestCase):
    def test_clone_command_generation(self) -> None:
        self.assertEqual(
            pm3mini.build_em410x_clone_command("0f0368568b", "--q5"),
            "lf em 410x clone --id 0F0368568B --q5",
        )
        self.assertEqual(
            pm3mini.build_hid_clone_command(facility_code="118", card_number="1603", target="--em"),
            "lf hid clone -w H10301 --fc 118 --cn 1603 --em",
        )
        self.assertEqual(
            pm3mini.build_awid_clone_command("26", "12", "345"),
            "lf awid clone --fmt 26 --fc 12 --cn 345",
        )

    def test_mifare_command_generation(self) -> None:
        self.assertEqual(
            pm3mini.build_mifare_dump_command("--1k", "keys.bin", "dump-prefix"),
            "hf mf dump --1k -k keys.bin -f dump-prefix",
        )
        self.assertEqual(pm3mini.build_mifare_keycheck_command("--1k"), "hf mf fchk --1k --dump")
        self.assertEqual(
            pm3mini.build_mifare_restore_command("--4k", "dump.bin", "keys.bin"),
            "hf mf restore --4k -f dump.bin -k keys.bin --ka",
        )
        self.assertEqual(
            pm3mini.build_mifare_dump_command("--1k", "", "/tmp/ProxMark3 RDV/hf-mf-dump"),
            'hf mf dump --1k -f "/tmp/ProxMark3 RDV/hf-mf-dump"',
        )

    def test_firmware_ranking(self) -> None:
        homebrew = pm3mini.FirmwareBundle("Homebrew", Path("boot"), Path("full"), "source", profile="homebrew")
        generic = pm3mini.FirmwareBundle("Generic LF", Path("boot"), Path("full"), "source", profile="generic-256-lf")
        hw512 = pm3mini.HardwareProfile("Generic 512", "PM3GENERIC", 0x100000, 0x180000)
        hw256 = pm3mini.HardwareProfile("Generic 256", "PM3GENERIC", 0x100000, 0x140000)
        self.assertLess(pm3mini.firmware_bundle_rank(homebrew, hw512), pm3mini.firmware_bundle_rank(generic, hw512))
        self.assertLess(pm3mini.firmware_bundle_rank(generic, hw256), pm3mini.firmware_bundle_rank(homebrew, hw256))


class DryRunCliTests(unittest.TestCase):
    def run_pm3mini(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(ROOT / "pm3mini.py"), *args],
            cwd=ROOT,
            text=True,
            capture_output=True,
            timeout=30,
        )

    def test_scan_card_dry_run(self) -> None:
        result = self.run_pm3mini("--dry-run", "--scan-card", "both", "--port", "/dev/tty.fake")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("hw tune", result.stdout)
        self.assertIn("hf search", result.stdout)
        self.assertIn("lf search", result.stdout)

    def test_autonomous_dry_run(self) -> None:
        result = self.run_pm3mini("--dry-run", "--autonomous", "--skip-upgrade", "--port", "/dev/tty.fake")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("pm3mini started", result.stdout)
        self.assertIn("Diagnostics", result.stdout)


if __name__ == "__main__":
    unittest.main()
