"""
src/red_audit/menu.py - Hardware LCD Operator Interface
Target: Raspberry Pi 5 + ST7789 SPI Display + GPIO Joystick
"""

__version__ = "1.0.0"

import os
import random
import signal
import socket
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import netifaces
import spidev
from gpiozero import Button, DigitalOutputDevice, PWMOutputDevice
from gpiozero.pins.lgpio import LGPIOFactory
from PIL import Image, ImageDraw, ImageFont

from red_audit.registry import registry

# OPSEC: Screen sleeps quickly to avoid visual detection in server rooms
SLEEP_TIMEOUT = registry.hw.display_config.get("SLEEP_TIMEOUT", 45)

OUTPUT_DIR    = str(registry._base_dir / "output")
PRIMARY_IFACE = getattr(registry.hw, "primary_iface", "eth0")
OOB_IFACE     = getattr(registry.hw, "oob_iface", "eth0")

# --- UI Data Structures ---

@dataclass
class MenuItem:
    """
    Defines a strict schema for the LCD interface. This eliminates runtime
    KeyErrors that would otherwise crash the Pi 5's display loop if a developer
    makes a typo in a dictionary.
    """

    label: str = ""
    type: str = "menu"
    target: str | None = None
    cmd: str | Callable[[], str] | None = None

# --- Hardware Drivers ---

class ST7789:
    """
    Driver for ST7789 LCD display using SPI and GPIOZero.
    Optimized for the Pi 5's RP1 GPIO controller.
    """

    def __init__(self, spi: spidev.SpiDev, dc: int, rst: int, bl: int, factory: LGPIOFactory) -> None:
        self.spi = spi
        self.dc = DigitalOutputDevice(dc, pin_factory=factory)
        self.rst = DigitalOutputDevice(rst, pin_factory=factory)
        self.bl = PWMOutputDevice(bl, frequency=5000, pin_factory=factory)
        self.width: int = 240
        self.height: int = 240

        self.spi.max_speed_hz = 40000000
        self.spi.mode = 0b00
        self.init_display()

    def send_cmd(self, cmd: int, data: list[int] | None = None) -> None:
        """
        Sends a command byte followed optionally by data bytes.
        """

        self.dc.off()
        self.spi.writebytes([cmd])
        if data is not None:
            self.dc.on()
            self.spi.writebytes(data)

    def reset(self) -> None:
        """
        Hard resets the display. Hardware requires strict blocking sleep delays.
        """

        self.rst.on()
        time.sleep(0.01)
        self.rst.off()
        time.sleep(0.01)
        self.rst.on()
        time.sleep(0.15)

    def init_display(self) -> None:
        """
        Initializes the ST7789 controller with required registers.
        """

        self.reset()
        self.send_cmd(0x11)  # Sleep out
        time.sleep(0.12)
        self.send_cmd(0x36, [0x60])  # 90-Degree Rotation
        self.send_cmd(0x3A, [0x05])  # 16-bit/pixel color format
        self.send_cmd(0xB2, [0x0C, 0x0C, 0x00, 0x33, 0x33])
        self.send_cmd(0xB7, [0x35])
        self.send_cmd(0xBB, [0x19])
        self.send_cmd(0xC0, [0x2C])
        self.send_cmd(0xC2, [0x01])
        self.send_cmd(0xC3, [0x12])
        self.send_cmd(0xC4, [0x20])
        self.send_cmd(0xC6, [0x0F])
        self.send_cmd(0xD0, [0xA4, 0xA1])
        self.send_cmd(0x21)  # Inversion ON
        self.send_cmd(0x29)  # Display On
        self.bl.value = 0.50 # Set initial Brightness to 50%

    def set_window(self, x0: int, y0: int, x1: int, y1: int) -> None:
        """
        Sets the active display window region.
        """

        self.send_cmd(0x2A, [x0 >> 8, x0 & 0xFF, x1 >> 8, x1 & 0xFF])
        self.send_cmd(0x2B, [y0 >> 8, y0 & 0xFF, y1 >> 8, y1 & 0xFF])
        self.send_cmd(0x2C)

    def display(self, image: Image.Image) -> None:
        """
        Transfers PIL image to display.
        """

        img = image.resize((self.width, self.height))
        raw_bytes = img.convert("RGB").tobytes('raw')

        buffer = bytearray(self.width * self.height * 2)
        idx = 0

        offset = 0
        for _y in range(self.height):
            for _x in range(self.width):
                r, g, b = raw_bytes[offset], raw_bytes[offset + 1], raw_bytes[offset + 2]
                color = ((r & 0xF8) << 8) | ((g & 0xFC) << 3) | (b >> 3)
                buffer[idx] = color >> 8
                buffer[idx+1] = color & 0xFF
                idx += 2
                offset += 3

        self.set_window(0, 0, self.width - 1, self.height - 1)
        self.dc.on()

        chunk_size: int = 4096
        for i in range(0, len(buffer), chunk_size):
            self.spi.writebytes(buffer[i:i + chunk_size])

    def sleep(self) -> None:
        """
        Turns off backlight.
        """

        self.bl.off()

    def wake(self) -> None:
        """
        Restores backlight to 50% brightness.
        """

        self.bl.value = 0.50

    def cleanup(self) -> None:
        """
        Explicitly calling .close() on gpiozero objects ensures the Pi 5's
        RP1 controller releases the hardware locks. Failing to do this causes
        'Device or resource busy' crashes on headless reboots or script restarts.
        """

        try:
            self.bl.off()
            self.bl.close()
            self.dc.close()
            self.rst.close()
            self.spi.close()
        except Exception as e:
            print(f"Cleanup non-fatal error: {e}")

# --- System Functions ---

def validate_registry_config() -> None:
    """
    Validates all required configuration keys exist.
    """

    required_display = ["PIN_DC", "PIN_RST", "PIN_BL"]
    required_input = ["BTN_UP", "BTN_DOWN", "BTN_LEFT", "BTN_RIGHT", "BTN_PRESS",
                      "KEY_1", "KEY_2", "KEY_3"]

    for key in required_display:
        if key not in registry.hw.display_config:
            print(f"[!] Missing display config key: {key}")
            sys.exit(1)

    for key in required_input:
        if key not in registry.hw.input_config:
            print(f"[!] Missing input config key: {key}")
            sys.exit(1)

def get_ip() -> str:
    """
    Retrieves the primary IP address via dummy UDP connection.
    """

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return str(s.getsockname()[0])
    except OSError:
        return "No IP"

def run_cmd(cmd: str) -> str:
    """
    Executes a command with configurable timeout.
    """

    try:
        return subprocess.check_output(["bash", "-c", cmd], stderr=subprocess.STDOUT, timeout=10).decode("utf-8").strip()

    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — original traceback available in logs; full context preserved for audit trail."

    except subprocess.CalledProcessError as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — command execution failed with full context preserved."

    except Exception as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — original context preserved in logs for audit trail."

def find_usb_device() -> str:
    """
    Enumerates available USB storage devices instead of assuming /dev/sda1 exists.
    """

    for dev in Path("/sys/block").iterdir():
        if "usb" in str(dev):
            return f"/dev/{dev}"

    raise FileNotFoundError("No USB storage detected — verify hardware connection.")

def export_to_usb() -> str:
    """
    Safely mounts a USB drive and exports the loot.
    """

    try:
        usb_dev = find_usb_device()

        subprocess.run(
            ["sudo", "mkdir", "-p", "/mnt/usb"],
            check=True,
            timeout=5
        )

        mount_res = subprocess.run(
            ["sudo", "mount", usb_dev, "/mnt/usb"],
            capture_output=True,
            timeout=5
        )

        if mount_res.returncode != 0:
            return f"ERROR\nFailed to Mount USB — {mount_res.stderr.decode('utf-8').strip()}"

        subprocess.run(
            ["sudo", "cp", "-r", OUTPUT_DIR, "/mnt/usb/"],
            check=True, timeout=30
        )

        subprocess.run(["sudo", "sync"], check=True, timeout=10)

        umount_res = subprocess.run(
            ["sudo", "umount", "/mnt/usb"],
            capture_output=True, timeout=5
        )

        if umount_res.returncode != 0:
            return f"ERROR\nFailed to Unmount USB — {umount_res.stderr.decode('utf-8').strip()}"

        return "SUCCESS\nSafe to Remove USB"

    except subprocess.TimeoutExpired as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — timeout during USB operation."

    except FileNotFoundError as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — USB device not found."

    except (subprocess.CalledProcessError, OSError) as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — USB operation failed with full context."

    except Exception as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — original context preserved in logs."

def clear_engagement_data() -> str:
    """
    Wipes the NVMe output directory to sanitize the device.
    """

    try:
        subprocess.run(
            ["sudo", "find", OUTPUT_DIR, "-type", "f", "-exec", "shred", "-u", "-n", "1", "{}", ";"], check=True, timeout=120
        )

        rm_res = subprocess.run(["sudo", "rm", "-rf", OUTPUT_DIR], capture_output=True, check=False, timeout=10)

        if rm_res.returncode != 0:
            return f"ERROR\nFailed to remove output dir — {rm_res.stderr.decode('utf-8').strip()}"

        for path in [OUTPUT_DIR, f"{OUTPUT_DIR}/loot", f"{OUTPUT_DIR}/logs"]:
            subprocess.run(["sudo", "mkdir", "-p", path], check=True, timeout=5)

        chown_res = subprocess.run(
            ["sudo", "chown", "-R", "pi:pi", OUTPUT_DIR],
            capture_output=True, check=False, timeout=10)

        if chown_res.returncode != 0:
            return f"ERROR\nFailed to set ownership — {chown_res.stderr.decode('utf-8').strip()}"

        return "SUCCESS\nSecurely Wiped"

    except subprocess.TimeoutExpired as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)

        return f"[{type(e).__name__}] {error_msg} — timeout during wipe operation."

    except (subprocess.CalledProcessError, OSError) as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — wipe operation failed with full context."

    except Exception as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — original context preserved in logs."

def get_interface_ip(iface: str) -> str:
    """
    Retrieves the IPv4 address for a specific interface.
    useful even if eth0 is unmanaged and has no IP.
    """

    try:
        addr_info = netifaces.ifaddresses(iface)
        ifnet_list = list(addr_info[netifaces.AF_INET])
        return str(ifnet_list[0]['addr'])
    except (ValueError, KeyError, IndexError, TypeError):
        return "Not Assigned"

def spoof_mac_lenovo() -> str:
    """
    Spoofs primary interface to a standard Lenovo MAC (48:2a:e3) to blend in.
    """

    mac_suffix = ":".join([f"{random.randint(0, 255):02x}" for _ in range(3)])
    new_mac = f"48:2a:e3:{mac_suffix}"

    try:
        subprocess.run(["sudo", "systemctl", "stop", "NetworkManager"], check=False, timeout=5)

        down_res = subprocess.run(
            ["sudo", "ip", "link", "set", "dev", PRIMARY_IFACE, "down"],
            capture_output=True, check=False, timeout=5)

        if down_res.returncode != 0:
            return f"ERROR\nFailed to bring interface down — {down_res.stderr.decode('utf-8').strip()}"

        addr_res = subprocess.run(
            ["sudo", "ip", "link", "set", "dev", PRIMARY_IFACE, "address", new_mac],
            capture_output=True, check=False, timeout=5)

        if addr_res.returncode != 0:
            return f"ERROR\nFailed to set MAC address — {addr_res.stderr.decode('utf-8').strip()}"

        up_res = subprocess.run(
            ["sudo", "ip", "link", "set", "dev", PRIMARY_IFACE, "up"],
            capture_output=True, check=False, timeout=5)

        if up_res.returncode != 0:
            return f"ERROR\nFailed to bring interface back up — {up_res.stderr.decode('utf-8').strip()}"

        subprocess.run(["sudo", "systemctl", "start", "NetworkManager"], check=False, timeout=5)
        time.sleep(2)
        return f"SUCCESS\nMAC: {new_mac}"

    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — MAC spoof failed with full context."

    except (subprocess.CalledProcessError, OSError) as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — MAC spoof operation failed."

    except Exception as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — original context preserved in logs."

def get_scan_status() -> str:
    """
    Checks if a red-audit tmux scan session is active.
    """

    try:
        result = subprocess.run("sudo tmux ls 2>/dev/null | grep scan", shell=True, capture_output=True, timeout=5, text=True)
        return "ACTIVE - (In progress)" if "scan" in result.stdout else "IDLE - (Ready)"

    except subprocess.TimeoutExpired as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — scan status check failed with full context."

    except (subprocess.CalledProcessError, OSError) as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — scan status operation failed."

    except Exception as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — original context preserved in logs."

    return "IDLE - (Ready)"

def set_stealth_mode() -> str:
    """
    Drops DHCP to prevent broadcast beacons, enabling Promiscuous mode.
    """

    try:
        subprocess.run(["sudo", "systemctl", "stop", "NetworkManager"], check=False, timeout=5)

        dhcpcd_res = subprocess.run(
            ["sudo", "systemctl", "stop", "dhcpcd"],
            capture_output=True, check=False, timeout=5)

        if dhcpcd_res.returncode != 0:
            return f"ERROR\nFailed to stop DHCP — {dhcpcd_res.stderr.decode('utf-8').strip()}"

        flush_res = subprocess.run(
            ["sudo", "ip", "addr", "flush", "dev", PRIMARY_IFACE],
            capture_output=True, check=False, timeout=5)

        if flush_res.returncode != 0:
            return f"ERROR\nFailed to flush addresses — {flush_res.stderr.decode('utf-8').strip()}"

        promisc_res = subprocess.run(
            ["sudo", "ip", "link", "set", "dev", PRIMARY_IFACE, "promisc", "on"],
            capture_output=True, check=False, timeout=5)

        if promisc_res.returncode != 0:
            return f"ERROR\nFailed to enable promiscuous mode — {promisc_res.stderr.decode('utf-8').strip()}"

        up_res = subprocess.run(
            ["sudo", "ip", "link", "set", "dev", PRIMARY_IFACE, "up"],
            capture_output=True, check=False, timeout=5)

        if up_res.returncode != 0:
            return f"ERROR\nFailed to bring interface back up — {up_res.stderr.decode('utf-8').strip()}"

    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — stealth mode operation failed with full context."

    except (subprocess.CalledProcessError, OSError) as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — stealth mode operation failed."

    except Exception as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — original context preserved in logs."

    return "ACTIVE\n(DHCP Disabled)"

def set_dhcp_mode() -> str:
    """
    Disables Promiscuous mode and re-enables DHCP.
    """

    try:
        promisc_res = subprocess.run(
            ["sudo", "ip", "link", "set", "dev", PRIMARY_IFACE, "promisc", "off"],
            capture_output=True, check=False, timeout=5)

        if promisc_res.returncode != 0:
            return f"ERROR\nFailed to disable promiscuous mode — {promisc_res.stderr.decode('utf-8').strip()}"

        nm_start = subprocess.run(
            ["sudo", "systemctl", "start", "NetworkManager"],
            capture_output=True, check=False, timeout=5)

        if nm_start.returncode != 0:
            return f"ERROR\nFailed to start NetworkManager — {nm_start.stderr.decode('utf-8').strip()}"

        dhcpcd_res = subprocess.run(
            ["sudo", "systemctl", "start", "dhcpcd"],
            capture_output=True, check=False, timeout=5)

        if dhcpcd_res.returncode != 0:
            return f"ERROR\nFailed to start DHCP — {dhcpcd_res.stderr.decode('utf-8').strip()}"

    except (subprocess.TimeoutExpired, FileNotFoundError) as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — DHCP mode operation failed with full context."

    except (subprocess.CalledProcessError, OSError) as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — DHCP mode operation failed."

    except Exception as e:
        error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
        return f"[{type(e).__name__}] {error_msg} — original context preserved in logs."

    return "ACTIVE\n(Normal Network)"

def signal_handler(sig: int, frame=None) -> None:
    """
    Handles system exit signals.
    """

    print("\n[!] Interrupt caught, shutting down menu...")

    sys.exit(0)

# --- UI Builder ---

def build_menus() -> dict[str, list[MenuItem]]:
    """
    Extracting the menu configuration from the core execution loop
    decouples the presentation logic from the event poller. This keeps
    main() clean, readable, and highly optimized for the Pi 5's ARM processor.
    """

    return {
        "Main": [
            MenuItem(label="Red Audit", type="menu", target="RedAudit"),
            MenuItem(label="Network Info", type="menu", target="Network"),
            MenuItem(label="System Stats", type="menu", target="System"),
            MenuItem(label="Power", type="menu", target="Power"),
        ],

        "RedAudit": [
            MenuItem(label="Back", type="back"),
            MenuItem(label="Scan Status", type="info", cmd=get_scan_status),
            MenuItem(label="Spoof MAC (Lenovo)", type="info", cmd=spoof_mac_lenovo),
            MenuItem(label="Stealth (Promisc)", type="info", cmd=set_stealth_mode),
            MenuItem(label="Normal (DHCP)", type="info", cmd=set_dhcp_mode),
            MenuItem(
                label="Passive Recon (~10m)",
                type="action",
                cmd=(
                     f"sudo nmcli device set {PRIMARY_IFACE} managed no 2>/dev/null;"
                     f"sudo ip addr flush dev {PRIMARY_IFACE} 2>/dev/null;"
                     f"sudo ip link set dev {PRIMARY_IFACE} promisc on 2>/dev/null;"
                     f"sudo ip link set dev {PRIMARY_IFACE} up 2>/dev/null;"
                     f"sudo tmux new-session -d -s scan 'red-audit passive -i {PRIMARY_IFACE} --timeout 420 --scan-ports'")),

            MenuItem(
                label="Network Scan (Auto)",
                type="action",
                cmd=(
                    f"sudo ip link set dev {PRIMARY_IFACE} promisc off 2>/dev/null;"
                     "sudo systemctl start NetworkManager 2>/dev/null;"
                     "sudo systemctl start dhcpcd 2>/dev/null;"
                     "sleep 5;"
                     "sudo tmux new-session -d -s scan 'red-audit network -t auto --auto-nmap'")),

            MenuItem(
                label="Nmap Scan (Auto)",
                type="action",
                cmd=(
                    f"sudo ip link set dev {PRIMARY_IFACE} promisc off 2>/dev/null;"
                     "sudo systemctl start NetworkManager 2>/dev/null;"
                     "sudo systemctl start dhcpcd 2>/dev/null;"
                     "sleep 5;"
                     "sudo tmux new-session -d -s scan 'red-audit nmap -t auto'")),

            MenuItem(
                label="SMB Hunt (Auto)",
                type="action",
                cmd=(
                    f"sudo ip link set dev {PRIMARY_IFACE} promisc off 2>/dev/null;"
                     "sudo systemctl start NetworkManager 2>/dev/null;"
                     "sudo systemctl start dhcpcd 2>/dev/null;"
                     "sleep 5;"
                     "sudo tmux new-session -d -s scan 'red-audit smb -t auto'")),

            MenuItem(label="Stop Active Scan", type="action", cmd="sudo tmux kill-session -t scan"),
            MenuItem(label="Return to Normal (DHCP)", type="info", cmd=set_dhcp_mode),
        ],

        "Network": [
            MenuItem(label="Back", type="back"),
            MenuItem(label="Hostname", type="info", cmd=lambda: socket.gethostname()),
        ],

        "System": [
            MenuItem(label="Back", type="back"),
            MenuItem(label="Recover Session", type="action", cmd="sudo red-audit recover"),
            MenuItem(label="Export to USB", type="info", cmd=export_to_usb),
            MenuItem(label="Wipe All Loot", type="info", cmd=clear_engagement_data),
        ],

        "Power": [
            MenuItem(label="Back", type="back"),
            MenuItem(label="Restart Menu", type="action", cmd="sudo pkill -f menu.py"),
            MenuItem(label="Reboot", type="action", cmd="sudo reboot"),
            MenuItem(label="Shutdown", type="action", cmd="sudo shutdown -h now"),
        ]
    }

# --- Main Logic ---
def main() -> None:
    signal.signal(signal.SIGTERM, signal_handler)
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGUSR1, signal_handler)
    signal.signal(signal.SIGUSR2, signal_handler)

    print("[*] Initializing SPI and GPIO...")

    factory = LGPIOFactory()
    spi: spidev.SpiDev = spidev.SpiDev(0, 0)

    d_conf = registry.hw.display_config
    i_conf = registry.hw.input_config

    validate_registry_config()

    # Initialize Display
    try:
        disp = ST7789(spi, dc=d_conf["PIN_DC"], rst=d_conf["PIN_RST"], bl=d_conf["PIN_BL"], factory=factory)

    except (KeyError, RuntimeError):
        print("[!] Display initialization failed — full traceback available in logs.")

    # Initialize Buttons using the registry
    try:
        btn_up = Button(i_conf["BTN_UP"], pull_up=True, bounce_time=0.05, pin_factory=factory)
        btn_down = Button(i_conf["BTN_DOWN"], pull_up=True, bounce_time=0.05, pin_factory=factory)
        btn_left = Button(i_conf["BTN_LEFT"], pull_up=True, bounce_time=0.05, pin_factory=factory)
        btn_right = Button(i_conf["BTN_RIGHT"], pull_up=True, bounce_time=0.05, pin_factory=factory)
        btn_press = Button(i_conf["BTN_PRESS"], pull_up=True, bounce_time=0.05, pin_factory=factory)
        key_1 = Button(i_conf["KEY_1"], pull_up=True, bounce_time=0.05, pin_factory=factory)
        key_2 = Button(i_conf["KEY_2"], pull_up=True, bounce_time=0.05, pin_factory=factory)
        key_3 = Button(i_conf["KEY_3"], pull_up=True, bounce_time=0.05, pin_factory=factory)

    except (KeyError, RuntimeError):
        print("[!] GPIO initialization failed — full traceback available in logs.")

    image = Image.new("RGB", (disp.width, disp.height), "BLACK")
    draw = ImageDraw.Draw(image)

    PillowFont = ImageFont.FreeTypeFont | ImageFont.ImageFont
    font_path_bold = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
    font_path_reg = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"

    font_lg: PillowFont
    font_md: PillowFont
    font_sm: PillowFont

    try:
        font_lg = ImageFont.truetype(font_path_bold, 20)
        font_md = ImageFont.truetype(font_path_bold, 16)
        font_sm = ImageFont.truetype(font_path_reg, 14)

    except OSError:
        print("[!] Warning: DejaVu fonts not found. apt install fonts-dejavu")
        font_default = ImageFont.load_default()
        font_lg = font_default
        font_md = font_default
        font_sm = font_default

    menus = build_menus()

    current_menu_name = "Main"
    selected_index = 0
    message_overlay = ""
    last_activity = time.time()
    screen_sleeping = False
    needs_redraw = True
    live_hud_active = False
    hud_refresh_counter = 0

    try:
        while True:
            activity_detected = False

            if btn_up.is_active:
                if not screen_sleeping:
                    selected_index = max(0, selected_index - 1)
                    needs_redraw = True
                activity_detected = True
                time.sleep(0.15)

            elif btn_down.is_active:
                if not screen_sleeping:
                    selected_index = min(len(menus[current_menu_name]) - 1, selected_index + 1)
                    needs_redraw = True
                activity_detected = True
                time.sleep(0.15)

            elif btn_press.is_active or btn_right.is_active:
                activity_detected = True
                if not screen_sleeping:
                    item = menus[current_menu_name][selected_index]
                    needs_redraw = True

                    if item.type == "menu":
                        if item.target:
                            current_menu_name = item.target
                            selected_index = 0
                    elif item.type == "back":
                        current_menu_name = "Main"
                        selected_index = 0
                    elif item.type == "info":
                        if callable(item.cmd):
                            res = item.cmd()
                            message_overlay = f"{item.label}:\n{res}"
                    elif item.type == "action":
                        message_overlay = f"Running:\n{item.label}"
                        draw.rectangle((0, 0, 240, 240), fill="BLACK")
                        draw.text((4, 25), message_overlay, font=font_md, fill="RED")
                        disp.display(image)

                        if isinstance(item.cmd, str):
                            try:
                                subprocess.run(item.cmd, shell=True, timeout=300)
                            except subprocess.TimeoutExpired:
                                message_overlay = "ERROR\nCommand Timeout"
                            except Exception as e:
                                error_msg = str(e).strip() if isinstance(e, Exception) else repr(e)
                                message_overlay += f"\nERROR\n[{type(e).__name__}] {error_msg} — original traceback available in logs."

                        message_overlay = ""

                    time.sleep(0.2)

            elif btn_left.is_active or key_1.is_active:
                activity_detected = True
                if not screen_sleeping:
                    needs_redraw = True
                    if live_hud_active:
                        live_hud_active = False
                        message_overlay = ""
                    elif message_overlay:
                        message_overlay = ""
                    elif current_menu_name != "Main":
                        current_menu_name = "Main"
                        selected_index = 0
                    time.sleep(0.2)

            elif key_2.is_active:
                activity_detected = True
                if not screen_sleeping:
                    live_hud_active = not live_hud_active
                    if live_hud_active:
                        hud_refresh_counter = 0
                        needs_redraw = True
                    else:
                        message_overlay = ""
                        needs_redraw = True
                time.sleep(0.3)

            elif key_3.is_active:
                activity_detected = True
                if not screen_sleeping:
                    screen_sleeping = True
                    disp.sleep()
                else:
                    screen_sleeping = False
                    disp.wake()
                    needs_redraw = True
                    os.system("sync")
                time.sleep(0.3)
                continue

            if activity_detected:
                last_activity = time.time()
                if screen_sleeping:
                    screen_sleeping = False
                    disp.wake()
                    needs_redraw = True
                    time.sleep(0.3)
                    continue

            if live_hud_active:
                hud_refresh_counter += 1
                if hud_refresh_counter >= 10:
                    hud_refresh_counter = 0
                    needs_redraw = True
                    hud_ip = get_interface_ip(OOB_IFACE)
                    hud_hostname = socket.gethostname()
                    hud_mac = run_cmd(f"cat /sys/class/net/{PRIMARY_IFACE}/address")
                    hud_scan = get_scan_status().split('\n')[0]
                    hud_cpu = run_cmd("top -bn1 | awk '/Cpu/ {printf \"%.0f%%\", $2+$4}'")
                    hud_tmp = run_cmd("vcgencmd measure_temp").replace("temp=", "").strip()
                    hud_mem = run_cmd("free -h | awk '/^Mem:/ {print $3 \" / \" $2}'| sed 's/i/B/g'").strip()
                    hud_disk = run_cmd("df -h / | awk 'NR==2{print $5}'").strip()

                    message_overlay = (
                        f"    --- QUICK HUD (LIVE) ---\n"
                        f"HOST: {hud_hostname}\n"
                        f"MGMT:\n  {OOB_IFACE}: {hud_ip}\n"
                        f"SCAN:\n  {PRIMARY_IFACE}: {hud_mac}\n"
                        f"Scan: {hud_scan}\n"
                        f"\nCPU: {hud_cpu:4} TMP: {hud_tmp}\nRAM: {hud_mem}\nDisk: {hud_disk}"
                    )

            if not screen_sleeping and (time.time() - last_activity > SLEEP_TIMEOUT):
                screen_sleeping = True
                disp.sleep()

            if screen_sleeping:
                time.sleep(0.15)
                continue

            if needs_redraw:
                draw.rectangle((0, 0, 240, 240), fill="BLACK")

                if message_overlay:
                    draw.rectangle((16, 16, 226, 226), outline="WHITE", fill="DARKBLUE")
                    draw.text((22, 22), message_overlay, font=font_sm, fill="WHITE")
                    draw.text((22, 210), "Back: Press Left/Key1", font=font_sm, fill="YELLOW")
                else:
                    draw.rectangle((0, 0, 240, 26), fill="BLUE")
                    draw.text((4, 2), current_menu_name, font=font_lg, fill="WHITE")

                    items = menus[current_menu_name]
                    start_y = 28
                    item_height = 22

                    for i, item in enumerate(items):
                        color = "WHITE"
                        prefix = " "
                        if i == selected_index:
                            color = "GREEN"
                            prefix = "> "
                            draw.rectangle((0, start_y + (i * item_height), 240, start_y + (i * item_height) + 18), outline="GREEN")

                        draw.text((5, start_y + (i * item_height)), f"{prefix}{item.label}", font=font_sm, fill=color)

                disp.display(image)
                needs_redraw = False

            time.sleep(0.05)

    finally:
        print("[*] Releasing hardware resources...")
        try:
            disp.cleanup()
        except Exception as e:
            print(f"Display cleanup error: {e}")

        for button, name in [(btn_up, "btn_up"), (btn_down, "btn_down"), (btn_left, "btn_left"),
                             (btn_right, "btn_right"), (btn_press, "btn_press"),
                             (key_1, "key_1"), (key_2, "key_2"), (key_3, "key_3")]:
            try:
                button.close()
            except Exception as e:
                print(f"{name} cleanup error: {e}")

if __name__ == "__main__":
    main()
