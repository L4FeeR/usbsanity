"""Synthetic devices for demonstrating and testing the analyzer.

These exist because you should not need to own a Rubber Ducky to show that the
detection works, and because the test suite must be able to check the BadUSB
rules without any hardware at all.

Each sample is built exactly as M2 would have filled it in from real
descriptors, so the analyzer cannot tell these apart from a profiled device.
"""

from ..core.models import UsbConfiguration, UsbDevice, UsbEndpoint, UsbInterface

# Interface shorthands, using the real USB class codes.
def _storage(number: int = 0) -> UsbInterface:
    return UsbInterface(number=number, alt_setting=0, cls=0x08, subclass=0x06,
                        protocol=0x50, num_endpoints=2,
                        endpoints=[UsbEndpoint(0x81, 0x02, 512, 0),
                                   UsbEndpoint(0x02, 0x02, 512, 0)])


def _keyboard(number: int = 0) -> UsbInterface:
    return UsbInterface(number=number, alt_setting=0, cls=0x03, subclass=0x01,
                        protocol=0x01, num_endpoints=1,
                        endpoints=[UsbEndpoint(0x81, 0x03, 8, 10)],
                        hid_report_length=65)


def _mouse(number: int = 0) -> UsbInterface:
    return UsbInterface(number=number, alt_setting=0, cls=0x03, subclass=0x01,
                        protocol=0x02, num_endpoints=1,
                        endpoints=[UsbEndpoint(0x82, 0x03, 8, 10)])


def _ethernet(number: int = 0) -> UsbInterface:
    return UsbInterface(number=number, alt_setting=0, cls=0x02, subclass=0x06,
                        protocol=0x00, num_endpoints=1)


def build(
    *,
    vendor_id: str,
    product_id: str,
    vendor_name: str,
    product_name: str,
    interfaces: list[UsbInterface],
    serial: str | None = None,
    speed: str = "480",
    device_class: int = 0x00,
    devpath: str = "9-1",
) -> UsbDevice:
    """Assemble a device that looks exactly like one M2 has just profiled."""
    device = UsbDevice(
        syspath=f"/sys/bus/usb/devices/{devpath}",
        devpath=devpath, busnum=9, devnum=2,
        vendor_id=vendor_id, product_id=product_id,
        vendor_name=vendor_name, product_name=product_name,
        serial=serial, speed=speed, device_class=device_class,
        usb_version="2.00", num_configurations=1,
    )
    config = UsbConfiguration(
        value=1,
        num_interfaces=len({i.number for i in interfaces}),
        attributes=0xA0, max_power_ma=100,
        interfaces=interfaces,
    )
    device.configurations = [config]
    device.interfaces = list(interfaces)
    return device


# -- the samples -------------------------------------------------------------

def normal_flash_drive() -> UsbDevice:
    """A genuine SanDisk. The control case: this must NOT be flagged."""
    return build(
        vendor_id="0781", product_id="5581",
        vendor_name="USB", product_name="SanDisk 3.2Gen1",
        serial="0401ad9bc50eae75858f213f84070820",
        speed="5000", interfaces=[_storage(0)],
    )


def normal_keyboard() -> UsbDevice:
    """An ordinary keyboard: no risk score, but still sent to the cage."""
    return build(
        vendor_id="046d", product_id="c31c",
        vendor_name="Logitech", product_name="USB Keyboard",
        serial="1A2B3C4D5E", speed="12", interfaces=[_keyboard(0)],
    )


def rubber_ducky() -> UsbDevice:
    """A HID injector: presents nothing but a keyboard."""
    return build(
        vendor_id="03eb", product_id="2401",
        vendor_name="", product_name="USB Keyboard",
        serial=None, speed="12", interfaces=[_keyboard(0)],
    )


def badusb_flash_drive() -> UsbDevice:
    """The headline case: storage and a keyboard in one device."""
    return build(
        vendor_id="0781", product_id="5581",
        vendor_name="USB", product_name="SanDisk Ultra",
        serial="0000000000", speed="480",
        interfaces=[_storage(0), _keyboard(1)],
    )


def disguised_keyboard() -> UsbDevice:
    """Branded as a flash drive, but the only thing it can do is type."""
    return build(
        vendor_id="0781", product_id="5581",
        vendor_name="SanDisk", product_name="Cruzer Blade",
        serial=None, speed="12", interfaces=[_keyboard(0)],
    )


def rogue_network_adapter() -> UsbDevice:
    """A Linux gadget offering storage plus a network interface."""
    return build(
        vendor_id="0525", product_id="a4a5",
        vendor_name="Netchip", product_name="Multifunction Composite Gadget",
        serial=None, speed="480",
        interfaces=[_storage(0), _ethernet(1)],
    )


def keyboard_mouse_combo() -> UsbDevice:
    """A wireless receiver: a legitimate composite HID device."""
    return build(
        vendor_id="046d", product_id="c52b",
        vendor_name="Logitech", product_name="Unifying Receiver",
        serial=None, speed="12", interfaces=[_keyboard(0), _mouse(1)],
    )


SAMPLES = {
    "flash-drive": (normal_flash_drive, "genuine SanDisk flash drive"),
    "keyboard": (normal_keyboard, "ordinary USB keyboard"),
    "unifying": (keyboard_mouse_combo, "Logitech keyboard+mouse receiver"),
    "ducky": (rubber_ducky, "Rubber Ducky style HID injector"),
    "badusb": (badusb_flash_drive, "BadUSB: flash drive that can also type"),
    "disguised": (disguised_keyboard, "keyboard branded as a flash drive"),
    "rogue-net": (rogue_network_adapter, "Linux gadget with storage + ethernet"),
}
