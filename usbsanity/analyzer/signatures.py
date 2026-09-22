"""Lookup tables for the analyzer.

A deliberate design note, worth defending: signatures are treated as a
*supporting* signal here, never a decisive one. The heavy weights in
`rules.py` go to structural findings -- what the device's own descriptors say
it can do -- because those cannot be evaded by changing two bytes of firmware.
A vendor/product ID is trivially spoofable, so a wrong or stale entry in the
tables below can nudge a score but never on its own condemn a device.

Every entry marked UNVERIFIED still needs confirming against real hardware or a
citable public source before being relied on in a report.
"""

# Vendor IDs that make flash drives. A device from one of these that also
# declares a keyboard is very hard to explain innocently.
# Starter list -- confirm each before citing it.
STORAGE_VENDORS: dict[str, str] = {
    "0781": "SanDisk",
    "0951": "Kingston",
    "058f": "Alcor Micro",
    "090c": "Silicon Motion",
    "13fe": "Kingston/Phison",
    "8564": "Transcend",
    "154b": "PNY",
    "0930": "Toshiba",
    "1b1c": "Corsair",
    "18a5": "Verbatim",
    "1f75": "Innostor",
}

# Words in a product/vendor string that claim "I am storage".
STORAGE_KEYWORDS = (
    "flash", "disk", "drive", "storage", "pendrive", "pen drive",
    "thumb", "stick", "memory", "sandisk", "cruzer", "datatraveler",
)

# Known or suspected HID-injection tooling. UNVERIFIED -- these are starting
# points, not authority. Weighted as a hint only (see rules.py).
ATTACK_TOOL_IDS: dict[str, str] = {
    "03eb:2401": "Atmel AT32UC3B - classic USB Rubber Ducky (UNVERIFIED)",
    "16c0:0478": "PJRC Teensy HID - common BadUSB platform (UNVERIFIED)",
    "16d0:0753": "Digispark ATtiny85 - cheap BadUSB board (UNVERIFIED)",
    "2341:8036": "Arduino Leonardo - MalDuino platform (UNVERIFIED)",
    "2341:0036": "Arduino Leonardo bootloader (UNVERIFIED)",
}

# Vendor IDs belonging to USB *gadget* stacks: a full computer pretending to be
# a peripheral. A Raspberry Pi Zero, Bash Bunny or P4wnP1 in gadget mode lands
# here. Legitimate on a development board; alarming in a USB port.
GADGET_VENDORS: dict[str, str] = {
    "0525": "NetChip/Linux USB gadget (Bash Bunny, P4wnP1, Pi Zero)",
    "1d6b": "Linux Foundation gadget",
}

# Serial numbers that carry no identifying value -- placeholders left in
# firmware, or values shared across every unit of a product.
JUNK_SERIALS = frozenset({
    "", "0", "00", "000000000000", "0000000000000000",
    "123456789", "1234567890", "0123456789", "012345678901",
    "serial", "serialnumber", "none", "n/a", "na", "null",
    "abcdefghijklmnop", "1111111111111111", "ffffffffffffffff",
})


def is_storage_branded(vendor_id: str, *strings: str) -> str | None:
    """Does this device claim to be storage, by vendor ID or by its own name?"""
    if vendor_id in STORAGE_VENDORS:
        return STORAGE_VENDORS[vendor_id]
    haystack = " ".join(s.lower() for s in strings if s)
    for word in STORAGE_KEYWORDS:
        if word in haystack:
            return f"product name contains {word!r}"
    return None
