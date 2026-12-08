"""Access privileges of an account class or account.

A privilege set is a 128-bit big-endian number: bit *n* has the mask ``1 << 127 >> n``, i.e. in byte ``n // 8`` it is
``0x80 >> (n % 8)``.  Bit numbers and names were read from the server's handlers and the official client's account
editor and documented independently by the kdx Rust project; bits with no known use are omitted.
"""
from __future__ import annotations

PRIVILEGES = {
    0: "Override",                       # overrides chat class lists, news and account limits
    3: "Color Overrides Class",
    4: "Can Login",
    10: "Download",
    11: "Upload",
    13: "Empty Trash",
    15: "Create Aliases",
    16: "Move",
    17: "Rename",
    18: "Delete",
    20: "Set File/Folder Attributes",
    22: "See All Volumes",
    23: "Has Custom Base Folder",
    24: "See All Bases",
    25: "Allow Simultaneous Downloads",
    26: "Ignore Speed Limits",
    27: "View Folder Access",
    28: "Modify Folder Access",
    30: "Join Chat",
    31: "Send Chat",
    32: "Send Messages",
    33: "Broadcast",
    34: "Create Private Chat",
    35: "Set Chat Topic",
    36: "Join Chat On Connect",
    37: "Create/Modify Chats",
    40: "Get User Info",
    41: "Disconnect Users",
    42: "Cannot Be Disconnected",
    43: "Ban Users",
    50: "View Accounts",
    51: "Create Accounts",
    52: "Modify Accounts",
    53: "Change Own Password",
    54: "Protected Account",
    60: "Use Any Name",
    61: "Modify Server Settings",
    62: "Don't Show Greeting",
    63: "View Server History",
    64: "Shutdown Server",
    65: "Disable Encryption",
    66: "View Display",
    67: "Control Display",
    70: "View News",
    71: "Post News",
    72: "Delete News Messages",
    73: "Create/Modify Newsgroups",
    74: "See Logins In News",
    80: "View Processes",
    81: "Terminate Processes",
    82: "Launch Programs",
}


def has(privileges: bytes, bit: int) -> bool:
    """True if *bit* is set in the 16-byte privilege set."""
    if len(privileges) != 16 or not 0 <= bit < 128:
        raise ValueError("need a 16-byte privilege set and a bit in 0..127")
    return bool(privileges[bit // 8] & (0x80 >> (bit % 8)))


def names(privileges: bytes) -> list:
    """Names of the known privileges set in *privileges* (unknown bits are reported as ``bit N``)."""
    out = []
    for bit in range(128):
        if has(privileges, bit):
            out.append(PRIVILEGES.get(bit, f"bit {bit}"))
    return out


def pack(bits) -> bytes:
    """Build a 16-byte privilege set from bit numbers."""
    value = 0
    for bit in bits:
        value |= 1 << 127 >> bit
    return value.to_bytes(16, "big")
