#!/usr/bin/env python3
"""The setup wizard's last step (0.44): the first client's configuration as a QR code in the terminal.

Reads the controller's `download` answer on stdin; the argument is the terminal width in columns.
The code carries the .conf text, as the panel's "conf" QR: the AmneziaVPN and AmneziaWG apps both
scan it, and it is about half the size of a vpn:// link. Exit 3: it does not fit the terminal (the
width it needs is printed). Runs with the panel's Python, which has the qrcode package.
"""
import json
import sys

import qrcode


def main():
    width = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 80
    obj = json.load(sys.stdin)
    code = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L, border=2)
    code.add_data(obj['config'])
    code.make(fit=True)
    needed = code.modules_count + 4
    if needed > width:
        print(needed)
        return 3
    # Two rows of modules per line (half blocks), light on the usual dark terminal.
    code.print_ascii(invert=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
