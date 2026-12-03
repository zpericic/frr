#!/usr/bin/env python3
# SPDX-License-Identifier: ISC

#
# evmgr_listener.py
# Part of NetDEF Topology Tests
#
# Copyright (c) 2026 by Zoran Peričić <zpericic@netst.org>
#

"""
Stand-in for an NHRP event manager (nhrpd "nhrp event socket").

Usage: evmgr_listener.py SOCKET OUTPUT

Listens on the unix socket SOCKET and appends everything it receives to the
file OUTPUT, with a line "connected" for every new connection.  It never
answers, so every binding nhrpd asks it to authorize stays pending.
"""

import os
import socket
import sys


def main():
    path, output = sys.argv[1], sys.argv[2]

    if os.path.exists(path):
        os.unlink(path)

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    # nhrpd does not run as root
    os.chmod(path, 0o777)
    server.listen(1)

    with open(output, "ab", buffering=0) as out:
        while True:
            conn, _ = server.accept()
            out.write(b"connected\n")
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                out.write(data)
            conn.close()


if __name__ == "__main__":
    main()
