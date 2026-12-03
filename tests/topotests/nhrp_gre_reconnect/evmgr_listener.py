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

Usage: evmgr_listener.py SOCKET OUTPUT [HOLD]

Listens on the unix socket SOCKET and appends everything it receives to the
file OUTPUT, with a line "connected" for every new connection.

Without HOLD it never answers, so every binding nhrpd asks it to authorize
stays pending.

With HOLD it answers "accept" for every event id, but only once the file
HOLD does not exist: the event ids received while the file exists are
answered when it has been removed.  Each answer is noted in OUTPUT as
"answered eventid=N".
"""

import os
import re
import select
import socket
import sys


def main():
    path, output = sys.argv[1], sys.argv[2]
    hold = sys.argv[3] if len(sys.argv) > 3 else None

    if os.path.exists(path):
        os.unlink(path)

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    # nhrpd does not run as root
    os.chmod(path, 0o777)
    server.listen(1)

    conn = None
    received = b""
    unanswered = []

    with open(output, "ab", buffering=0) as out:
        while True:
            readable, _, _ = select.select([conn or server], [], [], 0.2)
            if readable and conn is None:
                conn, _ = server.accept()
                out.write(b"connected\n")
            elif readable:
                data = conn.recv(4096)
                if not data:
                    conn.close()
                    conn = None
                    received = b""
                    unanswered = []
                    continue
                out.write(data)
                # Complete lines only; the rest waits for more data
                lines = (received + data).split(b"\n")
                received = lines.pop()
                for line in lines:
                    match = re.match(rb"eventid=(\d+)$", line)
                    if match:
                        unanswered.append(match.group(1))

            if hold and conn and unanswered and not os.path.exists(hold):
                for eventid in unanswered:
                    conn.sendall(b"eventid=" + eventid + b"\nresult=accept\n\n")
                    out.write(b"answered eventid=" + eventid + b"\n")
                unanswered = []


if __name__ == "__main__":
    main()
