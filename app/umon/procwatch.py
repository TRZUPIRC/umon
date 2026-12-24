"""Layer 3: the kernel reports every exec (netlink proc connector), so new programs are checked at once.

Needs root on Linux. Where it cannot be opened (containers, BSD, no privilege) open_socket() returns None and the
periodic guard scan remains the only detector. Standard library only; Python 3.6."""
import errno
import os
import socket
import struct

NETLINK_CONNECTOR, CN_IDX_PROC, CN_VAL_PROC = 11, 1, 1
LISTEN, NLMSG_DONE, EVENT_EXEC = 1, 3, 2
EVENT_AT = 36               # nlmsghdr (16) + cn_msg (20)
EXEC_PID_AT = EVENT_AT + 16  # what, cpu, timestamp_ns, then pid, tgid
MAX_BATCH = 256


def open_socket():
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR)
    except (AttributeError, OSError):
        return None
    try:
        s.bind((0, CN_IDX_PROC))
        body = struct.pack("=IIIIHHI", CN_IDX_PROC, CN_VAL_PROC, 0, 0, 4, 0, LISTEN)
        s.send(struct.pack("=IHHII", 16 + len(body), NLMSG_DONE, 0, 0, os.getpid()) + body)
        s.setblocking(False)
    except OSError:
        s.close()
        return None
    return s


def drain(sock):
    """-> ([(pid, kernel time in s)] that just ran exec, lost). lost=True: events were dropped or capped, do a full scan."""
    pids = []
    while len(pids) < MAX_BATCH:
        try:
            data, sender = sock.recvfrom(4096)
        except BlockingIOError:
            return pids, False
        except OSError as exc:
            return pids, exc.errno == errno.ENOBUFS
        if sender[0] != 0 or len(data) < EXEC_PID_AT + 8:     # only the kernel (port 0) is trusted
            continue
        if struct.unpack_from("=I", data, EVENT_AT)[0] == EVENT_EXEC:
            pids.append((struct.unpack_from("=II", data, EXEC_PID_AT)[1],
                         struct.unpack_from("=Q", data, EVENT_AT + 8)[0] / 1e9))
    return pids, True
