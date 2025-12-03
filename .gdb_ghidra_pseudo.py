import gdb
import socket
import json
import os

GHIDRA_HOST = os.environ.get("GHPSEUDO_HOST", "127.0.0.1")
GHIDRA_PORT = int(os.environ.get("GHPSEUDO_PORT", "31337"))


def _request_lines(addr):
    """Send current address to Ghidra server and get (lines, func_start_int)."""
    req = {"addr": "0x%x" % addr}
    data = (json.dumps(req) + "\n").encode("utf-8")

    s = socket.create_connection((GHIDRA_HOST, GHIDRA_PORT), timeout=2.0)
    s.sendall(data)

    buf = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    s.close()

    if not buf:
        raise RuntimeError("empty response from Ghidra")

    resp = json.loads(buf.decode("utf-8"))
    if not resp.get("ok"):
        raise RuntimeError("Ghidra error: %s" % resp.get("error", "unknown"))

    lines = resp.get("lines", [])
    func_start_str = resp.get("func_start")
    func_start = int(func_start_str, 16) if func_start_str else None
    return lines, func_start


def _choose_highlight_line(pc, lines):
    best_idx_le = None
    best_addr_le = None

    best_idx_any = None
    best_diff_any = None

    for idx, line in enumerate(lines):
        addr_str = line.get("addr")
        if not addr_str:
            continue
        try:
            addr = int(addr_str, 16)
        except ValueError:
            continue

        if addr <= pc:
            if best_addr_le is None or addr > best_addr_le:
                best_addr_le = addr
                best_idx_le = idx

        diff = abs(addr - pc)
        if best_diff_any is None or diff < best_diff_any:
            best_diff_any = diff
            best_idx_any = idx

    if best_idx_le is not None:
        return best_idx_le
    return best_idx_any



class GhidraPseudocodeCommand(gdb.Command):
    """Show Ghidra decompiled pseudocode for the current function,
with the line corresponding to the current PC highlighted.

Usage: ghpseudo
    """

    def __init__(self):
        super(GhidraPseudocodeCommand, self).__init__(
            "ghpseudo", gdb.COMMAND_USER
        )

    def invoke(self, arg, from_tty):
        # This is the important change:
        try:
            frame = gdb.selected_frame()
        except gdb.error:
            # No frame (e.g., program exited) -> just exit quietly
            return

        if frame is None:
            # No selected frame but no exception -> also bail
            return

        pc = int(frame.pc())

        try:
            lines, func_start = _request_lines(pc)
        except Exception as e:
            print("[ghpseudo] Error talking to Ghidra:", e)
            return

        if not lines:
            print("[ghpseudo] Ghidra returned no lines for PC=0x%x" % pc)
            return

        if func_start is None:
            func_start = pc

        hl_idx = _choose_highlight_line(pc, lines)

        print(
            "\n--- Ghidra pseudocode (func @ 0x%x, PC=0x%x) ---"
            % (func_start, pc)
        )

        for idx, line in enumerate(lines):
            text = line.get("text", "")
            prefix = "=> " if hl_idx is not None and idx == hl_idx else "   "
            print(prefix + text)

        print("--- end pseudocode ---\n")


GhidraPseudocodeCommand()
