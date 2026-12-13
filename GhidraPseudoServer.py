# Headless Ghidra script: TCP server that returns decompiled pseudocode lines
# with optional address metadata for each line.
#
# Request:
#   {"addr": "0x80484c4"}
#
# Response:
#   {
#     "ok": true,
#     "func_start": "0x80484b7",
#     "lines": [
#       {"text": "int main(int argc, char **argv)", "addr": "080484b7"},
#       {"text": "{", "addr": null},
#       {"text": "  int x = 0;", "addr": "080484c0"},
#       ...
#     ]
#   }

from ghidra.app.decompiler import DecompInterface, ClangToken
from ghidra.program.flatapi import FlatProgramAPI
from java.net import ServerSocket, InetAddress
from java.io import BufferedReader, InputStreamReader, PrintWriter
from java.util import ArrayList
import json
import os

def json_dumps(obj):
    return json.dumps(obj)

def json_loads(s):
    return json.loads(s)

if currentProgram is None:
    print("[GhidraPseudoServer] ERROR: currentProgram is None")
    exit(1)

iface = DecompInterface()
iface.openProgram(currentProgram)
fapi = FlatProgramAPI(currentProgram)

# Listen on loopback only by default: the server has no authentication.
# Override with the GHPSEUDO_HOST / GHPSEUDO_PORT environment variables
# (the gdb side reads the same two variables).
HOST = os.environ.get("GHPSEUDO_HOST", "127.0.0.1")
PORT = int(os.environ.get("GHPSEUDO_PORT", "31337"))
server = ServerSocket(PORT, 50, InetAddress.getByName(HOST))
print("[GhidraPseudoServer] Listening on %s:%d" % (HOST, PORT))


def decompile_with_line_map(addr):
    """Decompile function containing addr and return (func_entry_str, lines[])."""
    func = fapi.getFunctionContaining(addr)
    if func is None:
        print("[GhidraPseudoServer] No function containing %s" % addr)
        return None, None

    timeout_secs = 30
    res = iface.decompileFunction(func, timeout_secs, monitor)
    if not res.decompileCompleted():
        print("[GhidraPseudoServer] Decompilation failed for %s" % func.getName())
        return None, None

    dec_func = res.getDecompiledFunction()
    markup = res.getCCodeMarkup()  # may be None
    lines = []

    if markup is not None:
        # Try to build line -> addr mapping from Clang tokens
        nodes = ArrayList()
        markup.flatten(nodes)

        line_map = {}
        line_order = []

        for i in range(nodes.size()):
            node = nodes.get(i)
            if not isinstance(node, ClangToken):
                continue

            line = node.getLineParent()
            if line is None:
                continue

            if line not in line_map:
                line_map[line] = {"text": "", "addr": None}
                line_order.append(line)

            entry = line_map[line]

            token_text = node.getText()
            # crude spacing heuristic so we don't glue tokens weirdly
            if entry["text"]:
                # no space before some punctuation
                if token_text in [")", ";", ",", "]", "}", ")", ":"]:
                    pass
                elif entry["text"].endswith(("(", " ", "\t", ".", "->")):
                    pass
                else:
                    entry["text"] += " "
            entry["text"] += token_text

            token_addr = node.getMinAddress()
            if token_addr is not None:
                if entry["addr"] is None or token_addr.compareTo(entry["addr"]) < 0:
                    entry["addr"] = token_addr

        for line in line_order:
            entry = line_map[line]
            addr_obj = entry["addr"]
            addr_str = str(addr_obj) if addr_obj is not None else None
            text = entry["text"]
            lines.append({
                "text": text,
                "addr": addr_str,
            })

        if lines:
            print("[GhidraPseudoServer] Built %d mapped lines for %s" %
                  (len(lines), func.getName()))

    # Fallback: if lines is still empty, just use dec_func.getC() split into lines
    if not lines and dec_func is not None:
        print("[GhidraPseudoServer] Using fallback C text for %s" % func.getName())
        raw = dec_func.getC()
        for raw_line in raw.splitlines():
            # strip trailing whitespace but keep indentation
            text = raw_line.rstrip("\r\n")
            if not text:
                continue
            lines.append({
                "text": text,
                "addr": None,
            })

    if not lines:
        print("[GhidraPseudoServer] No lines produced for %s" % func.getName())
        return None, None

    func_entry = func.getEntryPoint()
    return str(func_entry), lines


while True:
    if monitor.isCancelled():
        print("[GhidraPseudoServer] Monitor cancelled, exiting.")
        break

    sock = server.accept()
    try:
        reader = BufferedReader(InputStreamReader(sock.getInputStream()))
        writer = PrintWriter(sock.getOutputStream(), True)

        line = reader.readLine()
        if not line:
            sock.close()
            continue

        try:
            req = json_loads(line)
        except Exception as e:
            writer.println(json_dumps({"ok": False, "error": "bad json: %s" % e}))
            sock.close()
            continue

        addr_str = req.get("addr")
        if not addr_str:
            writer.println(json_dumps({"ok": False, "error": "missing addr"}))
            sock.close()
            continue

        addr = currentProgram.getAddressFactory().getAddress(addr_str)
        if addr is None:
            writer.println(json_dumps({"ok": False, "error": "invalid addr"}))
            sock.close()
            continue

        func_entry_str, lines = decompile_with_line_map(addr)
        if func_entry_str is None or lines is None:
            writer.println(json_dumps({"ok": False, "error": "decompilation failed"}))
            sock.close()
            continue

        resp = {
            "ok": True,
            "func_start": func_entry_str,
            "lines": lines,
        }
        writer.println(json_dumps(resp))

    except Exception as e:
        try:
            writer.println(json_dumps({"ok": False, "error": "exception: %s" % e}))
            print("[GhidraPseudoServer] Exception:", e)
        except:
            pass
    finally:
        sock.close()

