# gdb_ghpseudo

Show Ghidra's decompiled pseudocode inside GDB, with the line for the current
instruction marked.

When you debug a stripped binary, GDB shows only assembly. Ghidra can
decompile the same binary to C-like pseudocode, but it runs in a separate
window and does not follow the debugger. `gdb_ghpseudo` connects the two: a
`ghpseudo` command in GDB asks a headless Ghidra instance for the pseudocode
of the function you are stopped in and prints it in the terminal.

```
(gdb) break *0x401156
(gdb) run hello
Breakpoint 1, 0x0000000000401156 in ?? ()
(gdb) nexti 12
0x00000000004011aa in ?? ()
(gdb) ghpseudo

--- Ghidra pseudocode (func @ 0x401156, PC=0x4011aa) ---

   bool  FUN_00401156 (long  param_1 )

   {
   ulong  uVar1 ;
   undefined4  local_14 ;
   undefined8  local_10 ;

   local_14  =  0 ;
   local_10  =  0 ;
=> while ( true  )  {
   uVar1  =  FUN_00401060 (param_1 ) ;
   if  (uVar1  <=  local_10 )  break ;
   local_14  =  local_14  +  (int ) * (char  * ) (local_10  +  param_1 )  *  ((int ) local_10  +  1 ) ;
   local_10  =  local_10  +  1 ;
   }
   return  local_14  ==  0x7ea ;
   }

--- end pseudocode ---
```

## How it works

There are two parts, which talk over a local TCP socket.

1. **`GhidraPseudoServer.py`** is a Ghidra script. Ghidra runs it in headless
   mode after analyzing the binary. It listens on a port and answers one JSON
   request per connection: given an address, it decompiles the function that
   contains it and returns the pseudocode line by line. For each line it also
   returns the lowest machine address of the tokens on that line.
2. **`.gdb_ghidra_pseudo.py`** adds the `ghpseudo` command to GDB. It sends
   the current program counter to the server, prints the returned lines, and
   marks with `=>` the line whose address is closest to, and not above, the
   program counter.

Request and response:

```
{"addr": "0x4011aa"}

{"ok": true, "func_start": "00401156",
 "lines": [{"text": "bool  FUN_00401156 (long  param_1 )", "addr": null},
           {"text": "local_14  =  0 ;", "addr": "00401166"},
           {"text": "while ( true  )  {", "addr": "004011aa"}, ...]}
```

## Requirements

- [Ghidra](https://github.com/NationalSecurityAgency/ghidra/releases) and the
  JDK version it needs
- GDB built with Python support (plain GDB or pwndbg)

Tested with Ghidra 11.2.1, OpenJDK 21 and GDB 15.1 on Ubuntu 24.04 (x86-64).

## Install

```bash
git clone https://github.com/turgutAgha/gdb_ghpseudo.git
cd gdb_ghpseudo
cp .gdb_ghidra_pseudo.py ~/
echo "source ~/.gdb_ghidra_pseudo.py" >> ~/.gdbinit
```

The repository's `.gdbinit` is an example. Do not copy it over your own
`~/.gdbinit` if you already have one.

## Usage

**1. Start the Ghidra server for the binary you want to debug.**

```bash
mkdir -p /tmp/ghproj
$GHIDRA_HOME/support/analyzeHeadless /tmp/ghproj myproj \
    -import /path/to/binary \
    -scriptPath /path/to/gdb_ghpseudo \
    -postScript GhidraPseudoServer.py
```

Ghidra imports and analyzes the binary, then prints
`[GhidraPseudoServer] Listening on 127.0.0.1:31337`. Leave it running and stop
it with Ctrl-C when you are done.

**2. Debug the same binary in GDB.**

```
gdb /path/to/binary
(gdb) break *0x4011bb
(gdb) run
(gdb) ghpseudo
```

**3. Optional: show the pseudocode at every stop.** Add this to `~/.gdbinit`:

```
define hook-stop
    ghpseudo
end
```

### Position-independent (PIE) binaries

The addresses GDB reports must match the addresses in Ghidra. For a
non-PIE binary they already do. A PIE binary is loaded at a different base
address at run time than the one Ghidra picks by default, so `ghpseudo`
answers `decompilation failed`.

GDB turns address randomization off by default, and on x86-64 Linux it then
loads a PIE binary at `0x555555554000`. Tell Ghidra to use the same base when
importing:

```bash
$GHIDRA_HOME/support/analyzeHeadless /tmp/ghproj myproj \
    -import /path/to/binary \
    -loader ElfLoader -loader-imagebase 555555554000 \
    -scriptPath /path/to/gdb_ghpseudo \
    -postScript GhidraPseudoServer.py
```

## Configuration

Both sides read the same two environment variables.

| Variable        | Default     | Meaning                             |
|-----------------|-------------|-------------------------------------|
| `GHPSEUDO_HOST` | `127.0.0.1` | Address the server listens on and GDB connects to |
| `GHPSEUDO_PORT` | `31337`     | TCP port                            |

The server has no authentication, so it listens on loopback only by default.
Anyone who can reach the port can request decompiled code of the binary, so
only change `GHPSEUDO_HOST` on a network you trust.

## Limitations

- **Only the imported binary.** If execution is stopped inside a shared
  library (for example libc or the dynamic loader), the server has no function
  for that address and `ghpseudo` reports `decompilation failed`.
- **Addresses must match.** A process with address randomization on, such as
  one you attach to, will not line up with Ghidra's addresses.
- **One binary per server.** To debug two binaries at once, start two servers
  on different ports.
- **The analysis is not saved.** The script never returns, so Ghidra does not
  save the analyzed program to the project. Each start imports and analyzes
  the binary again, which is slow for large binaries.
- **Formatting is rough.** The lines are rebuilt from Ghidra's tokens, so
  indentation is lost and spacing differs from the Ghidra window.
- **The marker is per line.** Several instructions map to one pseudocode
  line, and lines that Ghidra gives no address (braces, declarations) are
  never marked.

## Files

```
GhidraPseudoServer.py    Ghidra headless script: decompile and serve over TCP
.gdb_ghidra_pseudo.py    GDB Python script: the ghpseudo command
.gdbinit                 example GDB configuration
```

## License

Released under the [MIT License](LICENSE).
