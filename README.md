# gdb_ghpseudo
Ghidra pseudocode integration with GDB

# How to use

1. Clone the repo

```bash
git clone https://github.com/turgutAgha/gdb_ghpseudo.git
```

2. Place .gdb_ghidra_pseudo.py and .gdbinit in $HOME

```bash
cd gdb_ghpseudo
cp .gdb_ghidra_pseudo.py .gdbinit ~/
```

3. Create a dir for the Ghidra project


```bash 
mkdir -p /tmp/ghproj
```

4. Start Ghidra Headless Server (Ghidra can be downloaded from https://github.com/NationalSecurityAgency/ghidra/releases)

```bash
$GHIDRA_HOME/support/analyzeHeadless \
    /tmp/ghproj myproj \
    -process /path/to/binary \
    -scriptPath /path/to/repo \
    -postScript GhidraPseudoServer.py
```

5. Run gdb or pwndbg

```bash
gdb /path/to/binary
(gdb) break main
(gdb) run
(gdb) ghpseudo
```

