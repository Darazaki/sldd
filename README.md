# `sldd` - Secure `ldd`

A secure, static-analysis-only alternative to `ldd(1)` that **never loads or executes the target binary**

## Why sldd?

`ldd` works by setting `LD_TRACE_LOADED_OBJECTS=1` and invoking the dynamic
linker, which loads and runs the binary's `.init` sections. On a malicious
binary this is arbitrary code execution. `sldd` uses pure ELF byte parsing
instead

No loader, no `dlopen`, no `execve`

## Build

```sh
cargo build --release
```

## Usage

```
sldd [OPTIONS] <BINARY>

Options:
  -v, --verbose           Show raw ELF metadata (PT_INTERP, DT_RPATH, DT_NEEDED)
  -d, --direct-only       Direct dependencies only (no transitive graph)
  -L, --search-dir <DIR>  Extra library search directory (repeatable)
      --no-cache          Skip /etc/ld.so.cache
      --no-ld-path        Ignore LD_LIBRARY_PATH
      --porcelain         Machine-readable: "name => path" per line
  -h, --help / -V, --version
```

Exit codes: `0` => all resolved; `1` => missing libraries; `2` = parse error

## Architecture

| Module | Responsibility |
|---|---|
| `elf_info.rs` | Read-only ELF byte parsing: `PT_INTERP`, `PT_DYNAMIC`, `DT_NEEDED`, `DT_RPATH`, `DT_RUNPATH`. Supports ELF32/64, LE/BE, all `EM_*` arches. |
| `resolver.rs` | Replicates `ld.so` search order (RPATH -> `LD_LIBRARY_PATH` -> RUNPATH -> `/etc/ld.so.cache` -> defaults). BFS with cycle detection. Parses `/etc/ld.so.cache` as a binary structure. |
| `main.rs` | CLI (`clap`), human and porcelain output, 18-test suite. |
