# `sldd` - Static `ldd`

A secure, static-analysis-only alternative to `ldd(1)` for Linux that never loads or executes the target binary

## Why `sldd`?

On some Linux systems, `ldd` will try to load the binary through the linker to check what libraries are being loaded.
That means the library's constructor/destructor may be invoked which could be an issue for untrusted binaries (see "Security" section of `man ldd.1`)

The goal of `sldd` is to develop an alternative implementation of `ldd` which is known to always be safe to use on unknown binaries and which can also work across different CPU architectures

> Note: Right now, `sldd` is beta quality software. If you find a Linux binary which `sldd` doesn't work properly on please open an issue

## Install

```sh
cargo install --git https://github.com/Darazaki/sldd
```

After that, `sldd` should be in your `$PATH`

## Usage

You can get this output by running `sldd --help`:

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
