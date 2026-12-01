# landstrip

This package builds the `landstrip` binary that the CLI and the Node.js API run,
and ships its [man page](man/man1/landstrip.1). The binary enforces the policy
with KVM or Landlock/seccomp on Linux, Seatbelt on macOS, and AppContainer on
Windows. Run `landstrip --help` for the command list.

On Linux, the default `auto` checks `container` first and falls back to
`landlock` if the container health check fails. If neither is usable, the
command fails before launch. Select KVM explicitly with
`landstrip run --backend machine -- <command>`.

Select `landstrip run --backend landlock -- <command>` to enforce
filesystem and network policy with Landlock and seccomp-notify in the caller's
namespaces, including its user namespace. This backend requires Landlock ABI 6
and shares the caller's process visibility, procfs, and IPC namespace. It
normally reaps descendants on exit. A `SIGKILL` to the supervisor can leave
detached descendants running under the installed restrictions.

## Build

```sh
make all
```

## License

Licensed under [LGPL-2.1-or-later](LICENSE).
