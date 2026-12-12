# systemd: watchdog for agents installed before sd_notify support

The package unit runs the agent as `Type=notify` with `WatchdogSec=1200`.
Hosts installed **earlier** by the old init script may still have a unit with
`Type=simple` and no watchdog.

The difference is not cosmetic: `Restart=always` only handles a process that
**crashed**. An agent that hangs but keeps running is never restarted without
a watchdog.

## How to tell it is missing

```
systemctl show sentinel-agent -p Type -p WatchdogUSec --value
```

`simple` and `0` means no watchdog; `notify` and `20min` is fine.
`watchdog-dropin.conf` in this directory adds it to such a unit.

## Why 1200 s is a safe value

`READY=1` is sent **before** the stabilisation pause after start, so systemd
gets the confirmation immediately and the start does not time out even with
`boot_delay_sec: 90`. `WATCHDOG=1` is sent once per cycle
(`intervals.metrics_push_sec`, default 60 s), which leaves a twentyfold margin
against 1200 s. With a much longer cycle `WatchdogSec` must be raised — it has
to be several times the cycle, otherwise systemd kills a healthy agent.

Without `NOTIFY_SOCKET`, `_sd_notify` is a no-op, so the drop-in breaks
nothing even where it is applied to a differently configured service.
