# systemd: watchdog u jiz nasazenych agentu

Unit si generuje `sentinel_agent_init.py` pri instalaci a od te doby, co
agent umi `sd_notify`, vyrabi `Type=notify` s `WatchdogSec=1200`. Stroje
nainstalovane **drive** ale maji v unitu jeste `Type=simple` bez watchdogu
a generator se na nich znovu nespusti.

Rozdil neni kosmeticky: `Restart=always` resi jen proces, ktery **spadl**.
Agent, ktery zatuhne a dal bezi, se bez watchdogu nerestartuje nikdy.

## Jak poznat, ze chybi

```
systemctl show sentinel-agent -p Type -p WatchdogUSec --value
```

`simple` a `0` znamena bez watchdogu; `notify` a `20min` je v poradku.

## Proc je 1200 s bezpecna hodnota

`READY=1` se posila **pred** stabilizacni pauzou po startu, takze systemd
dostane potvrzeni hned a start nevyprsi ani pri `boot_delay_sec: 90`.
`WATCHDOG=1` jde jednou za cyklus (`intervals.metrics_push_sec`, vychozi
60 s), takze proti 1200 s zbyva dvacetinasobna rezerva. Pri vyrazne delsim
cyklu je potreba `WatchdogSec` zvednout — musi byt nekolikanasobek cyklu,
jinak systemd zabije zdravy agent.

Bez `NOTIFY_SOCKET` je `_sd_notify` no-op, takze drop-in nic nerozbije ani
tam, kde se omylem nasadi na jinak nakonfigurovanou sluzbu.
