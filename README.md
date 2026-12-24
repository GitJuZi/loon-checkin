# Loon Check-in Collection

Personal Loon check-in plugins. More will be added over time.

## Plugins

| App | Plugin | Install URL |
| --- | --- | --- |
| China Mobile (single) | CMCC.plugin | https://raw.githubusercontent.com/GitJuZi/loon-checkin/main/plugin/CMCC.plugin |
| China Mobile (multi) | CMCC-Multi.plugin | https://raw.githubusercontent.com/GitJuZi/loon-checkin/main/plugin/CMCC-Multi.plugin |

## China Mobile

Daily 00:01 full run (check-in, AI-bean tasks and top-tier phone-credit coupon exchange, weekly rating, Wednesday recharge-day, bonus activities, lucky sign, weekly flip, AI seedling) and Saturday 12:05 lottery-only run. Each run mints a fresh session from a locally captured login template (about 30 days, recapture by cold-starting the app). MITM for `client.app.coc.10086.cn` and a trusted Loon CA are required. Single account only.
