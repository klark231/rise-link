# rise-link

Monster Hunter Rise local play between a modded Switch and the Android port
([mhrise-recomp](https://github.com/klark231/mhrise-recomp)), over the internet, through the port's hub servers. Either
side can host: the Switch's room shows up in the port's search, and the port's rooms show up in the Switch's.

It's a sysmodule for Atmosphère, built on [ldn_mitm](https://github.com/spacemeowx2/ldn_mitm), and it replaces it.
Only MH Rise uses the hub; every other game keeps ldn_mitm's LAN play. The overlay's **Crossplay (MH Rise)** switch
picks Hub or LAN for Rise; it counts from the game's next start.

## Install

1. Back up and remove ldn_mitm if you have it (`atmosphere/contents/4200000000000010`): rise-link uses the same place.
2. Copy the zip's `atmosphere` and `switch` folders to the root of the SD card. Restart the console.
3. `sdmc:/config/rise_link/config.ini` is made at the first start. Set the same hub server and matchmaking key as the
   Android port (Settings → Multiplayer there).

```ini
mode = hub
servers = meoli.viewdns.net
key =
sockets = 1
games = 0100B04011742000
```

**If the console hangs on the Nintendo Switch logo:** delete `atmosphere/contents/4200000000000010` from the SD card
(from a PC, or Hekate → Tools → USB Tools → SD Card), put your ldn_mitm back, boot again, and send
`config/rise_link/log.txt`: it starts at the beginning of start-up, so it shows the last step reached.

## What it learned from ryu_ldn_nx

[ryu_ldn_nx](https://github.com/Ethiquema/ryu_ldn_nx) takes the same two services and boots fine on the same consoles;
rise-link now starts the same way:
- its own sockets come from `bsd:s` (14 sessions), never from `bsd:u`, the service it stands in front of for games;
- both services are registered before the threads that serve them start, and every system process is turned away at
  once (no SD card access for them);
- a game's first `bsd:u` session (opened, never registered, never used) is left alone;
- a session that never registered keeps its session to `bsd:u` open: closing one freezes the system.

## How it works

- **Local play (`ldn:u`)**: ldn_mitm's service, with a hub backend (`ldn_mitm/source/hub_discovery.cpp`) that speaks the
  port's protocol byte for byte (`runtime/src/nnsdk/ldn.cpp` there): a network the game creates is listed on the hub
  servers (`HOST`, link protocol `0x5202`; `0x52` for servers that turn that away), a search is `LIST`, joining is
  `JOIN`, then the link frames `HELLO` / `WELCOME` / `INFO` / `DATA` / `PING` / `BYE`.
- **The game's sockets (`bsd:u`, MH Rise only, crossplay on only)**: a Switch can't reach the network's addresses
  (169.254.x.n), so what the game sends there goes up the hub link instead, and what the others send arrives over
  loopback with the sender's address put back (`ldn_mitm/source/bsd_mitm.cpp`). Every other socket call goes to the
  system unchanged.

The game's own packets aren't converted: both sides run the same game.

## When it doesn't work: the log

`sdmc:/config/rise_link/log.txt` (the previous run's is `log.old.txt`). It says which servers were reached, what a
search found, who joined, and the first packets each way. Send it along with what you did.

## Building

GitHub Actions builds every push (the SD card files are the run's artifact) and makes a release for a tag `v*`. By
hand: devkitPro with `switch-dev`, then `git submodule update --init --recursive && make`.

## License

GPLv2, as ldn_mitm (see `LICENSE`); the hub protocol is the mhrise-recomp port's.
