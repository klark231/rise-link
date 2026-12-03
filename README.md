# rise-link

MH Rise local play with the Android port ([mhrise-recomp](https://github.com/klark231/mhrise-recomp)), from inside
the game on a modded Switch. It's an [exlaunch](https://github.com/shadowninja108/exlaunch) module that Atmosphère
loads **only with MH Rise** (`atmosphere/contents/0100B04011742000/exefs/subsdk9`): nothing runs at boot, no other
game or system process is touched, and ldn_mitm stays installed and keeps working for every other game.

## Step 1 (this build): watch, change nothing

The module hooks the game's own `nn::ldn` (local play) and `nn::socket` functions, logs what the game does and calls
the original each time. Local play works exactly as without it (ldn_mitm's LAN play, or real wireless). The log is
what step 2 is built on: local play through the hub servers, as the Android port does, with the port's code.

Every function is looked up by name in the game when it starts. One that this version of the game doesn't have is
logged and skipped: it can't stop the game from starting.

## Install

1. Copy the artifact's `atmosphere` folder to the root of the SD card.
2. For the log on the SD card (the game can't open the SD card by itself): on a PC or in Termux,
   `python3 config/rise_link/tools/patch_npdm.py <your Rise dump>/exefs/main.npdm`, and copy the `main.npdm` it makes
   to `atmosphere/contents/0100B04011742000/exefs/`. It's the game's own file with only the SD card permission added.
3. Start MH Rise, open local play (host or search). The log: `config/rise_link/game.log`.

**To remove it:** delete `atmosphere/contents/0100B04011742000/exefs/` (subsdk9 and main.npdm). Nothing else changes.

## Building

GitHub Actions builds every push (the SD card files are the run's artifact) and makes a release for a tag `v*`.
By hand: devkitPro with `switch-dev`, then `make`.

## License

GPLv2 (exlaunch's; see `LICENSE`).
