# JDMO-JB

Play Just Dance 2021 online on a jailbroken PS4 through JDMO, the community server that replaced
Ubisoft's online service, and score with the official Just Dance Controller app on your phone. You
don't need a PSN account, and once it's set up you don't need a PC either.

The game goes online on JDMO without the PSN error, so World Dance Floor, leaderboards and new songs
all work. You give it your JDMO login once and it signs itself in from then on. You can pair one or
more phones running the Just Dance Controller app, and pick the name shown on the scoreboard.

## Requirements

- A PS4 running GoldHEN
- Just Dance 2021 (CUSA23976)
- A free JDMO account from [c0llydoll.com](https://c0llydoll.com)
- For phone scoring, the Just Dance Controller app on the same Wi-Fi as the PS4

## Getting started

Download jdmo_jb.prx from the [latest release](https://github.com/ytelogooo/JDMO-JB/releases/latest), then
follow the [setup guide](docs/TUTORIAL.md). It takes about ten minutes.

## Safety

Your JDMO login stays on your PS4 and is only sent to JDMO, over a verified connection. The
certificate you install on your phone is created by your own console and only works for Just Dance
pairing. The logs leave out your login details and IP address, so they're fine to share when asking
for help. Nothing here unlocks paid content.

## Help

Common problems are covered at the end of the [setup guide](docs/TUTORIAL.md#troubleshooting). For
JDMO itself (accounts, the server, the base setup), ask the JDMO community at
[c0llydoll.com](https://c0llydoll.com).

## Building

See [BUILDING.md](BUILDING.md). The plugin has two parts, online sign-in in [jdmo_npfix](jdmo_npfix)
and phone pairing in [jdpair](jdpair), and each folder has a short technical overview.

## Credits and license

Made by the JDMO-JB contributors. The JDMO server and base setup are by the JDMO community. The
project code is MIT licensed ([LICENSE](LICENSE)); bundled third-party code keeps its own license
([NOTICES.md](NOTICES.md)).
