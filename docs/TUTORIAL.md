# Just Dance 2021 on PS4 — from PSN error to phone scoring (full guide)

This takes you from a **jailbroken PS4 with Just Dance 2021 showing the PSN/online error**
all the way to **playing online on JDMO and scoring with the official Just Dance Controller
app on your phone — no PC, no real PSN account.**

It has two parts:

- **Part 1 — Get Just Dance online (JDMO).** Fixes the PSN error so World Dance Floor works.
- **Part 2 — Phone pairing.** Lets the official phone app pair to your console and score.

You must finish Part 1 first. Part 2 does nothing on its own.

---

## What's in this repo

| File | Part | What it is |
| --- | --- | --- |
| `jdmo_npfix.prx` | 1 | In‑game plugin that clears the PSN error, connects to JDMO, and **refreshes your login itself on every launch** (release download) |
| `jdmo_minter.pkg` | 1 | The console‑login app — **run once** to register this console (release download; see Step 1.3) |
| `jdpair.prx` | 2 | The phone‑pairing plugin (release download; see [`jdpair/README.md`](../jdpair/README.md)) |
| This file | — | The tutorial |

> All three are prebuilt downloads on the [release](../../releases). `jdpair.prx` carries **no
> secret key** — it generates its own certificate on your console the first time it runs — so it's
> safe to download and use as-is. (You can still build any of them from source; see
> [`BUILDING.md`](../BUILDING.md).)

---

## What you need

- A **jailbroken PS4 on firmware 9.00** with **GoldHEN** installed and working.
- **Just Dance 2021** installed.
- A way to copy files to the PS4 over your network — **FTP** (GoldHEN has an FTP server built in).
- A **phone** (iOS or Android) on the **same Wi‑Fi** as the PS4, with the official
  **"Just Dance Controller"** app installed.
- A web browser (used once, during JDMO setup).

> Turning on FTP: on the PS4, open **GoldHEN Settings → enable FTP Server**. It shows an
> **IP address** and **port** (usually **2121**). Connect to that from an FTP app like
> **FileZilla** on a PC. You'll use this to drop files into `/data/...` on the console.

---

# PART 1 — Get Just Dance online (JDMO)

JDMO ("Just Dance Melody Online") is the community server that replaces Ubisoft's dead
online service. This part gets your game connected to it, which is what clears the PSN error.

> **Part 1 at a glance:** JDMO base setup + account → npfix into `plugins.ini` → **put your Hub
> token in `/data/jdmo_authtoken.txt` first** → launch the Minter **once** (registers the passkey) →
> launch Just Dance (JDMO‑themed menu = success). The token must be in place *before* you launch the
> Minter — it reads it at launch. After this one time, npfix handles login itself every launch.

### 1.1 — Do JDMO's base setup + make an account

1. Go to **c0llydoll.com** and follow the **official JDMO tutorial** (c0llydoll.com/tutorial)
   for the **base DNS/server setup**. This is the standard JDMO step everyone does — it points
   the game's online traffic at the JDMO server. Do that first.
2. On the same site, **create a JDMO Hub account** (just an email + password).

*(These two steps are JDMO's own onboarding — if you get stuck there, the JDMO Discord/site is
the place for help. The pieces below sit on top of a working JDMO base setup.)*

### 1.2 — Install the npfix plugin (removes the PSN error)

`jdmo_npfix.prx` is the in‑game plugin that spoofs the PSN sign‑in state so the game stops
throwing the online/PSN error and talks to JDMO instead.

1. Over FTP, copy **`jdmo_npfix.prx`** into **`/data/GoldHEN/plugins/`**.
2. Open **`/data/GoldHEN/plugins.ini`** and add it under the Just Dance title **`[CUSA23976]`**:
   ```
   [CUSA23976]
   /data/GoldHEN/plugins/jdmo_npfix.prx
   ```
3. Save it back. The plugin loads the next time **Just Dance launches** — GoldHEN reads
   `plugins.ini` when the game starts, so **no PS4 restart is needed**. (If the game is already
   running, fully close it and relaunch so it starts a fresh process.)

### 1.3 — Register your console (run the Minter once)

The **JDMO Minter** is a home‑screen app that registers this console with JDMO. You run it
**one time**. After that, the npfix plugin logs you in by itself every time you launch the game —
you never open the Minter again.

1. Install **`jdmo_minter.pkg`** like any homebrew (GoldHEN **Debug Settings → Package Installer**,
   or your usual installer). You'll get a **JDMO Minter** app on the home screen.

2. **Get your Hub token (one time only).** On a PC/phone browser, log in at **c0llydoll.com**, then:
   - Press **F12** to open developer tools and click the **Console** tab.
   - Paste this and press Enter — it copies your token straight to the clipboard:
     ```js
     copy(localStorage.getItem('authToken'))
     ```
     (To just see it instead, run `localStorage.getItem('authToken')`. It's one long value — it
     may be a JWT starting `ey…`, or a long string of hex split into sections by dots. Either shape
     is fine; just copy the whole thing exactly as-is. The `copy(...)` command above handles it
     regardless.)
   - Paste the token into a plain text file named **exactly** `jdmo_authtoken.txt` — **just the
     token on one line**, no quotes, no spaces, no blank line after it.

3. Over FTP, copy `jdmo_authtoken.txt` into **`/data/`** (so it's `/data/jdmo_authtoken.txt`).

4. Launch **JDMO Minter**. On this run it uses that token to **register a passkey that lives on your
   PS4**, and you'll see "passkey registered on this PS4", then "fresh ticket saved — launch Just
   Dance now!", and it returns to the home screen. **This is the only time you run it.**

> **What just happened (and why this is the only time you touch the website or the Minter):**
> The Minter turns your console into its own login device. It uses the token above to register a
> **software passkey** with JDMO — it generates a key *on the PS4* and saves it as
> `/data/jdmo_pk.bin` (+ `jdmo_cred.bin`, `jdmo_uh.txt`). That key never leaves the console.
>
> From then on, **npfix itself** does the login: every time you launch Just Dance, the plugin uses
> that passkey to log in (no browser, no token, no captcha), pulls a fresh login token, and fetches
> a fresh game ticket — all inside the game. So after this one registration you **never run the
> Minter, visit the website, or copy a token again.**
>
> The token from step 2 **expires**, but that only matters for this one-time registration. If you
> ever need to re-register (e.g. you wipe `/data/` or reinstall), grab a fresh token the same way
> and run the Minter once more. Minter log: `/data/jdmo_minter.log`.

### 1.4 — Confirm online

Launch **Just Dance 2021**. You can tell the mod is working **right from the main menu** — it shows
**JDMO‑themed images/icons** instead of the stock ones, and there's **no PSN error**. You don't need
to enter World Dance Floor to check. If the menu looks JDMO‑themed, Part 1 is done.

> **Everyday use from now on: just launch Just Dance.** npfix refreshes your login automatically at
> launch — no Minter, no token, no PC, ever again. You can confirm it worked in `/data/jdmo_npfix.log`:
> look for `login/start status 0x...c8` (200) → `login/finish status 0x...c8` → `passkey: fresh token
> written`. (`0xc8` = 200.)

### 1.5 — Choose your in‑game name

Until you set one, you show up on the JDMO scoreboard as **`JDMOPlayer`** — the same as everyone
else who skipped this step, so it's worth picking your own. You can set it two ways (both write the
same file, `/data/jdmo_name.txt`, which npfix reads at launch):

- **From your phone (easiest):** once the Part 2 pairing plugin is installed, open
  **`http://<your-PS4-IP>/`** in a browser. If you haven't set a name yet you'll see a yellow
  reminder; tap through to the name form (or go straight to **`http://<your-PS4-IP>/name`**), type a
  name, and tap Save. The reminder disappears once a name is saved.
- **By FTP:** create a text file named **exactly** `jdmo_name.txt` with your name on one line, and
  copy it into **`/data/`**.

Rules (these are PlayStation's own online‑ID limits): up to **16 characters**, letters/numbers/`-`/`_`
only. **Relaunch Just Dance** for a change to take effect; confirm in `/data/jdmo_npfix.log` (a line
like `name: using <yourname>`). Skip this and you stay `JDMOPlayer` — the log will say so with a
`name: REMINDER ...` line.

---

# PART 2 — Phone pairing (official Just Dance Controller app)

Now add the phone‑pairing plugin so the official app pairs to your console and scores, with no PC.
`jdpair.prx` is a prebuilt download like the Part 1 plugins; it generates its own certificate on
the console and hands it to your phone over a small web page. Full details are in
[`jdpair/README.md`](../jdpair/README.md), summarized here.

### 2.1 — Install the pairing plugin

1. Download **`jdpair.prx`** from the [release](../../releases) and FTP it into
   **`/data/GoldHEN/plugins/`**.
2. In **`/data/GoldHEN/plugins.ini`**, add it under the **same `[CUSA23976]`** section, next to npfix:
   ```
   [CUSA23976]
   /data/GoldHEN/plugins/jdmo_npfix.prx
   /data/GoldHEN/plugins/jdpair.prx
   ```
3. Save it. **No PS4 restart needed** — just launch **Just Dance 2021 once** (fully close it first
   if it's already running). On this first run the plugin generates the certificate it will use.
   You can confirm in `/data/jdpair.log` — look for `certs: generated and saved`, `bind :443 OK`,
   and `http: up on :80`.

### 2.2 — Install the certificate on your phone

With the game running (or at least launched once), open a browser **on the phone** and go to:

```
http://<your-PS4-IP>/
```

(Find the PS4's IP under **PS4 → Settings → Network → View Connection Status**.) The page offers
the certificate two ways:

- **iPhone / iPad:** tap **Install profile** (`/ca.mobileconfig`). Then go to
  **Settings → General → VPN & Device Management**, install the **"JD Pairing CA"** profile, and
  finally **turn it on** under **Settings → General → About → Certificate Trust Settings**.
- **Android:** tap to download **the certificate** (`/ca.pem`) and install it under
  **Settings → Security → Encryption & credentials → Install a certificate → CA certificate**.
  *(If pairing later fails at the TLS step, your Android app may ignore user-installed CAs — manual
  code pairing in the app usually still works.)*

This certificate is unique to your console and, by design, can only vouch for Just Dance pairing
traffic — not other sites.

### 2.3 — Point the phone's DNS at the PS4

- **iPhone:** Wi‑Fi → (your network) → **Configure DNS → Manual** → remove what's there,
  add the **PS4 IP**.
- **Android:** Wi‑Fi → (your network) → **IP settings = Static** → fill IP address (a free one
  on your LAN), Gateway (your router), Prefix length **24**, **DNS 1 = PS4 IP**, leave DNS 2 blank.

Your internet keeps working — only `prod.just-dance.com` is redirected to the console; everything
else is forwarded normally.

> Tip: you did two things with the PS4's IP here — browsed to `http://<PS4-IP>/` to grab the cert,
> and set it as the phone's DNS. If the PS4's IP changes later (DHCP), both need updating, so it's
> worth giving the PS4 a static IP / DHCP reservation on your router.

### 2.4 — Pair and play

1. Launch **Just Dance 2021** and open the **phone‑pairing screen** in the game.
2. Open the **Just Dance Controller** app and pair — **typing the on‑screen code works reliably.**
3. You should be scoring. **More than one phone can pair** (iPhone + Android together) — pair
   them **one at a time**, and install the cert + set DNS on each phone first.

---

## Troubleshooting

- **Still PSN error in‑game:** Part 1 isn't fully working. Re‑check the JDMO base setup
  (c0llydoll.com/tutorial) and that `jdmo_npfix.prx` is in `plugins.ini`. Then open
  `/data/jdmo_npfix.log` and look at the auto‑login lines:
  - `hrand 0x...` should be **0 or positive**. If it's a big `0xffff...` value, `libSceRandom`
    didn't load — send the log.
  - `login/start status` / `login/finish status` should both be `0xc8` (200). If `login/finish`
    is `0x19a` (410) or similar, your passkey registration has lapsed — **run the Minter once more**
    (Step 1.3) to re‑register, then relaunch the game.
  - If you see `passkey: none registered`, the passkey files are missing (e.g. `/data/` was wiped) —
    re‑run the Minter (Step 1.3). npfix will fall back to any existing `/data/jdmo_ticket.txt` in the
    meantime. Minter log: `/data/jdmo_minter.log`.
- **Phone won't pair:** check the pairing plugin's log on the PS4 at **`/data/jdpair.log`**. A
  healthy run shows `certs: ... ` (generated or loaded), `bind :53 OK`, `bind :443 OK`,
  `tls: up on :443 - ready!`, and `http: up on :80`, then `tls:` lines when you pair. Send that
  log if stuck.
- **`http://<PS4-IP>/` won't load on the phone:** make sure the game has been launched at least
  once (the plugin only starts its servers in-game) and the phone is on the same Wi‑Fi. If
  `/data/jdpair.log` shows `bind :80 FAILED`, grab the cert over FTP instead — it's at
  `/data/jdpair_ca.pem`.
- **No `tls:` lines at all when pairing:** the phone's DNS isn't pointing at the PS4 (redo 2.3),
  or the app isn't trusting the cert (redo 2.2).
- **Different Just Dance version:** if your game isn't `CUSA23976`, use your title's ID for the
  `plugins.ini` section.

## When you're done

- Remove **"JD Pairing CA"** from the phone's trusted certificates and set the phone's DNS back to
  automatic.
- The console's certificate and private keys never leave the PS4. If you ever want to start fresh,
  delete the `/data/jdpair_*` files and launch the game again — it regenerates them (then re-install
  the new CA on your phone from `http://<PS4-IP>/`).

---

*Part 1 (JDMO base + npfix + minter) is the standard JDMO setup — get those files and help from
the JDMO community (c0llydoll.com). Part 2 (jdpair) is the add‑on in this repo.*
