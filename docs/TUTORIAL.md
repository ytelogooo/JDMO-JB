# Setup guide

This guide takes you from Just Dance 2021 showing the PSN error to playing online on JDMO and
scoring with your phone. Part 1 gets the game online. Part 2 adds phone scoring and is optional.

## Before you start

You'll need a PS4 running GoldHEN, Just Dance 2021 (CUSA23976), jdmo_jb.prx from the
[latest release](https://github.com/ytelogooo/JDMO-JB/releases/latest), and a PC with an FTP program
such as [FileZilla](https://filezilla-project.org/).

To copy files to the PS4, turn on the FTP server in GoldHEN's settings. It shows an IP address and a
port (usually 2121). Connect to it from FileZilla, set the transfer type to Binary, and turn the FTP
server off again when you're done.

Plugins load when the game starts. After changing anything, fully close Just Dance and open it again;
there's no need to restart the PS4.

## Part 1: Get online

### 1. Set up JDMO

Follow the JDMO setup at [c0llydoll.com/tutorial](https://c0llydoll.com/tutorial), which points the
game at the JDMO server, and create a JDMO account on the same site.

### 2. Install the plugin

Copy jdmo_jb.prx into /data/GoldHEN/plugins/ on the PS4. Then open /data/GoldHEN/plugins.ini and
add these two lines:

```
[CUSA23976]
/data/GoldHEN/plugins/jdmo_jb.prx
```

This one plugin does both parts of this guide.

### 3. Link your JDMO account

You only do this once.

1. On a computer, sign in at [c0llydoll.com](https://c0llydoll.com).
2. Press F12, open the Console tab, paste the line below and press Enter. This copies your login
   token.
   ```js
   copy(localStorage.getItem('authToken'))
   ```
3. Paste it into a new text file named jdmo_authtoken.txt, with nothing else in the file.
4. Copy the file into /data/ on the PS4.

The token expires after a while, so launch the game soon after.

### 4. Launch Just Dance

On this first launch the plugin links your console to your JDMO account, and from then on it signs
in by itself. If the main menu shows the JDMO theme and there's no PSN error, you're online.

### 5. Pick your name

Until you choose a name you appear on the scoreboard as JDMOPlayer. Once Part 2 is set up, open
your PS4's IP address followed by /name in your phone's browser (for example
http://192.168.1.110/name), type your name in the box and tap Save. Without Part 2, create a file
named jdmo_name.txt containing your name and copy it into /data/. Names can be up to 16 characters long and use letters,
numbers, hyphens and underscores. Restart the game to apply it.

## Part 2: Phone scoring

The plugin you installed in Part 1 already handles pairing. On its first run it created a security
certificate for your console.

### 1. Install the certificate on your phone

When the game starts, a notification on the PS4 shows the setup address, for example
http://192.168.1.110. Open it in your phone's browser while the game is running. You can also find
the PS4's IP address under Settings > Network > View Connection Status.

On an iPhone or iPad, tap Install profile, then go to Settings > General > VPN & Device Management
and install it. Finally, turn on JD Pairing CA in Settings > General > About > Certificate Trust
Settings. The profile also sends Just Dance's pairing lookups to the PS4, so there's no DNS to set:
skip step 2.

On Android, download the certificate from the page and install it from Settings > Security >
Encryption & credentials > Install a certificate > CA certificate.

The certificate was made by your console and only works for Just Dance pairing.

### 2. Android: point your phone's DNS at the PS4

Open your Wi-Fi network's settings, switch IP settings to Static, set DNS 1 to the PS4's IP and leave
DNS 2 empty.

Don't add a second DNS server: some phones would then send the pairing lookup there and skip the
PS4. While the game is running the rest of your internet works as usual, with only Just Dance pairing
handled by the PS4. When the game is closed the phone can't look anything up on this Wi-Fi, so set DNS
back to automatic when you're done playing.

On an iPhone the profile only covers Just Dance's pairing lookups, and only on Wi-Fi. The rest of the
phone's internet never goes through the PS4, so there's nothing to undo after playing.

If you can, give the PS4 a fixed IP in your router. The address is part of the setup, so if it
changes, install the profile again on an iPhone, or change the DNS on Android.

Back on the setup page, the Check this phone section shows whether Just Dance reaches the PS4 and
whether the certificate is trusted. Reload the page after each change until both say yes.

### 3. Pair

Open the pairing screen in the game, then pair in the Just Dance Controller app. Typing the code shown
on screen is the most reliable way. To add more phones, set each one up the same way and pair them
one at a time.

If you never use phone scoring, you can switch the pairing part off: create an empty file named
jdmo_nopair in /data/ on the PS4. Delete it to switch pairing back on.

## Troubleshooting

If the PSN error is still there, check the JDMO setup and that plugins.ini matches step 2 exactly.
Also make sure the PS4's date and time are correct: the plugin only signs in over a verified
connection, and a wrong clock breaks that check. If linking worked before and has stopped working,
link the account again by deleting jdmo_pk.bin, jdmo_cred.bin and jdmo_uh.txt from /data/, repeating
step 3 and launching the game.

If the phone won't pair, open the setup page and look at the Check this phone section. It tells you
whether the phone's lookups reach the PS4 and whether the certificate is trusted. For security the
PS4 makes a new certificate about every two years. When that happens the check says no, and you
install the profile or certificate again from the setup page. The page on the PS4's address only works while the game is running. Some
Android apps ignore installed certificates, but pairing with the on-screen code usually still works.

When asking for help, you can share the logs at /data/jdmo_npfix.log and /data/jdpair.log. They
don't contain your login details or IP address. Both start fresh each time the game launches, so copy
them before starting the game again.

If your copy of the game isn't CUSA23976, use its own title ID in plugins.ini.

## Removing it

Delete the plugin lines from plugins.ini. On an iPhone, remove the Just Dance pairing profile in
Settings > General > VPN & Device Management. On Android, remove the JD Pairing CA certificate and set
DNS back to automatic. To wipe everything from the PS4, delete the jdmo_ and jdpair_ files in
/data/.
