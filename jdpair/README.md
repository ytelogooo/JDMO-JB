# jdpair — phone-pairing plugin (build your own)

`jdpair.prx` runs on the console and redirects the official Just Dance Controller app's
`prod.just-dance.com` traffic to your PS4, so the phone can pair and score with no PC.

To do that it terminates TLS for `prod.just-dance.com` using a certificate **you generate**, and
your phone has to trust the CA that signed it.

> ## ⚠️ Build your own — do not use someone else's `jdpair.prx` or `ca_cert.pem`
>
> Installing a root CA on your phone makes it trust that CA for **every HTTPS site**, not just Just
> Dance. Whoever holds the CA's private key could then impersonate any website to your phone. So:
>
> - **Generate your own CA** with `gen-certs.sh` and install **your own** `ca_cert.pem`. Never
>   install a `ca_cert.pem` someone else handed you.
> - **Build your own `jdpair.prx`.** A prebuilt `.prx` has the builder's leaf private key baked in
>   and is tied to the builder's CA — don't use one you didn't build.
> - The key you generate stays on your machine. Nobody has to trust anybody else.

---

## Prerequisites

**First-time setup — where to download each tool and the one-time GoldHEN SDK build — is in
[../BUILDING.md](../BUILDING.md).** In short you need:

- The **OpenOrbis PS4 toolchain** + **LLVM 10+** (`clang`, `ld.lld`, `llvm-ar` on PATH).
- The **GoldHEN plugin SDK**, built once with its `build_static.bat`.
- **OpenSSL** — on Windows, use **Git Bash**, which includes it.
- Two environment variables set before building:
  ```bat
  set OO_PS4_TOOLCHAIN=C:\PS4Toolchain
  set GOLDHEN_SDK=C:\GoldHEN_Plugins_SDK
  ```

---

## Step 1 — Generate your own certificate

From the **repo root**, in **Git Bash**:

```sh
bash certs/gen-certs.sh
```

This creates, in `certs/`:

| File | What it is | Keep it? |
|------|-----------|----------|
| `ca_cert.pem` | Your CA's **public** cert — you install this on your phone | Yes (it's yours) |
| `ca_key.pem`  | Your CA's **private** key ("skeleton key") | Keep private, or delete after building |
| `leaf_key.pem` / `leaf_cert.pem` | The leaf cert/key for `prod.just-dance.com` | Private |

…and it writes **`jdpair/source/certs.h`** — the leaf cert + key that get compiled into the plugin.

All of these are already in `.gitignore`. **Never commit them and never put `ca_key.pem`, `certs.h`,
or `leaf_key.pem` anywhere public.** The only one that's safe to keep around is `ca_cert.pem`, and even
that you only ever install on your *own* phone — you don't distribute it.

> On Git Bash the script already sets `MSYS_NO_PATHCONV=1` / `MSYS2_ARG_CONV_EXCL='*'` so the
> `-subj "/CN=..."` arguments aren't mangled into Windows paths, and it strips `\r` so the C strings
> in `certs.h` stay valid. If `openssl` isn't found, you're not in Git Bash.

---

## Step 2 — Build the plugin

With the two environment variables set and `source/certs.h` present (from Step 1):

```bat
build.bat
```

Output: **`jdpair.prx`**.

> **Why the build looks the way it does:** jdpair bundles mbedTLS for the TLS server. mbedTLS has its
> own `common.h` and GoldHEN's SDK has `Common.h`; on case-insensitive Windows those collide, so the
> mbedTLS files are compiled **without** the GoldHEN include path and only `main.c` gets it. The
> script handles this for you — just don't "simplify" the include paths.

---

## Step 3 — Deploy

1. FTP **`jdpair.prx`** to the console (e.g. `/data/GoldHEN/plugins/jdpair.prx`).
2. Add it to `/data/GoldHEN/plugins.ini` so it loads (system-wide under `[SceShellCore]`, or under
   your Just Dance title's `[CUSAxxxxx]` section).
3. Install **your own** `certs/ca_cert.pem` on the phone you'll pair with (trust it as a CA in the
   phone's settings).
4. Point the **phone's** DNS at the PS4's IP so `prod.just-dance.com` resolves to the console.
5. Open the Just Dance Controller app and pair. Logs: `/data/jdpair.log`.

See [../docs/TUTORIAL.md](../docs/TUTORIAL.md) for the full walkthrough with screenshots.

---

## After building — clean up the keys

Your running setup does **not** need the local key files: the leaf key is already compiled into your
`jdpair.prx`, and your phone already trusts the CA. So once it's working you can **delete**
`certs/ca_key.pem`, `certs/leaf_key.pem`, and `jdpair/source/certs.h` to remove any chance of a leak.
If you ever rebuild, just run `gen-certs.sh` again to make fresh ones (then re-install the new
`ca_cert.pem` on your phone). Keep `ca_cert.pem` and `gen-certs.sh`; those are all you need to redo it.
