# jdpair — phone-pairing plugin

Builds `jdpair.prx`. First generate the TLS cert (writes `source/certs.h` and the CA to install
on your phone):

```sh
bash ../certs/gen-certs.sh
```

Then, with `OO_PS4_TOOLCHAIN` and `GOLDHEN_SDK` set:

```
build.bat   ::-> jdpair.prx
```

Install it under your Just Dance title in `/data/GoldHEN/plugins.ini`, install `certs/ca_cert.pem`
on the phone, and point the phone's DNS at the console. See [../docs/TUTORIAL.md](../docs/TUTORIAL.md).
Logs to `/data/jdpair.log`.
