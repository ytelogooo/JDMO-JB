# Regenerates jdpair/source/ca_bundle.h from the certifi (Mozilla) root bundle.
#   pip install certifi && python tools/gen_ca_bundle.py
import certifi, re, os
pem = open(certifi.where()).read()
certs = re.findall(r'-----BEGIN CERTIFICATE-----\n.*?-----END CERTIFICATE-----\n', pem, re.S)
out = ['/* Mozilla root CA bundle (public certificates only), via certifi ' + certifi.__version__ + '.',
       ' * Used ONLY to verify jmcs-main.c0llydoll.com when jdpair relays a pairing request.',
       ' * Source: https://github.com/certifi/python-certifi (MPL-2.0). Regenerate with tools/gen_ca_bundle.py. */',
       '#pragma once', 'static const char JD_CA_BUNDLE[] =']
for c in certs:
    out += ['    "%s\\n"' % l for l in c.splitlines()]
out.append(';')
dst = os.path.join(os.path.dirname(__file__), '..', 'jdpair', 'source', 'ca_bundle.h')
open(dst, 'w').write('\n'.join(out) + '\n')
print(len(certs), 'certs ->', dst)
