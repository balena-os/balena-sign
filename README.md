# balenaSign

Service used to sign data over the network and retrieve the respective public
keys. The service is a rough analogy to TPM hardware - it holds private keys
that it never exposes and provides an API that lets users use them for signing.

## Authorization

Balena sign uses balenaCloud as the authentication backend. Authorization is controlled by specifying a `FLEET_ID` environment variable. This value enforces that the balenaCloud API key provided must have permissions (operator/developer/etc) access to that fleet to be authorized with this application.

API Keys are handled by passing them in the `X-API-KEY` header like in the following http request:

```
http POST 10.0.0.13/gpg/keys \
  "Content-Type: application/json" \
  "X-API-KEY: $AUTH" <-- your balenaCloud api token
  ...
```

## Setup

[![balena deploy button](https://www.balena.io/deploy.svg)](https://dashboard.balena-cloud.com/deploy?repoUrl=https://github.com/balena-os/balena-sign)

DWB deploy to balenaCloud highly recommended, nothing else has really been
tested. RPi4, Intel NUC and an x86_64 VM were used for development but there
is nothing strongly HW-specific. Any balena supported HW should therefore work
just fine even though x86 HW is likely to generally perform better due to more
crypto features implemented in hardware.

1. Deploy the app to balenaCloud.
2. Set the `FLEED_ID` environment variable for balena-sign to check for authentication.

You can bootstrap all the secrets necessary for integration with balenaOS yocto build using a single bootstrap command:
```
curl -X POST ${SIGNING_SERVER_URL}/bootstrap \
             -H "X-API-Key: XXX" \
             -H "Content-type: application/json" \
             -d '{
  "gpg": {"name_real": "balenaOS GRUB GPG key", "name_email": "security@balena.io"},
  "certificates": {
    "pk": {"cert_id": "balenaos-pk", "subject": "/CN=balenaOS PK/"},
    "kek": {"cert_id": "balenaos-kek", "subject": "/CN=balenaOS KEK/"},
    "db": {"cert_id": "balenaos-db", "subject": "/CN=balenaOS db/"},
    "kmod": {"cert_id": "balenaos-kmod", "subject": "/CN=key for signing 3rd party balenaOS kernel modules/", "key_length": 4096}
  },
  "rsa": {},
  "hab": {"hab_type": "hab"},
  "ahab": {"hab_type": "ahab"}
}'
```

`db` is optional, if you are using hashes for authentication, you do not need the `db` certificate and you can omit it.

## PKC keys

Additional public key cryptography key types (e.g. for NVIDIA Jetson secure
boot) can be created with `POST /pkc/key`. The only supported `key_type` is
currently `rsa3072`.
```
curl -X POST ${SIGNING_SERVER_URL}/pkc/key \
             -H "X-API-Key: XXX" \
             -H "Content-type: application/json" \
             -d '{"key_type": "rsa3072"}'
```

The response contains the key `fingerprint`, which can be used to fetch the
PEM public key with `GET /pkc/key/{fingerprint}`. `GET /pkc/keys` lists all
available PKC keys.

The existing `/rsa/*` endpoints are unchanged and still create RSA-2048 keys.

### Signing NVIDIA Jetson Orin images

`POST /pkc/sign` signs a payload with a PKC key using RSA-PSS with a 32 byte
salt and SHA-512 (default) or SHA-256, the scheme used by NVIDIA Jetson secure
boot. The signature is returned base64-encoded in big-endian byte order.

The whole Jetson Linux (L4T) image preparation stays on the build machine,
only the signing operations are sent to balenaSign through the L4T HSM hooks:

1. Copy [clients/jetson/tegrasign_v3_softhsm.py](clients/jetson/tegrasign_v3_softhsm.py)
   over `Linux_for_Tegra/bootloader/tegrasign_v3_softhsm.py`.
2. Write the configuration to `/etc/balenasign/jetson.json` (or to the path in
   the `BALENASIGN_CONFIG` environment variable), readable only by the user
   running the build (`chmod 600`):
   ```
   {"url": "https://sign.example.com", "api_key": "XXX", "pkc_key_id": "<fingerprint>"}
   ```
3. Fetch the public key, `flash.sh` only checks that the `-u` file exists:
   `clients/jetson/get_pkc_pubkey.sh -o ~/keys/pkc_pub.pem`
   (keep it outside of the `bootloader` directory).
4. Run the usual flow with `--hsm -u pkc_pub.pem`, e.g.
   `./flash.sh --no-flash --hsm -u pkc_pub.pem jetson-orin-nano-devkit internal`.
   `flash.sh --hsm` requires the `python-pkcs11` Python package to be installed
   even though the replacement module does not use it.

Encryption of the boot images with the SBK is not supported.

### NVIDIA Jetson EKB

`POST /ekb/key` generates the OEM_K1 fuse key and the keys stored in the
Jetson EKB (encrypted key blob) used by OP-TEE, and creates the EKB encrypted
with OEM_K1. It requires NVIDIA's `gen_ekb.py`, see
[nvidia/README.md](nvidia/README.md). The only supported `chip` is `t234`.
```
curl -X POST ${SIGNING_SERVER_URL}/ekb/key \
             -H "X-API-Key: XXX" \
             -H "Content-type: application/json" \
             -d '{"chip": "t234"}'
```

The response contains the `key_id` of the key set. The keys never leave the
server, `GET /ekb/image/{key_id}` (authenticated) returns only the encrypted
EKB, to be used as `Linux_for_Tegra/bootloader/eks_t234.img` before signing.
`GET /ekb/keys` lists all available key sets.

An existing OEM_K1 can be passed as `"oem_k1": "<64 hex digits>"` to create
an EKB for devices already fused with it, or with the all-zero OEM_K1 of
unfused devices for testing. As whoever holds that OEM_K1 can decrypt the EKB
and so learn all its keys, this is refused unless the server has
`BALENASIGN_EKB_ALLOW_IMPORT=1` set. Such key sets are reported as
`"imported": true` by `GET /ekb/key/{key_id}` (unauthenticated, no keys
returned) and `GET /ekb/image/{key_id}`. There is no endpoint to get the
OEM_K1 out for fuse burning yet.

## Configuration

Specify the fleet that the provided `X-API-KEY` value has access to by setting a `FLEET_ID` to the ID of the fleet.

### Optional

`BALENASIGN_EKB_ALLOW_IMPORT=1` allows importing an existing OEM_K1 with
`POST /ekb/key`, see [NVIDIA Jetson EKB](#nvidia-jetson-ekb). Only set it on
servers used for testing or for migrating already fused devices.

It is possible to use an external LUKS-encrypted device (e.g. USB stick)
as the secrets storage. The device has to be pre-populated elsewhere, balenaSign
itself has no support for formatting or initializing it (as for now). The device
will be identified by a filesystem (in this case LUKS) label, the default is
`balena-sign-secrets` and can be overriden by `BALENASIGN_LUKS_LABEL` env
variable. The passphrase for the device must be set in a `BALENASIGN_LUKS_KEY`
env variable. The unlocked DM device must be mountable by balenaOS, just use
ext4 if unsure. It must hold two directories: `gpg` and `x509`, both owned
and by user:group `999:999` which will map to `balenasign:balenasign`
within the app. The `gpg` directory must also have `0700` access rights set.

## Development
* download [IMX CST TOOL](https://www.nxp.com/webapp/Download?colCode=IMX_CST_TOOL) from NXP
* place the tool into the `cst` directory
* adjust build ARGs in `Dockerfile.template` if required
