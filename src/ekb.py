import binascii
import logging
import os
import secrets
import shutil
import subprocess
import tempfile

from utils import EKB_DIR

LOG = logging.getLogger("ekb")

# NVIDIA gen_ekb.py from the Jetson Linux OP-TEE sources, see nvidia/README.md
GEN_EKB = os.environ.get("BALENASIGN_GEN_EKB", "/usr/local/nvidia/gen_ekb/gen_ekb.py")

# Keys of each supported chip, as gen_ekb.py argument and size in bytes,
# following the T234 example of the OP-TEE sources
# (samples/hwkey-agent/host/tool/gen_ekb/example.sh). OEM_K1 is the fuse key
# the EKB is encrypted with, the others are stored in the EKB for OP-TEE.
CHIPS = {
    "t234": {
        "oem_k1": ("-oem_k1_key", 32),
        "sym": ("-in_sym_key", 32),
        "sym2": ("-in_sym_key2", 16),
        "auth": ("-in_auth_key", 16),
        "hwkey": ("-in_hw_key", 16),
    },
}
EKB_FILE = "eks.img"

# Kernel/kernel-dtb (UEFI payload) encryption key, EKB_USER_KEY_KERNEL_ENCRYPTION.
# OP-TEE reports UEFI payload decryption as enabled whenever this key is in the
# EKB, and L4TLauncher then decrypts the kernel, DTBs and initrd before checking
# their signatures under UEFI Secure Boot. Only added on request, for payloads
# encrypted with it at build time.
PAYLOAD_ENCRYPTION_KEY = "sym"

# Importing an existing OEM_K1 makes the EKB keys known to whoever holds it,
# only allowed on servers meant for testing or migrating fused devices
ALLOW_IMPORT = os.environ.get("BALENASIGN_EKB_ALLOW_IMPORT") == "1"


def keys():
    try:
        # Key sets being created are in hidden directories
        dirs = [d for d in os.listdir(EKB_DIR) if not d.startswith(".")]
    except FileNotFoundError:
        dirs = []
    response = {
        "keys": dirs,
    }
    return response


def _write_key(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as ofile:
        ofile.write(value + "\n")


def new(body, user):
    # Generates the keys and the EKB encrypted with OEM_K1. The keys never
    # leave the server, only the encrypted EKB can be fetched. An existing
    # OEM_K1 can be passed to match already fused devices.
    chip = body["chip"]
    oem_k1 = body.get("oem_k1")
    payload_encryption = bool(body.get("payload_encryption", False))

    if oem_k1 and not ALLOW_IMPORT:
        LOG.info("%s tried to import an OEM_K1, BALENASIGN_EKB_ALLOW_IMPORT is not set", user)
        return {"error": "Importing an OEM_K1 is not allowed on this server"}, 403

    if not os.path.isfile(GEN_EKB):
        LOG.error("%s is missing, see nvidia/README.md", GEN_EKB)
        return {"error": "EKB generation is not available on this server"}, 501

    os.makedirs(EKB_DIR, exist_ok=True)
    # Created in the secrets storage so that the keys are never written elsewhere
    tmpdir = tempfile.mkdtemp(prefix=".ekb-", dir=EKB_DIR)
    try:
        cmd = ["python3", GEN_EKB, "-chip", chip]
        for name, (arg, size) in CHIPS[chip].items():
            if name == PAYLOAD_ENCRYPTION_KEY and not payload_encryption:
                continue
            if name == "oem_k1" and oem_k1:
                value = oem_k1.lower()
            else:
                value = secrets.token_hex(size)
            key_path = os.path.join(tmpdir, f"{name}.key")
            _write_key(key_path, value)
            cmd += [arg, key_path]
        cmd += ["-out", os.path.join(tmpdir, EKB_FILE)]

        # The output is not logged as it could hold key material. gen_ekb.py
        # prompts on stdin when the UEFI variable authentication key is missing.
        cmd_result = subprocess.run(cmd, cwd=tmpdir, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, check=False)
        if cmd_result.returncode != 0 or not os.path.isfile(os.path.join(tmpdir, EKB_FILE)):
            raise RuntimeError(f"gen_ekb.py failed with exit code {cmd_result.returncode}")

        with open(os.path.join(tmpdir, "chip"), "w", encoding="utf-8") as ofile:
            ofile.write(chip)
        with open(os.path.join(tmpdir, "imported"), "w", encoding="utf-8") as ofile:
            ofile.write("true" if oem_k1 else "false")
        with open(os.path.join(tmpdir, "payload_encryption"), "w", encoding="utf-8") as ofile:
            ofile.write("true" if payload_encryption else "false")

        key_id = secrets.token_hex(16)
        os.rename(tmpdir, os.path.join(EKB_DIR, key_id))
    except Exception:
        shutil.rmtree(tmpdir, ignore_errors=True)
        raise

    response = {"key_id": key_id, "chip": chip, "imported": bool(oem_k1),
                "payload_encryption": payload_encryption}
    LOG.info("%s successfully generated a new %s EKB %s%s%s", user, chip, key_id,
             " with an imported OEM_K1" if oem_k1 else "",
             " with a UEFI payload encryption key" if payload_encryption else "")

    return response


def _info(key_id):
    # Public details of the key set, None if unknown
    if key_id not in keys()["keys"]:
        return None
    key_dir = os.path.join(EKB_DIR, key_id)
    with open(os.path.join(key_dir, "chip"), "r", encoding="utf-8") as ifile:
        chip = ifile.read()
    try:
        with open(os.path.join(key_dir, "imported"), "r", encoding="utf-8") as ifile:
            imported = ifile.read() != "false"
    except FileNotFoundError:
        # Unknown origin, reported as imported to be on the safe side
        imported = True
    try:
        with open(os.path.join(key_dir, "payload_encryption"), "r", encoding="utf-8") as ifile:
            payload_encryption = ifile.read() == "true"
    except FileNotFoundError:
        # Key sets created before this option always have the key
        payload_encryption = True
    return {"key_id": key_id, "chip": chip, "imported": imported,
            "payload_encryption": payload_encryption}


def key(key_id):
    response = _info(key_id)
    if response is None:
        LOG.info("Failed to find EKB %s", key_id)
        return {"error": f"EKB {key_id} is unknown"}, 404
    return response


def image(key_id, user):
    response = _info(key_id)
    if response is None:
        LOG.info("Failed to find EKB %s", key_id)
        return {"error": f"EKB {key_id} is unknown"}, 404

    with open(os.path.join(EKB_DIR, key_id, EKB_FILE), "rb") as ifile:
        response["ekb"] = binascii.b2a_base64(ifile.read()).decode().rstrip("\n")
    LOG.info("%s fetched the EKB %s", user, key_id)
    return response
