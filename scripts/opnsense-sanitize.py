"""Strip secrets and bulky data from an OPNsense config.xml before committing it.

usage: python opnsense-sanitize.py IN.xml OUT.xml
Removes: password hashes, certificate private keys/bodies, API keys, SSH keys,
OTP seeds, rrddata (graph history). Leaves rules, aliases, interfaces, services.
"""
import sys
import xml.etree.ElementTree as ET

SECRET_TAGS = {"password", "prv", "crt", "apikeys", "authorizedkeys", "otp_seed",
               "prefetchkey", "pre-shared-key", "psk", "secret", "privkey"}
DROP_TAGS = {"rrddata"}


def main(src: str, dst: str) -> None:
    tree = ET.parse(src)
    root = tree.getroot()
    for parent in list(root.iter()):
        for child in list(parent):
            tag = child.tag.lower()
            if tag in DROP_TAGS:
                parent.remove(child)
            elif tag in SECRET_TAGS or "password" in tag or tag.endswith("key") and child.text and len(child.text) > 16:
                if child.text and child.text.strip():
                    child.text = "REDACTED"
                for g in list(child):
                    child.remove(g)
    tree.write(dst, encoding="utf-8", xml_declaration=True)
    print("wrote", dst)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
