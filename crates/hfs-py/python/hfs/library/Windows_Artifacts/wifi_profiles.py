"""Saved Wi-Fi Networks

Category: Windows Artifacts
Mirrors: the Windows Wi-Fi profile parser among Forensic Explorer's Artifacts scripts (the purpose only)

Windows keeps a profile for every wireless network the computer has joined, in
`ProgramData\\Microsoft\\Wlansvc\\Profiles\\Interfaces\\{interface GUID}\\{profile GUID}.xml`. Each says the network's name
(SSID), whether it was joined automatically, how it is secured (open, WPA2-Personal, WPA2-Enterprise...) and the kind of key.
A profile shows that the machine was at that network at some time; the profile file's creation time is about when it was
first joined and its modified time about when it last changed. The saved password inside a profile is encrypted with the
machine's key (DPAPI); this script reports whether a key is stored but does not recover it.
"""

import re
import xml.etree.ElementTree as ET

import hfs.kit as kit

run = kit.Run(case, __doc__.splitlines()[0])
run.parser.add_argument("--ssid", help="only networks whose name contains this (case-insensitive)")
run.parser.add_argument("--deleted", action="store_true", help="include deleted profiles")
run.parse()
a = run.args


def text(root, tag: str) -> str:
    """The first element named `tag` anywhere under root, whatever the XML namespace; its text, or ''."""
    for el in root.iter():
        if el.tag.rsplit("}", 1)[-1] == tag:
            return (el.text or "").strip()
    return ""


rows, skipped = [], 0
for f in run.files(ext="xml", deleted=None if a.deleted else False, min_size=100, max_size=1 << 20):
    if "wlansvc" not in f.path.lower():
        continue
    try:
        root = ET.fromstring(f.read())
    except ET.ParseError:
        skipped += 1
        continue
    if root.tag.rsplit("}", 1)[-1] != "WLANProfile":
        continue
    ssid = text(root, "name")
    hex_ssid = text(root, "hex")
    for el in root.iter():  # the SSID block holds both the hex form and the readable name
        if el.tag.rsplit("}", 1)[-1] == "SSID":
            ssid = text(el, "name") or ssid
    if a.ssid and a.ssid.lower() not in ssid.lower():
        continue
    parts = f.path.split("/")
    interface = next((p for p in parts if re.fullmatch(r"\{[0-9A-Fa-f-]{36}\}", p)), "")
    rows.append({
        "ssid": ssid, "ssid_hex": hex_ssid, "connection_type": text(root, "connectionType"), "connection_mode": text(root, "connectionMode"),
        "authentication": text(root, "authentication"), "encryption": text(root, "encryption"), "use_802_1x": text(root, "useOneX"),
        "key_type": text(root, "keyType"), "key_stored": bool(text(root, "keyMaterial")), "key_protected": text(root, "protected"),
        "auto_switch": text(root, "autoSwitch"), "hidden_network": text(root, "nonBroadcast"),
        "profile_created_utc": kit.iso(f.created), "profile_modified_utc": kit.iso(f.modified), "interface": interface, "file": f.path,
    })
rows.sort(key=lambda r: r["profile_created_utc"] or "")
run.report("wifi_profiles", rows, title="Saved Wi-Fi networks")
if skipped:
    print(f"  {skipped} XML file(s) under a Wlansvc folder could not be parsed")
