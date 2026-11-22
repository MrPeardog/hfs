"""Checks against real evidence. Skipped automatically when the images are not on this machine."""

from __future__ import annotations

import hfs

from conftest import needs_card, needs_demo, REAL_CARD, REAL_DEMO_CASE


@needs_card
def test_media_card_files_match_their_known_hashes():
    ev = hfs.Evidence(str(REAL_CARD))
    assert ev.format == "E01" and dict(ev.metadata())["Stored MD5"] == "bd885c89937c7991d42b2ef906d3bc23"
    vol = ev.mount()
    assert vol.kind == "FAT32"
    photo = next(e for e in vol.entries() if e["path"] == "DCIM/Camera/IMG_20191023_092858.jpg")
    data = vol.read(photo["record"])
    assert len(data) == photo["size"] == 1_732_489
    assert hfs.hash_bytes(data)["md5"] == "c922bc0b6444301312a717d7c2334524"
    assert hfs.classify(data, "x.jpg")["status"] == "Match"


@needs_demo
def test_demo_case_answers_the_questions_from_the_investigation():
    case = hfs.open(str(REAL_DEMO_CASE))
    assert case.summary()["evidence"] == 3 and all(e["hash_verified"] for e in case.evidence())
    note = case.file("Windows/System32/Microsoft/DontOpen.microsoft", evidence=2)
    assert b"password to open the file IMPORTANT" in note.read()
    zone = case.read(note, stream="Zone.Identifier")
    assert b"mail.google.com" in zone
    timeline = case.journal(evidence=2, name_like="DontOpen.microsoft")
    first, last = timeline[0], timeline[-1]
    assert first.path.startswith("Users/AntiRenzik/Downloads/") and last.path.startswith("Windows/System32/Microsoft/")
    assert (last.time - first.time).total_seconds() == 34, "moved into System32 34 seconds after the download"
    # The four photos exist on both devices with identical content.
    twins = case.sql(
        "SELECT COUNT(DISTINCT hc.md5) FROM hashes hc JOIN files fc ON fc.id = hc.file_id JOIN volumes vc ON vc.id = fc.volume_id"
        " JOIN hashes hl ON hl.md5 = hc.md5 JOIN files fl ON fl.id = hl.file_id JOIN volumes vl ON vl.id = fl.volume_id"
        " WHERE vc.evidence_id = 1 AND vl.evidence_id = 2 AND fc.size > 0 AND NOT fc.deleted"
    )[0][0]
    assert twins == 4
