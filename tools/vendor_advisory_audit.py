"""Offline candidate review for Rutoken and JaCarta advisories.

Inputs: official BDU vulxml.xml/zip and/or NVD CVE v2 JSON query responses.
No token data, network requests, automatic security verdicts or signed-feed edits.
"""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET
import zipfile

MAX_XML = 1_500_000_000
MAX_JSON = 50_000_000
ALIASES = {
    "rutoken": re.compile(r"рутокен|rutoken|rtpkcs11(?:ecp)?|rtadmin", re.I),
    "jacarta": re.compile(r"jacarta|джа ?карта|джакарта|jcpkcs11", re.I),
}


def vendors(text):
    return [key for key, pattern in ALIASES.items() if pattern.search(text)]


def local_name(tag):
    return tag.rsplit("}", 1)[-1]


@contextmanager
def xml_input(path):
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            members = [x for x in archive.infolist() if not x.is_dir() and x.filename.lower().endswith(".xml")]
            if len(members) != 1 or members[0].file_size > MAX_XML:
                raise ValueError("Expected one bounded XML export")
            with archive.open(members[0]) as stream:
                yield stream
    else:
        if path.stat().st_size > MAX_XML:
            raise ValueError("XML exceeds size limit")
        with path.open("rb") as stream:
            yield stream


def bdu_candidates(path):
    """Match affected product names first; descriptions are context only."""
    matches, count = [], 0
    with xml_input(path) as stream:
        # ElementTree does not resolve external entities. Reject DTDs anyway:
        # the official dump uses UTF-8 and does not require custom entities.
        class Guard:
            tail = b""
            def read(self, size):
                data = stream.read(size)
                combined = self.tail + data
                if b"\0" in combined or b"<!DOCTYPE" in combined.upper() or b"<!ENTITY" in combined.upper():
                    raise ValueError("Unsupported XML encoding or DTD")
                self.tail = combined[-16:]
                return data

        root = None
        for event, elem in ET.iterparse(Guard(), events=("start", "end")):
            if root is None:
                root = elem
            if event != "end" or local_name(elem.tag) != "vul":
                continue
            count += 1
            fields = {local_name(child.tag): "".join(child.itertext()).strip()
                      for child in elem if local_name(child.tag) in ("identifier", "name", "description")}
            affected = []
            for soft in elem.iter():
                if local_name(soft.tag) != "soft":
                    continue
                product = {local_name(child.tag): "".join(child.itertext()).strip()
                           for child in soft if local_name(child.tag) in ("vendor", "name", "version")}
                found = vendors(" ".join(product.get(k, "") for k in ("vendor", "name")))
                if found:
                    affected.append({"vendors": found, **product})
            contextual = vendors(fields.get("name", "") + " " + fields.get("description", ""))
            if affected or contextual:
                identifier = fields.get("identifier", "")
                if not re.fullmatch(r"BDU:\d{4}-\d+", identifier):
                    raise ValueError("Invalid BDU record identifier")
                matches.append({"id": identifier, "title": fields.get("name", ""),
                                "affected": affected, "contextual": contextual,
                                "status": "needs_review" if affected else "mention_only"})
            elem.clear()
            if root is not elem:
                root.clear()
    if not count:
        raise ValueError("No BDU records parsed; coverage unknown")
    return {"source": "BDU", "records_examined": count, "candidates": matches}


def nvd_candidates(path):
    if path.stat().st_size > MAX_JSON:
        raise ValueError("JSON exceeds size limit")
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = data.get("vulnerabilities")
    total = data.get("totalResults")
    start = data.get("startIndex")
    if not isinstance(rows, list) or type(total) is not int or total < 0 or type(start) is not int or start < 0:
        raise ValueError("Not an NVD CVE API 2.0 response")
    matches = []
    for row in rows:
        cve = row["cve"]
        identifier = cve["id"]
        description = " ".join(x["value"] for x in cve.get("descriptions", []))
        configs = json.dumps(cve.get("configurations", []), ensure_ascii=False)
        found = vendors(description + " " + configs)
        if found:
            if not re.fullmatch(r"CVE-\d{4}-\d{4,}", identifier):
                raise ValueError("Invalid CVE identifier")
            matches.append({"id": identifier, "vendors": found, "status": "needs_review",
                            "nvd_status": cve.get("vulnStatus", "unknown")})
    return {"source": "NVD", "records_examined": len(rows), "total_results": total,
            "start_index": start, "complete_response": start == 0 and len(rows) == total,
            "candidates": matches}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bdu", type=Path)
    parser.add_argument("--nvd", type=Path, action="append", default=[])
    args = parser.parse_args()
    if not args.bdu and not args.nvd:
        parser.error("Provide at least one official, locally downloaded export")
    results = [nvd_candidates(path) for path in args.nvd]
    if args.bdu:
        results.append(bdu_candidates(args.bdu))
    print(json.dumps({"security_verdict": "unknown", "results": results}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
