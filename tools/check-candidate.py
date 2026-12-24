"""Check the native OCI output and the attestations bound to its image digest."""
import hashlib
import json
from pathlib import Path
import re
import sys


def blob(descriptor):
    digest = descriptor["digest"]
    if not re.fullmatch("sha256:[a-f0-9]{64}", digest):
        raise ValueError("Expected SHA-256 descriptor")
    data = (Path("/image/blobs/sha256") / digest[7:]).read_bytes()
    if len(data) != descriptor["size"] or hashlib.sha256(data).hexdigest() != digest[7:]:
        raise ValueError("OCI descriptor mismatch")
    return data


def check(arch, revision):
    entries = json.loads(Path("/image/index.json").read_bytes())["manifests"]
    if len(entries) == 1 and entries[0]["mediaType"] == "application/vnd.oci.image.index.v1+json":
        entries = json.loads(blob(entries[0]))["manifests"]
    image, = [entry for entry in entries if entry.get("platform", {}).get("os") == "linux"]
    manifest = json.loads(blob(image))
    config = json.loads(blob(manifest["config"]))
    if image["platform"]["architecture"] != arch or (config["os"], config["architecture"]) != ("linux", arch):
        raise ValueError("Unexpected image platform")
    if config["config"]["Labels"]["org.opencontainers.image.revision"] != revision:
        raise ValueError("Unexpected Git revision")
    for layer in manifest["layers"]:
        blob(layer)
    predicates = set()
    for entry in entries:
        if entry == image:
            continue
        tags = entry["annotations"]
        if (tags["vnd.docker.reference.type"] != "attestation-manifest"
                or tags["vnd.docker.reference.digest"] != image["digest"]):
            raise ValueError("Unexpected index member")
        evidence = json.loads(blob(entry))
        blob(evidence["config"])
        for layer in evidence["layers"]:
            statement = json.loads(blob(layer))
            if not any(subject["digest"].get("sha256") == image["digest"][7:] for subject in statement["subject"]):
                raise ValueError("Attestation subject mismatch")
            predicates.add(statement["predicateType"])
    if "https://spdx.dev/Document" not in predicates or not any(
        kind.startswith("https://slsa.dev/provenance/") for kind in predicates
    ):
        raise ValueError("Missing provenance or SPDX inventory")
    print("Verified", image["digest"], sorted(predicates))


if __name__ == "__main__":
    check(*sys.argv[1:])
