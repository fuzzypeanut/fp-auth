"""Check the native OCI output and the attestations bound to its image digest."""
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tarfile


def blob(descriptor):
    digest = descriptor["digest"]
    if not re.fullmatch("sha256:[a-f0-9]{64}", digest):
        raise ValueError("Expected SHA-256 descriptor")
    data = (Path("blobs/sha256") / digest[7:]).read_bytes()
    if len(data) != descriptor["size"] or hashlib.sha256(data).hexdigest() != digest[7:]:
        raise ValueError("OCI descriptor mismatch")
    return data


def notice_files(archive, prefix):
    result = {}
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for item in tar:
            path = item.name.removeprefix("./")
            if item.isdir() or not path.startswith(prefix):
                continue
            name = path[len(prefix):]
            if not item.isfile() or name in result:
                raise ValueError("Expected a unique regular notice file")
            result[name] = tar.extractfile(item).read()
    return result


def check_evidence(directory, manifest):
    report = json.loads((directory / "fp-auth.vulnerabilities.json").read_bytes())
    if report["Metadata"]["ImageID"] != manifest["config"]["digest"]:
        raise ValueError("Scan belongs to a different image")
    if not any(result.get("Type") == "rustbinary" and result.get("Packages") for result in report["Results"]):
        raise ValueError("Missing Rust inventory")
    if any(v["Severity"] in ("HIGH", "CRITICAL") for result in report["Results"]
           for v in result.get("Vulnerabilities", [])):
        raise ValueError("Blocking vulnerability in candidate scan")
    shipped = {}
    for layer in manifest["layers"]:
        shipped.update(notice_files(blob(layer), "usr/share/licenses/fuzzypeanut/fp-auth/"))
    separate = notice_files((directory / "fp-auth.notices.tar").read_bytes(), "")
    if not shipped or separate != shipped:
        raise ValueError("Notice archive differs from the provider image")


def check(entries, arch, revision, evidence=None):
    image, = [entry for entry in entries if entry.get("platform", {}).get("os") == "linux"]
    manifest = json.loads(blob(image))
    config = json.loads(blob(manifest["config"]))
    if image["platform"]["architecture"] != arch or (config["os"], config["architecture"]) != ("linux", arch):
        raise ValueError("Unexpected image platform")
    if config["config"]["Labels"]["org.opencontainers.image.revision"] != revision:
        raise ValueError("Unexpected Git revision")
    if evidence is None:
        for layer in manifest["layers"]:
            blob(layer)
    else:
        check_evidence(evidence, manifest)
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
    target, revision = sys.argv[1:]
    entries = json.loads(Path("index.json").read_bytes())["manifests"]
    if len(entries) == 1 and entries[0]["mediaType"] == "application/vnd.oci.image.index.v1+json":
        entries = json.loads(blob(entries[0]))["manifests"]
    if target in ("index", "index-amd64"):
        architectures = ("amd64",) if target == "index-amd64" else ("amd64", "arm64")
        if len(entries) != 2 * len(architectures):
            raise ValueError("Expected one image and attestation per requested architecture")
        for arch in architectures:
            image, = [e for e in entries if e.get("platform", {}).get("architecture") == arch]
            proof, = [e for e in entries if e.get("annotations", {}).get("vnd.docker.reference.digest") == image["digest"]]
            check([image, proof], arch, revision, Path("/") / arch)
    else:
        check(entries, target, revision)
