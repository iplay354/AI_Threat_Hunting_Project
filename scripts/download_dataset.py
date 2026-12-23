"""Download public CICIDS2017 CSV mirror with pinned revision and SHA-256 checks."""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import urllib.parse
import urllib.request

REPOSITORY = "c01dsnap/CIC-IDS2017"
API = "https://huggingface.co/api/datasets/" + REPOSITORY

def get_json(url):
    with urllib.request.urlopen(url, timeout=45) as response:
        return json.load(response)

def sha256(path):
    value = hashlib.sha256()
    with open(path, "rb") as stream:
        for data in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(data)
    return value.hexdigest()

def main(root):
    root = Path(root)
    raw = root / "data" / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    revision = get_json(API)["sha"]
    entries = get_json(API + "/tree/" + revision + "?recursive=true")
    entries = [entry for entry in entries if entry["path"].endswith(".csv")]
    def download(entry):
        name = entry["path"]
        target = raw / Path(name).name
        expected = entry["lfs"]["oid"]
        url = "https://huggingface.co/datasets/" + REPOSITORY + "/resolve/" + revision + "/" + urllib.parse.quote(name) + "?download=true"
        if not target.exists() or sha256(target) != expected:
            temporary = target.with_suffix(".csv.partial")
            print("Downloading " + name, flush=True)
            with urllib.request.urlopen(url, timeout=120) as response, open(temporary, "wb") as output:
                while data := response.read(1024 * 1024):
                    output.write(data)
            if temporary.stat().st_size != entry["size"] or sha256(temporary) != expected:
                raise RuntimeError("Dataset integrity check failed: " + name)
            os.replace(temporary, target)
        print("Verified " + name, flush=True)
        return {"file":target.name,"url":url,"size":target.stat().st_size,"sha256":expected}
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        files = list(pool.map(download, entries))
    manifest = {"original_source":"https://www.unb.ca/cic/datasets/ids-2017.html", "download_source":"Public community mirror; equivalence with UNB bytes not independently established", "repository":REPOSITORY,"revision":revision,"files":files}
    (root / "data" / "source_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    main(parser.parse_args().root)
