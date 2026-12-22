"""Build a standalone application from the router and its license, without network access."""

import argparse
import shutil
import tempfile
import zipapp
from pathlib import Path


def build(target):
    source = Path(__file__).resolve().parents[1] / "src" / "shahrah"
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        shutil.copyfile(source / "ai.py", root / "__main__.py")
        shutil.copyfile(source / "data" / "neoexit-MIT.txt", root / "neoexit-MIT.txt")
        shutil.copyfile(source.parents[1] / "LICENSE", root / "LICENSE")
        with target.open("xb") as dest:
            zipapp.create_archive(root, dest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    build(parser.parse_args().target)
