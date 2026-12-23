"""Publish the Xray launch policy from the controller's saved settings."""
import argparse
import json
import os
import tempfile
from pathlib import Path

from instagram_multiplier import load_settings


def publish(path: Path) -> None:
    settings = load_settings()
    payload = {
        "enabled": settings.enabled,
        "user_ids": sorted(set(settings.user_ids)),
        "domains": settings.domains,
    }
    output = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, delete=False,
    )
    temporary = Path(output.name)
    try:
        with output:
            json.dump(payload, output)
            output.flush()
            os.fsync(output.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    publish(parser.parse_args().output)
