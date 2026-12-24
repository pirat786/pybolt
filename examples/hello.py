import os
import sys
import json


def main():
    info = {
        "message": "Hello from PyBolt!",
        "python": sys.version.split()[0],
        "args": sys.argv[1:],
        "bundle_id": os.environ.get("PYBOLT_BUNDLE_ID"),
        "exe": os.environ.get("PYBOLT_EXE_PATH"),
    }
    print(json.dumps(info, ensure_ascii=False))


if __name__ == "__main__":
    main()
