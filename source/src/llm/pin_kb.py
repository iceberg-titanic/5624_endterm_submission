# TUNABLE PARAMETERS
from pathlib import Path

KB_DIR = Path(__file__).with_name("kb")

"""Print the KB_HASHES block for src/llm/planner.py after editing a file in src/llm/kb/.

    python src/llm/pin_kb.py

The planner refuses to start when a knowledge-base file does not match its pinned hash, so an edit made outside
development (or by something other than the developer) is caught. Review the diff of the .md file before pinning.
"""

from Crypto.Hash import keccak


def main() -> None:
    print("KB_HASHES = {")
    for f in sorted(KB_DIR.glob("*.md")):
        digest = keccak.new(digest_bits=256)
        digest.update(f.read_bytes().replace(b"\r\n", b"\n"))
        print(f'    "{f.stem}": "{digest.hexdigest()}",')
    print("}")


if __name__ == "__main__":
    main()
