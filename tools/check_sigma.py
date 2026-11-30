"""Check the exported YAML files using the optional pySigma parser."""

import argparse
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.rule import SigmaRule


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory containing exported .yml rules")
    args = parser.parse_args()
    paths = sorted(args.directory.glob("*.yml"))
    if not paths:
        parser.exit(1, f"No .yml rules found in {args.directory}\n")

    for path in paths:
        rules = SigmaCollection.load_ruleset([path]).rules
        if len(rules) != 1 or not isinstance(rules[0], SigmaRule):
            parser.exit(1, f"{path} must contain one detection rule\n")
        # pySigma resolves selection references when a condition is parsed.
        conditions = rules[0].detection.parsed_condition
        if not conditions or any(condition.parse() is None for condition in conditions):
            parser.exit(1, f"{path} has an empty detection condition\n")
    print(f"pySigma parsed {len(paths)} rules and their detection conditions.")


if __name__ == "__main__":
    main()
