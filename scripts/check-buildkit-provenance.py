#!/usr/bin/env python3
"""Check the real runner's synthetic named-context metadata; no raw output."""
import json
from pathlib import Path
import runpy
import sys

ROOT = Path(__file__).resolve().parents[1]
G = runpy.run_path(str(ROOT / 'scripts/release-gate.py'))
POLICY = json.loads((ROOT / 'release/acceptance-requirements.json').read_text())['serverImage']


def verify_probe(meta):
    try:
        prov = G['_provenance'](meta)
        args = prov['args']
        projection = G['frontend_parameter_diagnostic'](args, POLICY)
        print('K37.6 BuildKit named-context probe: ' + json.dumps(projection, sort_keys=True))
        locals_list = prov['locals']
        names = {x['name'] for x in locals_list}
        contexts = {k for k in args if k.startswith(('context:', 'input:', 'input-metadata:'))}
        return (prov['entry'] == POLICY['dockerfile']
                and projection['unexpectedCount'] == 0
                and all(v == 'accepted' for v in projection['namedInputOptions'].values())
                and contexts == {'context:release-input'}
                and args['context:release-input'] == 'local:release-input'
                and names <= set(POLICY['allowedLocals']) and 'release-input' in names)
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


if __name__ == '__main__':
    try:
        ok = verify_probe(G['strict_json'](Path(sys.argv[1]).read_bytes()))
    except (OSError, ValueError, IndexError):
        ok = False
    if not ok:
        sys.exit('BLOCKED: runner named-context provenance did not match the reviewed K37.6 constraints')
    print('PASS: real BuildKit named-context option values and context inventory')
