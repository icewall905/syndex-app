#!/usr/bin/env python3
"""Replay a saved nightly Scout execution and report only counts and equality checks."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'hub'))
from scout_nightly import evidence_coverage, legacy_nightly_evidence, parse_nightly, preview_native_nightly
from scout_watch import ROUTER_READS


def replay(execution):
    evidence = legacy_nightly_evidence(execution)
    if evidence is None:
        return None
    plans, outputs, expected, timestamp = evidence
    report = {'planned_responses': len(plans), 'saved_responses': len(outputs), **evidence_coverage(outputs)}
    if len(plans) != len(outputs):
        return {**report, 'exact_match': False, 'issue': 'plan and saved responses have different lengths'}
    actual = parse_nightly([plan['kind'] for plan in plans], outputs, timestamp)
    obs = actual['obs']['hosts']
    return {**report, 'exact_match': expected == actual, 'by_source': dict(Counter(row['src'] for row in obs)),
            'expected_observations': len(expected['obs']['hosts']), 'observations': len(obs),
            'expected_errors': len(expected['errors']), 'errors': len(actual['errors'])}


def native_preview(capture):
    include_wireguard = capture['include_wireguard']
    if type(include_wireguard) is not bool:
        raise ValueError('include_wireguard must be a boolean')
    reads = ROUTER_READS if include_wireguard else ROUTER_READS[:1]
    responses = capture['router']
    if set(responses) != {source for source, _, _ in reads}:
        raise ValueError('Router responses do not match the plan')
    by_command = {script: responses[source] for source, _, script in reads}
    obs = preview_native_nightly(
        capture['networks'], capture['sweeps'], by_command.__getitem__,
        include_wireguard=include_wireguard, now=capture['timestamp'],
    )
    return {'observations': len(obs['hosts']),
            'by_source': dict(Counter(row['src'] for row in obs['hosts']))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native', action='store_true', help='Validate a captured native evidence batch')
    args = parser.parse_args()
    try:
        capture = json.load(sys.stdin)
        if args.native:
            print(json.dumps(native_preview(capture)))
            return 0
        report = replay(capture)
    except (AttributeError, KeyError, TypeError, ValueError):
        print('Saved evidence is incomplete or does not match the nightly Scout format.', file=sys.stderr)
        return 2
    if report is None:
        print('Saved execution has no nightly Scout evidence and parser result.', file=sys.stderr)
        return 2
    print(json.dumps(report))
    return 0 if report['exact_match'] else 1


if __name__ == '__main__':
    sys.exit(main())
