#!/usr/bin/env python3
"""Compare the nightly parser to the archived live graph on synthetic evidence."""
import json
from pathlib import Path
import subprocess
import sys

from scout_nightly_replay import native_preview, replay
from scout_nightly import collect_native_nightly, parse_native_sweep, polish_nightly, preview_native_sweep, run_native_nightly
from scout_nightly import legacy_nightly_evidence, nightly_shadow_report


def test_native_run():
    events = []
    claim = {'start': True, 'exec_id': '8000000000000000', 'polish': False}

    def collect(job):
        events.append(job)
        return {'hosts': []}

    def record(*args):
        events.append(args)
        return {'ok': args[2] is None}

    assert run_native_nightly({'start': False}, collect, record) == {'start': False}
    assert not events
    assert run_native_nightly(claim, collect, record) == {'ok': True}
    assert events == [claim, (claim['exec_id'], {'hosts': []}, None)]

    def failed_collect(_job):
        raise ValueError('private evidence')

    assert run_native_nightly(claim, failed_collect, record) == {'ok': False}
    assert events[-1][1] is None and 'private evidence' not in events[-1][2]


def test_native_polish():
    worklist = {'new': [{'addr': '192.0.2.5', 'added': True}], 'unpolished': []}
    calls = []

    def complete(messages, tools):
        calls.append((messages, tools))
        if len(calls) == 1:
            return {'choices': [{'message': {'tool_calls': [{
                'id': 'lookup', 'type': 'function',
                'function': {'name': 'cmdb_item', 'arguments': '{"key":"server:192.0.2.5"}'},
            }]}}]}
        return {'choices': [{'message': {'content': json.dumps({
            'summary': 'Identified the device.',
            'edits': [{'entity': 'server:192.0.2.5', 'details': {'name': 'fixture', 'target': 'ignore'}},
                      {'entity': 'server:192.0.2.6', 'details': {'name': 'outside-worklist'}}],
        })}}]}

    ops, summary = polish_nightly(worklist, 1, complete, lambda view, key: {'key': key}, lambda *args: None)
    assert ops == [{'action': 'cmdb_edit', 'entity': 'server:192.0.2.5', 'details': {'name': 'fixture'}}]
    assert summary == 'Identified the device.'
    first, final = calls[0][0], calls[-1][0]
    assert final[:len(first)] == first and final[-2]['role'] == 'tool'
    assert final[-1]['role'] == 'user' and 'Answer from the available evidence' in final[-1]['content']
    assert calls[-1][1] is None

def test_native_sweep():
    xml = """<?xml version="1.0"?>
<nmaprun><host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/>
<address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="Fixture"/>
<hostnames><hostname name="host.example.net"/></hostnames></host>
<runstats><finished exit="success"/><hosts up="1" down="255" total="256"/></runstats></nmaprun>"""
    result = {'code': 0, 'stdout': xml}
    capture = {
        'networks': ['192.0.2.0/24'], 'sweeps': [result],
        'include_wireguard': True, 'timestamp': 2000,
        'router': {'arp_kea': '==ARP\n(192.0.2.2) A:b:0c:0D:ee:ff\n==KEA\n==END',
                   'wireguard': '==WG\npeerfixture1 1990\n==AL\npeerfixture1 198.51.100.1/32\n==END'},
    }
    assert native_preview(capture) == {'observations': 3, 'by_source': {'sweep': 1, 'arp': 1, 'wg': 1}}
    requests = []

    def request(body):
        requests.append(body)
        if body['source'] == 'lan':
            return result
        return {'code': 0, 'stdout': capture['router'][body['source']]}

    claim = {'networks': '192.0.2.0/24 198.51.100.0/24', 'exec_id': '8000000000000000'}
    collected = collect_native_nightly(claim, request, ['198.51.100.0/24'])
    assert [row['src'] for row in collected['hosts']][:2] == ['sweep', 'arp']
    assert requests == [
        {'mode': 'scout_nightly', 'source': 'lan', 'exec': claim['exec_id'], 'network': '192.0.2.0/24'},
        {'mode': 'scout_nightly', 'source': 'arp_kea', 'exec': claim['exec_id']},
        {'mode': 'scout_nightly', 'source': 'wireguard', 'exec': claim['exec_id']},
    ]
    assert native_preview(dict(capture, networks=[], sweeps=[]))['observations'] == 2
    assert native_preview(dict(capture, include_wireguard=False,
                               router={'arp_kea': capture['router']['arp_kea']}))['observations'] == 2
    try:
        native_preview(dict(capture, router=dict(capture['router'], wireguard='==WG\n==AL')))
    except ValueError:
        pass
    else:
        raise AssertionError('Incomplete router evidence accepted')
    assert parse_native_sweep(result, '192.0.2.0/24') == [
        {'addr': '192.0.2.1', 'src': 'sweep', 'mac': 'AA:BB:CC:DD:EE:FF',
         'vendor': 'Fixture', 'hostname': 'host.example.net'}
    ]
    assert preview_native_sweep(['192.0.2.0/24'], [result]) == {
        'hosts': parse_native_sweep(result, '192.0.2.0/24')
    }
    for replies in ([result], [result, dict(result, code=124)]):
        try:
            preview_native_sweep(['192.0.2.0/24', '198.51.100.0/24'], replies)
        except ValueError:
            continue
        raise AssertionError('Partial batch accepted')
    empty = xml[:xml.index('<host>')] + xml[xml.index('<runstats>'):]
    empty = empty.replace('up="1" down="255"', 'up="0" down="256"')
    assert parse_native_sweep(dict(result, stdout=empty), '192.0.2.0/24') == []
    for invalid in (
        dict(result, code=124),
        dict(result, stderr='scan warning'),
        dict(result, stdout=xml[:-10]),
        dict(result, stdout=xml.replace('total="256"', 'total="255"')),
        dict(result, stdout=xml.replace('up="1"', 'up="2"')),
        dict(result, stdout=xml.replace('192.0.2.1', '198.51.100.1')),
    ):
        try:
            parse_native_sweep(invalid, '192.0.2.0/24')
        except ValueError:
            continue
        raise AssertionError('Incomplete sweep accepted')


def main(workflow_path):
    workflow = json.loads(Path(workflow_path).read_text())
    source = next(node['parameters']['jsCode'] for node in workflow['nodes']
                  if node['name'] == 'Parse sweep')
    now = 2000
    evidence = [
        ('nmap', '<address addr="192.0.2.1" addrtype="ipv4"/>\n'
                 '<address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="Fixture"/>\n'
                 '<hostname name="host.example.net"/>\n<hostname name="alias.example.net"/>\n'
                 '[exit code 1]\n... [20 chars cut: narrow the command] ...'),
        ('router', '==ARP\n(192.0.2.2) A:b:0c:0D:ee:ff\n'
                   '==KEA\n192.0.2.3,a:b:c:d:e:f,2200, fixture \n'
                   '192.0.2.4,a:b:c:d:e:f,2000,expired\n'
                   '==WG\npeerfixture1 1990\npeerfixture2 1100\n'),
        ('router', '==AL\npeerfixture1 198.51.100.1/32\npeerfixture2 198.51.100.2/32'),
        ('router', '[exit code 1]'),
        ('nmap', 'BLOCKED: fixture'),
        ('nmap', ''),
    ]
    plans = [{'kind': kind} for kind, _ in evidence]
    responses = [{'result': result} for _, result in evidence]
    runner = """
const fs = require('node:fs');
const {source, plans, responses, now} = JSON.parse(fs.readFileSync(0, 'utf8'));
const items = rows => ({all: () => rows.map(json => ({json}))});
Date.now = () => now * 1000;
const result = new Function('$', '$input', source)(() => items(plans), items(responses));
console.log(JSON.stringify(result.map(item => item.json)));
"""
    process = subprocess.run(
        ['node', '-e', runner], text=True, check=True, capture_output=True,
        input=json.dumps(dict(source=source, plans=plans, responses=responses, now=now)),
    )

    def stage(rows):
        return [{'startTime': now * 1000, 'data': {'main': [[{'json': row} for row in rows]]}}]

    stages = {'Sweep plan': stage(plans), 'Sweep (read-only)': stage(responses),
              'Parse sweep': stage(json.loads(process.stdout))}
    execution = {'data': {'resultData': {'runData': stages}}}
    report = replay(execution)
    assert report['exact_match'], report
    assert report['by_source'] == {'sweep': 1, 'arp': 1, 'dhcp': 1, 'wg': 1}, report
    assert report['errors'] == 2, report
    assert report['guard_trimmed_responses'] == 1 and report['guard_trimmed_chars'] == 20, report
    assert report['empty_responses'] == 1, report
    baseline = legacy_nightly_evidence(execution)
    shadow = nightly_shadow_report({'hosts': baseline[2]['obs']['hosts'][:2]}, baseline)
    assert shadow['matching_address_sources'] == 2 and shadow['legacy_only_address_sources'] == 2, shadow
    assert shadow['legacy_parser_match'] and not shadow['legacy_evidence_complete'], shadow
    assert '192.0.2.' not in json.dumps(shadow)
    stages['Sweep (read-only)'] = stage(responses[:-1])
    assert not replay(execution)['exact_match']
    del stages['Parse sweep']
    assert replay(execution) is None
    print('Nightly Scout parser and replay match the archived n8n parser on synthetic evidence.')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(f'Usage: {sys.argv[0]} <trusted archived nightly Scout workflow JSON>')
    test_native_sweep()
    test_native_run()
    test_native_polish()
    main(sys.argv[1])
