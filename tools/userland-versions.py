#!/usr/bin/env python3
"""Check upstream versions for the DSL-AC68U userland inventory."""

import argparse
import datetime
import json
import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
REGISTRY = ROOT / 'tools/userland-versions.json'
REPORT = ROOT / 'docs/userland-versions.md'


def version_key(value):
    match = re.search(r'(?<![A-Za-z0-9])v?(\d+(?:[._]\d+)*)(?:[._]?p(\d+))?', value, re.I)
    if not match:
        return None
    parts = [int(part) for part in re.split(r'[._]', match.group(1))]
    if match.group(2) is not None:
        parts.append(int(match.group(2)))
    return tuple(parts)


def request_text(url):
    request = urllib.request.Request(
        url,
        headers={'User-Agent': 'asuswrt-userland-version-checker'},
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        return response.read().decode('utf-8', errors='replace')


def latest_tag(repo, version_major=None):
    remote = 'https://github.com/{}.git'.format(repo)
    result = subprocess.run(
        ['git', 'ls-remote', '--tags', remote],
        capture_output=True,
        text=True,
        encoding='utf-8',
        errors='replace',
        timeout=40,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or 'git ls-remote failed')
    candidates = []
    for line in result.stdout.splitlines():
        fields = line.split('\t', 1)
        if len(fields) != 2 or not fields[1].startswith('refs/tags/') or fields[1].endswith('^{}'):
            continue
        name = fields[1][len('refs/tags/'):].strip()
        if re.search(r'(?:^|[-_.])(?:alpha|beta|dev|pre|rc|wip|snapshot|start[_-]of)(?=$|[-_.]|\d)', name, re.I):
            continue
        key = version_key(name)
        if key is not None and (version_major is None or key[0] == version_major):
            candidates.append((key, name))
    if not candidates:
        return ''
    return max(candidates)[1]


def compare_version(entry, latest):
    current_key = version_key(entry['current'])
    latest_key = version_key(latest)
    if current_key is None or latest_key is None:
        status = 'Compare manually'
    elif latest_key + (0,) * max(0, len(current_key) - len(latest_key)) > current_key + (0,) * max(0, len(latest_key) - len(current_key)):
        status = 'Newer upstream; compatibility unverified'
    else:
        status = 'No newer upstream version found'
    return {'latest': latest, 'status': status}


def check_dnsmasq(entry):
    try:
        index = request_text(entry['upstream'])
    except urllib.error.HTTPError as error:
        return {'latest': '', 'status': 'Check failed (HTTP {})'.format(error.code)}
    except (urllib.error.URLError, TimeoutError) as error:
        reason = getattr(error, 'reason', error)
        return {'latest': '', 'status': 'Check failed ({})'.format(reason)}
    versions = re.findall(r'LATEST_IS_(\d+(?:\.\d+)*)', index)
    if not versions:
        return {'latest': '', 'status': 'Check failed (official latest marker not found)'}
    latest = max(versions, key=version_key)
    result = compare_version(entry, latest)
    result['url'] = entry['upstream']
    return result


def check_upstream(entry):
    if entry.get('tracking') == 'manual':
        return {'latest': '', 'status': 'Manual check'}
    if entry.get('tracking') == 'dnsmasq_marker':
        return check_dnsmasq(entry)
    repo = entry.get('github_repo')
    if not repo:
        return {'latest': '', 'status': 'Manual check'}
    try:
        latest = latest_tag(repo, entry.get('version_major'))
    except (subprocess.TimeoutExpired, FileNotFoundError, RuntimeError) as error:
        return {'latest': '', 'status': 'Check failed ({})'.format(error)}
    if not latest:
        policy = entry.get('update_policy', 'current version policy')
        return {'latest': '', 'status': 'No versioned tag found for {}'.format(policy)}
    return compare_version(entry, latest)


def previous_report_results(entries):
    if not REPORT.is_file():
        return {}, ''
    entry_by_name = {entry['name']: entry for entry in entries}
    results = {}
    checked_at = ''
    for line in REPORT.read_text(encoding='utf-8').splitlines():
        if line.startswith('Last checked: '):
            checked_at = line.split(': ', 1)[1]
            continue
        if not line.startswith('|'):
            continue
        cells = [cell.strip() for cell in line.strip('|').split('|')]
        if len(cells) == 9:
            latest_index, status_index = 6, 7
        elif len(cells) == 8:
            latest_index, status_index = 5, 6
        elif len(cells) == 7:
            latest_index, status_index = 4, 5
        else:
            continue
        if cells[1] not in entry_by_name:
            continue
        entry = entry_by_name[cells[1]]
        if entry.get('tracking') == 'manual':
            continue
        latest = cells[latest_index]
        link = re.match(r'\[([^\]]+)\]\(', latest)
        if link:
            latest = link.group(1)
        latest_key = version_key(latest)
        if entry.get('version_major') and (latest_key is None or latest_key[0] != entry['version_major']):
            continue
        status = clean_cached_status(cells[status_index])
        if latest != '—' and not status.startswith('Check failed'):
            results[cells[1]] = {
                'latest': latest,
                'status': compare_version(entry, latest)['status'],
                'checked_at': checked_at,
            }
    return results, checked_at


def clean_cached_status(status):
    status = status.strip()
    while status.startswith('Cached: '):
        status = status[len('Cached: '):]
    return re.sub(r'\s+\(\d{4}-\d{2}-\d{2} [^)]+\)', '', status)


def build_log_directories(text, build):
    lines = text.splitlines()
    marker = '/router/arm-uclibc/install/'
    loops = [line for line in lines if line.startswith('for dir in ') and marker in line]
    if len(loops) != 1:
        raise ValueError('expected exactly one image assembly loop')
    image = 'DSL-AC68U_{}.trx'.format(build)
    if not any(line.startswith('Creating ASUS DSL-AC68U firmware to ') and line.endswith('/' + image)
               for line in lines):
        raise ValueError('matching firmware image creation not found')
    return {token.split(marker, 1)[1].rstrip(';') for token in loops[0].split() if marker in token}


def validate_assembly_snapshot(snapshot, entries):
    directories = snapshot['directories']
    groups = snapshot['groups']
    grouped = [directory for group in groups.values() for directory in group]
    if len(directories) != len(set(directories)) or len(grouped) != len(set(grouped)):
        raise ValueError('duplicate assembly directory')
    if set(directories) != set(grouped):
        raise ValueError('assembly directories do not match inventory groups')
    if set(groups) - {entry['name'] for entry in entries}:
        raise ValueError('assembly group has no inventory entry')


def markdown(entries, checked_at, results, assembly_snapshot=None):
    lines = [
        '<!-- Generated by tools/userland-versions.py; edit tools/userland-versions.json. -->',
        '# DSL-AC68U Userland Versions',
        '',
        'This inventory covers identified DSL-AC68U userland packages, including libraries. BusyBox applets are grouped under BusyBox. The source selection and the running firmware can differ; installed filenames alone do not prove package provenance or version. This is not a verified complete firmware manifest.',
        '',
        'Check upstream versions:',
        '',
        '```sh',
        'python3 tools/userland-versions.py --check',
        'python3 tools/userland-versions.py --refresh',
        '```',
        '',
        '`--check` exits with status 2 if a configured check fails, otherwise 1 if a newer upstream version is found. GitHub versions are read with `git ls-remote`, not the REST API. Comparisons do not establish compatibility, patch equivalence, or installed firmware versions. OpenSSL tracks only 3.x tags; FRR remains at 8.1 and is checked manually. `--refresh` rewrites this report; a failed check retains a valid last result and marks it stale. Neither command downloads or replaces source.',
        '',
        'Last checked: {}'.format(checked_at or 'not checked yet'),
        '',
        '| Area | Package or component | Target selection | Build directories | Update policy | Current source | Latest upstream | Status | Upstream |',
        '|---|---|---|---|---|---|---|---|---|',
    ]
    for entry in entries:
        automatic = entry.get('tracking') != 'manual' and (entry.get('github_repo') or entry.get('tracking') == 'dnsmasq_marker')
        default_status = 'Not checked' if automatic else 'Manual check'
        result = results.get(entry['name'], {'latest': '', 'status': default_status})
        source = entry['source']
        if source.startswith('release/') and (ROOT / source).is_file():
            source_cell = '[{}](../{})'.format(source, source)
        else:
            source_cell = '`{}`'.format(source)
        latest = result['latest'] or '—'
        policy = entry.get('update_policy', 'Upstream comparison' if automatic else 'Manual review')
        latest_cell = '[{}]({})'.format(latest, result['url']) if latest != '—' and result.get('url') else latest
        groups = assembly_snapshot['groups'] if assembly_snapshot else {}
        build_cell = ', '.join('`{}`'.format(name) for name in groups.get(entry['name'], [])) or '—'
        lines.append('| {} | {} | {} | {} | {} | {} ({}) | {} | {} | [upstream]({}) |'.format(
            entry['area'], entry['name'], entry['selection'], build_cell, policy, entry['current'],
            source_cell, latest_cell, result['status'], entry['upstream']))
    if assembly_snapshot:
        directories = assembly_snapshot['directories']
        lines.extend([
            '',
            '## Build Assembly Snapshot',
            '',
            'Build `{}` listed the {} unique install directories shown in the table in its image assembly loop. '
            'A listed directory may be empty or absent; this list is not a file-ownership manifest. '
            'Some packages install directly into the target or another directory, and toolchain '
            'files are added separately. The current source tree may differ from this build.'.format(
                assembly_snapshot['build'], len(directories)),
            '',
            'Verify against the corresponding saved build log: '
            '`python3 tools/userland-versions.py --verify-build-log PATH`.',
            '',
        ])
    return '\n'.join(lines).rstrip() + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check', action='store_true', help='check configured upstream versions without changing files')
    mode.add_argument('--refresh', action='store_true', help='check upstream versions and regenerate the Markdown report')
    mode.add_argument('--offline', action='store_true', help='regenerate the report without network checks')
    mode.add_argument('--verify-build-log', type=pathlib.Path, metavar='PATH',
                      help='compare a saved build log with the assembly snapshot')
    args = parser.parse_args()

    registry = json.loads(REGISTRY.read_text(encoding='utf-8'))
    entries = registry['entries']
    if registry.get('assembly_snapshot'):
        try:
            validate_assembly_snapshot(registry['assembly_snapshot'], entries)
        except (KeyError, ValueError) as error:
            print('Invalid assembly snapshot: {}'.format(error), file=sys.stderr)
            return 2
    if args.verify_build_log:
        snapshot = registry['assembly_snapshot']
        try:
            actual = build_log_directories(args.verify_build_log.read_text(encoding='utf-8', errors='replace'),
                                           snapshot['build'])
        except (OSError, ValueError) as error:
            print('Build log verification failed: {}'.format(error), file=sys.stderr)
            return 2
        expected = set(snapshot['directories'])
        if actual != expected:
            print('Missing from log: {}'.format(', '.join(sorted(expected - actual)) or 'none'), file=sys.stderr)
            print('Not in snapshot: {}'.format(', '.join(sorted(actual - expected)) or 'none'), file=sys.stderr)
            return 1
        print('Matched {} unique assembly directories for {}'.format(len(actual), snapshot['build']))
        return 0
    results = {}
    cached, previous_checked_at = previous_report_results(entries)
    for entry in entries:
        if entry.get('latest'):
            cached_version = version_key(entry['latest'])
            if entry.get('tracking') == 'manual':
                continue
            if entry.get('version_major') and (cached_version is None or cached_version[0] != entry['version_major']):
                continue
            cached[entry['name']] = {
                'latest': entry['latest'],
                'status': compare_version(entry, entry['latest'])['status'],
                'checked_at': entry.get('latest_checked', previous_checked_at),
            }

    checked_at = ''
    if not args.offline:
        checked_at = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
        for entry in entries:
            entry.pop('latest_status', None)
            result = check_upstream(entry)
            if result['status'].startswith('Check failed'):
                old = cached.get(entry['name'])
                if old:
                    result['latest'] = old['latest']
                    result['status'] += '; cached {} from {}'.format(old['status'], old['checked_at'])
            elif result['status'] != 'Manual check':
                entry['latest'] = result['latest']
                entry['latest_checked'] = checked_at
            results[entry['name']] = result
    else:
        for name, result in cached.items():
            results[name] = {
                'latest': result['latest'],
                'status': 'Cached: {} ({})'.format(result['status'], result['checked_at']),
            }
        checked_at = previous_checked_at or 'cached results'

    if args.refresh or args.offline:
        REPORT.parent.mkdir(parents=True, exist_ok=True)
        if args.refresh:
            REGISTRY.write_text(json.dumps(registry, indent=2) + '\n', encoding='utf-8')
        REPORT.write_text(markdown(entries, checked_at, results, registry.get('assembly_snapshot')), encoding='utf-8')
        print('Wrote {}'.format(REPORT.relative_to(ROOT)))

    newer = [name for name, result in results.items() if result['status'] == 'Newer upstream; compatibility unverified']
    failures = [name for name, result in results.items() if result['status'].startswith('Check failed')]
    if args.check or args.refresh:
        for entry in entries:
            result = results[entry['name']]
            print('{:<54} {:<18} {}'.format(entry['name'], result['latest'] or '—', result['status']))
        if newer:
            print('\nNewer upstream versions (compatibility unverified): {}'.format(', '.join(newer)))
        if failures:
            print('\nChecks failed: {}'.format(', '.join(failures)), file=sys.stderr)
    if args.check and failures:
        return 2
    if args.check and newer:
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())