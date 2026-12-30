#!/usr/bin/env python3
"""Check upstream versions for the DSL-AC68U userland inventory."""

import argparse
import datetime
import json
import pathlib
import re
import subprocess
import sys
import urllib.parse
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
REGISTRY = ROOT / 'tools/userland-versions.json'
REPORT = ROOT / 'tools/userland-versions.md'
def version_key(value):
    match = re.search(r'(?<![A-Za-z0-9])v?(\d+(?:[._]\d+)+|\d+)', value)
    if not match:
        return None
    return tuple(int(part) for part in re.split(r'[._]', match.group(1)))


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
        status = 'Update available'
    else:
        status = 'Current'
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


def branch_commits(entry):
    repo = entry['github_repo']
    branch = entry['branch']
    encoded_branch = urllib.parse.quote(branch, safe='/')
    feed = request_text('https://github.com/{}/commits/{}.atom'.format(repo, encoded_branch))
    root = ET.fromstring(feed)
    namespace = {'atom': 'http://www.w3.org/2005/Atom'}
    candidates = []
    for item in root.findall('atom:entry', namespace)[:10]:
        commit_id = item.findtext('atom:id', '', namespace)
        match = re.search(r'Commit/([0-9a-f]{40})$', commit_id)
        if not match:
            continue
        title = item.findtext('atom:title', '', namespace)
        date = item.findtext('atom:updated', '', namespace)
        link = next((element.get('href', '') for element in item.findall('atom:link', namespace)
                     if element.get('rel') == 'alternate'), '')
        candidates.append({
            'sha': match.group(1)[:12],
            'message': ' '.join(title.split()),
            'date': date[:10],
            'url': link,
        })
    latest = candidates[0] if candidates else {}
    return {
        'latest': latest.get('sha', ''),
        'status': 'Review stable/8.1 port candidates' if candidates else 'No commits returned',
        'url': latest.get('url', entry['upstream']),
        'commits': candidates,
    }


def check_upstream(entry):
    if entry.get('tracking') == 'dnsmasq_marker':
        return check_dnsmasq(entry)
    repo = entry.get('github_repo')
    if not repo:
        return {'latest': '', 'status': 'Manual check'}
    if entry.get('tracking') == 'branch_commits':
        try:
            return branch_commits(entry)
        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, ET.ParseError) as error:
            if isinstance(error, urllib.error.HTTPError):
                return {'latest': '', 'status': 'Check failed (HTTP {})'.format(error.code)}
            reason = getattr(error, 'reason', error)
            return {'latest': '', 'status': 'Check failed ({})'.format(reason)}
        except (subprocess.TimeoutExpired, FileNotFoundError, RuntimeError) as error:
            return {'latest': '', 'status': 'Check failed ({})'.format(error)}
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
        if len(cells) == 8:
            latest_index, status_index = 5, 6
        elif len(cells) == 7:
            latest_index, status_index = 4, 5
        else:
            continue
        if cells[1] not in entry_by_name:
            continue
        entry = entry_by_name[cells[1]]
        if entry.get('tracking') == 'branch_commits':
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
                'status': status,
                'checked_at': checked_at,
            }
    return results, checked_at


def clean_cached_status(status):
    status = status.strip()
    while status.startswith('Cached: '):
        status = status[len('Cached: '):]
    return re.sub(r'\s+\(\d{4}-\d{2}-\d{2} [^)]+\)', '', status)


def markdown(entries, checked_at, results):
    lines = [
        '<!-- Generated by tools/userland-versions.py; edit tools/userland-versions.json. -->',
        '# DSL-AC68U Userland Versions',
        '',
        'This inventory lists named userland applications and services selected by the DSL-AC68U target. It excludes transitive libraries and individual BusyBox applets. Version policies can intentionally constrain tracking to a supported line.',
        '',
        'Check upstream versions and review FRR 8.1 port candidates:',
        '',
        '```sh',
        'python3 tools/userland-versions.py --check',
        'python3 tools/userland-versions.py --refresh',
        '```',
        '',
        '`--check` exits with status 1 if an update is available and 2 if a configured check fails. GitHub versions are read with `git ls-remote`, not the REST API. OpenSSL tracks only 3.x tags. FRR remains at 8.1 and reads recent commits from the `stable/8.1` Atom feed for porting review; this does not determine whether a commit is already ported locally. `--refresh` rewrites this report with the latest results; a failed check retains a valid last result and marks it stale. Neither command downloads or replaces source.',
        '',
        'Last checked: {}'.format(checked_at or 'not checked yet'),
        '',
        '| Area | Application | Target selection | Update policy | Current source | Latest upstream | Status | Upstream |',
        '|---|---|---|---|---|---|---|---|',
    ]
    for entry in entries:
        result = results.get(entry['name'], {'latest': '', 'status': 'Not checked'})
        source = entry['source']
        if source.startswith('release/') and (ROOT / source).is_file():
            source_cell = '[{}]({})'.format(source, source)
        else:
            source_cell = '`{}`'.format(source)
        latest = result['latest'] or '—'
        policy = entry.get('update_policy', 'Latest compatible version')
        latest_cell = '[{}]({})'.format(latest, result['url']) if latest != '—' and result.get('url') else latest
        lines.append('| {} | {} | {} | {} | {} ({}) | {} | {} | [upstream]({}) |'.format(
            entry['area'], entry['name'], entry['selection'], policy, entry['current'],
            source_cell, latest_cell, result['status'], entry['upstream']))
    branch_candidates = results.get('FRR', {}).get('commits', [])
    if branch_candidates:
        lines.extend(['', '## FRR 8.1 Port Candidates', '',
                      'These are recent commits on upstream `stable/8.1`, not a claim that they apply cleanly or are absent locally. Review each against the local patches before porting.'])
        for candidate in branch_candidates:
            lines.append('- [{}]({}) {}: {}'.format(
                candidate['sha'], candidate['url'], candidate['date'], candidate['message']))
    lines.append('')
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check', action='store_true', help='check configured upstream versions without changing files')
    mode.add_argument('--refresh', action='store_true', help='check upstream versions and regenerate the Markdown report')
    mode.add_argument('--offline', action='store_true', help='regenerate the report without network checks')
    args = parser.parse_args()

    registry = json.loads(REGISTRY.read_text(encoding='utf-8'))
    entries = registry['entries']
    results = {}
    cached, previous_checked_at = previous_report_results(entries)
    for entry in entries:
        if entry.get('latest'):
            cached_version = version_key(entry['latest'])
            if entry.get('tracking') == 'branch_commits':
                continue
            if entry.get('version_major') and (cached_version is None or cached_version[0] != entry['version_major']):
                continue
            cached[entry['name']] = {
                'latest': entry['latest'],
                'status': clean_cached_status(entry.get('latest_status', 'Cached')),
                'checked_at': entry.get('latest_checked', previous_checked_at),
            }

    checked_at = ''
    if not args.offline:
        checked_at = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
        for entry in entries:
            result = check_upstream(entry)
            if result['status'].startswith('Check failed'):
                old = cached.get(entry['name'])
                if old:
                    result['latest'] = old['latest']
                    result['status'] += '; cached {} from {}'.format(old['status'], old['checked_at'])
            elif result['status'] != 'Manual check' and result['status'] != 'Review stable/8.1 port candidates':
                entry['latest'] = result['latest']
                entry['latest_status'] = result['status']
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
        REPORT.write_text(markdown(entries, checked_at, results), encoding='utf-8')
        print('Wrote {}'.format(REPORT.relative_to(ROOT)))

    newer = [name for name, result in results.items() if result['status'] == 'Update available']
    failures = [name for name, result in results.items() if result['status'].startswith('Check failed')]
    if args.check or args.refresh:
        for entry in entries:
            result = results[entry['name']]
            print('{:<54} {:<18} {}'.format(entry['name'], result['latest'] or '—', result['status']))
            for candidate in result.get('commits', []):
                print('  {} {}: {}'.format(candidate['sha'], candidate['date'], candidate['message']))
        if newer:
            print('\nUpdates available: {}'.format(', '.join(newer)))
        if failures:
            print('\nChecks failed: {}'.format(', '.join(failures)), file=sys.stderr)
    if args.check and newer:
        return 1
    if args.check and failures:
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())