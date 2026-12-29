#!/usr/bin/env python3
"""Check the complete audit output; narrowly scoped, expiring triage is explicit."""
import datetime
import json
import pathlib
import sys

root = pathlib.Path(__file__).resolve().parents[1]
report = json.loads(pathlib.Path(sys.argv[1]).read_text())
policy = json.loads((root / '.github/security/advisory-policy.json').read_text())
vulnerabilities = report['vulnerabilities']
items = vulnerabilities['list']
warnings = report['warnings']
if (
    not isinstance(items, list)
    or vulnerabilities.get('count', len(items)) != len(items)
    or vulnerabilities.get('found', bool(items)) is not bool(items)
    or not isinstance(warnings, dict)
    or any(not isinstance(group, list) for group in warnings.values())
):
    sys.exit('Incomplete cargo audit report')
findings = items + [item for group in warnings.values() for item in group]
accepted = {
    (entry['id'], entry['package'], entry['version'], entry['kind'])
    for entry in policy['accepted']
}
expired = datetime.date.today() > datetime.date.fromisoformat(policy['expires'])
for finding in findings:
    advisory = finding.get('advisory') or {}
    package = finding['package']
    identity = (advisory.get('id'), package['name'], package['version'])
    kinds = (finding.get('kind'), 'accepted_risk')
    if expired or not any((*identity, kind) in accepted for kind in kinds):
        sys.exit(f'Untriaged or expired advisory: {identity}')
    print(f'Visible tracked advisory: {identity}; review by {policy["expires"]}')
print(f'Audited {len(findings)} findings; no untriaged findings')
