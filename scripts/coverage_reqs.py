"""Builds one synthetic request per CrowdSec virtual patch, for scripts/coverage.sh. Needs PyYAML.
Usage: python -E -P coverage_reqs.py <hub>/appsec-rules/crowdsecurity out.json"""
import json, os, sys, urllib.parse
import yaml

VIS = {'URI', 'URI_FULL', 'ARGS', 'ARGS_NAMES', 'METHOD'}

def conds(node):
    if isinstance(node, list):
        for n in node:
            yield from conds(n)
    elif isinstance(node, dict):
        if 'zones' in node and 'match' in node:
            yield node
        for k in ('and', 'or'):
            if k in node:
                yield from conds(node[k])

src, out = sys.argv[1], sys.argv[2]
reqs, total, invisible = [], 0, 0
for f in sorted(os.listdir(src)):
    if not (f.startswith('vpatch-') and f.endswith('.yaml')):
        continue
    d = yaml.safe_load(open(os.path.join(src, f), encoding='utf-8'))
    for r in d.get('rules', []):
        total += 1
        cs = list(conds(r))
        if not {z for c in cs for z in c['zones']} <= VIS:
            invisible += 1
        uri = [c['match'] for c in cs if set(c['zones']) & {'URI', 'URI_FULL'} and c['match'].get('type') in ('contains', 'equals', 'startsWith', 'endsWith')]
        if not uri:
            continue
        v = str(uri[0]['value']).strip()
        path = v if v.startswith('/') else '/' + v
        q = [urllib.parse.quote(str(c['variables'][0])) + '=' + urllib.parse.quote(str(c['match']['value']))
             for c in cs if 'ARGS' in c['zones'] and isinstance(c.get('variables'), list) and c['variables']
             and not str(c['variables'][0]).startswith('/') and c['match'].get('type') in ('contains', 'equals')]
        if q and '?' not in path:
            path += '?' + '&'.join(q)
        reqs.append({'id': f[:-5], 'label': d.get('labels', {}).get('label', ''), 'path': path})
json.dump(reqs, open(out, 'w'))
print(f'{total} rules; {invisible} need body, header, cookie or upload data the drain lacks; {len(reqs)} have a request path')
