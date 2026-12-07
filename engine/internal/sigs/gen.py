"""Generates engine/internal/sigs/lists_gen.go from downloaded open-source signature lists.
Run: python -E -P gen.py <src dir> <out file>"""
import json, sys, os, re

src, out = sys.argv[1], sys.argv[2]
def lines(name):
    with open(os.path.join(src, name), encoding='utf-8') as f:
        return [l.strip() for l in f if l.strip() and not l.startswith('#')]

# ---- technology / admin panels (CrowdSec technology_probing + admin_interfaces) -> admin_probe ----
EXCLUDE_TECH = {'/users/new', '/app/login', '/web/login', '/iam/login', '/cas/login', '/dex/auth', '/admin/auth/login',
    '/locales/en/translation.json', '/actuator/health', '/autodiscover/autodiscover.json', '/owa/', '/ews/', '/api/jsonws',
    '/api/v1/serverinfo', '/webapi/ping', '/clusters/local', '/mediation/domains', '/mediation/authenticate', '/library/login',
    '/go/auth/login', '/login/home/login.view', '/plugins/corehome/images/favicon.png', '/presentation/epsonconnect',
    '/login/login.jsp', '/templates/login.php', '/directory/login/login.aspx', '/sap/', '/wps/', '/oam/', '/atg/', '/irj/',
    '/ssf/', '/mics/', '/mifs/', '/filr/', '/dana/', '/sgms/', '/admin', '/manager', '/wp-admin', '/wp-login', '/info.php',
    '/api/external/getprivacy', '/admin/index/login.html', '/manager/login.aspx', '/app/kibana', '/events/eventrsvp.aspx',
    '/server/apps/login.php', '/search/admin/admin.php', '/out/out.login.php', '/admin/folder.do', '/authorization.do',
    '/login/sls/auth', '/web/database/selector/'}
tech = {}
for l in open(os.path.join(src, 'cs_technology_probing.json'), encoding='utf-8'):
    if not l.startswith('{'):
        continue
    d = json.loads(l)
    p, kind = d['pattern'].lower().strip(), d['type']
    if kind == 'regex':
        p, kind = p.lstrip('^'), 'contains'
    if not p.startswith('/') or p in EXCLUDE_TECH or (kind == 'equals' and len(p) <= 6) or len(p) < 5:
        continue
    if ' ' in p or '..' in p:
        continue
    name = re.sub(r'-(login-)?(panel-)?probing$', '', d['tag']).replace('-', ' ')
    tech[p] = ('exact' if kind == 'equals' else 'prefix', name)
for p in lines('cs_admin_interfaces.txt'):
    p = p.lower()
    if p.startswith('/') and p not in EXCLUDE_TECH and len(p) > 6 and p not in tech:
        tech[p] = ('prefix', 'admin interface ' + p.strip('/'))

# ---- web shells (CrowdSec backdoors) -> webshell, matched on the last path segment ----
shells = sorted({s.lower() for s in lines('cs_backdoors.txt') if '.' in s})

# ---- restricted files (CRS restricted-files + ai-critical-artifacts, CrowdSec sensitive_data) ----
SECRET = re.compile(r'env|\.git|aws|ssh|htpasswd|htdigest|netrc|npmrc|pypirc|pgpass|my\.cnf|mylogin|credential|secret|passw|token|kube|docker/config|s3cfg|boto|gnupg|wp-config|settings\.php|settings\.local|env\.php|auth\.json|claude|cursor|codex|gemini|mcp|aider|dev\.vars|openai|terraform|erlang\.cookie|authenticator|ftpconfig|sftp|ws_ftp|azure|gsutil|oci/|pulumi|linode|password|parameters\.yml|local\.xml|database\.y|dbconn|sendgrid|gitlab\.rb|initial_root|ldap|history')
DROP = re.compile(r'^(/?proc/|/?sys/|/@fs/|/@id/)')
DROP_EXACT = {'.bat', '.exe', '.dll', '.pac', '.printer', '.cache', '.config', '.perf', '.history', '.profile', '.listing', '.listings',
    '.bak', 'debug.log', '.sql', '.hta', '.pwd', '.pass', '.fish', '.nsr', '.tools/', '.settings/', '.local/bin/', '.local/lib/',
    '.local/share/', '.local/state/', '.java/', '.snap/', '.atom/', '.vim/'}
files = {}
for e in lines('crs_restricted-files.data') + lines('crs_ai-critical-artifacts.data') + lines('cs_sensitive_data.txt'):
    e = e.lower().strip()
    if e in DROP_EXACT or DROP.match(e) or len(e.strip('/.')) < 3:
        continue
    if re.fullmatch(r'\.sql(\.[a-z0-9]+)?', e):  # dump extensions: handled as suffixes
        continue
    fam = 'secrets' if SECRET.search(e) else 'source_disclosure'
    files[e.lstrip('/')] = fam
dumps = sorted({e.lower() for e in lines('crs_restricted-files.data') + lines('cs_sensitive_data.txt') if re.fullmatch(r'\.sql(\.[a-z0-9]+)?', e.lower())})

# ---- offensive user agents (CRS scanners-user-agents, Sigma hack-tool UAs, CrowdSec offensive subset) ----
sigma = json.load(open(os.path.join(src, 'sigma.json')))
sig_uas = []
for o in sigma:
    if o['title'] == 'Hack Tool User Agent':
        sig_uas = o['det']['selection']['c-useragent|contains']
CROWDSEC_OFFENSIVE = {'acunetix', 'arachni', 'commix', 'dirbuster', 'feroxbuster', 'fhscan', 'fimap', 'fuzz faster u fool', 'gobuster',
    'havij', 'jbrofuzz', 'jorgee', 'masscan', 'morfeus fucking scanner', 'muhstik-scan', 'nessus', 'nikto', 'nuclei', 'nmap', 'openvas',
    'sqlmap', 'sqlworm', 'sqworm', 't0phackteam', 'wfuzz', 'whatweb', 'wprecon', 'wpscan', 'zgrab', 'zmeu', 'x09mozilla', 'x22mozilla',
    'mozlila', 'libwhisker', 'webshag', 'voideye', 'scanbot', 'probethenet', 'hackerx', 'webfuck', 'chainreactors'} - {'scanbot'}
uas = set()
for u in lines('crs_scanners-user-agents.data') + sig_uas:
    u = u.lower().strip()
    if len(u) >= 4 and u not in {'user-agent:', 'grabber', 'bilbo', 'paros', 'inspath', 'ruler', 'metis'} and not u.startswith('mozilla/'):
        uas.add(u)
for u in lines('cs_bad_user_agents.txt'):
    u = u.replace('\\ ', ' ').lower()
    if u in CROWDSEC_OFFENSIVE:
        uas.add(u)

def golist(name, xs):
    body = ''.join(f'\t{json.dumps(x)},\n' for x in xs)
    return f'var {name} = []string{{\n{body}}}\n\n'

with open(out, 'w', encoding='utf-8', newline='\n') as f:
    f.write('// Code generated from open-source signature lists; see NOTICE.md. DO NOT EDIT by hand:\n')
    f.write('// regenerate and re-run the reality suite (go test ./internal/detect -run TestReality).\n\n')
    f.write('package sigs\n\n')
    f.write('// techProbes: admin panels and product endpoints of software a Vercel site does not run (CrowdSec technology_probing, admin_interfaces; MIT).\n')
    f.write('var techProbes = []pathSig{\n')
    for p, (k, n) in sorted(tech.items()):
        f.write(f'\t{{{json.dumps(p)}, {"true" if k == "prefix" else "false"}, {json.dumps(n)}}},\n')
    f.write('}\n\n')
    f.write('// webShells: file names of known web shells and backdoors (CrowdSec backdoors; MIT).\n')
    f.write(golist('webShells', shells))
    f.write('// restrictedFiles: credential, config, history and source files, anchored at a path segment (OWASP CRS restricted-files and ai-critical-artifacts, Apache-2.0; CrowdSec sensitive_data, MIT).\n')
    f.write('var restrictedFiles = []fileSig{\n')
    for e, fam in sorted(files.items()):
        f.write(f'\t{{{json.dumps(e)}, {json.dumps(fam)}}},\n')
    f.write('}\n\n')
    f.write('// dumpSuffixes: database dump extensions (OWASP CRS, CrowdSec).\n')
    f.write(golist('dumpSuffixes', dumps))
    f.write('// scannerAgents: offensive tool user agents, lowercase substrings (OWASP CRS scanners-user-agents, Apache-2.0; Sigma "Hack Tool User Agent", DRL-1.1; CrowdSec bad_user_agents offensive subset, MIT).\n')
    f.write(golist('scannerAgents', sorted(uas)))
print(len(tech), 'tech;', len(shells), 'shells;', len(files), 'files;', len(dumps), 'dumps;', len(uas), 'uas')
