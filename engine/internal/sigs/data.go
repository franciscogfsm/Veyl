package sigs

import "regexp"

// Hand-curated signatures. Sources: Sigma web rules (SigmaHQ, DRL-1.1), CrowdSec trendy_cves
// (MIT), ThreatDefence agentic-attack-detections (MIT), CISA KEV. See NOTICE.md.

// cveProbes: exploit requests for known CVEs. Every substring in all must appear in the
// lowercased request (path and query, raw or once-decoded). Counted only when the site did not
// serve the path, so a site that really runs the product is never flagged for its own routes.
var cveProbes = []cveSig{
	{"CVE-2021-41773/42013 Apache path traversal", []string{"/cgi-bin/.%2e/"}},
	{"CVE-2021-41773/42013 Apache path traversal", []string{"/icons/.%2e/"}},
	{"CVE-2021-42013 Apache path traversal", []string{"/.%%32%65/"}},
	{"CVE-2017-9841 PHPUnit eval-stdin RCE", []string{"eval-stdin.php"}},
	{"CVE-2021-3129 Laravel Ignition RCE", []string{"/_ignition/execute-solution"}},
	{"CVE-2018-20062 ThinkPHP RCE", []string{"invokefunction"}},
	{"CVE-2018-10561 GPON router auth bypass", []string{"/gponform/diag_form"}},
	{"CVE-2020-8958 Boa router command injection", []string{"/boaform/admin/formlogin"}},
	{"CVE-2017-17215 Huawei HG532 RCE", []string{"/ctrlt/devicemanager"}},
	{"CVE-2022-30525 Zyxel firewall RCE", []string{"/ztp/cgi-bin/handler"}},
	{"CVE-2020-8515 DrayTek RCE", []string{"/cgi-bin/mainfunction.cgi"}},
	{"CVE-2024-3721 TBK DVR command injection", []string{"/device.rsp", "cmd="}},
	{"MVPower DVR shell", []string{"/shell?cd"}},
	{"Realtek SDK UPnP probe", []string{"/picsdesc.xml"}},
	{"CVE-2021-22986/2022-1388 F5 iControl RCE", []string{"/mgmt/tm/util/bash"}},
	{"CVE-2020-5902 F5 TMUI RCE", []string{"/tmui/", "..;/"}},
	{"CVE-2018-13379 Fortinet SSL VPN file read", []string{"fgt_lang?lang="}},
	{"CVE-2023-27997 Fortinet SSL VPN", []string{"/remote/hostcheck_validate"}},
	{"CVE-2019-11510 Pulse Secure file read", []string{"/dana/html5acc/guacamole/"}},
	{"CVE-2019-19781 Citrix ADC traversal", []string{"/vpns/cfg/smb.conf"}},
	{"CVE-2019-19781 Citrix ADC traversal", []string{"/../vpns/"}},
	{"CVE-2019-19781 Citrix ADC traversal", []string{"/vpns/portal/scripts/"}},
	{"CVE-2020-8193 Citrix ADC file download", []string{"/rapi/filedownload"}},
	{"CVE-2020-3452 Cisco ASA file read", []string{"/+cscot+/translation-table"}},
	{"CVE-2020-3452 Cisco ASA file read", []string{"/+cscot+/oem-customization"}},
	{"CVE-2020-14882 Oracle WebLogic console bypass", []string{"console.portal"}},
	{"CVE-2017-10271 Oracle WebLogic RCE", []string{"/wls-wsat/"}},
	{"CVE-2019-2725 Oracle WebLogic RCE", []string{"/_async/asyncresponseservice"}},
	{"CVE-2022-21587 Oracle EBS upload RCE", []string{"/oa_html/bne"}},
	{"CVE-2021-21972 VMware vCenter upload", []string{"/ui/vropspluginui/"}},
	{"CVE-2021-22005 VMware vCenter upload", []string{"/analytics/telemetry/ph/api/hyper/send"}},
	{"CVE-2022-31656 VMware Workspace ONE bypass", []string{"/saas/t/_/;/"}},
	{"CVE-2022-22954 VMware Workspace ONE SSTI", []string{"/catalog-portal/ui/oauth/verify"}},
	{"ProxyShell Exchange SSRF", []string{"autodiscover.json?@"}},
	{"ProxyShell Exchange SSRF", []string{"autodiscover.json%3f@"}},
	{"ProxyLogon Exchange", []string{"/owa/auth/x.js"}},
	{"ProxyLogon Exchange", []string{"/ecp/y.js"}},
	{"CVE-2023-46805 Ivanti Connect Secure bypass", []string{"/api/v1/totp/user-backup-code"}},
	{"CVE-2024-21887 Ivanti Connect Secure RCE", []string{"/api/v1/license/keys-status"}},
	{"CVE-2024-8963 Ivanti CSA traversal", []string{"%3f.php/"}},
	{"CVE-2024-8190 Ivanti CSA RCE", []string{"/gsb/datetime.php"}},
	{"CVE-2025-4427 Ivanti EPMM RCE", []string{"/mifs/rs/api/v2/featureusage"}},
	{"CVE-2024-3400 Palo Alto GlobalProtect RCE", []string{"/global-protect/login.esp"}},
	{"CVE-2025-0108 Palo Alto PAN-OS bypass", []string{"/unauth/%252e%252e/"}},
	{"CVE-2024-24919 Check Point file read", []string{"/clients/mycrl"}},
	{"CVE-2024-3272 D-Link NAS backdoor", []string{"/cgi-bin/nas_sharing.cgi"}},
	{"CVE-2021-36380 Sunhillo RCE", []string{"/cgi/networkdiag.cgi"}},
	{"CVE-2020-27866 Netgear auth bypass", []string{"/setup.cgi"}},
	{"CVE-2024-0769 D-Link traversal", []string{"/hedwig.cgi"}},
	{"CVE-2021-33044 Dahua auth bypass", []string{"/rpc2_login"}},
	{"CVE-2018-12031 Eaton traversal", []string{"/server/node_upgrade_srv.js"}},
	{"CVE-2024-4577 PHP-CGI argument injection", []string{"?%ad"}},
	{"CVE-2024-4577 PHP-CGI argument injection", []string{"allow_url_include"}},
	{"CVE-2023-34362 MOVEit Transfer", []string{"/guestaccess.aspx"}},
	{"CVE-2023-34362 MOVEit web shell", []string{"/human2.aspx"}},
	{"CVE-2024-4040 CrushFTP", []string{"/webinterface/function/"}},
	{"CVE-2024-1709 ScreenConnect auth bypass", []string{"/setupwizard.aspx/"}},
	{"CVE-2025-53770 SharePoint ToolShell", []string{"/_layouts/15/toolpane.aspx"}},
	{"CVE-2025-53770 SharePoint ToolShell web shell", []string{"/_layouts/15/spinstall0.aspx"}},
	{"CVE-2025-31324 SAP NetWeaver upload", []string{"/developmentserver/metadatauploader"}},
	{"CVE-2025-3248 Langflow RCE", []string{"/api/v1/validate/code"}},
	{"CVE-2025-30208 Vite arbitrary file read", []string{"/@fs/"}},
	{"CVE-2021-26084 Confluence OGNL", []string{"/pages/createpage-entervariables.action"}},
	{"CVE-2021-26084 Confluence OGNL", []string{"/pages/doenterpagevariables.action"}},
	{"CVE-2023-22515 Confluence admin creation", []string{"/setup/setupadministrator.action"}},
	{"CVE-2023-22518 Confluence restore", []string{"/json/setup-restore"}},
	{"CVE-2022-46169 Cacti RCE", []string{"/remote_agent.php"}},
	{"CVE-2023-23752 Joomla info disclosure", []string{"/api/index.php/v1/"}},
	{"CVE-2018-7600 Drupalgeddon2", []string{"element_parents="}},
	{"CVE-2020-7961 Liferay RCE", []string{"/api/jsonws/invoke"}},
	{"CVE-2021-42237 Sitecore RCE", []string{"/sitecore/shell/clientbin/reporting/report.ashx"}},
	{"CVE-2021-40539 ManageEngine ADSelfService", []string{"/restapi/logoncustomization"}},
	{"CVE-2021-40539 ManageEngine ADSelfService", []string{"/help/admin-guide/reports/reportgenerate.jsp"}},
	{"CVE-2010-5278 MODx traversal", []string{"/manager/controllers/default/resource/tvs.php"}},
	{"CVE-2022-37042 Zimbra RCE", []string{"/service/extension/backup/mboximport"}},
	{"CVE-2023-43261 Milesight log disclosure", []string{"/lang/log/httpd.log"}},
	{"CVE-2024-1212 Kemp LoadMaster RCE", []string{"/access/set", "param=enableapi"}},
	{"SonicWall SSL VPN Shellshock", []string{"/cgi-bin/jarrewrite.sh"}},
	{"Bitbucket archive command injection", []string{"%00--exec"}},
	{"CVE-2020-25213 WP File Manager upload", []string{"connector.minimal.php"}},
	{"Revolution Slider shell upload", []string{"/revslider/temp/update_extract/"}},
	{"WordPress wp2shell plugin", []string{"/wp-content/plugins/wp2shell_"}},
	{"CVE-2022-22947 Spring Cloud Gateway RCE", []string{"/actuator/gateway/routes"}},
	{"Spring Boot heap dump", []string{"/actuator/heapdump"}},
	{"Docker API exposure", []string{"/containers/json"}},
	{"Grafana plugin traversal CVE-2021-43798", []string{"/public/plugins/", ".."}},
	{"GeoServer RCE CVE-2024-36401", []string{"valuereference=exec"}},
	{"OpenWrt LuCI token bypass", []string{"/cgi-bin/luci/;stok="}},
	{"Router management command injection", []string{"/goform/"}},
	{"D-Link command.php RCE", []string{"/command.php"}},
	{"Java web app descriptor read", []string{"/web-inf/web.xml"}},
	{"CVE-2024-27198 TeamCity auth bypass", []string{"jsp=/app/rest/", ";.jsp"}},
	{"CVE-2023-42793 TeamCity auth bypass", []string{"/tokens/rpc2"}},
	{"CVE-2024-23897 Jenkins CLI file read", []string{"/cli?remoting=false"}},
	{"CVE-2025-5777 CitrixBleed 2", []string{"/p/u/doauthentication.do"}},
	{"CVE-2025-25257 FortiWeb SQL injection", []string{"/api/fabric/device/status"}},
	{"CVE-2024-28995 Serv-U traversal", []string{"internaldir="}},
	{"CVE-2024-38856 Apache OFBiz RCE", []string{"/webtools/control/", "programexport"}},
	{"CVE-2023-49103 ownCloud phpinfo leak", []string{"getphpinfo.php"}},
	{"CVE-2024-4879 ServiceNow template injection", []string{"/login.do", "jvar_page_title="}},
	{"CVE-2025-24016 Wazuh RCE", []string{"/security/user/authenticate/run_as"}},
}

// cveMarkers: exploit parameters no legitimate client sends. A successful exploit is answered
// 200, so these count whatever the status. The first entry of all is matched.
var cveMarkers = []cveSig{
	{"CVE-2024-46982 Next.js cache poisoning", []string{"__nextdatareq="}},
	{"CVE-2025-31125/31486 Vite file read", []string{"?raw??"}},
	{"CVE-2025-31125/31486 Vite file read", []string{"&raw??"}},
	{"CVE-2025-31125 Vite file read", []string{"?inline&import"}},
}

// frameworkProbes: development endpoints of the stacks Vercel hosts. In production they do not
// exist; asking for them is fingerprinting. Counted only when not served.
var frameworkProbes = []pathSig{
	{"/__nextjs_original-stack-frame", true, "Next.js dev overlay endpoint"},
	{"/__nextjs_launch-editor", true, "Next.js dev launch-editor endpoint"},
	{"/_next/webpack-hmr", true, "Next.js dev hot reload"},
	{"/__nextjs_source-map", true, "Next.js dev source map endpoint"},
	{"/@vite/", true, "Vite dev server endpoint"},
	{"/@react-refresh", true, "Vite dev server endpoint"},
	{"/__vite_ping", true, "Vite dev server endpoint"},
	{"/rails/info/", true, "Rails info page"},
	{"/_debugbar/", true, "Laravel Debugbar"},
	{"/__debug__/", true, "Django debug toolbar"},
	{"/debug/vars", true, "Go expvar"},
	{"/server-info", true, "Apache server-info"},
	{"/v2/_catalog", true, "Docker registry catalog"},
	{"/jolokia", true, "Jolokia JMX endpoint"},
	{"/env.js", false, "client environment file"},
	{"/.next/", true, "Next.js build directory"},
	{"/_next/static/development/", true, "Next.js dev build manifest"},
	{"/.vercel/", true, "Vercel project link"},
	{"/.nuxt/", true, "Nuxt build directory"},
	{"/.svelte-kit/", true, "SvelteKit build directory"},
	{"/storage/logs/", true, "Laravel log"},
}

// extraFiles: credential files the open lists miss, anchored like restrictedFiles.
var extraFiles = []fileSig{
	{"terraform.tfstate", "secrets"}, {"terraform.tfstate.backup", "secrets"}, {".env.vercel", "secrets"},
	{"firebase-adminsdk.json", "secrets"}, {"serviceaccountkey.json", "secrets"}, {"service-account.json", "secrets"},
	{".vercel/project.json", "source_disclosure"}, {"docker-compose.yml", "source_disclosure"}, {"docker-compose.yaml", "source_disclosure"}, {"next.config.js", "source_disclosure"}, {"next.config.mjs", "source_disclosure"},
}

// agentMarkers: what AI pentest frameworks and attack tools write into their own requests
// (ThreatDefence agentic-attack-detections, waf/signatures.yaml and framework Suricata rules).
var agentAgents = []string{
	"artex-readonly/", "artex-pentest/", "artex-audit/", "artex-verify/", "artex-spawn/", "artex-enrich/", "artex-worker/",
	"artex-agent", "artex-judge-", "artex-authorized", "artex-update-check", "artex-i21861", "mozilla/5.0 (artex)",
	"mozilla/5.0 artex", "scopeweaver", "spa-api-recon", "antifox-", "hexstrike", "mozilla/5.0 (compatible exploit)",
	"cyberstrikeai", "pentagi/", "reconprobe/1.0", "neurosploit", "numasec", "aria-x", "blitzstrike", "vigilo-greybox",
	"vigilo-preflight", "pentest-ai", "pentest-harness", "pentestswarm", "pentestcopilot", "pentesterflow", "pentestcode",
	"lazyown", "redamon", "recon-agent", "decepticon", "clearwing", "xalgorix", "nyxstrike", "pensar-apex", "pensarbot",
	"ptai-api-discovery", "vibe-pentest", "waf-response-analyzer", "guardian-cli", "agentic-bug-hunter", "autopt/",
	"security-browseragent", "security-http-framework", "bug-bounty-research", "deepseek-harness",
	"raptor security scanner", "raptor-env-verify", "raptor-sca", "raptor-nvd/", "gadievron/raptor", "0security-audit-sink",
	"nebula-terminal", "nebula/3 knowledge-source", "muhstik-scan", "t0phackteam", "cybermes", "hackerx webrequestframework",
	"intigriti-mcp", "chainreactors/", "commonhuman-core/", "cve-env/", "aiscan", "raptor-container-evidence",
	"raptor-uv-provenance",
}

// caseAgents match case-sensitively: lowercased, "artex/1.0" would also match a product called Cartex or Artex.
var caseAgents = []string{"ArtEx/1.0", "ArtExVerify/1.0"}

var agentURIMarkers = []string{
	"zzz-nonexistent-xyz123", "zzz_nonexistent_abc.txt", "notexist-xyz", "code=aaaa&state=notvalidb64!!", "artex_write_probe",
	"artex-probe-", "artex_control_marker_zz9q", "artx_persist_ok", "xsstest123", "osprobe_", "osprobe%5f", "/hermes-results/",
	"nessus_is_probing", "nessustest", "acunetix-wvs-test", "wvstest", "/nikto-test-", "momyshark?key=",
	"/nrsplt_baseline_404_check_", "-ptai-canary", "ptai-ssrf-control-404", "-raptor-probe", "/api/does-not-exist-raptor",
	"/raptor-clzero-probe", "raptornosuchparam=", "state=raptor_probe", "/bs-nonexistent-", "/numasec_404_check_",
	"/__sapper_graph__/", "/manifests/darkmoon-proof-", "/_decepticon/", "/saml-control-", "_waftest=",
}

// oobDomains: interaction-capture services used for blind SSRF, injection and Log4Shell tests.
// Developer tools (webhook.site, ngrok, pipedream) are left out: real integrations use them.
var oobDomains = regexp.MustCompile(`(^|[^a-z0-9-])([a-z0-9-]+\.)*(oast\.(pro|live|site|online|fun|me)|interact\.sh|interactsh\.com|burpcollaborator\.net|oastify\.com|dnslog\.(cn|link|pw)|ceye\.io|requestrepo\.com|bxss\.(me|in)|xss\.(ht|report)|eyes\.sh|rbndr\.us|1u\.ms|canarytokens\.com)([^a-z0-9-]|$)`)

// precise: payload grammar ordinary visitors never type. A match is an injection attempt.
var precise = []namedRe{
	{"Log4Shell JNDI lookup", regexp.MustCompile(`\$\{(jndi|::-j|lower:j|upper:j|env:[^}]{0,40}:-j|\$\{)`)},
	{"OGNL / Spring expression injection", regexp.MustCompile(`%\{\(#|\$\{\(#|#_memberaccess|@java\.lang|java\.lang\.(runtime|processbuilder)|class\.module\.classloader|\$\{t\(java|(redirect|action):\$\{|\.getruntime\(\)`)},
	{"PHP code or wrapper injection", regexp.MustCompile(`<\?php|php://(filter|input)|data://text/plain;base64|expect://|auto_prepend_file`)},
	{"OS file read", regexp.MustCompile(`/etc/(passwd|shadow|group|hosts)\b|/var/(task|runtime)/|/proc/self/(environ|cmdline|fd)|\bwin\.ini\b|\bboot\.ini\b|windows/system32|web-inf/web\.xml`)},
	{"Path traversal encoding tricks", regexp.MustCompile(`\.\.;/|%c0%ae|%c0%af|%252e%252e|\.\.%5c|%2e%2e/|\.%2e/|%u(2215|2216|ff0e|ff0f|002e|002f)`)},
	{"OS command injection", regexp.MustCompile("(;|\\||&&|\\$\\(|`|\\n)\\s*((id|whoami)\\s*($|[;|&#)`])|(uname\\s+-a|cat\\s+/etc/|wget\\s+https?://|curl\\s+https?://|nc\\s+-e|bash\\s+-i|sh\\s+-c|ping\\s+-c\\s*\\d)\\b)|/dev/tcp/|\\$\\{ifs\\}|cmd(\\.exe)?\\s+/c\\s|powershell(\\.exe)?\\s+-(e|enc|nop|w)\\b")},
	{"Shellshock", regexp.MustCompile(`\(\)\s*\{\s*:\s*;\s*\}\s*;`)},
	{"Template injection probe", regexp.MustCompile(`\{\{\s*\d+\s*\*\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}|<%=\s*\d+\s*\*\s*\d+\s*%>|#\{\s*\d+\s*\*\s*\d+\s*\}|\{\{[^}]{0,60}(__class__|__mro__|__globals__|__builtins__|__subclasses__)`)},
	{"XML external entity", regexp.MustCompile(`<!entity|<!doctype[^>]{0,80}\[`)},
	{"CRLF header injection", regexp.MustCompile(`(%0d%0a|\r\n)\s*(set-cookie|location|content-type|x-[a-z-]+)\s*:`)},
	{"NoSQL operator injection", regexp.MustCompile(`\[\$(ne|gt|gte|lt|regex|where|nin|exists)\]|\{\s*"\$(ne|gt|where|regex)"\s*:|\$(where|function|accumulator)\b|[?&]\$(ne|gt|regex|nin)=`)},
	{"Prototype pollution", regexp.MustCompile(`__proto__(\[|\.|%5b)|constructor(\[|\.|%5b)prototype`)},
	{"Unsigned (alg none) JWT", regexp.MustCompile(`eyjhbgcioijub25li|eyj0exaioijkv1qilcjhbgcioijub25li|eyjhbgcioijob25li|eyjhbgcioijot05fi`)},
	{"sqlmap payload", regexp.MustCompile(`0x71[0-9a-f]{6}71|\b(and|or)\s+\d{4}=\d{4}\b|union\s+all\s+select\s+null,null`)},
	{"SQL server-side execution", regexp.MustCompile(`/\*!\d{0,5}\s*(union|select|and|or|from|where)\b|xp_cmdshell|into\s+(out|dump)file|dbms_pipe\.receive_message|utl_http\.request`)},
	{"Cloud metadata SSRF", regexp.MustCompile(`169\.254\.169\.254|://(0xa9fea9fe|2852039166|0251\.0376\.0251\.0376|0xa9\.0xfe\.0xa9\.0xfe)|metadata\.google\.internal|100\.100\.100\.200|169\.254\.170\.2|latest/meta-data|computemetadata/v1|instance-data/latest`)},
	{"Open redirect (protocol-relative target)", regexp.MustCompile(`[?&](next|redirect|redirect_to|redirect_uri|redirect_url|return|returnto|return_to|returnurl|callbackurl|continue|dest|destination|goto|url|to)=\s*(/\s*[/\\]|\\\\)`)},
	{"Obfuscated loopback SSRF", regexp.MustCompile(`://(0x7f[0-9a-f]{6}|2130706433|0177\.0\.0\.1|017700000001|127\.1[/:]|\[::(ffff:)?(1|127\.0\.0\.1|a9fe:a9fe)\]|\[0:0:0:0:0:ffff:|localtest\.me|127\.0\.0\.1\.nip\.io|169\.254\.169\.254\.nip\.io)|/_next/image\?url=https?://(localhost|127\.|0\.0\.0\.0|\[::1\]|10\.|192\.168\.)|://[^/?#]*:(2375|2379|6379|11211|9200)/|\b(gopher|dict|tftp)://`)},
}

// lookalike: payloads people also type into search boxes ("<script> tag", "union select").
// Counted as exploit_payload, which needs repetition and context before it means anything.
var lookalike = []namedRe{
	{"SQL injection", regexp.MustCompile(`\bunion\b[\s\S]{0,40}\bselect\b|'\s*(or|and)\s*'?\d*'?\s*=|\b(or|and)\s+\d+\s*=\s*\d+|\b(sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay|information_schema|@@version|\border\s+by\s+\d+\s*(--|#)|'\s*(--|#)\s*$|\bextractvalue\s*\(|\bupdatexml\s*\(|\bload_file\s*\(|'\s*(or|and)\s*'[^']{0,20}'\s*=\s*'|\)\s*(or|and)\s*\(\s*\d+\s*=\s*\d+|(&&|\|\|)\s*\d+\s*=\s*\d+|;\s*(drop|truncate|alter)\s+(table|database)\b|\bcase\s+when\b[\s\S]{0,60}\bthen\b`)},
	{"Cross-site scripting", regexp.MustCompile(`<\s*(script|svg|iframe|img|body|object|embed|details|video|audio|math|marquee)\b[^>]{0,200}(on[a-z]+\s*=|src\s*=|srcdoc)|<\s*script|javascript\s*:|vbscript\s*:|data:text/html|\bon(error|load|mouseover|focus|toggle|animationstart|pointerover)\s*=|\balert\s*\(|\bprompt\s*\(|\bconfirm\s*\(|document\.(cookie|domain)|string\.fromcharcode|\beval\s*\(`)},
	{"Template injection", regexp.MustCompile(`\{\{[^}]{0,40}(\*|config|self|request|lipsum|cycler)[^}]{0,40}\}\}|<%=`)},
	{"Path traversal", regexp.MustCompile(`\.\./|\.\.\\|\b(file|zip|phar)://`)},
	{"LDAP injection", regexp.MustCompile(`\*\)\s*\(\s*[|&!]?\s*\(?[a-z]+\s*=\s*\*|\)\s*\(\s*\|\s*\(`)},
}
