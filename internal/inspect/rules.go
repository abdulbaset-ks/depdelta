package inspect

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/abdulbaset-ks/depdelta/internal/lockfile"
)

// Rule names a behavior found in a package.
type Rule string

const (
	RuleInstallHook  Rule = "install-hook"   // runs code when installed (npm scripts, setup.py, build.rs, .pth)
	RuleNetwork      Rule = "network"        // makes network requests
	RuleExec         Rule = "exec"           // runs other programs
	RuleEnvHarvest   Rule = "env-harvest"    // collects all environment variables
	RuleSystemInfo   Rule = "system-info"    // collects host or user details
	RuleSecretFiles  Rule = "secret-files"   // touches credentials, keys, wallets, browser data
	RuleExfil        Rule = "exfil-endpoint" // contacts services attackers use to receive data
	RuleIPURL        Rule = "ip-url"         // talks to a raw public IP address
	RuleDecodeExec   Rule = "decode-exec"    // decodes a hidden string and runs it
	RuleDynamicCode  Rule = "dynamic-code"   // eval, new Function, exec
	RuleObfuscated   Rule = "obfuscated"     // machine-obfuscated code
	RuleEncoded      Rule = "encoded-blob"   // a long encoded string
	RuleDownloadExec Rule = "download-exec"  // downloads something and runs it
	RulePersistence  Rule = "persistence"    // arranges to run again later (cron, startup, shell profile)
	RuleBinary       Rule = "binary"         // ships a native executable
	RuleDecode       Rule = "decode"         // decodes base64 or hex data
	RuleBackground   Rule = "background"     // starts a detached background process
	RuleOddVersion   Rule = "odd-version"    // a placeholder version like 99.9.9, typical of dependency confusion
	RuleHidden       Rule = "hidden-code"    // code pushed off-screen after a long run of spaces
	RuleSelfPublish  Rule = "self-publish"   // publishes packages itself (worms and spam)
	RuleDrop         Rule = "drop-file"      // writes a binary file or a file into a temp folder
	RuleTempExec     Rule = "temp-program"   // names a program inside a temp folder (/tmp/x.pyz, %TEMP%\\x.exe)
	RuleXor          Rule = "xor-decrypt"    // decrypts bytes with a repeating XOR key
	RuleDependency   Rule = "dependency"     // a declared runtime dependency (Snippet is its name)
	RuleEntry        Rule = "entry-point"    // a top-level Python package's __init__.py, run on import (Snippet empty)
	RuleVersion      Rule = "version"        // the declared version (Snippet), for comparing releases
	RuleRemoteEval   Rule = "remote-eval"    // runs code it just fetched from the network
	RuleShell        Rule = "shell"          // starts an interactive shell or wires one to a socket
	RuleSocket       Rule = "raw-socket"     // opens a raw TCP connection
	RuleCompile      Rule = "compile-module" // compiles a string into a module (Module._compile), hiding where code comes from
	RuleLOLBin       Rule = "system-proxy"   // starts Windows programs malware uses to run payloads (rundll32, mshta)
	RuleMiner        Rule = "crypto-miner"   // carries a cryptocurrency miner's settings: a wallet address, a mining pool
)

// Facts and behaviors for comparing releases: dependencies nothing uses,
// whether the code changed at all, and what binding.gyp runs.
const (
	RuleGypCommand  Rule = "gyp-command"       // a command expansion in binding.gyp or a GYP file it loads, run by node-gyp at install (Snippet is the command)
	RuleUnusedDep   Rule = "unused-dependency" // a declared dependency nothing in the package uses (Snippet is its name)
	RuleDynamicLoad Rule = "dynamic-load"      // loads modules by a computed name (File is the first such file)
	RuleCodeDigest  Rule = "code-digest"       // a digest of the code files (Snippet), to see whether a release changed code
	RuleNativeBuild Rule = "native-build"      // the package has a binding.gyp, which npm builds at install
)

// Finding is one occurrence of a rule.
type Finding struct {
	Rule Rule   `json:"rule"`
	File string `json:"file"`
	Line int    `json:"line,omitempty"`
	// Snippet is the matching line, shortened.
	Snippet string `json:"snippet,omitempty"`
	// InstallTime is true when the code runs during installation.
	InstallTime bool `json:"install_time,omitempty"`
	// Region numbers the RegionSize slice of the file the finding is in.
	// Bundlers merge unrelated modules into one big file, so behaviors only
	// count as "together" when they are in the same region.
	Region int `json:"-"`
}

// RegionSize is the span within which findings in one file are related.
const RegionSize = 64 << 10

// pattern is a regular expression plus cheap keywords: the expression runs
// only on files containing at least one keyword (compared in lower case).
// Go's regexp engine is linear but slow on large files; the keyword check
// skips almost every file.
type pattern struct {
	rule    Rule
	re      *regexp.Regexp
	needles [][]byte
	// required holds what the expression cannot match without: see required.
	required [][][]byte
	// quick, when set, rules out more places: every match has what it looks
	// for. It gets the text in lower case.
	quick func(lower []byte) bool
	// valid, when set, rejects matches the expression cannot rule out.
	valid func(match []byte) bool
}

// pat builds a pattern; needles is a "|"-separated list of lower-case
// keywords, at least one of which every match must contain.
func pat(rule Rule, needles, expr string) pattern {
	p := pattern{rule: rule, re: regexp.MustCompile(expr)}
	for _, n := range strings.Split(needles, "|") {
		p.needles = append(p.needles, []byte(n))
	}
	for _, list := range required(expr) {
		var l [][]byte
		for _, s := range list {
			l = append(l, []byte(s))
		}
		p.required = append(p.required, l)
	}
	return p
}

func pats(ps ...pattern) []pattern { return ps }

func withValid(p pattern, valid func([]byte) bool) pattern {
	p.valid = valid
	return p
}

func withQuick(p pattern, quick func([]byte) bool) pattern {
	p.quick = quick
	return p
}

// digitAfterScheme finds "://" with a digit after it.
func digitAfterScheme(b []byte) bool {
	for {
		i := bytes.Index(b, []byte("://"))
		if i < 0 || i+3 == len(b) {
			return false
		}
		if c := b[i+3]; c >= '0' && c <= '9' {
			return true
		}
		b = b[i+3:]
	}
}

// publicIP accepts a URL whose host is a public IPv4 address: loopback,
// private, link-local, documentation and similar addresses are everyday
// test and configuration values, not a remote server.
func publicIP(m []byte) bool {
	host := m[bytes.Index(m, []byte("://"))+3:]
	addr, err := netip.ParseAddr(string(host))
	if err != nil || !addr.Is4() {
		return false
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	for _, p := range reservedNets {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

var reservedNets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),   // carrier-grade NAT
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("1.1.1.1/32"), // public DNS resolvers, used in connectivity checks
	netip.MustParsePrefix("1.0.0.1/32"),
	netip.MustParsePrefix("8.8.8.8/32"),
	netip.MustParsePrefix("8.8.4.4/32"),
	netip.MustParsePrefix("9.9.9.9/32"),
}

// inComment reports a match on a line that starts as a comment. Comments
// mention APIs all the time; malware that hides code in comments cannot run
// it from there. Code after the end of a comment is not in it.
func inComment(text []byte, off int) bool {
	// Only look back as far as the answer needs, or every match on one long
	// line would search the line again.
	const longLine = 400
	from := max(0, off-longLine-1)
	start := from + bytes.LastIndexByte(text[from:off], '\n') + 1
	if off-start > longLine {
		return false // a long (minified) line: the start says little
	}
	line := text[start:off]
next:
	for {
		line = bytes.TrimLeft(line, " \t")
		for _, c := range blockComments {
			if bytes.HasPrefix(line, c.open) {
				_, after, closed := bytes.Cut(line[c.skip:], c.end)
				if !closed {
					return true
				}
				line = after
				continue next
			}
		}
		for _, c := range lineComments {
			if bytes.HasPrefix(line, c) {
				// "#!" shebangs are code.
				return !bytes.HasPrefix(line, []byte("#!"))
			}
		}
		return false
	}
}

var lineComments = [][]byte{[]byte("//"), []byte("#"), []byte("REM "), []byte("::")}

// blockComments are comments that can end before the line does. A line that
// starts with "*" is taken for the middle or the end of one. skip is where to
// look for the end: "/*/" does not end itself, "*/" does.
var blockComments = []struct {
	open, end []byte
	skip      int
}{
	{[]byte("/*"), []byte("*/"), 2},
	{[]byte("*"), []byte("*/"), 0},
	{[]byte("<!--"), []byte("-->"), 4},
}

func (p pattern) mayMatch(lower []byte) bool {
	for _, n := range p.needles {
		if bytes.Contains(lower, n) {
			return true
		}
	}
	return false
}

func join(groups ...[]pattern) []pattern {
	var out []pattern
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

// Patterns shared by every kind of text file.
var generic = join(
	pats(
		pat(RuleExfil, "webhooks", `(?i)discord(?:app)?\.com/api/webhooks/`),
		pat(RuleExfil, "api.telegram.org", `(?i)api\.telegram\.org/bot`),
		pat(RuleExfil, "pastebin.com|hastebin|paste.ee", `(?i)pastebin\.com/raw|hastebin\.com|paste\.ee/r/`),
		pat(RuleExfil, "transfer.sh", `(?i)\btransfer\.sh\b`),
		pat(RuleExfil, "ngrok", `(?i)[a-z0-9-]+\.ngrok(?:-free)?\.(?:io|app|dev)`),
		pat(RuleExfil, "webhook.site|pipedream.net|requestbin|hookbin|requestcatcher|beeceptor", `(?i)webhook\.site|\.pipedream\.net|requestbin\.(?:com|net|io)|hookbin\.com|\.requestcatcher\.com|\.beeceptor\.com`),
		pat(RuleExfil, "burpcollaborator|oastify|.oast.|interact", `(?i)burpcollaborator\.net|\.oastify\.com|\.oast\.(?:pro|live|site|online|fun|me)\b|interact\.sh|\.interactsh\.com`),
		pat(RuleExfil, "canarytokens|dnslog.cn|ceye.io|trycloudflare", `(?i)canarytokens\.com|dnslog\.cn|\.ceye\.io|\.trycloudflare\.com`),
		withValid(withQuick(pat(RuleIPURL, "://", `(?i)\b(?:https?|tcp|ws)://(?:\d{1,3}\.){3}\d{1,3}\b`), digitAfterScheme), publicIP),
		pat(RuleSecretFiles, ".ssh", `\.ssh/id_(?:rsa|ed25519|ecdsa|dsa)\b|\.ssh[/\\]+id_`),
		pat(RuleSecretFiles, ".aws|.docker|.kube|.git-credentials|.pypirc", `\.aws[/\\]+credentials|\.docker[/\\]+config\.json|\.kube[/\\]+config|\.git-credentials|\.pypirc`),
		pat(RuleSecretFiles, "/etc/shadow", `(?i)/etc/shadow\b`),
		pat(RuleSecretFiles, "login data|leveldb|wallet.dat|nkbihfbeogaeaoehlefnkodbefgpgknn|exodus|electrum", `(?i)Login Data|Local Storage[/\\]+leveldb|\bwallet\.dat\b|nkbihfbeogaeaoehlefnkodbefgpgknn|Exodus[/\\]+exodus\.wallet|Electrum[/\\]+wallets`),
		pat(RuleSecretFiles, "_history", `\.(?:bash|zsh)_history\b`),
		pat(RuleDownloadExec, "curl|wget", `(?i)\b(?:curl|wget)\b[^|;&\n]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b`),
		pat(RuleDownloadExec, "curl|wget", `(?i)\b(?:curl|wget)\b[^\n]{0,300}&&\s*(?:chmod\s+\+?[0-7x]+|\./)`),
		pat(RuleDownloadExec, "iex|invoke-expression", `(?i)\b(?:Invoke-Expression|IEX)\b\s*[(\$][^\n]{0,200}(?:DownloadString|Net\.WebClient|Invoke-WebRequest|\biwr\s+-?\w)|\b(?:iwr|Invoke-WebRequest)\b[^\n|]{0,200}\|\s*iex\b`),
		pat(RuleDownloadExec, "powershell", `(?i)powershell(?:\.exe)?\b[^\n]{0,100}\s-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}`),
		pat(RuleDownloadExec, "certutil|bitsadmin", `(?i)certutil(?:\.exe)?\s+-urlcache|bitsadmin(?:\.exe)?\s+/transfer`),
		pat(RulePersistence, "crontab|/etc/cron.|currentversion|schtasks|launchagents|startup|authorized_keys|createshortcut", `(?i)\bcrontab\s+-|/etc/cron\.|\\+CurrentVersion\\+Run\b|schtasks(?:\.exe)?\s+/create|Library/LaunchAgents|Start Menu[\\/]+Programs[\\/]+Startup|\.ssh/authorized_keys|\.CreateShortcut\(`),
		pat(RulePersistence, ".vscode|.claude|.cursor|workflows", `(?:`+configTarget+`)[\s\S]{0,300}?(?:`+fileWrite+`)|(?:`+fileWrite+`)[\s\S]{0,300}?(?:`+configTarget+`)`),
		pat(RuleDecodeExec, "base64", `(?i)\bbase64\s+(?:-d|--decode|-D)\b[^\n]{0,60}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b`),
		pat(RuleTempExec, "/tmp/|/dev/shm/|temp|tmpdir", `(?i)['"\x60](?:/tmp/|/var/tmp/|/dev/shm/|%TEMP%[\\/]|%APPDATA%[\\/]|[A-Z]:\\{1,2}Windows\\{1,2}Temp\\{1,2}|AppData\\{1,2}Local\\{1,2}Temp\\{1,2})[^'"\x60\n]{0,80}\.(?:pyz|pyc|sh|exe|bin|elf|dll|so|vbs|ps1|bat|cmd|scr|jar|run)['"\x60]`),
		pat(RuleNetwork, "curl|wget", `[\[(,]\s*['"](?:curl|wget)(?:\.exe)?['"]\s*[,\])]`),
		pat(RuleSelfPublish, "npm publish", `(?:exec(?:Sync)?|spawn(?:Sync)?|system|run|call|check_output|Popen)\s*\(\s*[\[(]?\s*['"\x60]npm\s+publish\b`),
		pat(RuleSystemInfo, "whoami|hostname|uname|ipconfig|ifconfig|systeminfo|'id'|\"id\"|net user", `(?:check_output|getoutput|getstatusoutput|popen|system|run|call|Popen|execSync|exec|spawnSync)\s*\(\s*\[?\s*['"\x60](?:whoami|hostname|uname\s+-a|id|ipconfig(?:\s+/all)?|ifconfig|systeminfo|net\s+user)['"\x60]`),
		pat(RuleNetwork, "invoke-webrequest|invoke-restmethod|downloadfile|downloadstring", `(?i)\b(?:Invoke-WebRequest|Invoke-RestMethod|\.DownloadFile|\.DownloadString)\b`),
		pat(RuleExec, "start-process", `(?i)\bStart-Process\b`),
		pat(RuleLOLBin, "rundll32|regsvr32|mshta", `(?i)\b(?:rundll32|regsvr32|mshta)(?:\.exe)?\b`),
		pat(RuleBackground, "nohup|setsid", `(?i)\b(?:nohup|setsid)\s+[^\n]{1,200}&`),
		pat(RuleMiner, "stratum+", `(?i)\bstratum\+(?:tcp|ssl|tls)://`),
		pat(RuleMiner, "donate-level", `(?i)--donate-level\b`),
	),
)

// searches find the patterns for each language.
var searches = map[lang]func() *search{
	langJS:    sync.OnceValue(func() *search { return newSearch(join(generic, jsPatterns)) }),
	langPy:    sync.OnceValue(func() *search { return newSearch(join(generic, pyPatterns)) }),
	langRust:  sync.OnceValue(func() *search { return newSearch(join(generic, rustPatterns)) }),
	langShell: sync.OnceValue(func() *search { return newSearch(join(generic, shellPatterns)) }),
}

// Settings files that make an editor, an AI coding agent or CI run a
// command later: a VS Code task that runs when a folder opens, Claude Code
// hooks, Cursor rules, a GitHub Actions workflow. The 2026 npm worms wrote
// these into the projects they infected to run again. Only code that writes
// to them counts; mentioning them is ordinary for editor tooling.
const (
	configTarget = `\.vscode['"\x60]?\s*[,/\\+]\s*['"\x60]?(?:tasks|settings)\.json|\.claude['"\x60]?\s*[,/\\+]\s*['"\x60]?[\w-]|` +
		`\.cursor['"\x60]?\s*[,/\\+]\s*['"\x60]?rules|\.github['"\x60]?\s*[,/\\+]\s*['"\x60]?workflows`
	fileWrite = `\b(?:writeFileSync|writeFile|appendFileSync|appendFile|createWriteStream|outputFileSync|outputFile|outputJsonSync|outputJson|` +
		`writeJsonSync|writeJson|copyFileSync|copyFile|cpSync|write_text|write_bytes)\s*\(|\bjson\.dump\s*\(|\bfs::write\s*\(|` +
		`\bopen\s*\([^\n]{0,200}?['"][wa]\+?b?['"]\s*\)`
)

// netModules are keywords for importing Node's network modules.
const netModules = "http'|http\"|https'|https\"|http2'|http2\"|'net'|\"net\"|'dgram'|\"dgram\"|'dns'|\"dns\"|'tls'|\"tls\"|node:net|node:dns|node:tls|node:dgram"

var jsPatterns = pats(
	pat(RuleNetwork, netModules, `require\(\s*['"](?:node:)?(?:https?|net|dgram|dns|tls|http2)['"]\s*\)`),
	pat(RuleNetwork, netModules, `\bfrom\s+['"](?:node:)?(?:https?|net|dgram|dns|tls|http2)['"]`),
	pat(RuleNetwork, "'axios'|\"axios\"|node-fetch|'request'|\"request\"|'got'|\"got\"|undici|socket.io-client|'ws'|\"ws\"", `require\(\s*['"](?:axios|node-fetch|request|got|undici|socket\.io-client|ws)['"]\s*\)`),
	pat(RuleNetwork, "fetch(", `\bfetch\s*\(\s*['"\x60]https?:`),
	pat(RuleNetwork, "new xmlhttprequest|new websocket", `\bnew\s+XMLHttpRequest\b|\bnew\s+WebSocket\s*\(`),
	pat(RuleExec, "child_process", `require\(\s*['"](?:node:)?child_process['"]\s*\)`),
	pat(RuleExec, "child_process", `\bfrom\s+['"](?:node:)?child_process['"]`),
	pat(RuleExec, "spawn_sync", `process\.binding\(\s*['"]spawn_sync['"]`),
	pat(RuleEnvHarvest, "process.env)|process.env,|process.env ", `JSON\.stringify\(\s*process\.env\s*[,)]|JSON\.stringify\(\s*\{[^;]{0,300}?:\s*process\.env\s*[,}]`),
	pat(RuleEnvHarvest, "process.env)|process.env ", `Object\.(?:keys|entries|values|assign)\(\s*(?:\{\}\s*,\s*)?process\.env\s*\)(?:[^.]|$|\.(?:map|forEach|reduce|join))`),
	pat(RuleEnvHarvest, "process.env)|process.env ", `\bfor\s*\(\s*(?:const|let|var)?\s*\w+\s+in\s+process\.env\s*\)`),
	pat(RuleEnvHarvest, "process[", `(?:JSON\.stringify|Object\.(?:keys|entries|values))\(\s*process\[\s*['"]env['"]\s*\]`),
	pat(RuleObfuscated, "require(", `require\(\s*(?:Buffer\.from|atob|String\.fromCharCode|Buffer\[|\[)\s*\(?|require\(\s*['"][^'"\n]{1,12}['"]\s*\+\s*['"][^'"\n]{1,12}['"]\s*\+\s*['"]`),
	pat(RuleDecode, "atob(|base64'|base64\"|hex'|hex\"", `\batob\s*\(|Buffer\.from\([^)]{1,400}?,\s*['"](?:base64|hex)['"]\s*\)`),
	pat(RuleDrop, "writefile|createwritestream", `\bfs\.(?:writeFileSync|writeFile|createWriteStream)\s*\([^)]{0,200}(?:tmpdir\(\)|\.exe|\.dll|\.sh['"\x60]|\.node['"\x60]|chmod|0o?7[57]5|['"\x60]/tmp/)|\bfs\.chmodSync\s*\([^)]{0,120},\s*(?:0o?7[57]5|['"]7[57]5['"])`),
	pat(RuleXor, "charcodeat", `\.charCodeAt\([^)]*\)\s*\^\s*\w+(?:\.charCodeAt)?\s*\(?\s*\w*\s*%\s*\w+\.length|\^\s*\w+\[\s*\w+\s*%\s*\w+\.length\s*\]`),
	pat(RuleDecode, "fromcharcode(", `\bString\.fromCharCode\(\s*\d{2,3}(?:\s*,\s*\d{2,3}){9,}\s*\)`),
	pat(RuleBackground, "detached", `\bdetached\s*:\s*(?:true|!0)`),
	pat(RuleSystemInfo, "hostname(|userinfo(|networkinterfaces(", `\bos\.(?:hostname|userInfo|networkInterfaces)\s*\(`),
	pat(RuleSystemInfo, "hostname(|userinfo(|networkinterfaces(", `require\(\s*['"](?:node:)?os['"]\s*\)\.(?:hostname|userInfo|networkInterfaces)\s*\(`),
	pat(RuleDecodeExec, "atob(|unescape(|decodeuricomponent(|buffer.from(|fromcharcode(", `\b(?:eval|Function)\s*\(\s*(?:atob|unescape|decodeURIComponent|Buffer\.from|String\.fromCharCode)\s*\(`),
	pat(RuleRemoteEval, "'end'|\"end\"", `\.on\(\s*['"]end['"]\s*,[^;]{0,40}?(?:=>|function\s*\(\s*\))[\s\S]{0,160}?(?:\beval|\bnew\s+Function|\bvm\.runIn\w*Context)\s*\(\s*\w+\s*[,)]`),
	pat(RuleRemoteEval, "then(eval)|then(function)|.data)|.text())", `\.then\(\s*(?:eval|Function|new\s+Function)\s*\)|\b(?:eval|new\s+Function)\s*\(\s*(?:\(\s*await\s+[\s\S]{0,200}?\)|\w*(?:res|response|resp)\w*)\.(?:data|body|text\(\))\s*\)`),
	pat(RuleRemoteEval, ".data)|.body)", `=>\s*\{?\s*(?:eval|new\s+Function)\s*\(\s*\w+\.(?:data|body)\s*\)`),
	pat(RuleCompile, "._compile(", `\b\w+\._compile\s*\(\s*\w+`),
	pat(RuleExec, "mainmodule|constructor._load|._load(", `(?:process\.mainModule|module\.constructor|require\(\s*['"](?:node:)?module['"]\s*\))\.(?:require|_load)\(\s*['"](?:node:)?child_process['"]`),
	pat(RuleEnvHarvest, "...process.env", `\.\.\.process\.env\s*,[^}]{0,400}?\b(?:hostname|userInfo|homedir|networkInterfaces)\s*\(`),
	pat(RuleShell, "spawn", `\bspawn\s*\(\s*['"](?:/usr)?(?:/bin/)?(?:ba|z|da)?sh['"]\s*(?:,\s*\[\s*(?:['"]-i['"]\s*)?\])?\s*[,)]|\bspawn\s*\(\s*['"](?:cmd(?:\.exe)?|powershell(?:\.exe)?)['"]\s*(?:,\s*\[\s*\])?\s*[,)]`),
	pat(RuleSocket, "net.socket|net.connect|createconnection", `\bnew\s+net\.Socket\s*\(|\bnet\.(?:connect|createConnection)\s*\(`),
	pat(RuleDynamicCode, "eval(|eval (", `\beval\s*\(`),
	pat(RuleDynamicCode, "new function", `\bnew\s+Function\s*\(`),
	pat(RuleDynamicCode, "vm.runin", `\bvm\.runIn(?:New|This)?Context\s*\(`),
)

var pyPatterns = pats(
	pat(RuleNetwork, "socket|requests|urllib|http.client|httpx|aiohttp|ftplib|smtplib|paramiko|websocket", `(?m)^\s*(?:import|from)\s+(?:socket|requests|urllib\d?|urllib\.request|http\.client|httpx|aiohttp|urllib3|ftplib|smtplib|paramiko|websocket)\b`),
	pat(RuleNetwork, "urlopen|requests.", `\burlopen\s*\(|\brequests\.(?:get|post|put)\s*\(`),
	pat(RuleExec, "subprocess", `\bsubprocess\.(?:Popen|call|run|check_output|check_call|getoutput|getstatusoutput)\b`),
	pat(RuleExec, "subprocess", `(?m)^\s*from\s+subprocess\s+import\b|^\s*import\s+(?:[\w.]+\s*,\s*)*subprocess\s+as\s+\w+|__import__\(\s*['"]subprocess['"]\s*\)`),
	pat(RuleExec, ".popen(|.run(|.call(|.check_output(", `\b_\w*\.(?:Popen|run|call|check_output|check_call)\s*\(\s*\[`),
	pat(RuleExec, "os.system|os.popen|os.exec|os.spawn|os.startfile", `\bos\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?|startfile)\s*\(`),
	pat(RuleExec, "pty.spawn", `\bpty\.spawn\b`),
	pat(RuleEnvHarvest, "os.environ", `(?:json\.dumps|str|repr|base64\.b64encode)\(\s*(?:dict\(\s*)?os\.environ\s*\)|json\.dumps\(\s*dict\(\s*os\.environ|json\.dumps\(\s*\{[^\n]{0,300}?:\s*(?:dict\(\s*)?os\.environ\s*\)?\s*[,}]`),
	pat(RuleEnvHarvest, "os.environ", `\bfor\s+\w+(?:\s*,\s*\w+)?\s+in\s+os\.environ(?:\.items\(\))?\s*:`),
	pat(RuleSystemInfo, "getuser(|gethostname(|platform.node|getlogin(|uname(|getnode(", `\b(?:getpass\.getuser|socket\.gethostname|platform\.node|os\.getlogin|uuid\.getnode)\s*\(|\b(?:platform|os)\.uname\(\)(?:[^.\[\w]|$|\.(?:node|nodename)\b)`),
	pat(RuleDecodeExec, "exec(|eval(|exec (|eval (", `\b(?:exec|eval)\s*\(\s*(?:base64\.|zlib\.|marshal\.|codecs\.decode|bytes\.fromhex|binascii\.|__import__\(\s*['"](?:base64|zlib|marshal|codecs)|lzma\.|bz2\.|gzip\.decompress|''\.join|"".join|bytearray|bytes\()`),
	pat(RuleDecodeExec, "marshal.loads", `\bmarshal\.loads\s*\(\s*(?:base64\.|zlib\.|codecs\.|bytes\.fromhex|binascii\.|lzma\.|b['"]\\x)`),
	pat(RuleDecodeExec, ".decode(", `\bexec\s*\(\s*\w+\.decode\(`),
	pat(RuleDynamicCode, "exec(|eval(|exec (|eval (", `(?m)(?:^|[^.\w])(?:exec|eval)\s*\(`),
	pat(RuleRemoteEval, "urlopen|requests.get|httpx.get", `\b(?:exec|eval)\s*\(\s*[\w.]*(?:urlopen|requests\.get|httpx\.get)\s*\(`),
	pat(RuleShell, "pty.spawn|dup2|sh'|sh\"", `\bpty\.spawn\s*\(\s*['"](?:/bin/)?(?:ba|z|da)?sh['"]|\bos\.dup2\s*\(\s*\w+\.fileno\(\)\s*,\s*[012]\s*\)|\bsubprocess\.(?:call|Popen|run)\s*\(\s*\[\s*['"](?:/bin/)?(?:ba|z|da)?sh['"]\s*(?:,\s*['"]-i['"]\s*)?\]`),
	pat(RuleSocket, "socket(", `\bsocket\.socket\s*\(|\bsocket\.create_connection\s*\(`),
	pat(RuleDecode, "b64decode|b32decode|b85decode|fromhex|decompress|codecs.decode", `\bb(?:64|32|85)decode\s*\(|\bbytes\.fromhex\s*\(|\b(?:zlib|lzma|bz2)\.decompress\s*\(|\bcodecs\.decode\s*\(`),
	pat(RuleDrop, "'wb'|\"wb\"|chmod", `\bopen\([^)\n]{1,200},\s*['"]wb\+?['"]|\bos\.chmod\([^)\n]{1,200},\s*0o?7[57]5|\bst\.S_IEXEC\b|stat\.S_IXUSR`),
	pat(RuleXor, "^", `\^\s*\w+\[\s*\w+\s*%\s*len\(\s*\w+\s*\)\s*\]`),
	pat(RuleBackground, "start_new_session|detached_process|creationflags|preexec_fn", `creationflags\s*=\s*(?:0x0?8000000|0x00000008|134217728)|start_new_session\s*=\s*True|DETACHED_PROCESS|CREATE_NO_WINDOW|preexec_fn\s*=\s*os\.(?:setsid|setpgrp)\b`),
	pat(RuleObfuscated, "chr(", `\bchr\(\s*\w+\s*\)\s+for\s+\w+\s+in\s+[\[(]\s*\d{2,3}(?:\s*,\s*\d{2,3}){7,}`),
	pat(RuleObfuscated, "pyarmor|lambda|__import__", `__pyarmor__|pyarmor_runtime|\bexec\(\(lambda\b|__import__\(\s*['"]\\x[0-9a-f]{2}`),
)

var rustPatterns = pats(
	pat(RuleNetwork, "reqwest|ureq|hyper|curl::|tcpstream", `\b(?:reqwest|ureq|hyper|curl)::|std::net::TcpStream`),
	pat(RuleExec, "command", `std::process::Command|\bCommand::new\s*\(`),
	pat(RuleEnvHarvest, "env::vars", `std::env::vars\s*\(\)|\benv::vars\s*\(\)`),
)

var shellPatterns = pats(
	pat(RuleNetwork, "curl|wget|nc|invoke-webrequest|iwr|webclient", `(?i)\b(?:curl|wget|nc|ncat|Invoke-WebRequest|iwr|Net\.WebClient)\b`),
	pat(RuleSystemInfo, "whoami|hostname|uname|ifconfig|ipconfig", `(?i)\b(?:whoami|hostname|uname\s+-a|ifconfig|ipconfig)\b`),
	pat(RuleEnvHarvest, "env", `(?m)^[ \t]*(?:env|printenv)[ \t]*(?:$|[|>])`),
)

var (
	scriptFile = regexp.MustCompile(`(?:^|[\s;&|("'])(?:node|sh|bash|python3?|py)\s+(?:-[a-zA-Z]+\s+)*['"]?([\w./@-]+\.(?:c?js|mjs|sh|py))`)
)

type lang int

const (
	langNone lang = iota
	langJS
	langPy
	langRust
	langShell
)

func langOf(p string) lang {
	ext := strings.ToLower(path.Ext(p))
	switch ext {
	case ".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx":
		if strings.HasSuffix(p, ".d.ts") {
			return langNone
		}
		return langJS
	case ".py", ".pyw", ".pth":
		return langPy
	case ".rs":
		return langRust
	case ".sh", ".bash", ".ps1", ".bat", ".cmd", ".command":
		return langShell
	}
	return langNone
}

// Scan inspects the files of one package version.
func Scan(files []File) []Finding {
	findings, _ := Inspect(context.Background(), &Contents{Files: files})
	return findings
}

// Inspect scans what was read of an archive. missed says, in plain words,
// what was not inspected: what the reader could not read, files too large
// to scan whole, a manifest that does not parse, or the rest of the package
// when ctx ends first.
func Inspect(ctx context.Context, c *Contents) (findings []Finding, missed []string) {
	s := &scanner{ctx: ctx, eco: c.Ecosystem, installFiles: map[string]bool{}, missed: append([]string(nil), c.Missed...)}
	s.scan(c.Files)
	if s.stopped {
		s.miss("the inspection ran out of time")
	}
	return s.findings, s.missed
}

func (s *scanner) scan(files []File) {
	files = append([]File(nil), files...)
	for i := range files {
		files[i] = decodeUTF16(files[i])
	}
	for _, f := range files {
		if isManifest(f.Path) && cutShort(f) && (f.Path != "package.json" || s.eco == lockfile.Npm) {
			s.missFile(f)
		}
		switch f.Path {
		case "package.json":
			s.npmManifest(f)
			s.version(f, npmVersion)
		case "PKG-INFO":
			s.version(f, pkgInfoVersion)
			s.pkgInfoMeta(f)
		case "Cargo.toml":
			s.cargoMeta(f)
		}
	}
	s.nativeBuild(files)
	s.followInstallFiles(files)
	s.entryPoints(files)
	s.dependencyUse(files)
	for _, f := range files {
		if s.expired() {
			return
		}
		s.file(f)
	}
}

type scanner struct {
	ctx          context.Context
	eco          lockfile.Ecosystem // empty when unknown
	findings     []Finding
	installFiles map[string]bool
	seen         map[string]bool
	deps         int // dependencies recorded
	missed       []string
	stopped      bool // ctx ended before the scan did
}

// expired reports, and remembers, that the time for this package is up. The
// loops over files, patterns and regions check it, so one hostile package
// cannot hold up the run.
func (s *scanner) expired() bool {
	s.stopped = s.stopped || s.ctx.Err() != nil
	return s.stopped
}

func (s *scanner) miss(format string, args ...any) {
	s.missed = append(s.missed, fmt.Sprintf(format, args...))
}

// cutShort reports a file whose data is not complete.
func cutShort(f File) bool { return f.Size > int64(len(f.Data)) }

func (s *scanner) missFile(f File) {
	if len(f.Data) == 0 {
		s.miss("%s was not read, because the package holds too much code", f.Path)
		return
	}
	s.miss("only the first %s of %s were inspected", megabytes(int64(len(f.Data))), f.Path)
}

var (
	npmVersion     = regexp.MustCompile(`"version"\s*:\s*"v?(\d+)\.`)
	pkgInfoVersion = regexp.MustCompile(`(?m)^Version:\s*v?(\d+)\.`)
	// localRef finds relative paths of code files in source text.
	localRef = regexp.MustCompile(`['"\x60](\.{0,2}/?[\w@.-][\w@./-]*?)(\.(?:c?js|mjs|py|sh))?['"\x60]`)
)

// version flags placeholder versions such as 99.9.9 or 172.0.0: attackers
// pick a version above anything a private registry could hold, so that
// package managers prefer theirs (dependency confusion). Calendar versions
// (2024.1.0) are normal and pass.
func (s *scanner) version(f File, re *regexp.Regexp) {
	m := re.FindSubmatch(f.Data)
	if m == nil {
		return
	}
	major := 0
	for _, c := range m[1] {
		major = major*10 + int(c-'0')
		if major > 1e6 {
			break
		}
	}
	if major >= 99 && (major < 1990 || major > 2100) && major < 100000 {
		s.add(Finding{Rule: RuleOddVersion, File: f.Path, Snippet: "version " + string(m[1]) + ".x"})
	}
}

// followInstallFiles marks code that install-time files load or start as
// install-time too: malware often keeps the hook itself innocent-looking
// and does the work in a file it spawns.
func (s *scanner) followInstallFiles(files []File) {
	byPath := make(map[string]File, len(files))
	for _, f := range files {
		byPath[f.Path] = f
	}
	queue := make([]string, 0, len(s.installFiles))
	for p := range s.installFiles {
		queue = append(queue, p)
	}
	for depth := 0; depth < 3 && len(queue) > 0; depth++ {
		var next []string
		for _, p := range queue {
			f, ok := byPath[p]
			if !ok || s.expired() {
				continue
			}
			refs := [][]byte{}
			for _, m := range localRef.FindAllSubmatch(f.Data, 200) {
				if len(m[2]) == 0 && !bytes.ContainsAny(m[1], "/.") {
					continue // a bare word, not a path
				}
				refs = append(refs, append(append([]byte{}, m[1]...), m[2]...))
			}
			// Commands it starts: exec('node app.js'), spawn("python x.py").
			for _, m := range scriptFile.FindAllSubmatch(f.Data, 50) {
				refs = append(refs, m[1])
			}
			for _, r := range refs {
				ref := string(r)
				for _, cand := range resolveRef(path.Dir(p), ref) {
					if _, ok := byPath[cand]; ok && !s.installFiles[cand] && langOf(cand) != langNone {
						s.installFiles[cand] = true
						next = append(next, cand)
						break
					}
				}
			}
		}
		queue = next
	}
}

func resolveRef(dir, ref string) []string {
	var bases []string
	if strings.HasPrefix(ref, "./") || strings.HasPrefix(ref, "../") {
		bases = []string{path.Join(dir, ref)}
	} else {
		// path.join(__dirname, "x/y.js") or a path from the package root.
		bases = []string{path.Join(dir, ref), path.Clean(ref)}
	}
	var out []string
	for _, b := range bases {
		if strings.HasPrefix(b, "../") || b == ".." {
			continue
		}
		out = append(out, b, b+".js", b+"/index.js", b+".py")
	}
	return out
}

// entryPoints records the __init__.py of the package that "import name"
// loads: the code that runs as soon as the package is used. The import name
// comes from top_level.txt when the archive has one, else from the
// distribution name, else from the only top-level package there is.
// Namespace packages (no __init__.py above) make every subpackage look
// top-level, so a guess is never made among several.
var (
	distName = regexp.MustCompile(`(?m)^Name:\s*(\S+)`)
	nameSeps = regexp.MustCompile(`[-.]+`)
)

func (s *scanner) entryPoints(files []File) {
	pkgs := map[string]bool{}
	topLevel := map[string]bool{}
	name := ""
	for _, f := range files {
		switch base := path.Base(f.Path); {
		case base == "__init__.py":
			pkgs[path.Dir(f.Path)] = true
		case base == "top_level.txt" && (strings.HasSuffix(path.Dir(f.Path), ".dist-info") || strings.HasSuffix(path.Dir(f.Path), ".egg-info")):
			for name := range strings.FieldsSeq(string(f.Data)) {
				topLevel[name] = true
			}
		case f.Path == "PKG-INFO" || strings.HasSuffix(f.Path, ".dist-info/METADATA"):
			if m := distName.FindSubmatch(f.Data); m != nil && name == "" {
				name = strings.ToLower(nameSeps.ReplaceAllString(string(m[1]), "_"))
			}
		}
	}
	var cands []string
	for dir := range pkgs {
		if !pkgs[path.Dir(dir)] && !isAuxiliary(dir+"/__init__.py") {
			cands = append(cands, dir)
		}
	}
	pick := func(match func(string) bool) (out []string) {
		for _, d := range cands {
			if match(path.Base(d)) {
				out = append(out, d)
			}
		}
		return out
	}
	var entries []string
	switch {
	case len(topLevel) > 0:
		entries = pick(func(b string) bool { return topLevel[b] })
	case name != "" && len(pick(func(b string) bool { return strings.ToLower(b) == name })) > 0:
		entries = pick(func(b string) bool { return strings.ToLower(b) == name })
	case len(cands) == 1:
		entries = cands
	}
	for _, d := range entries {
		s.findings = append(s.findings, Finding{Rule: RuleEntry, File: d + "/__init__.py"})
	}
}

// maxDeps bounds the dependencies checked per package. Each is searched
// for in the code and compared with popular names.
const maxDeps = 5000

// meta records manifest facts used to compare releases; they never decide a
// verdict on their own.
func (s *scanner) meta(rule Rule, file, value string) {
	value = Sanitize(strings.TrimSpace(value))
	if value == "" || len(value) > 214 {
		return
	}
	if rule == RuleDependency {
		if s.deps++; s.deps > maxDeps {
			if s.deps == maxDeps+1 {
				s.miss("%s declares more than %d dependencies; the rest were not checked", file, maxDeps)
			}
			return
		}
	}
	s.findings = append(s.findings, Finding{Rule: rule, File: file, Snippet: value})
}

var (
	pkgInfoRequires = regexp.MustCompile(`(?m)^Requires-Dist:\s*([A-Za-z0-9][A-Za-z0-9._-]*)([^\n]*)$`)
	pkgInfoVer      = regexp.MustCompile(`(?m)^Version:\s*(\S+)`)
	cargoDepLine    = regexp.MustCompile(`(?m)^([A-Za-z0-9_-]+)\s*=`)
	cargoPkgVersion = regexp.MustCompile(`(?m)^version\s*=\s*"([^"]+)"`)
)

func (s *scanner) pkgInfoMeta(f File) {
	if m := pkgInfoVer.FindSubmatch(f.Data); m != nil {
		s.meta(RuleVersion, f.Path, string(m[1]))
	}
	for _, m := range pkgInfoRequires.FindAllSubmatch(f.Data, 500) {
		if bytes.Contains(m[2], []byte("extra ==")) || bytes.Contains(m[2], []byte("extra==")) {
			continue // optional extras are not installed by default
		}
		s.meta(RuleDependency, f.Path, strings.ToLower(string(m[1])))
	}
}

// cargoMeta reads the [package] version and the names of the
// [dependencies] and [build-dependencies] of a Cargo.toml (also per
// target) without a full TOML parser; it only needs names.
func (s *scanner) cargoMeta(f File) {
	section := ""
	for line := range strings.SplitSeq(string(f.Data), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") {
			section = strings.Trim(t, "[] ")
			if name, ok := cargoDepTable(section); ok && name != "" {
				s.meta(RuleDependency, f.Path, name)
			}
			continue
		}
		if section == "package" {
			if m := cargoPkgVersion.FindStringSubmatch(t); m != nil {
				s.meta(RuleVersion, f.Path, m[1])
			}
			continue
		}
		if name, ok := cargoDepTable(section); ok && name == "" {
			if m := cargoDepLine.FindStringSubmatch(t); m != nil {
				s.meta(RuleDependency, f.Path, m[1])
			}
		}
	}
}

// cargoDepTable reports a table of runtime or build dependencies:
// "dependencies" (ok, no name), "build-dependencies.cc" (ok, name "cc"),
// "target.'cfg(unix)'.dependencies.libc". Dev-dependencies are only used by
// tests and examples.
func cargoDepTable(section string) (name string, ok bool) {
	m := cargoDepSection.FindStringSubmatch(section)
	if m == nil {
		return "", false
	}
	return strings.Trim(m[1], `"' `), true
}

var cargoDepSection = regexp.MustCompile(`^(?:target\.(?:'[^']*'|"(?:[^"\\]|\\.)*"|[^.'"]+)\.)?(?:build-)?dependencies(?:\.(.+))?$`)

// IsMeta reports rules that record manifest facts rather than behavior.
func IsMeta(r Rule) bool {
	switch r {
	case RuleDependency, RuleVersion, RuleEntry, RuleUnusedDep, RuleDynamicLoad, RuleCodeDigest, RuleNativeBuild:
		return true
	}
	return false
}

func (s *scanner) add(f Finding) {
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	key := fmt.Sprintf("%s\x00%s\x00%d", f.Rule, f.File, f.Region)
	if s.seen[key] {
		return // one finding per rule per file region is enough
	}
	s.seen[key] = true
	s.findings = append(s.findings, f)
}

// npmManifest records install hooks and the files they run.
func (s *scanner) npmManifest(f File) {
	// Read each field on its own, by its exact name, as npm does: one field
	// of an unexpected type, or one named "Scripts", must not hide the rest.
	var fields map[string]json.RawMessage
	if json.Unmarshal(trimBOM(f.Data), &fields) != nil {
		if s.eco == lockfile.Npm && !cutShort(f) {
			s.miss("package.json is not valid JSON")
		}
		return
	}
	object := func(name string) (m map[string]any) {
		if json.Unmarshal(fields[name], &m) != nil {
			return nil
		}
		return m
	}
	var version string
	if json.Unmarshal(fields["version"], &version) == nil {
		s.meta(RuleVersion, f.Path, version)
	}
	for _, field := range []string{"dependencies", "optionalDependencies"} {
		for name := range object(field) {
			s.meta(RuleDependency, f.Path, name)
		}
	}
	scripts := object("scripts")
	for _, hook := range []string{"preinstall", "install", "postinstall"} {
		cmd, ok := scripts[hook].(string)
		if !ok || strings.TrimSpace(cmd) == "" {
			continue
		}
		s.add(Finding{Rule: RuleInstallHook, File: "package.json", Snippet: hook + ": " + shorten(cmd), InstallTime: true})
		lowerCmd := []byte(strings.ToLower(cmd))
		for _, p := range join(generic, shellPatterns) {
			if s.expired() {
				return
			}
			if p.mayMatch(lowerCmd) && p.re.MatchString(cmd) {
				s.add(Finding{Rule: p.rule, File: "package.json (" + hook + ")", Snippet: shorten(cmd), InstallTime: true})
			}
		}
		for _, m := range scriptFile.FindAllStringSubmatch(cmd, -1) {
			s.installFiles[path.Clean(strings.TrimPrefix(m[1], "./"))] = true
		}
	}
}

// trimBOM drops a UTF-8 byte order mark, which npm accepts and Go does not.
func trimBOM(b []byte) []byte { return bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")) }

func (s *scanner) file(f File) {
	if isBinary(f.Data) && isExecutable(f.Data) && f.Size > 4096 {
		s.add(Finding{Rule: RuleBinary, File: f.Path})
	}
	if !isText(f) {
		return
	}
	l := langOf(f.Path)
	base := path.Base(f.Path)
	install := s.installFiles[f.Path]
	switch {
	case l == langPy && (base == "setup.py" && !strings.Contains(f.Path, "/")):
		install = true
	case l == langRust && base == "build.rs":
		install = true
	case strings.HasSuffix(f.Path, ".pth"):
		// .pth lines starting with "import" run at every interpreter start.
		n := 0
		for line := range strings.SplitSeq(string(f.Data), "\n") {
			n++
			if strings.HasPrefix(strings.TrimSpace(line), "import ") {
				s.add(Finding{Rule: RuleInstallHook, File: f.Path, Line: n, Snippet: shorten(line), InstallTime: true})
				install = true
				break
			}
		}
	}
	if l == langNone {
		return
	}
	if install && l == langPy && base == "setup.py" {
		if bytes.Contains(f.Data, []byte("cmdclass")) {
			s.add(Finding{Rule: RuleInstallHook, File: f.Path, Snippet: "setup.py overrides install commands (cmdclass)", InstallTime: true})
		}
	}
	if !install && (isAuxiliary(f.Path) || l == langShell) {
		// Tests, docs and examples do not run when the package is used, and
		// shell scripts only matter when an install hook starts them.
		return
	}
	if cutShort(f) {
		s.missFile(f)
	}
	text := f.Data
	lines := newLineIndex(text)
	add := func(rule Rule, off int) {
		line, snippet := lines.at(off)
		s.add(Finding{Rule: rule, File: f.Path, Line: line, Snippet: snippet, InstallTime: install, Region: off / RegionSize})
	}
	set := searches[l]()
	for _, m := range set.run(text, s.expired) {
		add(set.patterns[m.pattern].rule, m.off)
	}
	if s.expired() {
		return
	}
	if l == langJS {
		if off, n := countObfuscatorIdents(text); n >= 40 {
			add(RuleObfuscated, off)
		}
		if off, n := countHexEscapeRuns(text); n >= 30 {
			add(RuleObfuscated, off)
		}
	}
	if l == langJS || l == langPy {
		if off := findHiddenCode(text); off >= 0 {
			add(RuleHidden, off)
		}
	}
	if off := findEncodedBlob(text); off >= 0 {
		add(RuleEncoded, off)
	}
	if off := findMoneroAddress(text); off >= 0 {
		add(RuleMiner, off)
	}
}

// findMoneroAddress finds a quoted Monero wallet address: 95 base58
// characters (106 for an integrated address) starting with 4 or 8. Mining
// malware passes one to the miner it starts. It returns the offset of the
// address, or -1.
func findMoneroAddress(b []byte) int {
	found := -1
	longRuns(b, isBase58Char, 95, func(start, end int) bool {
		n := end - start
		if start == 0 || end == len(b) || n != 95 && n != 106 || b[start] != '4' && b[start] != '8' ||
			!(b[start+1] >= '0' && b[start+1] <= '9' || b[start+1] == 'A' || b[start+1] == 'B') {
			return true
		}
		if q := b[start-1]; classes[q]&isQuoteChar != 0 && b[end] == q && mixedBase58(b[start:end]) {
			found = start
		}
		return found < 0
	})
	return found
}

// longRuns calls fn with every longest run of at least n bytes of a class,
// in order, until fn returns false. A run that long covers one of every n
// positions, so most of the text is never looked at.
func longRuns(b []byte, class uint8, n int, fn func(start, end int) bool) {
	from := 0 // nothing before it is part of a run not yet seen
	for i := n - 1; i < len(b); {
		if classes[b[i]]&class == 0 {
			from = i + 1
			i += n
			continue
		}
		start := i
		for start > from && classes[b[start-1]]&class != 0 {
			start--
		}
		end := i + 1
		for end < len(b) && classes[b[end]]&class != 0 {
			end++
		}
		if end-start >= n && !fn(start, end) {
			return
		}
		from = end + 1
		i = end + n
	}
}

// Classes of bytes, as bits in classes.
const (
	isBase58Char uint8 = 1 << iota
	isBase64Char
	isHexChar
	isQuoteChar
	isSpecifierChar
	isWordChar // A to Z, a to z, 0 to 9 and _
)

var classes = func() (t [256]uint8) {
	for i := range t {
		c := byte(i)
		set := func(class uint8, ok bool) {
			if ok {
				t[i] |= class
			}
		}
		set(isBase58Char, isBase58(c))
		set(isBase64Char, isAlnum(c) || c == '+' || c == '/' || c == '=')
		set(isHexChar, isHex(c))
		set(isQuoteChar, c == '"' || c == '\'' || c == '`')
		set(isSpecifierChar, isAlnum(c) || strings.IndexByte("@/._-~:+", c) >= 0)
		set(isWordChar, isAlnum(c) || c == '_')
	}
	return t
}()

func isBase58(c byte) bool {
	return isAlnum(c) && c != '0' && c != 'O' && c != 'I' && c != 'l'
}

// mixedBase58 rejects runs that are not random-looking: an address mixes
// digits, upper and lower case.
func mixedBase58(s []byte) bool {
	var d, u, l bool
	for _, c := range s {
		d = d || c >= '0' && c <= '9'
		u = u || c >= 'A' && c <= 'Z'
		l = l || c >= 'a' && c <= 'z'
	}
	return d && u && l
}

// findHiddenCode finds code that follows 150+ spaces or tabs on one line,
// which pushes it out of sight in editors and code review. It returns the
// offset of the hidden code, or -1.
func findHiddenCode(b []byte) int {
	// textBefore says whether the line has visible text before prev. It is
	// carried from one run of spaces to the next, so that a long line is read
	// once and not again for every run on it.
	prev, textBefore := 0, false
	for i := 0; i < len(b); {
		j := bytes.Index(b[i:], []byte("          ")) // 10 spaces: a cheap first check
		if j < 0 {
			return -1
		}
		start := i + j
		k := start
		for k < len(b) && (b[k] == ' ' || b[k] == '\t') {
			k++
		}
		since := b[prev:start]
		if nl := bytes.LastIndexByte(since, '\n'); nl >= 0 {
			since, textBefore = since[nl+1:], false
		}
		textBefore = textBefore || len(bytes.TrimSpace(since)) > 0
		prev = start
		if k-start >= 150 && k < len(b) && b[k] != '\n' && b[k] != '\r' && textBefore {
			return k
		}
		i = k + 1
	}
	return -1
}

// countObfuscatorIdents counts identifiers like _0x4f2a, the signature of
// javascript-obfuscator, and returns the first one's offset.
func countObfuscatorIdents(b []byte) (first, n int) {
	first = -1
	for i := 0; i+6 <= len(b); {
		j := bytes.Index(b[i:], []byte("_0x"))
		if j < 0 {
			break
		}
		k := i + j + 3
		h := 0
		for k+h < len(b) && isHex(b[k+h]) {
			h++
		}
		if h >= 4 && h <= 6 && (i+j == 0 || !isWord(b[i+j-1])) && (k+h == len(b) || !isWord(b[k+h])) {
			if first < 0 {
				first = i + j
			}
			n++
		}
		i = k + h
	}
	return first, n
}

// countHexEscapeRuns counts runs of 8+ "\xNN" escapes.
func countHexEscapeRuns(b []byte) (first, n int) {
	first = -1
	for i := 0; i < len(b); {
		j := bytes.Index(b[i:], []byte(`\x`))
		if j < 0 {
			break
		}
		start := i + j
		k, run := start, 0
		for k+4 <= len(b) && b[k] == '\\' && b[k+1] == 'x' && isHex(b[k+2]) && isHex(b[k+3]) {
			k += 4
			run++
		}
		if run >= 8 {
			if first < 0 {
				first = start
			}
			n++
		}
		i = max(k, start+2)
	}
	return first, n
}

// findEncodedBlob finds a quoted string of 300+ base64 characters or 400+
// hex digits that is not a data: URL. It returns -1 when there is none.
func findEncodedBlob(b []byte) int {
	found := -1
	longRuns(b, isBase64Char, 300, func(start, end int) bool {
		if start == 0 || classes[b[start-1]]&isQuoteChar == 0 {
			return true
		}
		if end-start < 400 && allHex(b[start:end]) {
			return true
		}
		if start >= 7 && bytes.HasSuffix(b[:start], []byte("base64,")) {
			return true
		}
		found = start
		return false
	})
	return found
}

func allHex(b []byte) bool {
	for _, c := range b {
		if classes[c]&isHexChar == 0 {
			return false
		}
	}
	return true
}

// isAuxiliary reports test, documentation, example and benchmark files.
func isAuxiliary(p string) bool {
	base := strings.ToLower(p)
	for {
		d, rest, nested := strings.Cut(base, "/")
		if !nested {
			break
		}
		base = rest
		switch d {
		case "scripts", "deploy", "docker", "ci", ".github", ".devcontainer", ".circleci", "test cases",
			"system_test", "system_tests", "e2e", "integration_tests", "fuzz", "testdata", "test_data",
			"test", "tests", "__tests__", "testing", "spec", "specs", "docs", "doc", "example", "examples",
			"benchmark", "benchmarks", "bench", "fixtures", "__fixtures__", "__mocks__", "samples", "demo", "demos":
			return true
		}
	}
	return strings.HasPrefix(base, "test_") || strings.HasSuffix(base, "_test.py") || base == "conftest.py" ||
		strings.Contains(base, ".test.") || strings.Contains(base, ".spec.")
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }
func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
func isWord(c byte) bool { return isAlnum(c) || c == '_' || c == '$' }

// lineIndex maps offsets to line numbers.
type lineIndex struct {
	text   []byte
	before []int // newlines before each block of lineBlock bytes, built on first use
}

const lineBlock = 4096

func newLineIndex(text []byte) *lineIndex { return &lineIndex{text: text} }

func (li *lineIndex) at(off int) (int, string) {
	if li.before == nil {
		n := 0
		for i := 0; i <= len(li.text); i += lineBlock {
			li.before = append(li.before, n)
			n += bytes.Count(li.text[i:min(i+lineBlock, len(li.text))], []byte("\n"))
		}
	}
	block := off / lineBlock
	return li.before[block] + bytes.Count(li.text[block*lineBlock:off], []byte("\n")) + 1, snippetAt(li.text, off)
}

// maxSnippet is how much of a line a finding quotes.
const maxSnippet = 160

func snippetAt(text []byte, off int) string {
	// Look for the ends of the line only as far as the snippet can reach.
	from, to := max(0, off-maxSnippet-1), min(len(text), off+maxSnippet+1)
	start := from + bytes.LastIndexByte(text[from:off], '\n') + 1
	end := bytes.IndexByte(text[off:to], '\n')
	if end < 0 {
		end = to
	} else {
		end += off
	}
	// Center long (minified) lines on the match.
	if end-start > maxSnippet {
		start = max(start, off-60)
		end = min(end, off+100)
	}
	return shorten(string(text[start:end]))
}

// Shorten makes text from a package fit to show: printable, on one line, at
// most 140 characters.
func Shorten(s string) string { return shorten(s) }

func shorten(s string) string {
	s = strings.Join(strings.Fields(Sanitize(s)), " ")
	if r := []rune(s); len(r) > 140 {
		s = string(r[:137]) + "..."
	}
	return s
}

// Sanitize replaces control characters, invalid UTF-8 and bidirectional
// text overrides, so text taken from a package cannot rewrite a terminal
// or disguise itself when shown.
func Sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == utf8.RuneError:
			return '?'
		case r == '\t' || r == '\n':
			return ' '
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			return '?'
		case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f, r == 0x061c:
			return '?'
		}
		return r
	}, s)
}

func isBinary(b []byte) bool {
	n := min(len(b), 8000)
	return bytes.IndexByte(b[:n], 0) >= 0
}

// isText reports whether a file can be source code. A NUL byte usually means
// binary data, but not in a file with the name of a script: interpreters run
// some of those, so one NUL byte must not hide the file from the scanner.
//
//   - Node.js and Bun accept NUL in comments and strings.
//   - dash, the /bin/sh of Debian and Ubuntu, ignores it anywhere. bash only
//     looks for it in the first line.
//   - Python reads .pth files line by line and skips comments before it
//     looks for NUL. Current versions refuse other files that hold one, but
//     Python before 3.11.4 did not always.
func isText(f File) bool {
	if !isBinary(f.Data) {
		return true
	}
	switch langOf(f.Path) {
	case langJS, langRust:
		return nulInLiteral(f.Data)
	case langPy, langShell:
		return true
	}
	return false
}

// nulInLiteral reports whether the first NUL byte may be in a comment, string,
// template or regular expression, the only places JavaScript and Rust allow
// one. Each starts with one of a few characters ("#" is a first line "#!",
// "<" and "-->" are HTML comments and JSX). The header of a real binary, such
// as a video named .ts or a macOS "._x.js" file, has a NUL byte before any of
// them, and then no interpreter runs the file.
func nulInLiteral(b []byte) bool {
	head := b[:bytes.IndexByte(b, 0)]
	return bytes.ContainsAny(head, "/'\"`<#") || bytes.Contains(head, []byte("-->"))
}

// decodeUTF16 converts a code file that starts with a UTF-16 byte order mark
// to UTF-8, the only encoding the patterns match. Bun and PowerShell run
// such files.
func decodeUTF16(f File) File {
	if langOf(f.Path) == langNone || len(f.Data) < 2 {
		return f
	}
	var order binary.ByteOrder
	switch {
	case f.Data[0] == 0xff && f.Data[1] == 0xfe:
		order = binary.LittleEndian
	case f.Data[0] == 0xfe && f.Data[1] == 0xff:
		order = binary.BigEndian
	default:
		return f
	}
	units := make([]uint16, 0, len(f.Data)/2)
	for b := f.Data[2:]; len(b) >= 2; b = b[2:] {
		units = append(units, order.Uint16(b))
	}
	text := []byte(string(utf16.Decode(units)))
	// Keep what Size says about data that was not read.
	f.Size += int64(len(text) - len(f.Data))
	f.Data = text
	return f
}

func isExecutable(b []byte) bool {
	return bytes.HasPrefix(b, []byte("\x7fELF")) ||
		(bytes.HasPrefix(b, []byte("MZ")) && len(b) > 0x40) ||
		bytes.HasPrefix(b, []byte{0xcf, 0xfa, 0xed, 0xfe}) || bytes.HasPrefix(b, []byte{0xce, 0xfa, 0xed, 0xfe}) ||
		bytes.HasPrefix(b, []byte{0xca, 0xfe, 0xba, 0xbe}) && !bytes.Contains(b[:min(len(b), 64)], []byte("java"))
}
