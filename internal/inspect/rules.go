package inspect

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"strings"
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
}

// pattern is a regular expression plus cheap keywords: the expression runs
// only on files containing at least one keyword (compared in lower case).
// Go's regexp engine is linear but slow on large files; the keyword check
// skips almost every file.
type pattern struct {
	rule    Rule
	re      *regexp.Regexp
	needles [][]byte
}

// pat builds a pattern; needles is a "|"-separated list of lower-case
// keywords, at least one of which every match must contain.
func pat(rule Rule, needles, expr string) pattern {
	p := pattern{rule: rule, re: regexp.MustCompile(expr)}
	for _, n := range strings.Split(needles, "|") {
		p.needles = append(p.needles, []byte(n))
	}
	return p
}

func pats(ps ...pattern) []pattern { return ps }

// find returns the offset of the first match in text, or -1. The
// expression only runs on a window around each keyword hit, which keeps
// large and minified files fast. Every pattern matches within a few hundred
// bytes, so the window loses nothing.
func (p pattern) find(text, lower []byte) int {
	const window = 512
	best := -1
	for _, n := range p.needles {
		for i, hits := 0, 0; i < len(lower) && hits < 200; hits++ {
			j := bytes.Index(lower[i:], n)
			if j < 0 {
				break
			}
			at := i + j
			if best >= 0 && at > best {
				break
			}
			lo := max(0, at-window)
			if nl := bytes.LastIndexByte(text[lo:at], '\n'); nl >= 0 {
				lo += nl + 1 // start at a line start so ^ anchors behave
			}
			hi := min(len(text), at+len(n)+window)
			if loc := p.re.FindIndex(text[lo:hi]); loc != nil {
				if best < 0 || lo+loc[0] < best {
					best = lo + loc[0]
				}
				break
			}
			i = at + len(n)
		}
	}
	return best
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
		pat(RuleExfil, "webhook.site|pipedream.net|requestbin|hookbin|requestcatcher|beeceptor", `(?i)webhook\.site|\.pipedream\.net|requestbin|hookbin\.com|\.requestcatcher\.com|\.beeceptor\.com`),
		pat(RuleExfil, "burpcollaborator|oastify|.oast.|interact", `(?i)burpcollaborator\.net|\.oastify\.com|\.oast\.(?:pro|live|site|online|fun|me)\b|interact\.sh|\.interactsh\.com`),
		pat(RuleExfil, "canarytokens|dnslog.cn|ceye.io|trycloudflare", `(?i)canarytokens\.com|dnslog\.cn|\.ceye\.io|\.trycloudflare\.com`),
		pat(RuleIPURL, "://", `(?i)\b(?:https?|tcp|ws)://(?:\d{1,3}\.){3}\d{1,3}\b`),
		pat(RuleSecretFiles, ".ssh", `\.ssh/id_(?:rsa|ed25519|ecdsa|dsa)\b|\.ssh[/\\]+id_`),
		pat(RuleSecretFiles, ".aws|.docker|.kube|.git-credentials|.pypirc", `\.aws[/\\]+credentials|\.docker[/\\]+config\.json|\.kube[/\\]+config|\.git-credentials|\.pypirc`),
		pat(RuleSecretFiles, "/etc/shadow", `(?i)/etc/shadow\b`),
		pat(RuleSecretFiles, "login data|leveldb|wallet.dat|nkbihfbeogaeaoehlefnkodbefgpgknn|exodus|electrum", `(?i)Login Data|Local Storage[/\\]+leveldb|\bwallet\.dat\b|nkbihfbeogaeaoehlefnkodbefgpgknn|Exodus[/\\]+exodus\.wallet|Electrum[/\\]+wallets`),
		pat(RuleSecretFiles, "_history", `\.(?:bash|zsh)_history\b`),
		pat(RuleSecretFiles, "169.254.169.254|metadata.google.internal", `169\.254\.169\.254|metadata\.google\.internal`),
		pat(RuleDownloadExec, "curl|wget", `(?i)\b(?:curl|wget)\b[^|;&\n]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b`),
		pat(RuleDownloadExec, "curl|wget", `(?i)\b(?:curl|wget)\b[^\n]{0,300}&&\s*(?:chmod\s+\+?[0-7x]+|\./)`),
		pat(RuleDownloadExec, "iex|invoke-expression", `(?i)\b(?:Invoke-Expression|IEX)\b[^\n]{0,200}(?:DownloadString|Net\.WebClient|Invoke-WebRequest|iwr)`),
		pat(RuleDownloadExec, "powershell", `(?i)powershell(?:\.exe)?\b[^\n]{0,100}\s-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}`),
		pat(RuleDownloadExec, "certutil|bitsadmin", `(?i)certutil(?:\.exe)?\s+-urlcache|bitsadmin(?:\.exe)?\s+/transfer`),
		pat(RulePersistence, "crontab|/etc/cron.|currentversion|schtasks|launchagents|startup|authorized_keys", `(?i)\bcrontab\s+-|/etc/cron\.|\\CurrentVersion\\Run\b|schtasks(?:\.exe)?\s+/create|Library/LaunchAgents|Start Menu\\Programs\\Startup|\.ssh/authorized_keys`),
	),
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
	pat(RuleEnvHarvest, "process.env)|process.env,|process.env ", `JSON\.stringify\(\s*process\.env\s*[,)]`),
	pat(RuleEnvHarvest, "process.env)|process.env ", `Object\.(?:keys|entries|values|assign)\(\s*(?:\{\}\s*,\s*)?process\.env\s*\)`),
	pat(RuleEnvHarvest, "process.env)|process.env ", `\bin\s+process\.env\s*\)`),
	pat(RuleSystemInfo, "hostname(|userinfo(|networkinterfaces(", `\bos\.(?:hostname|userInfo|networkInterfaces)\s*\(`),
	pat(RuleSystemInfo, "hostname(|userinfo(|networkinterfaces(", `require\(\s*['"](?:node:)?os['"]\s*\)\.(?:hostname|userInfo|networkInterfaces)\s*\(`),
	pat(RuleDecodeExec, "atob(|unescape(|decodeuricomponent(|buffer.from(|fromcharcode(", `\b(?:eval|Function)\s*\(\s*(?:atob|unescape|decodeURIComponent|Buffer\.from|String\.fromCharCode)\s*\(`),
	pat(RuleDynamicCode, "eval(|eval (", `\beval\s*\(`),
	pat(RuleDynamicCode, "new function", `\bnew\s+Function\s*\(`),
	pat(RuleDynamicCode, "vm.runin", `\bvm\.runIn(?:New|This)?Context\s*\(`),
)

var pyPatterns = pats(
	pat(RuleNetwork, "socket|requests|urllib|http.client|httpx|aiohttp|ftplib|smtplib|paramiko|websocket", `(?m)^\s*(?:import|from)\s+(?:socket|requests|urllib\d?|urllib\.request|http\.client|httpx|aiohttp|urllib3|ftplib|smtplib|paramiko|websocket)\b`),
	pat(RuleNetwork, "urlopen|requests.", `\burlopen\s*\(|\brequests\.(?:get|post|put)\s*\(`),
	pat(RuleExec, "subprocess", `\bsubprocess\.(?:Popen|call|run|check_output|check_call|getoutput|getstatusoutput)\b`),
	pat(RuleExec, "subprocess", `(?m)^\s*from\s+subprocess\s+import\b`),
	pat(RuleExec, "os.system|os.popen|os.exec|os.spawn|os.startfile", `\bos\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?|startfile)\s*\(`),
	pat(RuleExec, "pty.spawn", `\bpty\.spawn\b`),
	pat(RuleEnvHarvest, "os.environ", `(?:json\.dumps|str|dict|repr)\(\s*(?:dict\(\s*)?os\.environ\s*\)`),
	pat(RuleEnvHarvest, "os.environ", `\bfor\s+\w+(?:\s*,\s*\w+)?\s+in\s+os\.environ(?:\.items\(\))?\s*:`),
	pat(RuleSystemInfo, "getuser(|gethostname(|platform.node|getlogin(|uname(|getnode(", `\b(?:getpass\.getuser|socket\.gethostname|platform\.node|os\.getlogin|platform\.uname|os\.uname|uuid\.getnode)\s*\(`),
	pat(RuleDecodeExec, "exec(|eval(|exec (|eval (", `\b(?:exec|eval)\s*\(\s*(?:base64\.|zlib\.|marshal\.|codecs\.decode|bytes\.fromhex|binascii\.|__import__\(\s*['"](?:base64|zlib|marshal|codecs)|lzma\.|bz2\.|gzip\.decompress|''\.join|"".join|bytearray|bytes\()`),
	pat(RuleDecodeExec, "marshal.loads", `\bmarshal\.loads\s*\(`),
	pat(RuleDecodeExec, ".decode(", `\bexec\s*\(\s*\w+\.decode\(`),
	pat(RuleDynamicCode, "exec(|eval(|exec (|eval (", `(?m)(?:^|[^.\w])(?:exec|eval)\s*\(`),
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
	pat(RuleEnvHarvest, "env|set", `(?m)^\s*(?:env|printenv|set)\s*(?:$|[|>])`),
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
	s := &scanner{installFiles: map[string]bool{}}
	for _, f := range files {
		if f.Path == "package.json" {
			s.npmManifest(f)
		}
	}
	for _, f := range files {
		s.file(f)
	}
	return s.findings
}

type scanner struct {
	findings     []Finding
	installFiles map[string]bool
	seen         map[string]bool
}

func (s *scanner) add(f Finding) {
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	key := string(f.Rule) + "\x00" + f.File
	if s.seen[key] {
		return // one finding per rule per file is enough
	}
	s.seen[key] = true
	s.findings = append(s.findings, f)
}

// npmManifest records install hooks and the files they run.
func (s *scanner) npmManifest(f File) {
	var m struct {
		Scripts map[string]any `json:"scripts"`
	}
	if json.Unmarshal(f.Data, &m) != nil {
		return
	}
	for _, hook := range []string{"preinstall", "install", "postinstall"} {
		cmd, ok := m.Scripts[hook].(string)
		if !ok || strings.TrimSpace(cmd) == "" {
			continue
		}
		s.add(Finding{Rule: RuleInstallHook, File: "package.json", Snippet: hook + ": " + shorten(cmd), InstallTime: true})
		lowerCmd := []byte(strings.ToLower(cmd))
		for _, p := range join(generic, shellPatterns) {
			if p.mayMatch(lowerCmd) && p.re.MatchString(cmd) {
				s.add(Finding{Rule: p.rule, File: "package.json (" + hook + ")", Snippet: shorten(cmd), InstallTime: true})
			}
		}
		for _, m := range scriptFile.FindAllStringSubmatch(cmd, -1) {
			s.installFiles[path.Clean(strings.TrimPrefix(m[1], "./"))] = true
		}
	}
}

func (s *scanner) file(f File) {
	if len(f.Data) == 0 {
		return
	}
	if isBinary(f.Data) {
		if isExecutable(f.Data) && f.Size > 4096 {
			s.add(Finding{Rule: RuleBinary, File: f.Path})
		}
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
		for i, line := range strings.Split(string(f.Data), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "import ") {
				s.add(Finding{Rule: RuleInstallHook, File: f.Path, Line: i + 1, Snippet: shorten(line), InstallTime: true})
				install = true
				break
			}
		}
	}
	var set []pattern
	switch l {
	case langJS:
		set = join(generic, jsPatterns)
	case langPy:
		set = join(generic, pyPatterns)
	case langRust:
		set = join(generic, rustPatterns)
	case langShell:
		set = join(generic, shellPatterns)
	default:
		return
	}
	if install && l == langPy && base == "setup.py" {
		if bytes.Contains(f.Data, []byte("cmdclass")) {
			s.add(Finding{Rule: RuleInstallHook, File: f.Path, Snippet: "setup.py overrides install commands (cmdclass)", InstallTime: true})
		}
	}
	text := f.Data
	lower := bytes.ToLower(text)
	for _, p := range set {
		off := p.find(text, lower)
		if off < 0 {
			continue
		}
		line, snippet := lineAt(text, off)
		s.add(Finding{Rule: p.rule, File: f.Path, Line: line, Snippet: snippet, InstallTime: install})
	}
	if l == langJS {
		if off, n := countObfuscatorIdents(text); n >= 40 {
			line, snippet := lineAt(text, off)
			s.add(Finding{Rule: RuleObfuscated, File: f.Path, Line: line, Snippet: snippet, InstallTime: install})
		}
	}
	if off, n := countHexEscapeRuns(text); n >= 30 {
		line, snippet := lineAt(text, off)
		s.add(Finding{Rule: RuleObfuscated, File: f.Path, Line: line, Snippet: snippet, InstallTime: install})
	}
	if off := findEncodedBlob(text); off >= 0 {
		line, snippet := lineAt(text, off)
		s.add(Finding{Rule: RuleEncoded, File: f.Path, Line: line, Snippet: snippet, InstallTime: install})
	}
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
	run, start := 0, 0
	allHex := true
	for i := 0; i <= len(b); i++ {
		var c byte
		if i < len(b) {
			c = b[i]
		}
		if i < len(b) && (isAlnum(c) || c == '+' || c == '/' || c == '=') {
			if run == 0 {
				start, allHex = i, true
			}
			allHex = allHex && isHex(c)
			run++
			continue
		}
		if (run >= 300 && !allHex) || (run >= 400 && allHex) {
			quoted := start > 0 && (b[start-1] == '"' || b[start-1] == '\'' || b[start-1] == '`')
			dataURL := start >= 7 && bytes.HasSuffix(b[:start], []byte("base64,"))
			if quoted && !dataURL {
				return start
			}
		}
		run = 0
	}
	return -1
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }
func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
func isWord(c byte) bool { return isAlnum(c) || c == '_' || c == '$' }

func lineAt(text []byte, off int) (int, string) {
	line := bytes.Count(text[:off], []byte("\n")) + 1
	start := bytes.LastIndexByte(text[:off], '\n') + 1
	end := bytes.IndexByte(text[off:], '\n')
	if end < 0 {
		end = len(text)
	} else {
		end += off
	}
	// Center long (minified) lines on the match.
	if end-start > 160 {
		start = max(start, off-60)
		end = min(end, off+100)
	}
	return line, shorten(string(text[start:end]))
}

func shorten(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 140 {
		s = string(r[:137]) + "..."
	}
	return s
}

func isBinary(b []byte) bool {
	n := min(len(b), 8000)
	return bytes.IndexByte(b[:n], 0) >= 0
}

func isExecutable(b []byte) bool {
	return bytes.HasPrefix(b, []byte("\x7fELF")) ||
		(bytes.HasPrefix(b, []byte("MZ")) && len(b) > 0x40) ||
		bytes.HasPrefix(b, []byte{0xcf, 0xfa, 0xed, 0xfe}) || bytes.HasPrefix(b, []byte{0xce, 0xfa, 0xed, 0xfe}) ||
		bytes.HasPrefix(b, []byte{0xca, 0xfe, 0xba, 0xbe}) && !bytes.Contains(b[:min(len(b), 64)], []byte("java"))
}
