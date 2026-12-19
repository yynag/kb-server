// Package retrieval: query expansion dictionary mirrored from the validated
// Python prototype (bilingual security concepts + English synonyms).
package retrieval

import "strings"

type phrasePair struct{ key, value string }

var zhEnPairs = []phrasePair{
	{"密码库", "password hash database"}, {"口令", "password hash"}, {"密码", "password hash"},
	{"泄露", "leak exposure"}, {"泄漏", "leak exposure"}, {"数据库", "database"},
	{"猜密码", "offline password guessing"}, {"试密码", "offline password guessing"},
	{"计算成本", "computational effort work factor"}, {"代价", "computational effort work factor"},
	{"工作因子", "work factor"}, {"订单编号", "idor object reference"}, {"订单", "order"},
	{"其他用户", "other users access"}, {"权限控制", "authorization access control object access"},
	{"权限设置", "incorrect permission assignment"}, {"权限", "permission"}, {"会话", "session"},
	{"安全令牌", "security token"}, {"令牌", "token"},
	{"不可预测", "unpredictable insufficient randomness random values"},
	{"凭据", "credential"}, {"未加密", "unencrypted cleartext"}, {"链路", "transmission channel"},
	{"防护建议", "mitigation guidance"}, {"跨站响应", "cors cross-origin resource sharing allowed origin"},
	{"跨域", "cors cross-origin resource sharing"}, {"跨站", "cross-site"},
	{"指定合作方", "allowed origin"}, {"任意站点", "arbitrary origin"}, {"站点", "origin site"},
	{"框架", "frame iframe"}, {"诱导点击", "clickjacking"}, {"防护", "prevention mitigation"},
	{"上传", "insecure file upload executable directory"}, {"可执行目录", "executable directory"},
	{"可执行", "executable"}, {"文件", "file"}, {"挂载", "mounted"},
	{"文件系统", "filesystem disk space free"}, {"空间", "disk space free"}, {"容量", "capacity free space"},
	{"两份文本", "diff text files comparison"}, {"配置变更", "configuration change"},
	{"配置", "configuration"}, {"比较差异", "diff differences"}, {"差异", "diff difference"},
	{"tls", "tls certificate validation improper certificate validation"},
	{"证书", "certificate validation improper certificate validation x509"},
	{"对端身份", "peer identity hostname"}, {"对端", "peer"}, {"校验", "validation"},
	{"服务器", "server"}, {"结构化数据", "structured input"},
	{"校验边界", "input validation trust boundary malformed input"}, {"信任边界", "trust boundary"},
	{"关键对象", "critical resource"}, {"管理员", "administrator"}, {"离线破解", "offline password cracking"},
	{"监控", "monitoring metrics exporter"}, {"端点", "metrics endpoint exporter"},
	{"目录浏览", "directory listing"}, {"调试", "debug diagnostics"},
	{"核对", "file integrity checksum verify"}, {"文件内容", "file content"}, {"变化", "change"},
	{"校验工具", "checksum sha256sum tool"}, {"加密", "encryption"}, {"明文", "cleartext"},
	{"身份验证", "authentication"}, {"授权", "authorization"}, {"拒绝服务", "denial of service"},
	{"认证", "authentication"}, {"访问控制", "access control"}, {"释放", "release"},
	{"内存", "memory"}, {"分配", "allocation"}, {"生命周期", "lifetime"},
	{"秘密值", "secret value"}, {"随机", "random"}, {"输入", "input"}, {"边界", "boundary"},
	{"应用", "application"}, {"程序", "application"}, {"确认", "verify"},
	{"敏感", "sensitive"}, {"临时", "temporary"},

	// Red-team vocabulary (Chinese -> English). The corpus is entirely English,
	// so Chinese queries are expanded into their English corpus terms.
	{"提权", "privilege escalation"}, {"提权漏洞", "privilege escalation vulnerability"},
	{"提权工具", "privilege escalation tool"}, {"权限提升", "privilege escalation"},
	{"权限维持", "persistence"}, {"持久化", "persistence"},
	{"横向移动", "lateral movement"}, {"内网横向", "lateral movement"}, {"横向", "lateral movement"},
	{"内网渗透", "internal network penetration penetration testing red teaming"}, {"内网", "internal network"},
	{"域渗透", "active directory penetration"}, {"活动目录", "active directory domain"},
	{"域控制器", "domain controller"}, {"域控", "domain controller"},
	{"免杀", "evasion antivirus bypass"}, {"绕过", "bypass"},
	{"反弹shell", "reverse shell"}, {"反向shell", "reverse shell"}, {"反弹", "reverse shell"},
	{"勒索软件", "ransomware"}, {"勒索", "ransomware"},
	{"永恒之蓝", "eternalblue ms17-010"},
	{"冰蝎", "behinder webshell"}, {"蚁剑", "antsword webshell"}, {"哥斯拉", "godzilla webshell"},
	{"一句话木马", "webshell"}, {"内存马", "memory webshell"},
	{"木马", "trojan malware"}, {"蠕虫", "worm"}, {"后门", "backdoor"},
	{"信息收集", "information gathering reconnaissance"},
	{"信息搜集", "information gathering reconnaissance"}, {"侦察", "reconnaissance"},
	{"端口扫描", "port scanning"}, {"漏洞扫描", "vulnerability scanning"},
	{"指纹识别", "fingerprint technology detection"},
	{"漏洞利用", "exploit exploitation"}, {"利用代码", "exploit poc"},
	{"注入", "injection"}, {"sql注入", "sql injection"}, {"盲注", "blind injection"},
	{"文件上传", "file upload"}, {"文件包含", "file inclusion lfi rfi"},
	{"任意文件读取", "arbitrary file read"}, {"反序列化", "deserialization"},
	{"命令执行", "command execution"}, {"代码执行", "code execution"},
	{"远程代码执行", "remote code execution rce"},
	{"跨站脚本", "cross site scripting xss"},
	{"跨站请求伪造", "csrf cross site request forgery"},
	{"服务端请求伪造", "ssrf server side request forgery"},
	{"模板注入", "template injection ssti"}, {"命令注入", "command injection"},
	{"代码注入", "code injection"}, {"中间人", "man in the middle mitm"},
	{"钓鱼", "phishing"}, {"社工", "social engineering"}, {"社会工程学", "social engineering"},
	{"暴力破解", "brute force"}, {"爆破", "brute force"}, {"弱口令", "weak password"},
	{"字典攻击", "dictionary attack"}, {"口令爆破", "brute force password"},
	{"密码爆破", "brute force password"}, {"密码喷洒", "password spraying"},
	{"凭据窃取", "credential dumping"}, {"凭证窃取", "credential dumping"},
	{"密码哈希", "password hash"}, {"哈希传递", "pass the hash"},
	{"票据传递", "pass the ticket"}, {"黄金票据", "golden ticket"}, {"白银票据", "silver ticket"},
	{"越权访问", "broken access control"}, {"越权", "access control bypass"},
	{"逻辑漏洞", "logic vulnerability"}, {"敏感信息泄露", "sensitive information disclosure"},
	{"信息泄露", "information disclosure"}, {"目录遍历", "directory traversal"},
	{"路径遍历", "path traversal"}, {"缓冲区溢出", "buffer overflow"},
	{"栈溢出", "stack overflow"}, {"堆溢出", "heap overflow"},
	{"格式化字符串", "format string"}, {"竞争条件", "race condition"},
	{"条件竞争", "race condition"}, {"整数溢出", "integer overflow"},
	{"类型混淆", "type confusion"}, {"释放后使用", "use after free"},
	{"权限绕过", "permission bypass"}, {"认证绕过", "authentication bypass"},
	{"容器逃逸", "container escape"}, {"沙箱逃逸", "sandbox escape"},
	{"应急响应", "incident response"}, {"取证", "forensics"},
	{"日志清理", "log clearing anti-forensics"}, {"痕迹清理", "anti-forensics"},
	{"内网代理", "pivoting proxy"}, {"端口转发", "port forwarding"}, {"隧道", "tunnel"},
	{"远控", "remote access trojan rat"}, {"命令控制", "command and control c2"},
	{"载荷", "payload"}, {"用户枚举", "user enumeration"},
	{"目录枚举", "directory enumeration"}, {"子域名", "subdomain"},
	{"嗅探", "sniffing"}, {"arp欺骗", "arp spoofing"}, {"dns欺骗", "dns spoofing"},
	{"会话劫持", "session hijacking"}, {"点击劫持", "clickjacking"},
	{"上传漏洞", "file upload vulnerability"}, {"解析漏洞", "parser vulnerability"},
	{"开源情报", "osint open source intelligence"}, {"威胁情报", "threat intelligence"},
	{"靶机", "walkthrough"}, {"靶场", "walkthrough lab"},
	{"渗透测试", "penetration testing"}, {"红队", "red team"}, {"蓝队", "blue team"},
	{"攻击链", "attack chain kill chain"}, {"杀软", "antivirus"},
	{"密码破解", "password cracking"}, {"彩虹表", "rainbow table"},
	{"中间件", "middleware"}, {"框架漏洞", "framework vulnerability"},
	{"内核", "kernel"}, {"沙盒", "sandbox"},
	{"未授权访问", "unauthenticated access"}, {"未授权", "unauthenticated access"},
	{"默认口令", "default credentials"}, {"默认密码", "default password"},
	{"空口令", "empty password"}, {"硬编码", "hardcoded credentials"},
	{"凭证泄露", "credential leak"}, {"凭据泄露", "credential leak"},
	{"供应链", "supply chain"}, {"侧信道", "side channel"},
	{"服务发现", "service discovery"}, {"资产测绘", "asset discovery"},
	{"攻击面", "attack surface"},
}

var enSynPairs = []phrasePair{
	{"identity verification", "authentication identity verification"},
	{"important operation", "critical function"},
	{"persistent privilege", "least privilege privilege management improper privilege management"},
	{"validating identity", "authentication identity verification"},
	{"malformed input", "input validation malformed input"},
	{"trust boundary", "input validation trust boundary"},
	{"confidential stored information", "sensitive data encryption storage"},
	{"confidential data", "sensitive data sensitive information encryption"},
	{"weak cryptography", "weak cryptographic algorithm"},
	{"heap allocation", "memory leak release memory lifetime"},
	{"allocated memory", "memory leak release memory"},
	{"no longer needed", "effective lifetime release"},
	{"unpredictability", "insufficient randomness random values"},
	{"secret values", "secret random values"},
	{"permissions assigned", "incorrect permission assignment"},
	{"end of a local log", "tail last lines log file"},
	{"symlink target", "readlink symbolic link"},
	{"sorting text lines", "sort text lines"},
	{"checksum", "sha256sum checksum hash"},
	{"comparing differences", "diff differences"},
	{"publicly accessible", "exposure debug diagnostics"},
	{"landing page", "directory listing"},
	{"exporter data", "exporter metrics monitoring"},
	{"releasing allocated", "memory release lifetime"},
	{"without encryption", "unencrypted cleartext transmission"},

	// Acronym expansions (matched on word boundaries; see containsPhrase).
	{"xss", "cross site scripting"},
	{"ssti", "server side template injection"},
	{"ssrf", "server side request forgery"},
	{"xxe", "xml external entity"},
	{"crlf", "carriage return line feed"},
	{"lfi", "local file inclusion"},
	{"rfi", "remote file inclusion"},
	{"sqli", "sql injection"},
	{"rce", "remote code execution"},
	{"csrf", "cross site request forgery"},
	{"idor", "insecure direct object reference"},
	{"jwt", "json web token"},
	{"privesc", "privilege escalation"},
	{"c2", "command and control"},
	{"cs", "cobalt strike"},
}

// isWordByte reports whether b can be part of an ASCII word for phrase
// boundary checks.
func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// containsPhrase reports whether key occurs in low with non-word boundaries
// on both sides, so short acronyms (e.g. "rce") do not match inside longer
// words (e.g. "source").
func containsPhrase(low, key string) bool {
	for from := 0; from+len(key) <= len(low); {
		i := strings.Index(low[from:], key)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(key)
		if (i == 0 || !isWordByte(low[i-1])) && (end == len(low) || !isWordByte(low[end])) {
			return true
		}
		from = i + 1
	}
	return false
}

// ExpandQuery appends bilingual synonyms for known security concepts. It
// returns an empty string for queries that need no expansion.
func ExpandQuery(q string) string {
	low := strings.ToLower(q)
	parts := make([]string, 0, 8)
	for _, p := range zhEnPairs {
		if strings.Contains(low, p.key) {
			parts = append(parts, p.value)
		}
	}
	for _, p := range enSynPairs {
		if containsPhrase(low, p.key) {
			parts = append(parts, p.value)
		}
	}
	return strings.Join(parts, " ")
}
