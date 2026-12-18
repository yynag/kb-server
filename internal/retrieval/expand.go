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
		if strings.Contains(low, p.key) {
			parts = append(parts, p.value)
		}
	}
	return strings.Join(parts, " ")
}
