using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using ProjectForeman;

namespace ForemanTests
{
    // Çerçevesiz (framework-free) test koşucusu: NuGet erişimi olmadan `dotnet run` ile çalışır.
    // xunit/NUnit'e taşımak için her Test(...) gövdesi bir [Fact] metoduna kopyalanabilir.
    public static class TestRunner
    {
        private class FakeAgent : IAgent
        {
            private readonly Queue<string> _outputs;
            private string _last = string.Empty;
            public int Calls { get; private set; }
            public List<string> Inputs { get; } = new List<string>();

            public FakeAgent(params string[] outputs)
            {
                _outputs = new Queue<string>(outputs);
            }

            public Task<string> ExecuteTaskAsync(string taskDescription)
            {
                Calls++;
                Inputs.Add(taskDescription);
                if (_outputs.Count > 0)
                {
                    _last = _outputs.Dequeue();
                }

                return Task.FromResult(_last);
            }
        }

        // ---- Build & Consistency Validator fixture'ları (bankacılık senaryosunun küçük, derlenebilir sürümü) ----
        private const string BvCs =
            "using System;\nusing System.Collections.Generic;\nusing System.Security.Cryptography;\n\n" +
            "public class Kullanici\n{\n" +
            "    public int Id { get; set; }\n" +
            "    public string KullaniciAdi { get; set; } = string.Empty;\n" +
            "    public string SifreHash { get; set; } = string.Empty;\n" +
            "    public List<Hesap> Hesaplar { get; set; } = new List<Hesap>();\n}\n\n" +
            "public class Hesap\n{\n" +
            "    public int Id { get; set; }\n" +
            "    public int KullaniciId { get; set; }\n" +
            "    public string Iban { get; set; } = string.Empty;\n" +
            "    public decimal Bakiye { get; set; }\n}\n\n" +
            "public class KdfServisi\n{\n" +
            "    private readonly int _iterasyon;\n" +
            "    public KdfServisi(int iterasyon) { _iterasyon = iterasyon; }\n" +
            "    public string Hash(string sifre)\n    {\n" +
            "        byte[] salt = RandomNumberGenerator.GetBytes(16);\n" +
            "        byte[] key = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, _iterasyon, HashAlgorithmName.SHA256, 32);\n" +
            "        return Convert.ToBase64String(salt) + \":\" + Convert.ToBase64String(key);\n    }\n}\n\n" +
            "public class HavaleServisi\n{\n" +
            "    private readonly KdfServisi _kdf = new KdfServisi(100000);\n" +
            "    public bool Havale(Hesap gonderen, Hesap alici, decimal tutar)\n    {\n" +
            "        if (tutar <= 0 || gonderen.Bakiye < tutar) return false;\n" +
            "        gonderen.Bakiye -= tutar;\n        alici.Bakiye += tutar;\n        return true;\n    }\n}\n";

        private const string BvSql =
            "CREATE TABLE Kullanici (\n    Id INT PRIMARY KEY IDENTITY,\n    KullaniciAdi NVARCHAR(50) NOT NULL,\n    SifreHash NVARCHAR(256) NOT NULL\n);\n" +
            "CREATE TABLE Hesaplar (\n    Id INT PRIMARY KEY IDENTITY,\n    KullaniciId INT NOT NULL FOREIGN KEY REFERENCES Kullanici(Id),\n    Iban NVARCHAR(34) NOT NULL,\n    Bakiye DECIMAL(18,2) NOT NULL\n);\n";

        private static string BvOut(string cs, string sql) => "```csharp\n" + cs + "```\n```sql\n" + sql + "```";

        private const string CleanCode =
            "```csharp\n" +
            "using System;\nusing System.Security.Cryptography;\n" +
            "public class User\n{\n" +
            "    public string Username { get; set; }\n" +
            "    public string PasswordHash { get; set; }\n" +
            "    public static string HashPassword(string password)\n    {\n" +
            "        byte[] salt = RandomNumberGenerator.GetBytes(16);\n" +
            "        using (var kdf = new Rfc2898DeriveBytes(password, salt, 100000, HashAlgorithmName.SHA256))\n" +
            "        {\n            return Convert.ToBase64String(kdf.GetBytes(32));\n        }\n    }\n}\n" +
            "```\n" +
            "```sql\nCREATE TABLE Users (Id INT PRIMARY KEY, Username VARCHAR(50), PasswordHash VARCHAR(255));\n```";

        private const string SqliCode =
            "```csharp\n" +
            "public class Repo\n{\n" +
            "    public string Find(string name)\n    {\n" +
            "        var q = \"SELECT * FROM Users WHERE Name = '\" + name + \"'\";\n" +
            "        return q;\n    }\n}\n" +
            "```\n" +
            "```sql\nCREATE TABLE Users (Id INT PRIMARY KEY, Username VARCHAR(50), PasswordHash VARCHAR(255));\n```";

        private static int _failed;
        private static int _passed;
        private static readonly List<string> Failures = new List<string>();

        public static int Main(string[] args)
        {
            TextWriter realOut = Console.Out;

            var tests = new List<KeyValuePair<string, Action>>();
            void T(string name, Action a) { tests.Add(new KeyValuePair<string, Action>(name, a)); }

            // ---- Reviewer normalizasyonu ----
            T("Reviewer: PASS biçimleri", () =>
            {
                foreach (string s in new[] { "PASS", "pass", "**PASS**", "KARAR: PASS", "Karar: Pass.", "PASS\n" })
                    Eq(ReviewerVerdict.Pass, ReviewerOutputParser.Parse(s), "'" + s + "'");
            });
            T("Reviewer: olumsuz biçimler asla PASS olmaz", () =>
            {
                foreach (string s in new[] { "FAIL", "FAILED", "FAILS", "FAILURE", "KARAR: FAIL", "BAŞARISIZ", "KALDI", "RED", "GEÇMEDİ", "FAİL", "NOT PASS", "NO PASS", "PASS değil", "PASS DEĞİL" })
                    Eq(ReviewerVerdict.Fail, ReviewerOutputParser.Parse(s), "'" + s + "'");
            });
            T("Reviewer: boş/belirsiz/çelişkili => UNDECIDED", () =>
            {
                foreach (string? s in new string?[] { null, "", "   ", "\n\n", "emin değilim", "Kod güvenli görünüyor", "PASS veya FAIL", "PASS ama FAIL", "PASS\nancak başarısız", "PASS çünkü kod güvenli" })
                    Eq(ReviewerVerdict.Undecided, ReviewerOutputParser.Parse(s), "'" + s + "'");
            });
            T("Reviewer: PASS + açıklama satırı (olumsuz işaret yoksa) PASS", () =>
            {
                Eq(ReviewerVerdict.Pass, ReviewerOutputParser.Parse("KARAR: PASS\nKod temiz."), "ilk satır PASS");
            });
            T("Reviewer: kanonik çıktı idempotent", () =>
            {
                foreach (ReviewerVerdict v in new[] { ReviewerVerdict.Pass, ReviewerVerdict.Fail, ReviewerVerdict.Undecided })
                    Eq(v, ReviewerOutputParser.Parse(ReviewerOutputParser.ToCanonical(v)), v.ToString());
            });

            // ---- Karar kapısı ----
            T("Gate #1: SAST engelleyici bulgu + Reviewer PASS => onay yok", () =>
            {
                ScanResult scan = StaticVulnerabilityScanner.Scan(SqliCode);
                True(scan.Completed, "tarama tamamlanmalı");
                True(scan.Findings.Any(f => f.CweId == "CWE-89"), "CWE-89 bulunmalı");
                GateDecision g = SecurityGate.Decide(scan, true, ReviewerVerdict.Pass, SqliCode);
                Eq(GateStatus.Fail, g.Status, "durum");
                True(!g.IsApproved, "onaylanmamalı");
            });
            T("Gate #2: SAST temiz + Reviewer FAIL => onay yok (override yok)", () =>
            {
                ScanResult scan = StaticVulnerabilityScanner.Scan(CleanCode);
                True(scan.Completed && scan.Findings.Count == 0, "temiz ve tamamlanmış olmalı: " + scan.ToConsoleText());
                GateDecision g = SecurityGate.Decide(scan, true, ReviewerVerdict.Fail, CleanCode);
                Eq(GateStatus.Fail, g.Status, "durum");
            });
            T("Gate #3: SAST hatası/kısmi tarama => onay yok", () =>
            {
                Eq(GateStatus.Error, SecurityGate.Decide(null, true, ReviewerVerdict.Pass, "x").Status, "null scan");
                Eq(GateStatus.Error, SecurityGate.Decide(ScanResult.Failure("boom"), true, ReviewerVerdict.Pass, "x").Status, "failed scan");
                ScanResult unclosed = StaticVulnerabilityScanner.Scan("```csharp\nclass A {}\n```\n```sql\nSELECT 1;");
                Eq(ScanState.Partial, unclosed.State, "kapanmamış çit => kısmi");
                Eq(GateStatus.Error, SecurityGate.Decide(unclosed, true, ReviewerVerdict.Pass, "x").Status, "kısmi => ERROR");
                ScanResult none = StaticVulnerabilityScanner.Scan("Merhaba, işte kodunuz.");
                True(!none.Completed, "kod bloğu yok => tamamlanmamış");
                Eq(GateStatus.Error, SecurityGate.Decide(none, true, ReviewerVerdict.Pass, "x").Status, "kod bloğu yok => ERROR");
                ScanResult onlyCs = StaticVulnerabilityScanner.Scan("```csharp\nclass A {}\n```");
                True(!onlyCs.Completed, "SQL bloğu yok => tamamlanmamış");
                ScanResult empty = StaticVulnerabilityScanner.Scan("");
                Eq(ScanState.Failed, empty.State, "boş girdi => başarısız");
                True(!ScanResult.Failure("x").ToPromptText().Contains("SAST ONAYI"), "onay metni üretilmemeli");
            });
            T("Gate #4: Reviewer boş/geçersiz => onay yok", () =>
            {
                ScanResult scan = StaticVulnerabilityScanner.Scan(CleanCode);
                Eq(GateStatus.Error, SecurityGate.Decide(scan, true, ReviewerVerdict.Undecided, CleanCode).Status, "undecided");
                Eq(GateStatus.Error, SecurityGate.Decide(scan, true, null, CleanCode).Status, "reviewer çalışmadı");
                Eq(GateStatus.Error, SecurityGate.Decide(scan, false, ReviewerVerdict.Pass, CleanCode).Status, "security çalışmadı");
            });
            T("Gate: yalnızca temiz tarama + PASS => Pass", () =>
            {
                ScanResult scan = StaticVulnerabilityScanner.Scan(CleanCode);
                GateDecision g = SecurityGate.Decide(scan, true, ReviewerVerdict.Pass, CleanCode);
                Eq(GateStatus.Pass, g.Status, string.Join(" | ", g.Reasons));
            });
            T("Gate: önemi çözümlenemeyen bulgu engelleyici sayılır", () =>
            {
                var scan = new ScanResult();
                scan.Findings.Add(new SastFinding { CweId = "CWE-000", Cvss = 0.0, Title = "t", Location = "l", Snippet = "s" });
                True(scan.Findings[0].IsBlocking, "belirsiz önem engelleyici");
                Eq(GateStatus.Fail, SecurityGate.Decide(scan, true, ReviewerVerdict.Pass, "x").Status, "FAIL");
                var low = new ScanResult();
                low.Findings.Add(new SastFinding { CweId = "CWE-001", Cvss = 3.0, Title = "t", Location = "l", Snippet = "s" });
                Eq(GateStatus.Pass, SecurityGate.Decide(low, true, ReviewerVerdict.Pass, "x").Status, "CVSS 3.0 engelleyici değil");
            });

            // ---- Orkestrasyon ----
            T("Orkestrasyon #5: bulgu -> düzeltme -> temiz tarama + PASS => onay ve dosya", () =>
            {
                string dir = TempDir();
                var dev = new FakeAgent(SqliCode, CleanCode);
                var sec = new FakeAgent("[CWE-89] SQLi - CVSS 9.8");
                var rev = new FakeAgent("KARAR: PASS");
                PipelineResult p = Run(dev, sec, rev);
                Eq(2, p.AttemptsUsed, "deneme");
                Eq(GateStatus.Fail, p.Attempts[0].Gate!.Status, "1. deneme (Reviewer PASS dese de) FAIL");
                Eq(GateStatus.Pass, p.FinalDecision.Status, "nihai");
                True(dev.Inputs[1].Contains("SAST ENGELLEY"), "düzeltme talimatına SAST bulgusu eklenmeli");
                PublishResult pub = QualityPipeline.PublishIfApproved(p, dir);
                True(pub.Written, pub.Reason);
                True(File.Exists(Path.Combine(dir, "Generated_Library.cs")) && File.Exists(Path.Combine(dir, "Generated_Database.sql")), "iki dosya");
            });
            T("Orkestrasyon #6: son deneme hâlâ başarısız => dosya yok", () =>
            {
                string dir = TempDir();
                PipelineResult p = Run(new FakeAgent(SqliCode), new FakeAgent("rapor"), new FakeAgent("PASS"));
                Eq(GateStatus.Fail, p.FinalDecision.Status, "nihai");
                True(string.IsNullOrEmpty(p.ApprovedCode), "onaylı kod boş");
                PublishResult pub = QualityPipeline.PublishIfApproved(p, dir);
                True(!pub.Written, "yazılmamalı");
                Eq(0, Directory.GetFiles(dir).Length, "dizin boş");
            });
            T("Orkestrasyon #7: Security/Reviewer hatası => dosya yok", () =>
            {
                string dir = TempDir();
                var rev1 = new FakeAgent("PASS");
                PipelineResult p1 = Run(new FakeAgent(CleanCode), new FakeAgent("Hata: bağlantı"), rev1);
                Eq(GateStatus.Error, p1.FinalDecision.Status, "security hatası");
                Eq(0, rev1.Calls, "hata metni Reviewer'a aktarılmamalı");
                True(!QualityPipeline.PublishIfApproved(p1, dir).Written, "yazılmamalı");

                PipelineResult p2 = Run(new FakeAgent(CleanCode), new FakeAgent("rapor"), new FakeAgent("Hata: zaman aşımı"));
                Eq(GateStatus.Error, p2.FinalDecision.Status, "reviewer hatası");
                True(!QualityPipeline.PublishIfApproved(p2, dir).Written, "yazılmamalı");

                PipelineResult p3 = Run(new FakeAgent(CleanCode), new FakeAgent("rapor"), new FakeAgent("emin değilim"));
                Eq(GateStatus.Error, p3.FinalDecision.Status, "reviewer belirsiz");
                Eq(0, Directory.GetFiles(dir).Length, "dizin boş");
            });
            T("Orkestrasyon #8: 2. Developer denemesi hata => 1. deneme kodu kaydedilmez", () =>
            {
                string dir = TempDir();
                PipelineResult p = Run(new FakeAgent(SqliCode, "Hata: boom"), new FakeAgent("rapor"), new FakeAgent("FAIL"));
                Eq(GateStatus.Error, p.FinalDecision.Status, "nihai");
                True(string.IsNullOrEmpty(p.ApprovedCode), "onaylı kod boş");
                True(!QualityPipeline.PublishIfApproved(p, dir).Written, "yazılmamalı");
                Eq(0, Directory.GetFiles(dir).Length, "dizin boş");
            });
            T("Orkestrasyon: SAST motoru istisna fırlatırsa => ERROR", () =>
            {
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(new FakeAgent(CleanCode), new FakeAgent("r"), new FakeAgent("PASS"), "plan", 2,
                    c => throw new InvalidOperationException("scanner crash")).GetAwaiter().GetResult();
                Eq(GateStatus.Error, p.FinalDecision.Status, "nihai");
            });
            T("Orkestrasyon: Developer 1. denemede hata => kayıt oluşur, ERROR", () =>
            {
                PipelineResult p = Run(new FakeAgent("Hata: x"), new FakeAgent("r"), new FakeAgent("PASS"));
                Eq(1, p.Attempts.Count, "kayıt sayısı");
                Eq(GateStatus.Error, p.FinalDecision.Status, "nihai");
            });

            // ---- CWE-256 ----
            T("CWE-256 #9: bir yerde KDF varken başka kullanım noktası bastırılmaz", () =>
            {
                string code =
                    "```csharp\npublic class Auth\n{\n" +
                    "    public string Register(string password)\n    {\n        return new Rfc2898DeriveBytes(password, new byte[16], 100000).GetBytes(32).ToString();\n    }\n" +
                    "    public void ChangePassword(string newPassword)\n    {\n        this.stored = newPassword;\n    }\n}\n```\n" +
                    "```sql\nCREATE TABLE U (Id INT);\n```";
                ScanResult s = StaticVulnerabilityScanner.Scan(code);
                True(s.Findings.Any(f => f.CweId == "CWE-256" && f.Snippet.Contains("newPassword")), "ChangePassword bulgusu: " + s.ToConsoleText());
                True(!s.Findings.Any(f => f.CweId == "CWE-256" && f.Snippet.Contains("Rfc2898")), "Register (KDF'li) bulgu olmamalı");
            });
            T("CWE-256 #10: SHA-256 tek başına güvenli sayılmaz", () =>
            {
                string code =
                    "```csharp\npublic class A\n{\n    public string Hash(string password)\n    {\n" +
                    "        using (var sha = SHA256.Create())\n        {\n            return Convert.ToBase64String(sha.ComputeHash(Encoding.UTF8.GetBytes(password)));\n        }\n    }\n}\n```\n" +
                    "```sql\nCREATE TABLE U (Id INT);\n```";
                ScanResult s = StaticVulnerabilityScanner.Scan(code);
                True(s.Findings.Any(f => f.CweId == "CWE-916" && f.IsBlocking), "CWE-916 engelleyici bulgu: " + s.ToConsoleText());
                Eq(GateStatus.Fail, SecurityGate.Decide(s, true, ReviewerVerdict.Pass, code).Status, "kapı FAIL");
            });
            T("CWE-256: ParolaSha256 değişken adı hile olarak çalışmaz", () =>
            {
                string code = "```csharp\npublic class A\n{\n    public void Set(string parola)\n    {\n        string ParolaSha256 = parola;\n    }\n}\n```\n```sql\nCREATE TABLE U (Id INT);\n```";
                True(StaticVulnerabilityScanner.Scan(code).Findings.Any(f => f.CweId == "CWE-256"), "bulgu bekleniyor");
            });
            T("CWE-256: yorum ve string içindeki KDF adı bastırmaz", () =>
            {
                string code =
                    "```csharp\npublic class A\n{\n    public void Set(string password)\n    {\n" +
                    "        string a = \"new Rfc2898DeriveBytes(\"; // BCrypt.HashPassword(x)\n" +
                    "        /* new Rfc2898DeriveBytes(password, salt, 1000) */\n" +
                    "        this.p = password;\n    }\n}\n```\n```sql\nCREATE TABLE U (Id INT);\n```";
                True(StaticVulnerabilityScanner.Scan(code).Findings.Any(f => f.CweId == "CWE-256"), "bulgu bekleniyor");
            });
            T("CWE-256: yalnızca PasswordHasher alanı güvenli sayılmaz; gerçek çağrı sayılır", () =>
            {
                string fieldOnly = "```csharp\npublic class A\n{\n    private IPasswordHasher<User> _h;\n    public void Set(string password)\n    {\n        this.p = password;\n    }\n}\n```\n```sql\nCREATE TABLE U (Id INT);\n```";
                True(StaticVulnerabilityScanner.Scan(fieldOnly).Findings.Any(f => f.CweId == "CWE-256"), "yalnız alan => bulgu");
                string called = "```csharp\npublic class A\n{\n    private IPasswordHasher<User> _h;\n    public void Set(User u, string password)\n    {\n        this.p = _h.HashPassword(u, password);\n    }\n}\n```\n```sql\nCREATE TABLE U (Id INT);\n```";
                True(!StaticVulnerabilityScanner.Scan(called).Findings.Any(f => f.CweId == "CWE-256"), "gerçek çağrı => bulgu yok");
            });
            T("CWE-256: pwd/passwd adları ve tüm kullanım noktaları raporlanır", () =>
            {
                string code = "```csharp\npublic class A\n{\n    public void X(string pwd, string passwd)\n    {\n        a = pwd;\n        b = passwd;\n    }\n}\n```\n```sql\nCREATE TABLE U (Id INT);\n```";
                int n = StaticVulnerabilityScanner.Scan(code).Findings.Count(f => f.CweId == "CWE-256");
                True(n >= 3, "en az 3 kullanım noktası: " + n);
            });
            T("CWE-256: yerel KDF yardımcı metodu çağıran yer yanlış pozitif olmaz", () =>
            {
                string code =
                    "```csharp\npublic class A\n{\n" +
                    "    static string HashIt(string password)\n    {\n        return Convert.ToBase64String(new Rfc2898DeriveBytes(password, new byte[16], 100000).GetBytes(32));\n    }\n" +
                    "    public void Register(string password)\n    {\n        this.h = HashIt(password);\n    }\n}\n```\n```sql\nCREATE TABLE U (Id INT);\n```";
                Eq(0, StaticVulnerabilityScanner.Scan(code).Findings.Count(f => f.CweId == "CWE-256"), "bulgu olmamalı");
            });
            T("SQL: Password VARCHAR bulgu, PasswordHash VARCHAR değil", () =>
            {
                string bad = "```csharp\nclass A {}\n```\n```sql\nCREATE TABLE U (\n  Id INT,\n  Password VARCHAR(50)\n);\n```";
                True(StaticVulnerabilityScanner.Scan(bad).Findings.Any(f => f.CweId == "CWE-256"), "Password VARCHAR");
                string good = "```csharp\nclass A {}\n```\n```sql\nCREATE TABLE U (\n  Id INT,\n  PasswordHash VARCHAR(255)\n);\n```";
                Eq(0, StaticVulnerabilityScanner.Scan(good).Findings.Count(f => f.CweId == "CWE-256"), "PasswordHash");
            });
            T("SAST: yorum satırındaki SQLi/credential bulgu üretmez, kodda üretir", () =>
            {
                string commented = "```csharp\n// var q = \"SELECT * FROM U WHERE a='\" + x;\n/* string password = \"abc\"; */\nclass A {}\n```\n```sql\nSELECT 1;\n```";
                Eq(0, StaticVulnerabilityScanner.Scan(commented).Findings.Count, "yorumlar");
                string cred = "```csharp\nclass A { string password = \"hunter2\"; }\n```\n```sql\nSELECT 1;\n```";
                True(StaticVulnerabilityScanner.Scan(cred).Findings.Any(f => f.CweId == "CWE-798"), "CWE-798");
            });

            // ---- FileGenerator ----
            T("FileGenerator #12: onaysız karar mevcut onaylı dosyaları değiştirmez", () =>
            {
                string dir = TempDir();
                File.WriteAllText(Path.Combine(dir, "Generated_Library.cs"), "ESKI_CS");
                File.WriteAllText(Path.Combine(dir, "Generated_Database.sql"), "ESKI_SQL");
                ScanResult scan = StaticVulnerabilityScanner.Scan(SqliCode);
                GateDecision fail = SecurityGate.Decide(scan, true, ReviewerVerdict.Pass, SqliCode);
                PublishResult r = FileGenerator.PublishApprovedCode(SqliCode, fail, dir);
                True(!r.Written, "yazılmamalı");
                Eq("ESKI_CS", File.ReadAllText(Path.Combine(dir, "Generated_Library.cs")), "cs");
                Eq("ESKI_SQL", File.ReadAllText(Path.Combine(dir, "Generated_Database.sql")), "sql");
                True(!FileGenerator.PublishApprovedCode(SqliCode, null, dir).Written, "null karar");
                True(!FileGenerator.PublishApprovedCode(SqliCode, GateDecision.Error("x"), dir).Written, "ERROR karar");
            });
            T("FileGenerator: onay sonrası kod değiştirilirse (parmak izi) yazılmaz", () =>
            {
                string dir = TempDir();
                GateDecision pass = SecurityGate.Decide(StaticVulnerabilityScanner.Scan(CleanCode), true, ReviewerVerdict.Pass, CleanCode);
                Eq(GateStatus.Pass, pass.Status, "ön koşul");
                True(!FileGenerator.PublishApprovedCode(SqliCode, pass, dir).Written, "farklı kod yazılmamalı");
                True(FileGenerator.PublishApprovedCode(CleanCode, pass, dir).Written, "aynı kod yazılır");
            });
            T("FileGenerator: C#/SQL çiftinden biri eksikse hiçbiri yazılmaz, eski çift korunur", () =>
            {
                string dir = TempDir();
                File.WriteAllText(Path.Combine(dir, "Generated_Library.cs"), "ESKI_CS");
                File.WriteAllText(Path.Combine(dir, "Generated_Database.sql"), "ESKI_SQL");
                string onlyCs = "```csharp\nclass A {}\n```";
                GateDecision forged = SecurityGate.Decide(new ScanResult(), true, ReviewerVerdict.Pass, onlyCs); // sahte "tamamlanmış" tarama
                Eq(GateStatus.Pass, forged.Status, "ön koşul (kapı PASS)");
                PublishResult r = FileGenerator.PublishApprovedCode(onlyCs, forged, dir);
                True(!r.Written, "yazılmamalı: " + r.Reason);
                Eq("ESKI_CS", File.ReadAllText(Path.Combine(dir, "Generated_Library.cs")), "cs korunmalı");
                Eq("ESKI_SQL", File.ReadAllText(Path.Combine(dir, "Generated_Database.sql")), "sql korunmalı");
            });

            // ---- Audit raporu ----
            T("Audit #11: append-only, gizli bilgi maskeleme, FAIL 'yamalanmış' gösterilmez", () =>
            {
                string dir = TempDir();
                string secretCode = "```csharp\nclass A { string password = \"hunter2-SECRET\"; }\n```\n```sql\nSELECT 1;\n```";
                PipelineResult p1 = Run(new FakeAgent(secretCode), new FakeAgent("[CWE-798] hardcoded"), new FakeAgent("FAIL"));
                Eq(GateStatus.Fail, p1.FinalDecision.Status, "p1");
                FileGenerator.SaveAuditReport("görev bir", p1, QualityPipeline.PublishIfApproved(p1, dir), dir);
                string path = Path.Combine(dir, "Security_Audit_Report.md");
                string first = File.ReadAllText(path);
                True(first.Contains("## Görev #1"), "görev 1");
                True(!first.Contains("hunter2-SECRET"), "gizli bilgi rapora yazılmamalı");
                True(first.Contains("ONAYLANMADI") || first.Contains("Yalnızca tek kod"), "FAIL kodu başarılı gibi gösterilmemeli");
                True(!first.Contains("yamalanmış kod |"), "'yamalanmış' etiketi yok");

                PipelineResult p2 = Run(new FakeAgent(CleanCode), new FakeAgent("rapor"), new FakeAgent("KARAR: PASS"));
                Eq(GateStatus.Pass, p2.FinalDecision.Status, "p2");
                FileGenerator.SaveAuditReport("görev iki", p2, QualityPipeline.PublishIfApproved(p2, dir), dir);
                string second = File.ReadAllText(path);
                True(second.StartsWith(first), "ilk görev bölümü aynen korunmalı (append-only)");
                True(second.Contains("## Görev #2") && second.Contains("---"), "görev 2 ayıracı");
                True(second.Contains("Kod diske yazıldı mı | Evet"), "dosya durumu");
            });
            T("Audit: ERROR görevi raporlanır ve dosya yazılmadı bilgisi içerir", () =>
            {
                string dir = TempDir();
                PipelineResult p = Run(new FakeAgent(CleanCode), new FakeAgent("Hata: x"), new FakeAgent("PASS"));
                FileGenerator.SaveAuditReport("t", p, QualityPipeline.PublishIfApproved(p, dir), dir);
                string r = File.ReadAllText(Path.Combine(dir, "Security_Audit_Report.md"));
                True(r.Contains("ERROR") && r.Contains("HAYIR") && r.Contains("Erken sonlandırıldı"), "ERROR + HAYIR + erken sonlandı");
            });

            // ================= YENİ: KDF tespiti (Sorun 1) =================
            T("KDF #1: BCrypt.Net tam nitelikli HashPassword/Verify => yanlış pozitif CWE-256 yok", () =>
            {
                string hash = Wrap("    public void Register(string password)\n    {\n        this.h = BCrypt.Net.BCrypt.HashPassword(password);\n    }");
                Eq(0, StaticVulnerabilityScanner.Scan(hash).Findings.Count(f => f.CweId == "CWE-256"), "HashPassword");
                string verify = Wrap("    public bool Login(string password, string stored)\n    {\n        return BCrypt.Net.BCrypt.Verify(password, stored);\n    }");
                Eq(0, StaticVulnerabilityScanner.Scan(verify).Findings.Count(f => f.CweId == "CWE-256"), "Verify");
                string enhanced = Wrap("    public void Register(string password)\n    {\n        this.h = BCrypt.Net.BCrypt.EnhancedHashPassword(password);\n    }");
                Eq(0, StaticVulnerabilityScanner.Scan(enhanced).Findings.Count(f => f.CweId == "CWE-256"), "EnhancedHashPassword");
            });
            T("KDF #1b: çıplak BCrypt.HashPassword yalnızca 'using BCrypt.Net;' bağlamında kabul edilir", () =>
            {
                string body = "    public void Register(string password)\n    {\n        this.h = BCrypt.HashPassword(password);\n    }";
                string withUsing = "```csharp\nusing BCrypt.Net;\npublic class A\n{\n" + body + "\n}\n```\n```sql\nCREATE TABLE U (Id INT);\n```";
                Eq(0, StaticVulnerabilityScanner.Scan(withUsing).Findings.Count(f => f.CweId == "CWE-256"), "using var");
                string noUsing = Wrap(body);
                True(StaticVulnerabilityScanner.Scan(noUsing).Findings.Any(f => f.CweId == "CWE-256"), "using yok => bulgu");
                string localBCrypt = "```csharp\nusing BCrypt.Net;\npublic static class BCrypt\n{\n    public static string HashPassword(string p) { return p; }\n}\npublic class A\n{\n" + body + "\n}\n```\n```sql\nCREATE TABLE U (Id INT);\n```";
                True(StaticVulnerabilityScanner.Scan(localBCrypt).Findings.Any(f => f.CweId == "CWE-256"), "yerel BCrypt sınıfı => bulgu");
            });
            T("KDF #2: BCryptPasswordHasher<T> (doğrulanamayan sınıf) güvenli sayılmaz, bulgu korunur ve açıklanır", () =>
            {
                string code = Wrap("    public void Register(string password)\n    {\n        var passwordHasher = new BCryptPasswordHasher<string>();\n        var passwordHash = passwordHasher.Hash(password);\n    }");
                ScanResult s = StaticVulnerabilityScanner.Scan(code);
                SastFinding? f = s.Findings.FirstOrDefault(x => x.CweId == "CWE-256");
                True(f != null, "CWE-256 korunmalı: " + s.ToConsoleText());
                True(f!.Title.Contains("Doğrulanamayan özel hasher 'BCryptPasswordHasher'"), "başlık nedeni açıklamalı: " + f.Title);
                True(s.Notes.Any(n => n.Contains("BCryptPasswordHasher")), "not eklenmeli");
                True(f.IsBlocking, "engelleyici");
                Eq(GateStatus.Fail, SecurityGate.Decide(s, true, ReviewerVerdict.Pass, code).Status, "kapı FAIL");
            });
            T("KDF #2b: kod içinde tanımlı ama KDF içermeyen özel hasher => bulgu; gerçek KDF içeren yerel yardımcı => bulgu yok", () =>
            {
                string fake = "```csharp\npublic class MyHasher\n{\n    public string Hash(string password)\n    {\n        return password;\n    }\n}\n```\n```sql\nCREATE TABLE U (Id INT);\n```";
                ScanResult s1 = StaticVulnerabilityScanner.Scan(fake);
                True(s1.Findings.Any(f => f.CweId == "CWE-256" && f.Title.Contains("kod içinde tanımlı")), "KDF'siz yerel hasher: " + s1.ToConsoleText());
                string real = "```csharp\npublic class MyHasher\n{\n    public string Hash(string password)\n    {\n        return Convert.ToBase64String(new Rfc2898DeriveBytes(password, new byte[16], 100000).GetBytes(32));\n    }\n}\npublic class Svc\n{\n    public void Register(string password)\n    {\n        var h = new MyHasher();\n        this.p = h.Hash(password);\n    }\n}\n```\n```sql\nCREATE TABLE U (Id INT);\n```";
                Eq(0, StaticVulnerabilityScanner.Scan(real).Findings.Count(f => f.CweId == "CWE-256"), "gerçek KDF'li yerel yardımcı");
            });
            T("KDF #3: bir metotta BCrypt.Net varken başka metottaki düz metin parola bastırılmaz", () =>
            {
                string code = Wrap(
                    "    public void Register(string password)\n    {\n        this.h = BCrypt.Net.BCrypt.HashPassword(password);\n    }\n" +
                    "    public void ChangePassword(string newPassword)\n    {\n        this.stored = newPassword;\n    }");
                ScanResult s = StaticVulnerabilityScanner.Scan(code);
                True(s.Findings.Any(f => f.CweId == "CWE-256" && f.Snippet.Contains("newPassword")), "ChangePassword bulgusu: " + s.ToConsoleText());
                True(!s.Findings.Any(f => f.CweId == "CWE-256" && f.Snippet.Contains("BCrypt")), "Register bulgu olmamalı");
            });
            T("KDF #4: SHA-256 (HashData / Create+ComputeHash) tek başına KDF kabul edilmez", () =>
            {
                string a = Wrap("    public string H(string password)\n    {\n        return Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(password)));\n    }");
                True(StaticVulnerabilityScanner.Scan(a).Findings.Any(f => f.CweId == "CWE-916" && f.IsBlocking), "HashData => CWE-916");
                string md5 = Wrap("    public string H(string password)\n    {\n        using (var m = MD5.Create())\n        {\n            return Convert.ToBase64String(m.ComputeHash(Encoding.UTF8.GetBytes(password)));\n        }\n    }");
                ScanResult sm = StaticVulnerabilityScanner.Scan(md5);
                True(sm.Findings.Any(f => f.CweId == "CWE-327"), "MD5 => CWE-327");
                True(sm.Findings.Any(f => f.CweId == "CWE-256" || f.CweId == "CWE-916"), "MD5 parola koruması sayılmaz");
            });
            T("KDF #5: string literal ve yorumdaki sahte hash çağrıları gerçek kullanım sayılmaz", () =>
            {
                string code = Wrap(
                    "    public void Set(string password)\n    {\n" +
                    "        string a = \"BCrypt.Net.BCrypt.HashPassword(password)\";\n" +
                    "        string b = \"x.ComputeHash( SHA256.Create() )\";\n" +
                    "        // _h.HashPassword(user, password); Rfc2898DeriveBytes.Pbkdf2(\n" +
                    "        /* BCrypt.Net.BCrypt.Verify(password, h)\n           new Rfc2898DeriveBytes(password, salt, 1000) */\n" +
                    "        this.p = password;\n    }");
                ScanResult s = StaticVulnerabilityScanner.Scan(code);
                True(s.Findings.Any(f => f.CweId == "CWE-256" && f.Snippet.Contains("this.p")), "düz metin kullanım bulunmalı: " + s.ToConsoleText());
                True(!s.Findings.Any(f => f.CweId == "CWE-916"), "string içindeki SHA256/ComputeHash gerçek kod sayılmamalı");
            });
            T("KDF: Argon2/SCrypt/KeyDerivation yalnızca bilinen API biçimlerinde tanınır, sınıf adı öneki yetmez", () =>
            {
                Eq(0, StaticVulnerabilityScanner.Scan(Wrap("    public void R(string password)\n    {\n        var a = new Argon2id(Encoding.UTF8.GetBytes(password));\n    }")).Findings.Count(f => f.CweId == "CWE-256"), "Argon2id");
                Eq(0, StaticVulnerabilityScanner.Scan(Wrap("    public void R(string password)\n    {\n        this.h = KeyDerivation.Pbkdf2(password, salt, KeyDerivationPrf.HMACSHA256, 100000, 32);\n    }")).Findings.Count(f => f.CweId == "CWE-256"), "KeyDerivation.Pbkdf2");
                True(StaticVulnerabilityScanner.Scan(Wrap("    public void R(string password)\n    {\n        this.h = Argon2PasswordHasher.Hash(password);\n    }")).Findings.Any(f => f.CweId == "CWE-256"), "Argon2PasswordHasher adı yetmez");
                True(StaticVulnerabilityScanner.Scan(Wrap("    public void R(string password)\n    {\n        this.h = SCryptHelper.Run(password);\n    }")).Findings.Any(f => f.CweId == "CWE-256"), "SCryptHelper adı yetmez");
            });
            T("Self-healing: parola bulgusunda Developer talimatına yönerge eklenir, SQLi'da eklenmez", () =>
            {
                string plain = Wrap("    public void Set(string password)\n    {\n        this.p = password;\n    }");
                var dev1 = new FakeAgent(plain, CleanCode);
                Run(dev1, new FakeAgent("[CWE-256] Set - CVSS 7.5 - hash kullan"), new FakeAgent("PASS"));
                True(dev1.Inputs[1].Contains("PAROLA GÜVENLİĞİ YÖNERGESİ"), "yönerge eklenmeli");
                True(dev1.Inputs[1].Contains("UYDURMA") && dev1.Inputs[1].Contains("derlenme garantisi yoktur") && dev1.Inputs[1].Contains("DOĞRULAMA"), "uydurma/garanti/doğrulama ayrımı");
                var dev2 = new FakeAgent(SqliCode, CleanCode);
                Run(dev2, new FakeAgent("[CWE-89] SQLi"), new FakeAgent("PASS"));
                True(!dev2.Inputs[1].Contains("PAROLA GÜVENLİĞİ YÖNERGESİ"), "SQLi için parola yönergesi eklenmemeli");
            });

            // ================= YENİ: Security rapor normalizasyonu (Sorun 2) =================
            T("Normalizer #6: fenced C#/SQL/etiketsiz bloklar (başta/ortada/sonda) çıkarılır, bulgu satırları kalır", () =>
            {
                string raw = "```csharp\npublic class A { }\n```\n[CWE-89] Repo - CVSS 9.8 - parametreli sorgu\n```sql\nCREATE TABLE Users (Id INT);\n```\nSon not.\n```\nplain block\n```";
                NormalizedSecurityReport n = SecurityReportNormalizer.Normalize(raw);
                True(n.Ok, n.Reason);
                Eq(3, n.RemovedFencedBlocks, "çıkarılan blok");
                True(n.Text.Contains("[CWE-89]") && n.Text.Contains("Son not."), "bulgu ve metin kalmalı");
                True(!n.Text.Contains("public class") && !n.Text.Contains("CREATE TABLE") && !n.Text.Contains("plain block") && !n.Text.Contains("```"), "kod kalmamalı");
                True(!n.Lossy, "yalnızca kod çıkarımı kayıp sayılmaz");
            });
            T("Normalizer #7: kapanmamış kod çiti kontrolsüz aktarılmaz", () =>
            {
                NormalizedSecurityReport n = SecurityReportNormalizer.Normalize("[CWE-89] x - CVSS 9.8\n```csharp\npublic class A\n{\n" + new string('x', 20000));
                True(!n.Ok, "Ok=false olmalı");
                Eq(string.Empty, n.Text, "metin boş olmalı");
                True(!SecurityReportNormalizer.Normalize("```csharp\nclass A {}\n```\n```sql\nSELECT 1;").Ok, "ikinci çit kapanmamış");
            });
            T("Normalizer #8: Markdown dışı uzun kod tekrarı çıkarılır (>=4 satır)", () =>
            {
                string raw = "[CWE-89] Repo - CVSS 9.8 - parametreli sorgu kullan\n\nusing System;\npublic class Repo\n{\n    public string Find(string name)\n    {\n        return \"SELECT\";\n    }\n}\n\nSonuç: düzeltilmeli.";
                NormalizedSecurityReport n = SecurityReportNormalizer.Normalize(raw);
                True(n.Ok, n.Reason);
                True(n.RemovedCodeRuns >= 1, "kod tekrarı çıkarılmalı");
                True(!n.Text.Contains("public class") && !n.Text.Contains("using System"), "kod kalmamalı: " + n.Text);
                True(n.Text.Contains("[CWE-89]") && n.Text.Contains("Sonuç"), "bulgu ve sonuç kalmalı");
            });
            T("Normalizer #8b: izole/belirsiz kod benzeri satırlar => kontrollü özet; bulgu satırı yoksa başarısız", () =>
            {
                string raw = "Analiz yapıldı.\n[CWE-256] Auth - CVSS 7.5 - hash kullan\nreturn password;\nvar x = 1;\nBaşka açıklama.";
                NormalizedSecurityReport n = SecurityReportNormalizer.Normalize(raw);
                True(n.Ok && n.SummaryMode && n.Lossy, "özet modu: " + n.Reason);
                True(n.Text.Contains("[CWE-256]") && !n.Text.Contains("return password") && !n.Text.Contains("Başka açıklama"), "yalnızca bulgu satırları: " + n.Text);
                NormalizedSecurityReport n2 = SecurityReportNormalizer.Normalize("Kod şöyle:\nreturn password;\nvar x = 1;\nBitti.");
                True(!n2.Ok, "bulgu satırı yoksa ham metin geçirilmemeli");
            });
            T("Normalizer #9: çıktı hiçbir koşulda 4.000 karakteri aşmaz (başta uzun gereksiz içerik bulguları ezmez)", () =>
            {
                var rnd = new Random(42);
                var inputs = new List<string>();
                inputs.Add(string.Join("\n", Enumerable.Range(0, 50000).Select(i => "Bu bir açıklama satırıdır " + i)));
                inputs.Add(new string('a', 100000));
                inputs.Add(string.Join("\n", Enumerable.Range(0, 2000).Select(i => "[CWE-" + (100 + i) + "] Bileşen - CVSS 7.5 - " + new string('z', 200))));
                inputs.Add("```csharp\n" + new string('x', 50000) + "\n```\n" + string.Join("\n", Enumerable.Range(0, 300).Select(i => "Uzun düz metin " + i + " " + new string('k', 100))));
                inputs.Add(string.Join("\n", Enumerable.Range(0, 3000).Select(i => "Dolgu " + i)) + "\n[CWE-89] SonBulgu - CVSS 9.8 - düzelt");
                for (int i = 0; i < 40; i++)
                    inputs.Add(string.Join("\n", Enumerable.Range(0, rnd.Next(1, 400)).Select(k => rnd.Next(3) == 0 ? "[CWE-1] x - CVSS 5.0" : (rnd.Next(2) == 0 ? "return a;" : new string('q', rnd.Next(1, 700))))));
                foreach (string raw in inputs)
                {
                    NormalizedSecurityReport n = SecurityReportNormalizer.Normalize(raw);
                    True(n.Text.Length <= SecurityPolicy.MaxReviewerInputChars, "uzunluk " + n.Text.Length);
                    if (!n.Ok) Eq(0, n.Text.Length, "başarısızsa metin boş");
                }
                NormalizedSecurityReport last = SecurityReportNormalizer.Normalize(inputs[4]);
                True(last.Ok && last.Text.Contains("[CWE-89] SonBulgu") && last.Truncated, "bulgu satırı kırpmada korunmalı: Ok=" + last.Ok);
                True(SecurityReportNormalizer.Normalize(inputs[0], 500).Text.Length <= 500, "özel sınır 500");
            });
            T("Normalizer #10: boş / yalnızca koddan oluşan yanıt => başarısız (sessiz 'bulgu yok' yok)", () =>
            {
                True(!SecurityReportNormalizer.Normalize("").Ok, "boş");
                True(!SecurityReportNormalizer.Normalize("   \n  ").Ok, "boşluk");
                True(!SecurityReportNormalizer.Normalize(null).Ok, "null");
                True(!SecurityReportNormalizer.Normalize("```csharp\nclass A {}\n```\n```sql\nSELECT 1;\n```").Ok, "yalnızca kod");
            });
            T("Orkestrasyon: Reviewer'a giden girdi <= 4.000 karakter ve kod içermez (SAST bulguları korunur)", () =>
            {
                string huge = "```csharp\n" + string.Join("\n", Enumerable.Range(0, 800).Select(i => "public int P" + i + " { get; set; }")) + "\n```\n```sql\nCREATE TABLE Users (Id INT);\n```\n" +
                              "[CWE-89] Repo - CVSS 9.8 - parametreli sorgu\n" + string.Join("\n", Enumerable.Range(0, 600).Select(i => "Uzun açıklama " + i + " " + new string('d', 80)));
                var rev = new FakeAgent("PASS");
                PipelineResult p = Run(new FakeAgent(SqliCode), new FakeAgent(huge), rev);
                True(rev.Inputs.Count >= 1, "Reviewer çağrılmalı");
                foreach (string input in rev.Inputs)
                {
                    True(input.Length <= SecurityPolicy.MaxReviewerInputChars, "Reviewer girdisi " + input.Length);
                    True(!input.Contains("CREATE TABLE") && !input.Contains("public int P1"), "kod Reviewer girdisinde olmamalı");
                    True(input.Contains("[CWE-89]"), "bulgu satırı korunmalı");
                }
                ScanResult direct = StaticVulnerabilityScanner.Scan(SqliCode);
                Eq(direct.Findings.Count, p.Attempts[0].Scan!.Findings.Count, "SAST bulgu sayısı değişmemeli");
                Eq(direct.Findings[0].CweId, p.Attempts[0].Scan!.Findings[0].CweId, "SAST bulgusu değişmemeli");
                True(p.Attempts[0].SecurityReport.Length <= SecurityPolicy.MaxReviewerInputChars, "kayıtlı rapor da sınırlı");
            });
            T("Orkestrasyon #10: normalizasyon başarısız => ERROR, Reviewer çağrılmaz, dosya yazılmaz", () =>
            {
                foreach (string bad in new[] { "```csharp\nclass A {}\n```", "```csharp\nclass A {\n" + new string('x', 5000), "[CWE-1] x\n```sql\nSELECT 1;" })
                {
                    string dir = TempDir();
                    var rev = new FakeAgent("PASS");
                    PipelineResult p = Run(new FakeAgent(CleanCode), new FakeAgent(bad), rev);
                    Eq(GateStatus.Error, p.FinalDecision.Status, "nihai");
                    Eq(0, rev.Calls, "Reviewer çağrılmamalı");
                    True(string.IsNullOrEmpty(p.ApprovedCode), "onaylı kod boş");
                    True(!QualityPipeline.PublishIfApproved(p, dir).Written, "yazılmamalı");
                    Eq(0, Directory.GetFiles(dir).Length, "dizin boş");
                }
            });
            T("Orkestrasyon: bilgi kaybıyla özetlenen Security raporunda Reviewer PASS olsa da PASS verilmez", () =>
            {
                string dir = TempDir();
                string lossy = "[CWE-256] Auth - CVSS 7.5 - hash kullan\nreturn password;\nvar x = 1;";
                PipelineResult p = Run(new FakeAgent(CleanCode), new FakeAgent(lossy), new FakeAgent("PASS"));
                Eq(GateStatus.Error, p.FinalDecision.Status, "nihai");
                True(p.FinalDecision.Reasons.Any(r => r.Contains("[N2]")), "N2 gerekçesi");
                True(!QualityPipeline.PublishIfApproved(p, dir).Written, "yazılmamalı");
            });
            T("Orkestrasyon #12: normal temiz görev + kısa Security raporu => PASS, rapor değişmeden Reviewer'a gider, dosyalar yazılır", () =>
            {
                string dir = TempDir();
                var rev = new FakeAgent("KARAR: PASS");
                string shortReport = "SAST temiz, ek bulgu yok.";
                PipelineResult p = Run(new FakeAgent(CleanCode), new FakeAgent(shortReport), rev);
                Eq(GateStatus.Pass, p.FinalDecision.Status, string.Join(" | ", p.FinalDecision.Reasons));
                Eq(shortReport, rev.Inputs[0], "kısa rapor değiştirilmemeli");
                True(string.IsNullOrEmpty(p.Attempts[0].SecurityNormalizationNote), "normalizasyon notu olmamalı");
                True(QualityPipeline.PublishIfApproved(p, dir).Written, "yazılmalı");
            });
            T("Audit: normalizasyon notu raporda görünür", () =>
            {
                string dir = TempDir();
                string raw = "```csharp\nclass X {}\n```\n[CWE-89] Repo - CVSS 9.8 - düzelt";
                PipelineResult p = Run(new FakeAgent(SqliCode), new FakeAgent(raw), new FakeAgent("FAIL"));
                FileGenerator.SaveAuditReport("t", p, QualityPipeline.PublishIfApproved(p, dir), dir);
                True(File.ReadAllText(Path.Combine(dir, "Security_Audit_Report.md")).Contains("Security raporu normalizasyonu"), "not satırı");
            });

            // ================= YENİ: ifade (statement) düzeyi CWE-256 kapsaması =================
            // Başlık satırı (metot imzası) hariç, CWE-256/916 bulgularının kod parçaları
            List<string> Uses(string code) => StaticVulnerabilityScanner.Scan(code).Findings
                .Where(f => f.CweId == "CWE-256" || f.CweId == "CWE-916")
                .Select(f => f.Snippet)
                .Where(sn => !System.Text.RegularExpressions.Regex.IsMatch(sn.Trim(), @"^(?:public|private|protected|internal|static)\b[^=;]*\)\s*$"))
                .ToList();
            int AllPw(string code) => StaticVulnerabilityScanner.Scan(code).Findings.Count(f => f.CweId == "CWE-256" || f.CweId == "CWE-916");
            string M(string body) => Wrap("    public void Op(string password, string newPassword, string confirmPassword, bool useHash, string plain, string stored)\n    {\n" + body + "\n    }");
            string J(params string[] lines) => string.Join("\n", lines.Select(l => "        " + l));
            string Body2(string header, params string[] lines) => "    " + header + "\n    {\n" + J(lines) + "\n    }";

            // ---- KIRMIZI testler (mevcut tarayıcıda başarısız olmalı) ----
            T("STMT-R1: aynı metotta güvenli hash + ayrı düz metin atama => düz metin satırı CWE-256", () =>
            {
                string code = M(J("var hash = BCrypt.Net.BCrypt.HashPassword(password);", "this.plain = password;"));
                List<string> u = Uses(code);
                True(u.Any(x => x.Contains("this.plain = password")), "düz metin satırı bulunmalı: " + string.Join(" | ", u));
                True(!u.Any(x => x.Contains("HashPassword")), "hash satırı bulgu olmamalı: " + string.Join(" | ", u));
                ScanResult s = StaticVulnerabilityScanner.Scan(code);
                Eq(GateStatus.Fail, SecurityGate.Decide(s, true, ReviewerVerdict.Pass, code).Status, "kapı FAIL");
            });
            T("STMT-R2a: aynı ifadede güvenli hash sonucu + ayrı düz metin parola argümanı", () =>
            {
                string code = M(J("Save(BCrypt.Net.BCrypt.HashPassword(password), password);"));
                True(Uses(code).Any(x => x.Contains("Save(")), "ifade bulgu olmalı: " + string.Join(" | ", Uses(code)));
            });
            T("STMT-R2b: aynı ifadede hash + ':' + düz metin parola birleştirme", () =>
            {
                string code = M(J("this.pair = BCrypt.Net.BCrypt.HashPassword(password) + \":\" + password;"));
                True(Uses(code).Any(x => x.Contains("this.pair")), "ifade bulgu olmalı: " + string.Join(" | ", Uses(code)));
            });
            T("STMT-R2c: nesne başlatıcıda PasswordHash=hash(...), Password=password", () =>
            {
                string code = M(J("var u = new User { PasswordHash = BCrypt.Net.BCrypt.HashPassword(password), Password = password };"));
                True(Uses(code).Any(x => x.Contains("Password = password")), "ifade bulgu olmalı: " + string.Join(" | ", Uses(code)));
            });
            T("STMT-R3a: KDF yalnızca if dalında, diğer dalda düz metin saklama", () =>
            {
                string code = M(J("if (useHash)", "{", "    this.h = BCrypt.Net.BCrypt.HashPassword(password);", "}", "else", "{", "    this.stored = password;", "}"));
                List<string> u = Uses(code);
                True(u.Any(x => x.Contains("this.stored = password")), "else dalı bulgu olmalı: " + string.Join(" | ", u));
                True(!u.Any(x => x.Contains("HashPassword")), "if dalı bulgu olmamalı: " + string.Join(" | ", u));
            });
            T("STMT-R3b: süslü parantezsiz else dalında düz metin saklama", () =>
            {
                string code = M(J("if (useHash) this.h = BCrypt.Net.BCrypt.HashPassword(password);", "else this.stored = password;"));
                True(Uses(code).Any(x => x.Contains("this.stored = password")), "else bulgu olmalı: " + string.Join(" | ", Uses(code)));
            });
            T("STMT-R4: KDF sonucu birden çok ara değişkenden geçse de araya karışan düz metin atama yakalanır", () =>
            {
                string code = M(J("var kdf = new Rfc2898DeriveBytes(password, new byte[16], 100000, HashAlgorithmName.SHA256);",
                                  "var raw = kdf.GetBytes(32);", "var b64 = Convert.ToBase64String(raw);", "this.PasswordHash = b64;", "this.plain = password;"));
                List<string> u = Uses(code);
                Eq(1, u.Count, "yalnızca düz metin satırı: " + string.Join(" | ", u));
                True(u[0].Contains("this.plain = password"), "doğru satır: " + u[0]);
            });
            T("STMT-R5: BCrypt.Verify var ama ayrı düz metin parola karşılaştırması", () =>
            {
                string code = Wrap("    public bool Login(string password, string stored, string plain)\n    {\n" +
                                   J("var ok = BCrypt.Net.BCrypt.Verify(password, stored);", "return password == plain;") + "\n    }");
                List<string> u = Uses(code);
                True(u.Any(x => x.Contains("return password == plain")), "karşılaştırma bulgu olmalı: " + string.Join(" | ", u));
                True(!u.Any(x => x.Contains("Verify")), "Verify satırı bulgu olmamalı: " + string.Join(" | ", u));
            });
            T("STMT-R6: ScryptEncoder.Encode kullanılırken başka düz metin parola saklanır", () =>
            {
                string code = M(J("var enc = new ScryptEncoder();", "this.h = enc.Encode(password);", "this.stored = newPassword;"));
                List<string> u = Uses(code);
                True(u.Any(x => x.Contains("this.stored = newPassword")), "bulgu olmalı: " + string.Join(" | ", u));
                True(!u.Any(x => x.Contains("enc.Encode")), "Encode satırı bulgu olmamalı: " + string.Join(" | ", u));
            });
            T("STMT-R7: yerel KDF yardımcı metodu çağrısı + aynı metotta düz metin saklama", () =>
            {
                string code = Wrap(
                    "    static string HashIt(string password)\n    {\n        return Convert.ToBase64String(new Rfc2898DeriveBytes(password, new byte[16], 100000).GetBytes(32));\n    }\n" +
                    "    public void Register(string password)\n    {\n" + J("this.h = HashIt(password);", "this.plain = password;") + "\n    }");
                List<string> u = Uses(code);
                True(u.Any(x => x.Contains("this.plain = password")), "bulgu olmalı: " + string.Join(" | ", u));
                True(!u.Any(x => x.Contains("HashIt(password)")), "yardımcı çağrısı bulgu olmamalı: " + string.Join(" | ", u));
            });
            T("STMT-R8: bastırma daraltması — doğrulama/null/uzunluk ifadesi düz metin saklama içeriyorsa yok sayılmaz", () =>
            {
                string[] bad =
                {
                    "if (password.Length < 8) this.plain = password;",
                    "if (password != null) this.plain = password;",
                    "if (password == plain) { this.ok = true; }",
                    "if (password == confirmPassword) this.plain = confirmPassword;",
                    "this.plain = password; password = null;",
                    "this.len = password.Length; this.copy = password;",
                    "return password.Length > 0 ? password : null;",
                    "if (string.IsNullOrEmpty(password)) { return; } this.plain = password;"
                };
                foreach (string stmt in bad)
                {
                    string code = M(J("this.h = BCrypt.Net.BCrypt.HashPassword(password);", stmt));
                    True(Uses(code).Count >= 1, "bulgu olmalı: '" + stmt + "'");
                }
            });
            T("STMT-R9: aynı metotta SHA-256 ile hash'lenmiş parola, BCrypt varlığıyla aklanmaz", () =>
            {
                string code = M(J("var weak = SHA256.HashData(Encoding.UTF8.GetBytes(password));", "this.h = BCrypt.Net.BCrypt.HashPassword(password);"));
                List<string> u = Uses(code);
                True(u.Any(x => x.Contains("SHA256.HashData")), "SHA satırı bulgu olmalı: " + string.Join(" | ", u));
            });
            T("STMT-R10: parola kopyalanıp düz metin saklanır (KDF yok) => kopya satırı yakalanır", () =>
            {
                string code = M(J("var copy = password;", "this.plain = copy;"));
                True(Uses(code).Any(x => x.Contains("var copy = password")), "kopya satırı bulgu olmalı: " + string.Join(" | ", Uses(code)));
            });

            // ---- KORUMA testleri (geçerli kod: yanlış pozitif olmamalı; düzeltme öncesi ve sonrası geçmeli) ----
            T("STMT-G1: geçerli PBKDF2 (çok adımlı, ara byte[] değişkenli) => bulgu yok", () =>
            {
                string code = M(J("byte[] pwBytes = Encoding.UTF8.GetBytes(password);", "var salt = new byte[16];", "RandomNumberGenerator.Fill(salt);",
                                  "using var kdf = new Rfc2898DeriveBytes(pwBytes, salt, 100000, HashAlgorithmName.SHA256);", "var key = kdf.GetBytes(32);",
                                  "this.PasswordHash = Convert.ToBase64String(key);"));
                Eq(0, AllPw(code), "PBKDF2 çok adımlı");
                string stat = M(J("this.h = Convert.ToBase64String(Rfc2898DeriveBytes.Pbkdf2(password, new byte[16], 100000, HashAlgorithmName.SHA256, 32));"));
                Eq(0, AllPw(stat), "Rfc2898DeriveBytes.Pbkdf2");
                string pepper = M(J("var salted = password + this.pepper;", "var bytes = Encoding.UTF8.GetBytes(salted);",
                                    "this.h = Convert.ToBase64String(new Rfc2898DeriveBytes(bytes, new byte[16], 100000, HashAlgorithmName.SHA256).GetBytes(32));"));
                Eq(0, AllPw(pepper), "pepper zinciri");
            });
            T("STMT-G2: geçerli BCrypt (HashPassword + Verify + GenerateSalt) => bulgu yok", () =>
            {
                string reg = M(J("var salt = BCrypt.Net.BCrypt.GenerateSalt(12);", "var passwordHash = BCrypt.Net.BCrypt.HashPassword(password, salt);",
                                 "var user = new User { Name = \"x\", PasswordHash = passwordHash };"));
                Eq(0, AllPw(reg), "Register");
                string login = Wrap("    public bool Login(string password, string stored)\n    {\n" + J("return BCrypt.Net.BCrypt.Verify(password, stored);") + "\n    }");
                Eq(0, AllPw(login), "Login");
            });
            T("STMT-G3: geçerli PasswordHasher<T> (HashPassword + VerifyHashedPassword) => bulgu yok", () =>
            {
                string code = M(J("var hasher = new PasswordHasher<User>();", "this.h = hasher.HashPassword(user, password);",
                                  "var r = hasher.VerifyHashedPassword(user, stored, password);"));
                Eq(0, AllPw(code), "PasswordHasher");
            });
            T("STMT-G4: geçerli Argon2id => bulgu yok", () =>
            {
                string code = M(J("var a = new Argon2id(Encoding.UTF8.GetBytes(password));", "a.Salt = new byte[16];", "var bytes = a.GetBytes(32);",
                                  "this.PasswordHash = Convert.ToBase64String(bytes);"));
                Eq(0, AllPw(code), "Argon2id");
            });
            T("STMT-G5: geçerli ScryptEncoder.Encode/Compare => bulgu yok", () =>
            {
                string code = M(J("var enc = new ScryptEncoder();", "this.h = enc.Encode(password);", "var ok = enc.Compare(password, stored);"));
                Eq(0, AllPw(code), "ScryptEncoder");
            });
            T("STMT-G6: yerel KDF yardımcı metodu (mevcut senaryo) + doğrulama => bulgu yok", () =>
            {
                string code = Wrap(
                    "    static string HashIt(string password)\n    {\n        return Convert.ToBase64String(new Rfc2898DeriveBytes(password, new byte[16], 100000).GetBytes(32));\n    }\n" +
                    "    public void Register(string password, string confirmPassword)\n    {\n" +
                    J("if (string.IsNullOrWhiteSpace(password)) throw new ArgumentException(\"x\", nameof(password));",
                      "if (password.Length < 8) throw new ArgumentException(\"kısa\");",
                      "if (password != confirmPassword) throw new ArgumentException(\"eşleşmiyor\");",
                      "this.h = HashIt(password);", "password = null;") + "\n    }");
                Eq(0, AllPw(code), "yerel yardımcı + doğrulama");
            });
            T("STMT-G7: dar muafiyetler — null/Length/IsNullOrEmpty/confirm karşılaştırma/temizleme tek başına bulgu üretmez (KDF'li metot)", () =>
            {
                string code = M(J("if (password == null) throw new ArgumentNullException(nameof(password));",
                                  "if (password.Length < 8 || password.Length > 64) throw new ArgumentException(\"uzunluk\");",
                                  "if (password != confirmPassword) throw new ArgumentException(\"eşleşmiyor\");",
                                  "this.h = BCrypt.Net.BCrypt.HashPassword(password);", "password = string.Empty;", "newPassword = null;"));
                Eq(0, AllPw(code), "doğrulama + temizleme");
            });
            T("STMT-G8: KDF içermeyen metotta tüm düz metin kullanımlar yine raporlanır (mevcut davranış korunur)", () =>
            {
                string code = M(J("this.a = password;", "if (password.Length < 8) { return; }", "this.b = newPassword;"));
                True(Uses(code).Count >= 2, "KDF'siz metot: " + string.Join(" | ", Uses(code)));
            });

            T("STMT-G9: KDF sonucu (ara değişken) parola-adlı hedefe atanır => bulgu yok; düz metin atanırsa bulgu", () =>
            {
                string ok = M(J("var hashed = BCrypt.Net.BCrypt.HashPassword(password);", "user.Password = hashed;"));
                Eq(0, AllPw(ok), "KDF sonucu atama");
                string bad = M(J("var hashed = BCrypt.Net.BCrypt.HashPassword(password);", "user.Password = plain;"));
                True(Uses(bad).Any(x => x.Contains("user.Password = plain")), "düz metin atama: " + string.Join(" | ", Uses(bad)));
            });
            T("STMT-R11: parola-adlı hedefe KDF dışı değer atanır (sol taraf tek başına aklanmaz)", () =>
            {
                string code = M(J("this.h = BCrypt.Net.BCrypt.HashPassword(password);", "user.Password = GetInput();"));
                True(Uses(code).Any(x => x.Contains("user.Password = GetInput()")), "bulgu olmalı: " + string.Join(" | ", Uses(code)));
            });

            T("STMT-G10: using (...) baş kısmında KDF + sonuç parola-adlı hedefe atanır => bulgu yok; gövdede düz metin varsa bulgu", () =>
            {
                string ok = M(J("byte[] pwBytes = Encoding.UTF8.GetBytes(password);", "using (var kdf = new Rfc2898DeriveBytes(pwBytes, new byte[16], 100000, HashAlgorithmName.SHA256))",
                                "{", "    var key = kdf.GetBytes(32);", "    user.Password = Convert.ToBase64String(key);", "}"));
                Eq(0, AllPw(ok), "using(...) PBKDF2");
                string bad = M(J("using (var kdf = new Rfc2898DeriveBytes(password, new byte[16], 100000, HashAlgorithmName.SHA256))",
                                 "{", "    user.Password = Convert.ToBase64String(kdf.GetBytes(32));", "    this.plain = password;", "}"));
                List<string> u = Uses(bad);
                Eq(1, u.Count, "yalnızca düz metin satırı: " + string.Join(" | ", u));
                True(u[0].Contains("this.plain = password"), "doğru satır: " + u[0]);
            });
            T("STMT-G11: nesne başlatıcıda parola-adlı özelliğe KDF sonucu atanır (Name önce, Password sonra) => bulgu yok", () =>
            {
                string ok = M(J("var hashed = BCrypt.Net.BCrypt.HashPassword(password);", "var u = new User { Name = \"x\", Password = hashed };"));
                Eq(0, AllPw(ok), "başlatıcı KDF sonucu");
                string bad = M(J("var hashed = BCrypt.Net.BCrypt.HashPassword(password);", "var u = new User { Name = \"x\", Password = plain };"));
                True(Uses(bad).Any(x => x.Contains("Password = plain")), "başlatıcı düz metin: " + string.Join(" | ", Uses(bad)));
            });
            T("STMT-G12: parola-adlı yerel ara değişken (pwdBytes) KDF'ye girer => bulgu yok; aynı değişken düz metin saklanmaz", () =>
            {
                string ok = M(J("var pwdBytes = Encoding.UTF8.GetBytes(password);",
                                "this.h = Convert.ToBase64String(new Rfc2898DeriveBytes(pwdBytes, new byte[16], 100000, HashAlgorithmName.SHA256).GetBytes(32));"));
                Eq(0, AllPw(ok), "pwdBytes");
                string bad = M(J("var pwdBytes = Encoding.UTF8.GetBytes(password);",
                                 "this.h = Convert.ToBase64String(new Rfc2898DeriveBytes(pwdBytes, new byte[16], 100000, HashAlgorithmName.SHA256).GetBytes(32));",
                                 "this.plainBytes = pwdBytes;"));
                True(Uses(bad).Any(x => x.Contains("this.plainBytes = pwdBytes")), "pwdBytes düz metin saklama: " + string.Join(" | ", Uses(bad)));
            });

            // ---- Takma ad (alias) ve isim güveni testleri ----
            T("STMT-A1: copy=password; HashPassword(copy); this.plain=copy => FAIL (hem kopya hem sızıntı satırı bulgu)", () =>
            {
                string code = M(J("var copy = password;", "var h = BCrypt.Net.BCrypt.HashPassword(copy);", "this.plain = copy;"));
                ScanResult s = StaticVulnerabilityScanner.Scan(code);
                List<string> u = Uses(code);
                True(u.Any(x => x.Contains("this.plain = copy")), "sızıntı satırı bulgu olmalı: " + string.Join(" | ", u));
                True(u.Any(x => x.Contains("var copy = password")), "kopya satırı 'ara değişken' gerekçesiyle muaf olmamalı: " + string.Join(" | ", u));
                True(!u.Any(x => x.Contains("HashPassword(copy)")), "KDF satırı bulgu olmamalı: " + string.Join(" | ", u));
                Eq(GateStatus.Fail, SecurityGate.Decide(s, true, ReviewerVerdict.Pass, code).Status, "kapı FAIL");
            });
            T("STMT-A2: string passwordHash = password; => adında Hash olsa da düz metin aktarımı bulgusu", () =>
            {
                string code = M(J("string passwordHash = password;"));
                ScanResult s = StaticVulnerabilityScanner.Scan(code);
                True(Uses(code).Any(x => x.Contains("string passwordHash = password")), "bulgu olmalı: " + string.Join(" | ", Uses(code)));
                Eq(GateStatus.Fail, SecurityGate.Decide(s, true, ReviewerVerdict.Pass, code).Status, "kapı FAIL");
            });
            T("STMT-A3: hash adlı takma ad sonradan saklanır => saklama satırı da bulgu (isim güveni aliası aklamaz)", () =>
            {
                string code = M(J("string passwordHash = password;", "this.stored = passwordHash;"));
                List<string> u = Uses(code);
                True(u.Any(x => x.Contains("string passwordHash = password")), "atama satırı: " + string.Join(" | ", u));
                True(u.Any(x => x.Contains("this.stored = passwordHash")), "saklama satırı: " + string.Join(" | ", u));
            });
            T("STMT-A4: takma ad zinciri (a=password; b=a; saklama) yakalanır", () =>
            {
                string code = M(J("var a = password;", "var b = a;", "this.plain = b;"));
                True(Uses(code).Any(x => x.Contains("this.plain = b")), "zincir sonu: " + string.Join(" | ", Uses(code)));
            });
            T("STMT-A5: [koruma] takma ad yalnızca KDF'ye girerse / .Length ile kullanılırsa bulgu yok", () =>
            {
                Eq(0, AllPw(M(J("var copy = password;", "var h = BCrypt.Net.BCrypt.HashPassword(copy);"))), "copy -> KDF");
                Eq(0, AllPw(M(J("var copy = password;", "if (copy.Length < 8) { throw new ArgumentException(\"k\"); }", "var h = BCrypt.Net.BCrypt.HashPassword(copy);"))), "copy.Length + KDF");
                Eq(0, AllPw(M(J("var trimmed = password.Trim();", "var bytes = Encoding.UTF8.GetBytes(trimmed);",
                                "this.h = Convert.ToBase64String(new Rfc2898DeriveBytes(bytes, new byte[16], 100000, HashAlgorithmName.SHA256).GetBytes(32));"))), "çok adımlı zincir");
            });
            T("STMT-A6: KDF'ye giren takma adın kopyası düz metin saklanırsa asıl kopya satırı da muaf olmaz", () =>
            {
                string code = M(J("var a = password;", "var b = a;", "var h = BCrypt.Net.BCrypt.HashPassword(a);", "this.plain = b;"));
                List<string> u = Uses(code);
                True(u.Any(x => x.Contains("this.plain = b")), "sızıntı: " + string.Join(" | ", u));
                True(u.Any(x => x.Contains("var a = password")), "kaynak kopya satırı: " + string.Join(" | ", u));
                True(!u.Any(x => x.Contains("HashPassword(a)")), "KDF satırı temiz: " + string.Join(" | ", u));
            });
            T("STMT-LIM2: [BİLİNEN SINIRLAMA] isim güveni: hash adlı hedefe parola tanımlayıcısı taşımayan kaynak atanırsa görülmez", () =>
            {
                string code = M(J("this.PasswordHash = GetInput();"));
                Eq(0, Uses(code).Count, "ifadede düz metin parola tanımlayıcısı yok; yalnızca hash adlı hedef var. Tarayıcı kaynağın ne olduğunu bilemez");
            });

            // ================= FINAL HARDENING =================
            const string KdfLine = "this.Other = BCrypt.Net.BCrypt.HashPassword(password);";
            // Metotta ayrıca güvenli bir KDF satırı bulunur: imza muaf olur, FAIL yalnızca gerçek sızıntı satırından gelebilir
            string MK(params string[] lines) => M(J(new[] { KdfLine }.Concat(lines).ToArray()));
            GateStatus GateOf(string code) => SecurityGate.Decide(StaticVulnerabilityScanner.Scan(code), true, ReviewerVerdict.Pass, code).Status;
            string Show(string code) => string.Join(" | ", Uses(code));

            // ---- Aşama A: string interpolation ----
            T("FIN-A1: $\"{password}\" alana atanır => CWE-256 + FAIL", () =>
            {
                string code = MK("this.plain = $\"{password}\";");
                True(Uses(code).Any(x => x.Contains("this.plain = $")), "interpolasyon deliği analiz edilmeli: " + Show(code));
                Eq(GateStatus.Fail, GateOf(code), "kapı");
            });
            T("FIN-A2: _logger.LogInformation($\"login pw={password}\") => CWE-256 + FAIL", () =>
            {
                string code = MK("_logger.LogInformation($\"login pw={password}\");");
                True(Uses(code).Any(x => x.Contains("LogInformation")), "log satırı: " + Show(code));
                Eq(GateStatus.Fail, GateOf(code), "kapı");
            });
            T("FIN-A3: verbatim interpolasyon $@ ve @$ delikleri analiz edilir", () =>
            {
                True(Uses(MK("this.a = $@\"pw={password}\";")).Any(x => x.Contains("this.a")), "$@: " + Show(MK("this.a = $@\"pw={password}\";")));
                True(Uses(MK("this.b = @$\"pw={password}\";")).Any(x => x.Contains("this.b")), "@$: " + Show(MK("this.b = @$\"pw={password}\";")));
            });
            T("FIN-A4: [koruma] normal/verbatim string, char ve {{ }} kaçışı içindeki metin kod sayılmaz", () =>
            {
                Eq(0, AllPw(MK("var s = \"{password}\";", "var t = @\"x \"\"password\"\" y\";", "char c = '{';", "var u = $\"{{password}}\";")), "maskeleme korunmalı");
            });
            T("FIN-A5: delik içinde iç içe string; sonraki metodun kapsamı bozulmaz", () =>
            {
                string code = Wrap(Body2("public void A(string password, bool ok)", KdfLine, "this.x = $\"{(ok ? \"a\" : password)}\";") + "\n" +
                                   Body2("public void B(string password)", KdfLine, "if (password.Length > 0) { this.n = $\"{{ {password.Length} }}\"; }", "this.y = password;"));
                List<string> u = Uses(code);
                True(u.Any(x => x.Contains("this.x = $")), "iç içe string'li delik: " + Show(code));
                True(u.Any(x => x.Contains("this.y = password")), "sonraki metot analiz edilmeli: " + Show(code));
                True(!u.Any(x => x.Contains("this.n = $")), "Length deliği bulgu olmamalı: " + Show(code));
            });

            // ---- Aşama B: KDF argüman aralığı ----
            T("FIN-B1: HashPassword(Persist(password)) => parola KDF'den önce başka yere gider: CWE-256 + FAIL", () =>
            {
                string code = MK("this.h = BCrypt.Net.BCrypt.HashPassword(Persist(password));");
                True(Uses(code).Any(x => x.Contains("Persist(password)")), "iç içe çağrı: " + Show(code));
                Eq(GateStatus.Fail, GateOf(code), "kapı");
            });
            T("FIN-B2: HashPassword(this.plain = password) => argüman içinde atama: CWE-256 + FAIL", () =>
            {
                string code = MK("this.h = BCrypt.Net.BCrypt.HashPassword(this.plain = password);");
                True(Uses(code).Any(x => x.Contains("this.plain = password")), "argüman içi atama: " + Show(code));
                Eq(GateStatus.Fail, GateOf(code), "kapı");
            });
            T("FIN-B3: alias KDF içinde başka çağrıya sarılır: HashPassword(Log(copy)) => sızıntı", () =>
            {
                string code = MK("var copy = password;", "this.h = BCrypt.Net.BCrypt.HashPassword(Log(copy));");
                True(Uses(code).Any(x => x.Contains("Log(copy)")), "alias iç içe çağrı: " + Show(code));
            });
            T("FIN-B4: [koruma] KDF içinde saf dönüşümler (GetBytes, Trim, Normalize, birleştirme, isimli argüman, cast) güvenli", () =>
            {
                Eq(0, AllPw(MK("var a = new Argon2id(Encoding.UTF8.GetBytes(password.Trim()));")), "Argon2id(GetBytes(Trim))");
                Eq(0, AllPw(MK("this.h = BCrypt.Net.BCrypt.HashPassword(password.Normalize() + this.pepper, workFactor: 12);")), "Normalize + pepper + isimli");
                Eq(0, AllPw(MK("this.h = Convert.ToBase64String(Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes((string)password), salt, 100000, HashAlgorithmName.SHA256, 32));")), "Pbkdf2 + cast");
                Eq(0, AllPw(MK("var ok = BCrypt.Net.BCrypt.Verify(password, user.PasswordHash);")), "Verify");
            });

            // ---- Aşama C: expression-bodied üyeler / class düzeyi ----
            T("FIN-C1: public void SetPasswordHash(string password) => this.PasswordHash = password; => CWE-256 + FAIL", () =>
            {
                string code = Wrap("    public void SetPasswordHash(string password) => this.PasswordHash = password;");
                True(StaticVulnerabilityScanner.Scan(code).Findings.Any(f => f.CweId == "CWE-256" && f.Snippet.Contains("=> this.PasswordHash = password")), "expression-bodied: " + StaticVulnerabilityScanner.Scan(code).ToConsoleText());
                Eq(GateStatus.Fail, GateOf(code), "kapı");
            });
            T("FIN-C2: satırda 'salt' geçen expression-bodied düz metin kaydı => CWE-256", () =>
            {
                string code = Wrap("    public void Save(string password) => _db.Save(password, this.salt);");
                True(StaticVulnerabilityScanner.Scan(code).Findings.Any(f => f.CweId == "CWE-256"), "salt satırı: " + StaticVulnerabilityScanner.Scan(code).ToConsoleText());
            });
            T("FIN-C3: aynı satırda hash adlı ve düz metin alan => düz metin alan raporlanır", () =>
            {
                string code = Wrap("    private string _passwordHash, _plainPassword;");
                True(StaticVulnerabilityScanner.Scan(code).Findings.Any(f => f.CweId == "CWE-256"), "class düzeyi token: " + StaticVulnerabilityScanner.Scan(code).ToConsoleText());
            });
            T("FIN-C4: [koruma] KDF döndüren expression-bodied üye ve hash özelliği temiz", () =>
            {
                string code = Wrap("    public string PasswordHash { get; set; } = string.Empty;\n    private readonly IPasswordHasher<User> _hasher;\n" +
                                   "    public string Hash(string password) => BCrypt.Net.BCrypt.HashPassword(password);\n" +
                                   "    public bool Check(string password, string h) => BCrypt.Net.BCrypt.Verify(password, h);");
                Eq(0, AllPw(code), "KDF'li expression-bodied: " + StaticVulnerabilityScanner.Scan(code).ToConsoleText());
            });

            // ---- Aşama D: KDF API doğruluğu ----
            string Cs(string cs) => "```csharp\n" + cs + "\n```\n```sql\nCREATE TABLE U (Id INT);\n```";
            T("FIN-D1: Weak.Hash ile Strong.Hash aynı ad; w.Hash(password) güvenli sayılmaz", () =>
            {
                string code = Cs("public class Strong\n{\n    public string Hash(string password)\n    {\n        return BCrypt.Net.BCrypt.HashPassword(password);\n    }\n}\n" +
                                 "public class Weak\n{\n    public string Hash(string s)\n    {\n        return s;\n    }\n}\n" +
                                 "public class Svc\n{\n    public void Op(string password)\n    {\n        var w = new Weak();\n        this.PasswordHash = w.Hash(password);\n    }\n}");
                True(Uses(code).Any(x => x.Contains("w.Hash(password)")), "ad çakışması: " + Show(code));
                Eq(GateStatus.Fail, GateOf(code), "kapı");
            });
            T("FIN-D2: ScryptEncoder kapsamdayken HtmlEncoder.Default.Encode(password) KDF değildir", () =>
            {
                string code = MK("var enc = new ScryptEncoder();", "this.h = enc.Encode(password);", "this.plain = HtmlEncoder.Default.Encode(password);");
                List<string> u = Uses(code);
                True(u.Any(x => x.Contains("HtmlEncoder")), "HtmlEncoder: " + Show(code));
                True(!u.Any(x => x.Contains("enc.Encode")), "gerçek ScryptEncoder temiz: " + Show(code));
            });
            T("FIN-D3: PasswordHasher<T> kodda varken ilgisiz alıcının .HashPassword( çağrısı KDF değildir", () =>
            {
                string code = Wrap("    private IPasswordHasher<User> _h;\n    private LegacyHasher _legacy;\n" + Body2("public void Op(string password)", "this.PasswordHash = _legacy.HashPassword(password);"));
                True(Uses(code).Any(x => x.Contains("_legacy.HashPassword")), "alıcı tipi: " + Show(code));
            });
            T("FIN-D4: KDF çağırıp düz metni döndüren yardımcı KDF sayılmaz", () =>
            {
                string code = Wrap(Body2("private string Hash(string p)", "var h = BCrypt.Net.BCrypt.HashPassword(p);", "return p;") + "\n" +
                                   Body2("public void Op(string password)", "this.PasswordHash = Hash(password);"));
                True(Uses(code).Any(x => x.Contains("this.PasswordHash = Hash(password)")), "yardımcı düz metin döndürüyor: " + Show(code));
            });
            T("FIN-D5: yerel sahte 'Rfc2898DeriveBytes' sınıfı tanımlıysa gerçek PBKDF2 sayılmaz", () =>
            {
                string code = Cs("public class Rfc2898DeriveBytes\n{\n    public Rfc2898DeriveBytes(string p, byte[] s, int i) { this.P = p; }\n    public string P;\n}\n" +
                                 "public class Svc\n{\n    public void Op(string password)\n    {\n        var k = new Rfc2898DeriveBytes(password, new byte[16], 100000);\n    }\n}");
                True(Uses(code).Any(x => x.Contains("new Rfc2898DeriveBytes(password")), "yerel sahte tip: " + Show(code));
            });
            T("FIN-D6: [koruma] gerçek API bağlamları temiz: alan/enjekte/yerel PasswordHasher, UserManager.PasswordHasher, ScryptEncoder alanı, statik ve arayüz üzerinden yerel KDF yardımcısı", () =>
            {
                Eq(0, AllPw(Wrap("    private readonly PasswordHasher<User> _hasher = new PasswordHasher<User>();\n" + Body2("public void Op(User user, string password)", "user.PasswordHash = _hasher.HashPassword(user, password);"))), "alan");
                Eq(0, AllPw(Wrap("    private readonly IPasswordHasher<User> _hasher;\n" + Body2("public Svc(IPasswordHasher<User> hasher)", "_hasher = hasher;") + "\n" +
                                 Body2("public bool Login(User user, string password)", "return _hasher.VerifyHashedPassword(user, user.PasswordHash, password) != 0;"))), "enjekte");
                Eq(0, AllPw(Wrap("    private readonly UserManager<User> _userManager;\n" + Body2("public void Op(User user, string password)", "user.PasswordHash = _userManager.PasswordHasher.HashPassword(user, password);"))), "UserManager.PasswordHasher");
                Eq(0, AllPw(Wrap("    private readonly ScryptEncoder _enc = new ScryptEncoder();\n" + Body2("public void Op(string password)", "this.PasswordHash = _enc.Encode(password);"))), "ScryptEncoder alanı");
                // arayüz/statik yardımcı senaryosu tip adı token'larına da bağlı olduğundan FIN-E5'e taşındı (beklenti aynı: 0 bulgu)
            });

            // ---- Aşama E: StoredHashName ve isimlendirme ----
            T("FIN-E1: unhashedPassword / plainPassword / rawPassword / clearPassword güvenli isim sayılmaz", () =>
            {
                foreach (string nm in new[] { "unhashedPassword", "plainPassword", "rawPassword", "clearPassword", "passwordUnhashed", "nonHashedPassword" })
                {
                    string code = Wrap(Body2("public void Set(string " + nm + ")", "this.Other = BCrypt.Net.BCrypt.HashPassword(" + nm + ");", "this.Stored = " + nm + ";"));
                    True(Uses(code).Any(x => x.Contains("this.Stored = " + nm)), nm + ": " + Show(code));
                    Eq(GateStatus.Fail, GateOf(code), nm + " kapı");
                }
            });
            T("FIN-E2: pw ve userPass güçlü parola adı: düz metin saklama => CWE-256 + FAIL", () =>
            {
                foreach (string nm in new[] { "pw", "userPass", "newPw", "pass" })
                {
                    string code = Wrap(Body2("public void Set(string " + nm + ")", "this.plain = " + nm + ";"));
                    True(Uses(code).Any(x => x.Contains("this.plain = " + nm)), nm + ": " + Show(code));
                }
            });
            T("FIN-E3: [koruma] bypass/passport/password tip adları ve API adları parola değeri sayılmaz", () =>
            {
                Eq(0, AllPw(MK("var r = PasswordVerificationResult.Success;", "var opts = new PasswordOptions();", "this.mode = bypassMode;", "this.doc = passport;", "this.passThroughFlag = true;", "this.k = spinCount;")), "tip/ilgisiz adlar");
            });
            T("FIN-E4: [koruma] IPasswordHasher<User>.VerifyHashedPassword sonucu PasswordVerificationResult ile karşılaştırılır", () =>
            {
                string code = Wrap("    private readonly IPasswordHasher<User> _hasher;\n" + Body2("public bool Login(User user, string password)",
                    "var r = _hasher.VerifyHashedPassword(user, user.PasswordHash, password);", "return r == PasswordVerificationResult.Success;"));
                Eq(0, AllPw(code), "PasswordVerificationResult: " + Show(code));
            });
            T("FIN-E5: [koruma] arayüz ve sınıf adında Password geçen KDF servisi temiz (FIN-D6'dan taşındı)", () =>
            {
                Eq(0, AllPw(Cs("public interface IPasswordService { string Hash(string password); }\npublic class PasswordService : IPasswordService\n{\n    public string Hash(string password) => BCrypt.Net.BCrypt.HashPassword(password);\n}\n" +
                               "public class Svc\n{\n    private readonly IPasswordService _ps;\n    public void Op(string password)\n    {\n        this.PasswordHash = _ps.Hash(password);\n        this.Other = PasswordService.Hash(password);\n    }\n}")), "arayüz + statik çağrı + expression-bodied yardımcı");
            });
            T("FIN-E6: secret / pin zayıf ad: kesin CWE-256 değil, engelleyici olmayan belirsizlik bulgusu", () =>
            {
                string code = Wrap(Body2("public void Set(string secret, string pin)", "this.s = secret;", "this.p = pin;"));
                ScanResult r = StaticVulnerabilityScanner.Scan(code);
                True(!r.Findings.Any(f => f.CweId == "CWE-256"), "zayıf ad kesin bulgu üretmemeli: " + r.ToConsoleText());
                True(r.Findings.Any(f => f.CweId == StaticVulnerabilityScanner.UncertainPasswordId && !f.IsBlocking && f.Snippet.Contains("this.s = secret")), "secret belirsizlik: " + r.ToConsoleText());
                True(r.Findings.Any(f => f.CweId == StaticVulnerabilityScanner.UncertainPasswordId && f.Snippet.Contains("this.p = pin")), "pin belirsizlik: " + r.ToConsoleText());
                Eq(GateStatus.Pass, GateOf(code), "belirsizlik kapıyı tek başına bozmaz");
            });

            // ---- Aşama F: alias tracking ----
            T("FIN-F1: bildirimsiz yerel alias (string copy; copy = password;) sonraki saklama satırı da raporlanır", () =>
            {
                string code = MK("string copy;", "copy = password;", "var h = BCrypt.Net.BCrypt.HashPassword(copy);", "this.PasswordHash = copy;");
                List<string> u = Uses(code);
                True(u.Any(x => x.Contains("this.PasswordHash = copy")), "saklama satırı: " + Show(code));
                True(u.Any(x => x.Contains("copy = password")), "kaynak satırı: " + Show(code));
                string code2 = MK("string c2;", "c2 = password;", "Persist(c2);");
                True(Uses(code2).Any(x => x.Contains("Persist(c2)")), "metoda gönderim: " + Show(code2));
            });
            T("FIN-F2: [koruma] alias null yapılır / bellekten silinir => bulgu yok", () =>
            {
                Eq(0, AllPw(MK("var copy = password.Trim();", "this.PasswordHash = BCrypt.Net.BCrypt.HashPassword(copy);", "copy = null;")), "copy = null");
                Eq(0, AllPw(MK("byte[] buf = Encoding.UTF8.GetBytes(password);", "this.PasswordHash = Convert.ToBase64String(Rfc2898DeriveBytes.Pbkdf2(buf, new byte[16], 100000, HashAlgorithmName.SHA256, 32));",
                               "CryptographicOperations.ZeroMemory(buf);", "Array.Clear(buf, 0, buf.Length);")), "ZeroMemory/Array.Clear");
            });
            T("FIN-F3: [koruma] alias doğrulamada (IsNullOrEmpty, confirm karşılaştırması, Length) => bulgu yok", () =>
            {
                Eq(0, AllPw(MK("var trimmed = password.Trim();", "if (string.IsNullOrEmpty(trimmed)) return;", "if (trimmed != confirmPassword) throw new ArgumentException(\"x\");",
                               "if (trimmed.Length < 8) return;", "this.PasswordHash = BCrypt.Net.BCrypt.HashPassword(trimmed);")), "alias doğrulama");
            });
            T("FIN-F4: alias'ın güvenli kullanımları başka satırdaki sızıntıyı aklamaz", () =>
            {
                string code = MK("var copy = password.Trim();", "if (string.IsNullOrEmpty(copy)) return;", "this.PasswordHash = BCrypt.Net.BCrypt.HashPassword(copy);", "copy = null;", "_log.Info(copy);");
                List<string> u = Uses(code);
                True(u.Any(x => x.Contains("_log.Info(copy)")), "log sızıntısı: " + Show(code));
                True(!u.Any(x => x.Contains("IsNullOrEmpty") || x.Contains("HashPassword")), "güvenli satırlar temiz: " + Show(code));
            });

            // ---- Aşama G: false positive ----
            T("FIN-G1: [koruma] ThrowIfNullOrEmpty/WhiteSpace/ThrowIfNull ve Count/Any/Distinct().Count() doğrulamaları bulgu üretmez", () =>
            {
                Eq(0, AllPw(MK("ArgumentException.ThrowIfNullOrEmpty(password);", "ArgumentException.ThrowIfNullOrWhiteSpace(password);", "ArgumentNullException.ThrowIfNull(password);", "ArgumentException.ThrowIfNull(password);")), "ThrowIf*");
                Eq(0, AllPw(MK("if (password.Count(char.IsDigit) < 1) throw new ArgumentException(\"rakam\");", "if (!password.Any(char.IsUpper)) return;", "if (password.Distinct().Count() < 4) return;")), "Count/Any/Distinct");
            });
            T("FIN-G2: [koruma] KDF'siz, yalnızca doğrulama yapan metot (IsStrong) bulgu üretmez", () =>
            {
                Eq(0, AllPw(Wrap(Body2("public bool IsStrong(string password)", "return password != null && password.Length >= 8 && password.Any(char.IsDigit);"))), "IsStrong");
            });
            T("FIN-G3: doğrulama + düz metin saklayan metot aklanmaz (imza muafiyeti kapanır)", () =>
            {
                string code = Wrap(Body2("public bool Check(string password)", "if (password.Length < 8) return false;", "this.last = password;", "return true;"));
                List<string> u = Uses(code);
                True(u.Any(x => x.Contains("this.last = password")), "saklama: " + Show(code));
            });
            T("FIN-G4: [koruma] tip bildirimi olan Identity API'leri (UserManager/SignInManager) parolayı kendisi hash'ler", () =>
            {
                string code = Wrap("    private readonly UserManager<AppUser> _userManager;\n    private readonly SignInManager<AppUser> _signInManager;\n" +
                    Body2("public async Task<bool> Register(AppUser user, string password, string oldPassword, string newPassword, string token)",
                          "var r1 = await _userManager.CreateAsync(user, password);", "var r2 = await _signInManager.PasswordSignInAsync(user.UserName, password, false, false);",
                          "var r3 = await _userManager.ChangePasswordAsync(user, oldPassword, newPassword);", "var r4 = await _userManager.CheckPasswordAsync(user, password);",
                          "var r5 = await _userManager.ResetPasswordAsync(user, token, newPassword);", "return r1.Succeeded;"));
                Eq(0, AllPw(code), "Identity: " + Show(code));
            });
            T("FIN-G5: Identity çağrısı varken ayrı loglama aklanmaz; tip kanıtı yoksa isimle güvenilmez", () =>
            {
                string code = Wrap("    private readonly UserManager<AppUser> _userManager;\n" + Body2("public async Task Register(AppUser user, string password)",
                    "var r = await _userManager.CreateAsync(user, password);", "_log.Info(password);"));
                List<string> u = Uses(code);
                True(u.Any(x => x.Contains("_log.Info(password)")), "log: " + Show(code));
                True(!u.Any(x => x.Contains("CreateAsync")), "CreateAsync temiz: " + Show(code));
                string noType = Wrap(Body2("public void Register(AppUser user, string password)", KdfLine, "var r = _userManager.CreateAsync(user, password).Result;"));
                True(Uses(noType).Any(x => x.Contains("CreateAsync")), "tipsiz alıcı: " + Show(noType));
            });
            T("FIN-G6: DTO/LoginRequest/positional record parola özelliği: kesin CWE-256 değil, engelleyici olmayan belirsizlik; varlık (User) kesin bulgu", () =>
            {
                string dto = Cs("public class LoginRequest\n{\n    public string Username { get; set; } = string.Empty;\n    public string Password { get; set; } = string.Empty;\n}\npublic record RegisterRequest(string Email, string Password);");
                ScanResult r = StaticVulnerabilityScanner.Scan(dto);
                True(!r.Findings.Any(f => f.CweId == "CWE-256"), "DTO kesin bulgu üretmemeli: " + r.ToConsoleText());
                Eq(2, r.Findings.Count(f => f.CweId == StaticVulnerabilityScanner.UncertainPasswordId && !f.IsBlocking), "iki belirsizlik: " + r.ToConsoleText());
                Eq(GateStatus.Pass, GateOf(dto), "DTO kapı");
                string entity = Cs("public class User\n{\n    public int Id { get; set; }\n    public string Password { get; set; } = string.Empty;\n}");
                True(StaticVulnerabilityScanner.Scan(entity).Findings.Any(f => f.CweId == "CWE-256"), "varlık düz metin parola: kesin bulgu");
                Eq(GateStatus.Fail, GateOf(entity), "varlık kapı");
            });

            // ---- Aşama H: belirsiz kaynak ----
            List<SastFinding> Unc(string code) => StaticVulnerabilityScanner.Scan(code).Findings.Where(f => f.CweId == StaticVulnerabilityScanner.UncertainPasswordId).ToList();
            T("FIN-H1: this.PasswordHash = GetInput(); => kesin CWE-256 değil, ayrı ve engelleyici olmayan belirsizlik bulgusu", () =>
            {
                foreach (string code in new[] { M(J("this.PasswordHash = GetInput();")), MK("this.PasswordHash = GetInput();") })
                {
                    True(Uses(code).Count == 0, "kesin bulgu olmamalı: " + Show(code));
                    List<SastFinding> u = Unc(code);
                    True(u.Any(f => f.Snippet.Contains("GetInput()") && !f.IsBlocking && f.Cvss < SecurityPolicy.BlockingCvssThreshold), "belirsizlik bulgusu: " + StaticVulnerabilityScanner.Scan(code).ToConsoleText());
                    Eq(GateStatus.Pass, GateOf(code), "SecurityGate kuralı değişmedi: belirsizlik tek başına engellemez");
                }
            });
            T("FIN-H2: hash adlı parametre hash alanına aktarılır => isim güveni yerine belirsizlik", () =>
            {
                string code = Wrap(Body2("public void Save(string passwordHash)", "this.PasswordHash = passwordHash;"));
                True(Unc(code).Any(f => f.Snippet.Contains("this.PasswordHash = passwordHash")), "belirsizlik: " + StaticVulnerabilityScanner.Scan(code).ToConsoleText());
            });
            T("FIN-H3: [koruma] kaynağı kanıtlı/sabit/salt atamalarında belirsizlik yok; düz metin kesin bulgu olarak kalır", () =>
            {
                Eq(0, Unc(MK("this.PasswordHash = BCrypt.Net.BCrypt.HashPassword(password);", "var h = BCrypt.Net.BCrypt.HashPassword(password);", "user.PasswordHash = h;",
                               "this.PasswordSalt = RandomNumberGenerator.GetBytes(16);", "this.PasswordHash = null;")).Count, "kanıtlı kaynaklar");
                string plain = MK("this.PasswordHash = password;");
                True(Uses(plain).Any(x => x.Contains("this.PasswordHash = password")), "kesin bulgu korunur");
                Eq(0, Unc(plain).Count, "kesin bulgu belirsizlik olarak düşürülmez");
            });

            T("FIN-G7: [koruma] servis tipli alan (PasswordService _passwords) parola değeri sayılmaz; string alan kesin bulgu kalır", () =>
            {
                Eq(0, AllPw(Wrap("    private readonly PasswordService _passwords = new PasswordService();\n    private IPasswordValidator _passwordValidator;")), "servis tipli alanlar");
                True(StaticVulnerabilityScanner.Scan(Wrap("    private string _passwords;")).Findings.Any(f => f.CweId == "CWE-256"), "string alan kesin bulgu");
            });

            // ---- Mutasyon kapatma testleri ----
            T("FIN-A6: [koruma] KDF argümanında interpolasyon (pepper) kapsamı/ifadeyi bölmez => bulgu yok", () =>
            {
                Eq(0, AllPw(MK("this.h = BCrypt.Net.BCrypt.HashPassword($\"{password}{this.pepper}\");")), "interpolasyonlu KDF girdisi");
            });
            T("FIN-D7: aynı ad iki tanım (biri KDF, biri düz metin) => alıcısız çağrı da güvenilmez", () =>
            {
                string code = Wrap("    private string Hash(string p) => BCrypt.Net.BCrypt.HashPassword(p);\n" + Body2("private string Hash(string p, bool fast)", "return p;") + "\n" +
                                   Body2("public void Op(string password)", "this.PasswordHash = Hash(password, true);"));
                True(Uses(code).Any(x => x.Contains("Hash(password, true)")), "belirsiz aşırı yükleme: " + Show(code));
            });
            T("FIN-D8: benzersiz KDF yardımcı adı ilgisiz tipte bir alıcıdan çağrılırsa güvenilmez", () =>
            {
                string code = Cs("public class Strong\n{\n    public string Hash(string password) => BCrypt.Net.BCrypt.HashPassword(password);\n}\n" +
                                 "public class Svc\n{\n    private ThirdPartyClient _client;\n    public void Op(string password)\n    {\n        this.PasswordHash = _client.Hash(password);\n    }\n}");
                True(Uses(code).Any(x => x.Contains("_client.Hash(password)")), "ilgisiz alıcı: " + Show(code));
            });

            // ================= BUILD & CONSISTENCY VALIDATOR =================
            int LineIn(string devOut, string snippet)
            {
                string cs = CodeFenceParser.Parse(devOut).JoinKind("csharp");
                return cs.Replace("\r", string.Empty).Split('\n').ToList().FindIndex(l => l.Contains(snippet)) + 1;
            }
            string Diag(BuildValidationResult r) => string.Join(" | ", r.Diagnostics.Select(d => d.ToString()));

            T("BV-1: geçerli ve derlenebilir C# + uyumlu SQL => Passed, hata yok", () =>
            {
                BuildValidationResult r = BuildValidator.Validate(BvOut(BvCs, BvSql));
                Eq(BuildValidationStatus.Passed, r.Status, "durum: " + Diag(r));
                Eq(0, r.Diagnostics.Count(d => d.IsError), "hata: " + Diag(r));
            });
            T("BV-2: tanımlanmamış metot (CombineHashAndPassword) => CS0103, dosya ve satırla reddedilir", () =>
            {
                string bad = BvOut(BvCs.Replace("return Convert.ToBase64String(salt) + \":\" + Convert.ToBase64String(key);", "return CombineHashAndPassword(key, salt);"), BvSql);
                BuildValidationResult r = BuildValidator.Validate(bad);
                Eq(BuildValidationStatus.Failed, r.Status, "durum: " + Diag(r));
                BuildDiagnostic? d = r.Diagnostics.FirstOrDefault(x => x.Code == "CS0103");
                True(d != null, "CS0103 beklenir: " + Diag(r));
                Eq("Generated_Library.cs", d!.File, "dosya");
                Eq(LineIn(bad, "CombineHashAndPassword"), d.Line, "satır");
                True(d.Message.Contains("CombineHashAndPassword"), "mesaj: " + d.Message);
            });
            T("BV-3: yanlış constructor çağrısı (parametre isteyen sınıf parametresiz) => CS7036 ile reddedilir", () =>
            {
                string bad = BvOut(BvCs.Replace("new KdfServisi(100000)", "new KdfServisi()"), BvSql);
                BuildValidationResult r = BuildValidator.Validate(bad);
                Eq(BuildValidationStatus.Failed, r.Status, "durum: " + Diag(r));
                BuildDiagnostic? d = r.Diagnostics.FirstOrDefault(x => x.Code == "CS7036");
                True(d != null, "CS7036 beklenir: " + Diag(r));
                Eq(LineIn(bad, "new KdfServisi()"), d!.Line, "satır");
            });
            T("BV-4: eksik namespace/referans ve sözdizimi hataları yakalanır; yalnızca .NET BCL kullanılabilir", () =>
            {
                var cases = new[]
                {
                    ("BCrypt.Net (BCL dışı paket)", BvCs.Replace("Rfc2898DeriveBytes.Pbkdf2(sifre, salt, _iterasyon, HashAlgorithmName.SHA256, 32)", "System.Text.Encoding.UTF8.GetBytes(BCrypt.Net.BCrypt.HashPassword(sifre))"), new[] { "CS0103", "CS0246", "CS0234" }),
                    ("Microsoft.Data.SqlClient (BCL dışı)", "using Microsoft.Data.SqlClient;\n" + BvCs, new[] { "CS0234", "CS0246" }),
                    ("eksik using System.Security.Cryptography", BvCs.Replace("using System.Security.Cryptography;\n", ""), new[] { "CS0103", "CS0246" }),
                    // Foreman'ın KENDİ bağımlılığı (Newtonsoft.Json) üretilen projeye sızmamalı
                    ("Newtonsoft.Json (Foreman'ın bağımlılığı, üretilen projenin değil)", "using Newtonsoft.Json;\n" + BvCs + "public static class J { public static string S(object o) => JsonConvert.SerializeObject(o); }\n", new[] { "CS0246", "CS0103" }),
                    ("sözdizimi hatası (eksik noktalı virgül)", BvCs.Replace("gonderen.Bakiye -= tutar;", "gonderen.Bakiye -= tutar"), new[] { "CS1002" }),
                };
                foreach (var (name, cs, codes) in cases)
                {
                    BuildValidationResult r = BuildValidator.Validate(BvOut(cs, BvSql));
                    Eq(BuildValidationStatus.Failed, r.Status, name + ": " + Diag(r));
                    True(r.Diagnostics.Any(d => d.IsError && codes.Contains(d.Code)), name + " beklenen kod " + string.Join("/", codes) + ": " + Diag(r));
                }
            });
            T("BV-5: C# modelindeki SifreHash SQL tablosunda yoksa tutarsızlık raporlanır (derleme başarılı olsa da)", () =>
            {
                string sqlNoHash = BvSql.Replace(",\n    SifreHash NVARCHAR(256) NOT NULL", "");
                BuildValidationResult r = BuildValidator.Validate(BvOut(BvCs, sqlNoHash));
                Eq(BuildValidationStatus.Failed, r.Status, "durum: " + Diag(r));
                True(!r.Diagnostics.Any(d => d.IsError && d.Category == BuildDiagnosticCategory.Compilation), "derleme hatası olmamalı: " + Diag(r));
                BuildDiagnostic? d = r.Diagnostics.FirstOrDefault(x => x.IsError && x.Category == BuildDiagnosticCategory.Consistency && x.Message.Contains("Kullanici.SifreHash"));
                True(d != null, "Kullanici.SifreHash tutarsızlığı: " + Diag(r));
                Eq("Generated_Database.sql", d!.File, "tutarsızlık SQL dosyasına bağlanır");
            });
            T("BV-5b: tür uyumsuzluğu (decimal Bakiye <-> NVARCHAR) raporlanır", () =>
            {
                BuildValidationResult r = BuildValidator.Validate(BvOut(BvCs, BvSql.Replace("Bakiye DECIMAL(18,2) NOT NULL", "Bakiye NVARCHAR(20) NOT NULL")));
                Eq(BuildValidationStatus.Failed, r.Status, "durum: " + Diag(r));
                True(r.Diagnostics.Any(d => d.IsError && d.Category == BuildDiagnosticCategory.Consistency && d.Message.Contains("Hesap.Bakiye")), "tür: " + Diag(r));
            });
            T("BV-6: C# ve SQL uyumlu (tekil/çoğul tablo adı, büyük/küçük harf, navigasyon özelliği) => tutarlılık başarılı", () =>
            {
                string sql = BvSql.Replace("CREATE TABLE Kullanici (", "CREATE TABLE [dbo].[Kullanicilar] (").Replace("SifreHash NVARCHAR(256)", "sifrehash NVARCHAR(256)");
                BuildValidationResult r = BuildValidator.Validate(BvOut(BvCs, sql));
                Eq(BuildValidationStatus.Passed, r.Status, "durum: " + Diag(r));
                Eq(0, r.Diagnostics.Count(d => d.Category == BuildDiagnosticCategory.Consistency && d.IsError), "tutarlılık hatası yok: " + Diag(r));
            });
            T("BV-7a: validator çalışamazsa (geçici dizin oluşturulamaz) sonuç Passed değil, Error", () =>
            {
                string dir = TempDir();
                string notADir = Path.Combine(dir, "dosya.txt");
                File.WriteAllText(notADir, "x");
                BuildValidationResult r = new BuildValidator(new BuildValidatorOptions { TempRoot = notADir }).Run(BvOut(BvCs, BvSql));
                Eq(BuildValidationStatus.Error, r.Status, "durum: " + Diag(r) + " " + r.ErrorReason);
                True(!string.IsNullOrWhiteSpace(r.ErrorReason), "hata nedeni");
            });
            T("BV-7b: pipeline'da validator istisna fırlatırsa PASS yok: ERROR, Security/Reviewer çalışmaz, dosya yazılmaz", () =>
            {
                var sec = new FakeAgent("SAST bulgularını değerlendirdim.");
                var rev = new FakeAgent("KARAR: PASS");
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(new FakeAgent(BvOut(BvCs, BvSql)), sec, rev, "plan", 2,
                    buildValidator: _ => throw new InvalidOperationException("roslyn çöktü")).GetAwaiter().GetResult();
                Eq(GateStatus.Error, p.FinalDecision.Status, "karar");
                Eq(0, sec.Calls, "Security çalışmamalı");
                Eq(0, rev.Calls, "Reviewer çalışmamalı");
                string dir = TempDir();
                PublishResult pub = QualityPipeline.PublishIfApproved(p, dir);
                True(!pub.Written && !File.Exists(Path.Combine(dir, "Generated_Library.cs")), "dosya yazılmamalı");
            });
            T("BV-7c: validator Error sonucu döndürürse PASS yok: ERROR", () =>
            {
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(new FakeAgent(BvOut(BvCs, BvSql)), new FakeAgent("r"), new FakeAgent("KARAR: PASS"), "plan", 2,
                    buildValidator: _ => BuildValidationResult.FromError("test: doğrulayıcı kullanılamıyor")).GetAwaiter().GetResult();
                Eq(GateStatus.Error, p.FinalDecision.Status, "karar");
            });
            T("BV-8: validator varsayılan olarak KAPALI: parametre verilmezse derlenmeyen kod eski davranışla değerlendirilir", () =>
            {
                string bad = BvOut(BvCs.Replace("new KdfServisi(100000)", "new KdfServisi()"), BvSql);
                var sec = new FakeAgent("r");
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(new FakeAgent(bad), sec, new FakeAgent("KARAR: PASS"), "plan", 2).GetAwaiter().GetResult();
                Eq(GateStatus.Pass, p.FinalDecision.Status, "eski davranış (doğrulayıcı yok)");
                Eq(1, sec.Calls, "Security eskisi gibi çalışır");
                True(p.Attempts.All(a => a.BuildValidation == null), "doğrulama kaydı olmamalı");
            });
            T("BV-9: pipeline + gerçek validator: derleme hatası => [B1] FAIL, Security/Reviewer atlanır, hatalar 2. deneme girdisine eklenir; düzeltilmiş kod PASS", () =>
            {
                string bad = BvOut(BvCs.Replace("return Convert.ToBase64String(salt) + \":\" + Convert.ToBase64String(key);", "return CombineHashAndPassword(key, salt);"), BvSql);
                var dev = new FakeAgent(bad, BvOut(BvCs, BvSql));
                var sec = new FakeAgent("SAST bulgularını değerlendirdim.");
                var rev = new FakeAgent("KARAR: PASS");
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, sec, rev, "plan", 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                AttemptRecord a1 = p.Attempts[0];
                Eq(GateStatus.Fail, a1.Gate!.Status, "1. deneme FAIL");
                True(a1.Gate.Reasons.Any(r => r.StartsWith("[B1]") && r.Contains("CS0103")), "[B1] gerekçesi: " + string.Join(" | ", a1.Gate.Reasons));
                True(!a1.SecurityAgentRan && !a1.ReviewerAgentRan, "1. denemede Security/Reviewer atlanmalı");
                Eq(BuildValidationStatus.Failed, a1.BuildValidation!.Status, "kayıt");
                True(dev.Inputs[1].Contains("CS0103") && dev.Inputs[1].Contains("Generated_Library.cs") && dev.Inputs[1].Contains("CombineHashAndPassword"), "2. deneme girdisi: " + dev.Inputs[1]);
                Eq(1, sec.Calls, "Security yalnızca 2. denemede");
                Eq(GateStatus.Pass, p.FinalDecision.Status, "düzeltilmiş kod PASS");
                Eq(BuildValidationStatus.Passed, p.Attempts[1].BuildValidation!.Status, "2. deneme doğrulandı");
            });
            T("BV-10: iki denemede de tutarsızlık => FAIL, dosya yazılmaz, audit raporu [B1] gerekçesini içerir", () =>
            {
                string bad = BvOut(BvCs, BvSql.Replace(",\n    SifreHash NVARCHAR(256) NOT NULL", ""));
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(new FakeAgent(bad, bad), new FakeAgent("r"), new FakeAgent("KARAR: PASS"), "plan", 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                Eq(GateStatus.Fail, p.FinalDecision.Status, "karar");
                string dir = TempDir();
                PublishResult pub = QualityPipeline.PublishIfApproved(p, dir);
                True(!pub.Written && !File.Exists(Path.Combine(dir, "Generated_Library.cs")), "dosya yazılmamalı");
                FileGenerator.SaveAuditReport("bv-10", p, pub, dir);
                string report = File.ReadAllText(Path.Combine(dir, "Security_Audit_Report.md"));
                True(report.Contains("[B1]") && report.Contains("Kullanici.SifreHash"), "rapor [B1]");
            });
            T("BV-11: geçici proje dizini sistem temp altında oluşturulur, çıktı/çalışma dizinine dosya bırakılmaz ve doğrulamadan sonra silinir", () =>
            {
                string cwdBefore = string.Join("|", Directory.GetFiles(Directory.GetCurrentDirectory()).OrderBy(x => x));
                BuildValidationResult r = BuildValidator.Validate(BvOut(BvCs, BvSql));
                True(!string.IsNullOrWhiteSpace(r.WorkDirectory), "geçici dizin raporlanmalı");
                True(Path.GetFullPath(r.WorkDirectory).StartsWith(Path.GetFullPath(Path.GetTempPath())), "sistem temp altında: " + r.WorkDirectory);
                True(!Directory.Exists(r.WorkDirectory), "doğrulama sonrası silinmeli: " + r.WorkDirectory);
                Eq(cwdBefore, string.Join("|", Directory.GetFiles(Directory.GetCurrentDirectory()).OrderBy(x => x)), "çalışma dizini değişmemeli");
                string keep = TempDir();
                BuildValidationResult k = new BuildValidator(new BuildValidatorOptions { TempRoot = keep, KeepWorkDirectory = true }).Run(BvOut(BvCs, BvSql));
                True(File.Exists(Path.Combine(k.WorkDirectory, "Generated_Library.cs")) && File.Exists(Path.Combine(k.WorkDirectory, "Generated_Database.sql")) &&
                     Directory.GetFiles(k.WorkDirectory, "*.csproj").Length == 1, "geçici .NET proje dizini içeriği");
            });

            // ================= SQL ŞEMA TUTARLILIĞI: negatif testler =================
            bool HasCode(BuildValidationResult r, string code) => r.Diagnostics.Any(d => d.IsError && d.Code == code);
            T("BV-12: SQL bloğu boş (yalnızca boşluk) => Passed değil (BV002)", () =>
            {
                foreach (string sql in new[] { "", "   \n\n" })
                {
                    BuildValidationResult r = BuildValidator.Validate("```csharp\n" + BvCs + "```\n```sql\n" + sql + "```");
                    Eq(BuildValidationStatus.Failed, r.Status, "boş SQL: " + Diag(r));
                    True(HasCode(r, "BV002"), "BV002: " + Diag(r));
                }
            });
            T("BV-13: SQL bloğunda yalnızca geçersiz metin / yalnızca yorum => Passed değil (BV103)", () =>
            {
                foreach (string sql in new[] { "bu bir veritabanı şeması değildir\nlorem ipsum dolor\n", "-- şema daha sonra eklenecek\n/* TODO */\n" })
                {
                    BuildValidationResult r = BuildValidator.Validate(BvOut(BvCs, sql));
                    Eq(BuildValidationStatus.Failed, r.Status, "geçersiz SQL: " + Diag(r));
                    True(HasCode(r, "BV103"), "BV103: " + Diag(r));
                }
            });
            T("BV-14: SQL'de CREATE TABLE yok (yalnızca INSERT/SELECT/CREATE VIEW) => Passed değil (BV103)", () =>
            {
                string sql = "INSERT INTO Kullanici (Id, KullaniciAdi) VALUES (1, 'a');\nSELECT * FROM Hesaplar;\nCREATE VIEW V_Hesap AS SELECT Id, Bakiye FROM Hesaplar;\n";
                BuildValidationResult r = BuildValidator.Validate(BvOut(BvCs, sql));
                Eq(BuildValidationStatus.Failed, r.Status, "CREATE TABLE yok: " + Diag(r));
                True(HasCode(r, "BV103"), "BV103: " + Diag(r));
            });
            T("BV-15: parser'ın güvenilir çözemediği CREATE TABLE biçimleri => Passed değil (BV104), satırla raporlanır", () =>
            {
                var cases = new[]
                {
                    ("CREATE TABLE ... AS SELECT", BvSql + "CREATE TABLE Yedek AS SELECT * FROM Hesaplar;\n"),
                    ("kapanmamış parantez", BvSql + "CREATE TABLE Islem (\n    Id INT PRIMARY KEY,\n    Tutar DECIMAL(18,2)\n"),
                    ("CREATE TEMPORARY TABLE", BvSql + "CREATE TEMPORARY TABLE Gecici (Id INT);\n"),
                    ("sütunsuz tablo (yalnızca kısıt)", BvSql + "CREATE TABLE Bos (\n    CONSTRAINT PK_Bos PRIMARY KEY (Id)\n);\n"),
                };
                foreach (var (name, sql) in cases)
                {
                    BuildValidationResult r = BuildValidator.Validate(BvOut(BvCs, sql));
                    Eq(BuildValidationStatus.Failed, r.Status, name + ": " + Diag(r));
                    BuildDiagnostic? d = r.Diagnostics.FirstOrDefault(x => x.IsError && x.Code == "BV104");
                    True(d != null, name + " BV104: " + Diag(r));
                    True(d!.Line > 0 && d.File == "Generated_Database.sql", name + " konum: " + d);
                }
            });
            T("BV-16: C# entity (Id'li model) var ama karşılık gelen SQL tablosu yok => Passed değil (BV105)", () =>
            {
                string sqlOnlyUsers = BvSql.Substring(0, BvSql.IndexOf("CREATE TABLE Hesaplar", StringComparison.Ordinal));
                BuildValidationResult r = BuildValidator.Validate(BvOut(BvCs, sqlOnlyUsers));
                Eq(BuildValidationStatus.Failed, r.Status, "tablosuz entity: " + Diag(r));
                True(r.Diagnostics.Any(d => d.IsError && d.Code == "BV105" && d.Message.Contains("Hesap")), "BV105 Hesap: " + Diag(r));
            });
            T("BV-17: SQL tablosu var ama karşılık gelen C# entity yok => Passed değil (BV202 artık hata)", () =>
            {
                BuildValidationResult r = BuildValidator.Validate(BvOut(BvCs, BvSql + "CREATE TABLE Islem (\n    Id INT PRIMARY KEY,\n    Tutar DECIMAL(18,2) NOT NULL\n);\n"));
                Eq(BuildValidationStatus.Failed, r.Status, "entity'siz tablo: " + Diag(r));
                True(r.Diagnostics.Any(d => d.IsError && d.Code == "BV202" && d.Message.Contains("Islem")), "BV202 Islem: " + Diag(r));
            });
            T("BV-18: [koruma] desteklenen geçerli CREATE TABLE biçimleri hâlâ Passed (IF NOT EXISTS, şema/köşeli/çift tırnak/backtick adlar, yorumlar, CONSTRAINT, DEFAULT(..), küçük harf, NVARCHAR(MAX))", () =>
            {
                string sql =
                    "-- banka şeması\n/* çok satırlı\n   yorum */\n" +
                    "CREATE TABLE IF NOT EXISTS [dbo].[Kullanici] (\n    [Id] INT IDENTITY(1,1) NOT NULL,\n    \"KullaniciAdi\" NVARCHAR(MAX) NOT NULL DEFAULT (''),\n" +
                    "    `SifreHash` NVARCHAR(256) NOT NULL, -- hash\n    CONSTRAINT PK_Kullanici PRIMARY KEY (Id)\n);\n" +
                    "create table hesaplar (\n    id int primary key,\n    kullaniciid int not null references Kullanici(Id),\n    iban varchar(34) not null,\n    bakiye numeric(18,2) not null default (0),\n" +
                    "    foreign key (kullaniciid) references Kullanici(Id)\n);\n";
                BuildValidationResult r = BuildValidator.Validate(BvOut(BvCs, sql));
                Eq(BuildValidationStatus.Passed, r.Status, "desteklenen biçimler: " + Diag(r));
                Eq(BuildValidationStatus.Passed, BuildValidator.Validate(BvOut(BvCs, BvSql)).Status, "temel fixture");
            });
            T("BV-19: pipeline + gerçek validator: CREATE TABLE içermeyen SQL ile kod PASS alamaz, dosya yazılmaz", () =>
            {
                string bad = BvOut(BvCs, "SELECT 1;\n");
                var sec = new FakeAgent("SAST bulgularını değerlendirdim.");
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(new FakeAgent(bad, bad), sec, new FakeAgent("KARAR: PASS"), "plan", 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                Eq(GateStatus.Fail, p.FinalDecision.Status, "karar: " + string.Join(" | ", p.FinalDecision.Reasons));
                True(p.FinalDecision.Reasons.Any(x => x.Contains("BV103")), "BV103 gerekçesi: " + string.Join(" | ", p.FinalDecision.Reasons));
                Eq(0, sec.Calls, "Security çalışmamalı");
                string dir = TempDir();
                True(!QualityPipeline.PublishIfApproved(p, dir).Written && !File.Exists(Path.Combine(dir, "Generated_Database.sql")), "dosya yazılmamalı");
            });

            // ---- Self-healing: 1. denemede eksik ```csharp/```sql bloğu (yeni regresyon testleri; mevcut 148 test değişmedi) ----
            string srNoSql = "```csharp\n" + BvCs + "```\n";
            string srNoCs = "```sql\n" + BvSql + "```\n";
            const string srWarnSql = "Yanıtında ```sql kod bloğu eksik; mutlaka hem ```csharp hem de ```sql kod bloğu üret.";
            T("SR-1: 1. denemede SQL bloğu eksik => döngü ERROR ile kapanmaz; 2. denemeye eksik blok uyarısı + özgün plan gider; tamamlanan çift PASS ve yazılır", () =>
            {
                var dev = new FakeAgent(srNoSql, BvOut(BvCs, BvSql));
                var sec = new FakeAgent("SAST bulgularını değerlendirdim.");
                var rev = new FakeAgent("KARAR: PASS");
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, sec, rev, "[KULLANICI GÖREVİ]\ngörev\n\n[PLAN]\nplan", 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                Eq(2, p.AttemptsUsed, "deneme sayısı");
                AttemptRecord a1 = p.Attempts[0];
                Eq(ScanState.Partial, a1.Scan!.State, "1. deneme tarama kısmi");
                Eq(GateStatus.Error, a1.Gate!.Status, "1. deneme kararı SecurityGate ile ERROR kaydedilir");
                True(!a1.SecurityAgentRan && !a1.ReviewerAgentRan && a1.BuildValidation == null, "1. denemede Security/Reviewer/doğrulayıcı çalışmaz");
                Eq(2, dev.Calls, "Developer iki kez çağrılır");
                string in2 = dev.Inputs[1];
                True(in2.StartsWith("[EKSİK KOD BLOĞU]\n" + srWarnSql), "uyarı: " + in2.Substring(0, Math.Min(160, in2.Length)));
                True(in2.EndsWith("[ÖZGÜN GÖREV VE PLAN]\n[KULLANICI GÖREVİ]\ngörev\n\n[PLAN]\nplan" + ScopeGuard.NoLoginDirective), "özgün görev/plan (+ giriş istemeyen görevde [KAPSAM] talimatı) eklenir");
                Eq(GateStatus.Pass, p.FinalDecision.Status, "nihai karar: " + string.Join(" | ", p.FinalDecision.Reasons));
                Eq(string.Empty, p.AbortReason, "erken sonlandırma yok");
                Eq(1, sec.Calls, "Security yalnızca 2. denemede");
                string dir = TempDir();
                PublishResult pub = QualityPipeline.PublishIfApproved(p, dir);
                True(pub.Written && File.Exists(Path.Combine(dir, "Generated_Library.cs")) && File.Exists(Path.Combine(dir, "Generated_Database.sql")), "iki dosya yazılır: " + pub.Reason);
            });
            T("SR-2: SQL bloğu İKİ denemede de eksik => fail-closed ERROR, Security/Reviewer çalışmaz, dosya yazılmaz, mevcut dosyalar korunur", () =>
            {
                var dev = new FakeAgent(srNoSql, srNoSql);
                var sec = new FakeAgent("SAST bulgularını değerlendirdim.");
                var rev = new FakeAgent("KARAR: PASS");
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, sec, rev, "plan", 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                Eq(2, p.AttemptsUsed, "iki deneme kullanılır");
                Eq(GateStatus.Error, p.FinalDecision.Status, "nihai ERROR");
                True(p.FinalDecision.Reasons.Any(r => r.StartsWith("[R1]")), "[R1] gerekçesi: " + string.Join(" | ", p.FinalDecision.Reasons));
                Eq("SAST taraması tamamlanamadı/doğrulanamadı.", p.AbortReason, "son denemede eski sonlandırma");
                Eq(0, sec.Calls + rev.Calls, "Security/Reviewer hiç çalışmaz");
                string dir = TempDir();
                File.WriteAllText(Path.Combine(dir, "Generated_Library.cs"), "eski onaylı");
                PublishResult pub = QualityPipeline.PublishIfApproved(p, dir);
                True(!pub.Written && File.ReadAllText(Path.Combine(dir, "Generated_Library.cs")) == "eski onaylı" && !File.Exists(Path.Combine(dir, "Generated_Database.sql")), "yazılmaz, eski dosya korunur");
            });
            T("SR-3: 1. denemede C# bloğu eksik => '```csharp kod bloğu eksik' uyarısıyla 2. deneme; tamamlanan çift PASS", () =>
            {
                var dev = new FakeAgent(srNoCs, BvOut(BvCs, BvSql));
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, new FakeAgent("SAST bulgularını değerlendirdim."), new FakeAgent("KARAR: PASS"), "plan", 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                True(dev.Inputs[1].StartsWith("[EKSİK KOD BLOĞU]\nYanıtında ```csharp kod bloğu eksik; mutlaka hem ```csharp hem de ```sql kod bloğu üret."), "C# uyarısı");
                Eq(GateStatus.Pass, p.FinalDecision.Status, "nihai PASS");
            });
            T("SR-4: kapanmamış kod çiti (gerçek günlük #8 sonrası yeni davranış): çit onarılır, eksik SQL için 1. deneme ERROR kaydedilir ve döngü BİTMEZ, 2. denemeye geçilir; son denemede yine ERROR (SR-5)", () =>
            {
                var dev = new FakeAgent("```csharp\n" + BvCs, BvOut(BvCs, BvSql));
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, new FakeAgent("x"), new FakeAgent("KARAR: PASS"), "plan", 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                Eq(2, p.AttemptsUsed, "iki deneme");
                Eq(2, dev.Calls, "Developer iki kez");
                Eq(GateStatus.Error, p.Attempts[0].Gate!.Status, "1. deneme ERROR");
                True(p.Attempts[0].FenceRepairNote.Length > 0, "çit onarım notu");
                True(dev.Inputs[1].Contains("[EKSİK KOD BLOĞU]"), "eksik blok uyarısı");
            });
            T("SR-5: deneme hakkı yoksa (maxAttempts=1) eksik SQL => eski davranış: ERROR, yeniden deneme yok", () =>
            {
                var dev = new FakeAgent(srNoSql, BvOut(BvCs, BvSql));
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, new FakeAgent("x"), new FakeAgent("KARAR: PASS"), "plan", 1, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                Eq(1, dev.Calls, "Developer bir kez");
                Eq(GateStatus.Error, p.FinalDecision.Status, "ERROR");
            });
            T("SR-6: eksik SQL denemesinde SAST engelleyici bulgu varsa 2. deneme girdisi bulguları (ve parola yönergesini) de içerir", () =>
            {
                string leakCs = BvCs.Replace("public class HavaleServisi\n{\n", "public class KayitServisi\n{\n    private readonly List<string> _kayitlar = new List<string>();\n    public void Kaydet(string password) { _kayitlar.Add(password); }\n}\n\npublic class HavaleServisi\n{\n");
                var dev = new FakeAgent("```csharp\n" + leakCs + "```\n", BvOut(BvCs, BvSql));
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, new FakeAgent("SAST bulgularını değerlendirdim."), new FakeAgent("KARAR: PASS"), "plan", 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                True(p.Attempts[0].Scan!.BlockingFindings.Any(f => f.CweId == "CWE-256"), "önkoşul: CWE-256 bulgusu");
                string in2 = dev.Inputs[1];
                True(in2.Contains("[SAST ENGELLEYİCİ BULGULAR]") && in2.Contains("CWE-256"), "bulgular girdide");
                True(in2.Contains("Rfc2898DeriveBytes.Pbkdf2"), "parola yönergesi girdide");
                Eq(GateStatus.Pass, p.FinalDecision.Status, "düzeltilmiş çift PASS");
            });
            T("SR-7: Developer prompt'u iki bloğun da zorunlu olduğunu açık şablonla söyler (önce ```csharp sonra ```sql)", () =>
            {
                string prompt = (string)typeof(DeveloperAgent).GetField("SystemPrompt", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!.GetRawConstantValue()!;
                True(prompt.Contains("ZORUNLU ŞABLON") && prompt.Contains("İkisi de ZORUNLUDUR"), "zorunluluk");
                int cs = prompt.IndexOf("```csharp\n", StringComparison.Ordinal), sql = prompt.IndexOf("```sql\nCREATE TABLE", StringComparison.Ordinal);
                True(cs >= 0 && sql > cs, "şablon sırası");
                True(prompt.Contains("Rfc2898DeriveBytes.Pbkdf2") && prompt.Contains("en fazla 4 varlık"), "diğer kurallar korunur");
            });

            const string FiveUsings = "using System;\nusing System.Collections.Generic;\nusing System.Linq;\nusing System.Security.Cryptography;\nusing System.Text;\n";
            string bvNoCrypto = BvCs.Replace("using System.Security.Cryptography;\n", "");
            string bvSqlClient = BvCs.Replace("using System;\n", "using System;\nusing System.Data.SqlClient;\n") +
                "public class Depo\n{\n    public void Kaydet()\n    {\n        var c = new SqlConnection(\"x\");\n        var k = new SqlCommand(\"q\", c);\n    }\n}\n";
            Func<string, string, BuildDiagnostic> diag = (code, msg) => new BuildDiagnostic { Category = BuildDiagnosticCategory.Compilation, Code = code, Message = msg, File = "Generated_Library.cs", Line = 1, Column = 1 };
            Func<BuildDiagnostic[], List<string>> hintsOf = ds => { var r = new BuildValidationResult { Status = BuildValidationStatus.Failed }; r.Diagnostics.AddRange(ds); return QualityPipeline.BuildErrorHints(r); };

            T("SR-8: Developer prompt'u beş zorunlu using satırını ve SqlConnection/SqlCommand/SqlClient yasağını açıkça söyler; şablon using'lerle başlar", () =>
            {
                string prompt = (string)typeof(DeveloperAgent).GetField("SystemPrompt", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!.GetRawConstantValue()!;
                True(prompt.Contains("```csharp\n" + FiveUsings), "şablondaki C# bloğu beş using ile başlamalı");
                True(prompt.Contains("USING KURALI: C# dosyası şu beş satırla BAŞLAR: using System; using System.Collections.Generic; using System.Linq; using System.Security.Cryptography; using System.Text;"), "using kuralı");
                True(prompt.Contains("VERİTABANI YASAĞI: SqlConnection, SqlCommand, System.Data.SqlClient ve Microsoft.Data.SqlClient ASLA kullanma."), "veritabanı yasağı");
                True(prompt.Contains("yalnızca bellek içi List<T>") && prompt.Contains("SQL yalnızca ayrı ```sql bloğunda şema"), "List<T> ve SQL şeması");
                True(prompt.Contains("ZORUNLU ŞABLON") && prompt.Contains("Rfc2898DeriveBytes.Pbkdf2") && prompt.Contains("en fazla 4 varlık"), "önceki kurallar korunur");
            });
            T("SR-9: gerçek validator: SqlConnection/SqlCommand (CS1069) => 2. deneme girdisinde 'SqlConnection kullanma, bellek içi List kullan' ipucu; düzeltilmiş kod PASS", () =>
            {
                var dev = new FakeAgent(BvOut(bvSqlClient, BvSql), BvOut(BvCs, BvSql));
                var sec = new FakeAgent("SAST bulgularını değerlendirdim.");
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, sec, new FakeAgent("KARAR: PASS"), "plan", 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                Eq(GateStatus.Fail, p.Attempts[0].Gate!.Status, "1. deneme FAIL");
                True(p.Attempts[0].BuildValidation!.Errors.All(d => d.Code == "CS1069"), "gerçek hata CS1069");
                string in2 = dev.Inputs[1];
                True(in2.Contains("CS1069") && in2.Contains(QualityPipeline.SqlClientHint), "ipucu: " + in2);
                True(in2.Contains("SqlConnection kullanma, bellek içi List kullan"), "kullanıcının istediği ifade");
                True(in2.IndexOf("[DERLEME VE TUTARLILIK HATALARI]", StringComparison.Ordinal) < in2.IndexOf(QualityPipeline.SqlClientHint, StringComparison.Ordinal), "ipucu hata listesinden sonra");
                True(!in2.Contains(QualityPipeline.CryptoUsingHint) && !in2.Contains(QualityPipeline.UnknownTypeHint), "ilgisiz ipucu yok");
                Eq(GateStatus.Pass, p.FinalDecision.Status, "2. deneme PASS");
                Eq(1, sec.Calls, "Security yalnızca 2. denemede (derleme kapısı değişmedi)");
            });
            T("SR-10: gerçek validator: using System.Security.Cryptography eksik (CS0103) => using ipucu; düzeltilmiş kod PASS", () =>
            {
                var dev = new FakeAgent(BvOut(bvNoCrypto, BvSql), BvOut(BvCs, BvSql));
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, new FakeAgent("r"), new FakeAgent("KARAR: PASS"), "plan", 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                Eq(GateStatus.Fail, p.Attempts[0].Gate!.Status, "1. deneme FAIL");
                string in2 = dev.Inputs[1];
                True(in2.Contains("RandomNumberGenerator") && in2.Contains(QualityPipeline.CryptoUsingHint), "ipucu: " + in2);
                True(in2.Contains("using System.Security.Cryptography; ekle"), "using ifadesi");
                True(!in2.Contains(QualityPipeline.SqlClientHint), "SqlClient ipucu yok");
                Eq(GateStatus.Pass, p.FinalDecision.Status, "2. deneme PASS");
            });
            T("SR-11: ilgisiz derleme hatası (BV-9: CS0103 CombineHashAndPassword) => hiç [İPUCU] eklenmez; 2 denemede de düzelmezse FAIL ve dosya yazılmaz", () =>
            {
                string bad = BvOut(BvCs.Replace("return Convert.ToBase64String(salt) + \":\" + Convert.ToBase64String(key);", "return CombineHashAndPassword(key, salt);"), BvSql);
                var dev = new FakeAgent(bad, bad);
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, new FakeAgent("r"), new FakeAgent("KARAR: PASS"), "plan", 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                True(dev.Inputs[1].Contains("CombineHashAndPassword") && !dev.Inputs[1].Contains("[İPUCU]"), "ipucu olmamalı: " + dev.Inputs[1]);
                Eq(GateStatus.Fail, p.FinalDecision.Status, "fail-closed korunur");
                Eq(2, p.Attempts.Count, "maxAttempts=2");
                string dir = TempDir();
                True(!QualityPipeline.PublishIfApproved(p, dir).Written && !Directory.EnumerateFiles(dir).Any(), "dosya yazılmaz");
            });
            T("SR-12: ipucu seçimi: CS1069, CS0246/CS0103/CS0234'te SqlClient veya kripto türü adı (Türkçe Roslyn mesajı dahil), diğer CS0246 => genel ipucu; CS0103 ilgisiz => yok", () =>
            {
                Eq(QualityPipeline.SqlClientHint, hintsOf(new[] { diag("CS1069", "The type name 'SqlConnection' could not be found in the namespace 'System.Data.SqlClient'.") }).Single(), "CS1069");
                Eq(QualityPipeline.SqlClientHint, hintsOf(new[] { diag("CS0246", "'SqlCommand' türü veya ad alanı adı bulunamadı") }).Single(), "CS0246 SqlCommand (Türkçe mesaj)");
                Eq(QualityPipeline.SqlClientHint, hintsOf(new[] { diag("CS0234", "The type or namespace name 'SqlClient' does not exist in the namespace 'Microsoft.Data'") }).Single(), "CS0234 SqlClient");
                Eq(QualityPipeline.CryptoUsingHint, hintsOf(new[] { diag("CS0246", "The type or namespace name 'Rfc2898DeriveBytes' could not be found") }).Single(), "CS0246 kripto");
                Eq(QualityPipeline.UnknownTypeHint, hintsOf(new[] { diag("CS0246", "The type or namespace name 'BCrypt' could not be found") }).Single(), "CS0246 diğer");
                Eq(0, hintsOf(new[] { diag("CS0103", "The name 'CombineHashAndPassword' does not exist in the current context") }).Count, "ilgisiz CS0103");
                Eq(0, hintsOf(new[] { diag("CS1729", "'KdfServisi' does not contain a constructor that takes 0 arguments") }).Count, "ilgisiz kod");
                List<string> both = hintsOf(new[] { diag("CS1069", "'SqlConnection' ..."), diag("CS0103", "The name 'RandomNumberGenerator' does not exist") });
                True(both.SequenceEqual(new[] { QualityPipeline.SqlClientHint, QualityPipeline.CryptoUsingHint }), "iki ipucu, sabit sırada");
                var warnOnly = new BuildValidationResult { Status = BuildValidationStatus.Failed };
                warnOnly.Diagnostics.Add(new BuildDiagnostic { Code = "CS1069", IsError = false, Message = "SqlConnection" });
                Eq(0, QualityPipeline.BuildErrorHints(warnOnly).Count, "yalnızca hatalar (uyarı değil)");
            });
            T("SR-13: prompt şablonundaki beş using ile başlayan kod gerçek validator'da tanısız derlenir", () =>
            {
                string cs = BvCs.Replace("using System;\nusing System.Collections.Generic;\nusing System.Security.Cryptography;\n", FiveUsings);
                True(cs.StartsWith(FiveUsings), "fixture beş using ile başlar");
                BuildValidationResult r = BuildValidator.Validate(BvOut(cs, BvSql));
                Eq(BuildValidationStatus.Passed, r.Status, "derlenmeli");
                Eq(0, r.Diagnostics.Count, "tanı yok");
            });

            const string QmPlan = "[KULLANICI GÖREVİ]\nKullanıcı kaydı ve girişi\n\n[PLAN]\nKullanici: Id int, Adi string";
            string qwenEvaluated = AgentOutputFilter.SelectEvaluatedBlocks(RealModelFixtures.QwenAttempt2Developer, out _);
            string qwenFixed = qwenEvaluated.Replace("using System.Collections.Generic;\n", "using System.Collections.Generic;\nusing System.Security.Cryptography;\n");

            T("QM-1: GERÇEK Qwen yanıtı (hafıza yankısı, 9 C#/SQL bloğu): yalnızca ilk C#/SQL çifti değerlendirilir => yinelenen sınıf/CS1529/CWE-798 yok, yalnızca 4 gerçek CS0103", () =>
            {
                var dev = new FakeAgent(RealModelFixtures.QwenAttempt2Developer, RealModelFixtures.QwenAttempt2Developer);
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, new FakeAgent("r"), new FakeAgent("KARAR: PASS"), QmPlan, 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                AttemptRecord a1 = p.Attempts[0];
                Eq(RealModelFixtures.QwenAttempt2Developer, a1.RawDeveloperOutput, "ham yanıt kayıtta korunur");
                Eq(8, a1.DroppedCodeBlocks, "yok sayılan blok");
                Eq(1, System.Text.RegularExpressions.Regex.Matches(a1.DeveloperOutput, @"public class Kullanici\b").Count, "tek Kullanici sınıfı");
                True(!a1.DeveloperOutput.Contains("class Program") && !a1.DeveloperOutput.Contains("Hafıza"), "örnek Main ve hafıza değerlendirilmez");
                Eq(0, a1.Scan!.BlockingFindings.Count(), "örnek koddaki CWE-798 artık yok (o kod hiçbir yere yazılmaz)");
                List<BuildDiagnostic> errs = a1.BuildValidation!.Errors.ToList();
                Eq(4, errs.Count, "hata sayısı (önceden 30 + 32)");
                True(errs.All(d => d.Code == "CS0103" && (d.Message.Contains("HashAlgorithmName") || d.Message.Contains("CryptographicOperations"))), "yalnızca eksik using");
                Eq(GateStatus.Fail, p.FinalDecision.Status, "kod düzelmediyse fail-closed");
                True(!QualityPipeline.PublishIfApproved(p, TempDir()).Written, "yazılmaz");
            });
            T("QM-2: GERÇEK Qwen yanıtı => 2. deneme girdisi: using ipucu + tek blok ipucu + ÖNCEKİ KODUN + ÖZGÜN GÖREV VE PLAN; düzeltilmiş kod gerçek SAST+validator ile PASS ve yalnızca değerlendirilen kod yazılır", () =>
            {
                var dev = new FakeAgent(RealModelFixtures.QwenAttempt2Developer, qwenFixed);
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, new FakeAgent("SAST bulgularını değerlendirdim."), new FakeAgent("KARAR: PASS"), QmPlan, 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                string in2 = dev.Inputs[1];
                True(in2.StartsWith("Bu hataları düzelterek C# ve SQL kodunu yeniden yaz:"), "mevcut düzeltme talimatı başta");
                True(in2.Contains(QualityPipeline.CryptoUsingHint), "using ipucu");
                True(in2.Contains("yalnızca ilk ```csharp ve ilk ```sql bloğu değerlendirildi"), "tek blok uyarısı");
                int prev = in2.IndexOf("[ÖNCEKİ KODUN]", StringComparison.Ordinal), task = in2.IndexOf("[ÖZGÜN GÖREV VE PLAN]\n" + QmPlan, StringComparison.Ordinal);
                True(prev > 0 && task > prev, "önceki kod ve görev/plan");
                True(in2.Substring(prev).Contains(qwenEvaluated.Trim()), "önceki kod = değerlendirilen kod (ham yankı değil)");
                True(!in2.Contains("class Program") && !in2.Contains("=== Hafıza Sonu ==="), "yankı geri gönderilmez");
                Eq(GateStatus.Pass, p.FinalDecision.Status, "PASS: " + string.Join(" | ", p.FinalDecision.Reasons));
                Eq(BuildValidationStatus.Passed, p.Attempts[1].BuildValidation!.Status, "derlendi");
                string dir = TempDir();
                PublishResult pub = QualityPipeline.PublishIfApproved(p, dir);
                True(pub.Written, "yazıldı");
                string cs = File.ReadAllText(Path.Combine(dir, "Generated_Library.cs"));
                Eq(1, System.Text.RegularExpressions.Regex.Matches(cs, @"public class Kullanici\b").Count, "diskte tek sınıf");
                True(!cs.Contains("class Program") && cs.Contains("using System.Security.Cryptography;"), "diskte örnek yok, düzeltme var");
            });
            T("QM-3: SelectEvaluatedBlocks: tek çift/kapanmamış çit/tanınmayan dil/eksik blok => metin DEĞİŞMEZ; birden fazla blok => ilk çift", () =>
            {
                string one = BvOut(BvCs, BvSql) + "\nAçıklama";
                True(ReferenceEquals(one, AgentOutputFilter.SelectEvaluatedBlocks(one, out int d0)) && d0 == 0, "tek çift aynen");
                string unclosed = BvOut(BvCs, BvSql) + "\n```csharp\nclass X {}";
                True(ReferenceEquals(unclosed, AgentOutputFilter.SelectEvaluatedBlocks(unclosed, out int d1)) && d1 == 0, "kapanmamış çit: SAST yolu (ERROR) korunur");
                string other = BvOut(BvCs, BvSql) + "\n```python\nprint(1)\n```\n```csharp\nclass Y {}\n```";
                True(ReferenceEquals(other, AgentOutputFilter.SelectEvaluatedBlocks(other, out int d2)) && d2 == 0, "tanınmayan dil: korunur");
                string noSql = "```csharp\n" + BvCs + "```\n```csharp\nclass Z {}\n```";
                True(ReferenceEquals(noSql, AgentOutputFilter.SelectEvaluatedBlocks(noSql, out int d3)) && d3 == 0, "eksik SQL: eksik blok yolu korunur");
                string many = BvOut(BvCs, BvSql) + "\n```csharp\nclass Program { }\n```\n```sql\nCREATE TABLE X (Id INT);\n```\n```cs\nclass W {}\n```";
                Eq("```csharp\n" + BvCs.Trim() + "\n```\n```sql\n" + BvSql.Trim() + "\n```", AgentOutputFilter.SelectEvaluatedBlocks(many, out int d4), "ilk çift");
                Eq(3, d4, "yok sayılan");
            });
            T("QM-4: SAST ve validator, değerlendirilen kodda kalan engelleyici bulguyu yine yakalar (seçim güvenlik denetimini atlatmaz)", () =>
            {
                string leak = BvCs.Replace("public class HavaleServisi", "public class Ayar\n{\n    public string ApiKey = \"sk-live-1234567890abcdef\";\n}\n\npublic class HavaleServisi");
                string reply = BvOut(leak, BvSql) + "\n```csharp\nclass Program { }\n```";
                var dev = new FakeAgent(reply, reply);
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, new FakeAgent("r"), new FakeAgent("KARAR: PASS"), QmPlan, 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                True(p.Attempts[0].Scan!.BlockingFindings.Any(f => f.CweId == "CWE-798"), "ilk blokta CWE-798 yakalanır");
                Eq(GateStatus.Fail, p.FinalDecision.Status, "FAIL");
            });
            T("QM-5: GERÇEK Planner yanıtı (SqlConnection'lı tam kod): StripCodeBlocks kodu çıkarır, düz metin kalır; çitsiz metin aynen; kapanmamış çit sonuna kadar çıkarılır", () =>
            {
                string s1 = AgentOutputFilter.StripCodeBlocks(RealModelFixtures.QwenPlanner);
                True(!s1.Contains("```") && !s1.Contains("SqlConnection") && !s1.Contains("class Program"), "kod çıkarıldı");
                True(s1.Contains(AgentOutputFilter.RemovedBlockMarker) && s1.Contains("### Görevler") && s1.Contains("Giriş işlemini gerçekleştirelim."), "düz metin kalır");
                Eq("VERİ SÖZLEŞMESİ:\nKullanici: Id int", AgentOutputFilter.StripCodeBlocks("VERİ SÖZLEŞMESİ:\nKullanici: Id int"), "çitsiz aynen");
                Eq("Plan\n" + AgentOutputFilter.RemovedBlockMarker, AgentOutputFilter.StripCodeBlocks("Plan\n```csharp\nnew SqlConnection(\"x\")"), "kapanmamış çit");
                string[] prompts = new[] { "ForemanAgent", "PlannerAgent" }.Select(n => (string)Type.GetType("ProjectForeman." + n)!.GetField("SystemPrompt", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!.GetRawConstantValue()!).ToArray();
                True(prompts.All(x => x.Contains("KOD YAZMA:")), "Foreman/Planner prompt'u kod yazma yasağı");
            });
            T("QM-6: ProjectMemory.GetContext: kod blokları ve uzun metin modele gitmez, kopyalama uyarısı var, en yeni kayıt korunur; History tam kalır", () =>
            {
                List<string> saved = ProjectMemory.History.ToList();
                try
                {
                    ProjectMemory.History.Clear();
                    for (int i = 0; i < 12; i++) ProjectMemory.AddLog($"[Planner] eski görev {i}: " + RealModelFixtures.QwenPlanner);
                    ProjectMemory.AddLog("[Developer] Deneme 1 Kod Çıktısı: " + RealModelFixtures.QwenAttempt2Developer);
                    ProjectMemory.AddLog("[Foreman] SON KAYIT ALAN: Üyelik");
                    string ctx = ProjectMemory.GetContext();
                    True(!ctx.Contains("```") && !ctx.Contains("SqlConnection") && !ctx.Contains("public class"), "kod yok");
                    True(ctx.Contains("KOPYALAMA") && ctx.Contains("SON KAYIT ALAN: Üyelik"), "uyarı ve en yeni kayıt");
                    True(ctx.Length < ProjectMemory.MaxContextChars + 400, "boyut sınırı: " + ctx.Length);
                    Eq(14, ProjectMemory.History.Count, "History tam");
                    True(ProjectMemory.History[12].Contains("```csharp"), "History'de ham metin korunur (denetim)");
                }
                finally
                {
                    ProjectMemory.History.Clear();
                    ProjectMemory.History.AddRange(saved);
                }
            });
            T("QM-7: GERÇEK Developer 1. deneme (SqlConnection + Rfc2898DeriveBytes.Create) => SqlClient ve Pbkdf2 API ipuçları; yinelenme hataları => tek blok ipucu", () =>
            {
                BuildValidationResult r = BuildValidator.Validate(RealModelFixtures.QwenAttempt1Developer);
                True(r.Errors.Any(d => d.Code == "CS1069") && r.Errors.Any(d => d.Code == "CS0117"), "gerçek hatalar");
                List<string> h = QualityPipeline.BuildErrorHints(r);
                True(h.Contains(QualityPipeline.SqlClientHint) && h.Contains(QualityPipeline.Pbkdf2ApiHint), "ipuçları: " + string.Join(" | ", h));
                Eq(QualityPipeline.SingleBlockHint, hintsOf(new[] { diag("CS1529", "A using clause must precede all other elements") }).Single(), "CS1529");
                Eq(QualityPipeline.SingleBlockHint, hintsOf(new[] { diag("CS0101", "already contains a definition for 'Kullanici'"), diag("CS0229", "Ambiguity") }).Single(), "CS0101/CS0229 tek ipucu");
            });
            T("QM-8: 2. deneme bağlamı: önceki kod sınırı aşarsa eklenmez (bağlam taşmaz); Security FAIL yolunda da görev/plan ve önceki kod gider", () =>
            {
                var big = new AttemptRecord { DeveloperOutput = new string('x', QualityPipeline.MaxPreviousCodeChars + 1) };
                string c = QualityPipeline.BuildRetryContext(big, "PLAN");
                True(!c.Contains("xxxx") && c.Contains("eklenmedi") && c.EndsWith("[ÖZGÜN GÖREV VE PLAN]\nPLAN"), c);
                string leak = BvCs.Replace("public class HavaleServisi", "public class Ayar\n{\n    public string ApiKey = \"sk-live-1234567890abcdef\";\n}\n\npublic class HavaleServisi");
                var dev = new FakeAgent(BvOut(leak, BvSql), BvOut(BvCs, BvSql));
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, new FakeAgent("Rapor"), new FakeAgent("KARAR: PASS"), QmPlan, 2).GetAwaiter().GetResult();
                True(dev.Inputs[1].Contains("[SAST ENGELLEY") && dev.Inputs[1].Contains("[ÖNCEKİ KODUN]") && dev.Inputs[1].Contains("[ÖZGÜN GÖREV VE PLAN]\n" + QmPlan), dev.Inputs[1]);
                Eq(GateStatus.Pass, p.FinalDecision.Status, "düzeltilmiş kod PASS");
            });

            // ---- SC: prototip kapsamı + dar düzeltme (gerçek qwen3.5-9b cüzdan günlüğü, 2026-11-23)
            const string ScPlan = "[KULLANICI GÖREVİ]\nDijital cüzdan\n\n[PLAN]\nKullanici, Hesap, IslemKaydi";
            Func<string, string> rawPrompt = n => (string)Type.GetType("ProjectForeman." + n)!.GetField("SystemPrompt", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!.GetRawConstantValue()!;

            T("SC-1: Security prompt'u prototip kapsamını tanımlar (kapsam dışı → [ÖNERİ]; somut açıklar her zaman [CWE]); Reviewer yalnızca [ÖNERİ]'yi engelleyici saymaz, somut açıkta FAIL kalır", () =>
            {
                string sec = rawPrompt("SecurityAgent"), rev = rawPrompt("ReviewerAgent");
                True(sec.Contains("PROTOTİP KAPSAMI") && sec.Contains("'[ÖNERİ] Bileşen - kısa öneri'") && sec.Contains("HER ZAMAN [CWE-XXX] olarak yazılır") &&
                     sec.Contains("yetkilendirme/IDOR") && sec.Contains("düz metin parola") && sec.Contains("rate limiting"), "Security kapsamı");
                True(sec.Contains("[SAST ONAYI]") && sec.Contains("TOKEN EKONOMİSİ KURALI"), "önceki kurallar korunur");
                // Reviewer kuralı 2026-11-23'te kullanıcı isteğiyle "etikete değil içeriğe göre" oldu (SE-1 ayrıntılı doğrular)
                True(rev.Contains("ETİKETE DEĞİL İÇERİĞE BAK") && rev.Contains("[ÖNERİ] veya etiketsiz") && rev.Contains("TEK satır"), "Reviewer kalibrasyonu");
            });
            T("SC-2: Reviewer ayrıştırıcısı ve kapı değişmedi: gerçek rapor + 'KARAR: FAIL' → FAIL; SAST engelleyici bulgu varken Reviewer PASS olsa bile FAIL", () =>
            {
                Eq(ReviewerVerdict.Fail, ReviewerOutputParser.Parse("KARAR: FAIL"), "FAIL");
                Eq(ReviewerVerdict.Pass, ReviewerOutputParser.Parse("KARAR: PASS"), "PASS");
                var dev = new FakeAgent(RealModelFixtures.WalletAttempt2Developer, RealModelFixtures.WalletAttempt2Developer);
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, new FakeAgent("r"), new FakeAgent("KARAR: PASS"), ScPlan, 2).GetAwaiter().GetResult();
                True(p.Attempts[0].Scan!.BlockingFindings.Count(f => f.CweId == "CWE-256") == 4, "gerçek 2. deneme: parola metotlar arası taşındı → 4×CWE-256");
                Eq(GateStatus.Fail, p.FinalDecision.Status, "SAST engelleyicisi Reviewer PASS'ını geçersiz kılar");
            });
            T("SC-3: GERÇEK cüzdan günlüğü: 1. deneme derlendi+SAST temiz, Reviewer FAIL → 2. deneme girdisi: Security raporu + CWE-863 ve CWE-327 yönergesi + [DAR DÜZELTME] + ÖNCEKİ KODUN + görev", () =>
            {
                var dev = new FakeAgent(RealModelFixtures.WalletAttempt1Developer, RealModelFixtures.WalletAttempt2Developer);
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, new FakeAgent(RealModelFixtures.WalletAttempt1Security), new FakeAgent("KARAR: FAIL"), ScPlan, 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                AttemptRecord a1 = p.Attempts[0];
                True(a1.BuildValidation!.Status == BuildValidationStatus.Passed && !a1.Scan!.BlockingFindings.Any() && a1.ReviewerVerdict == ReviewerVerdict.Fail, "1. deneme: derlendi, SAST temiz, Reviewer FAIL");
                string in2 = dev.Inputs[1];
                True(in2.Contains("[CWE-863]") && in2.Contains(QualityPipeline.AuthorizationFixGuidance) && in2.Contains(QualityPipeline.EncodingIsNotEncryptionGuidance), "bulguya özel yönergeler");
                int narrow = in2.IndexOf(QualityPipeline.NarrowFixAfterReview, StringComparison.Ordinal), prev = in2.IndexOf("[ÖNCEKİ KODUN]", StringComparison.Ordinal), task = in2.IndexOf("[ÖZGÜN GÖREV VE PLAN]", StringComparison.Ordinal);
                True(narrow > 0 && prev > narrow && task > prev, "sıra: yönerge → dar düzeltme → önceki kod → görev");
                True(in2.Substring(prev).Contains("public void ParaTransferEt(int gonderenKullaniciId"), "önceki kod (1. deneme) gönderildi");
                True(!in2.Contains(QualityPipeline.NarrowFixAfterBuild), "derleme yolu metni yok");
                True(RealModelFixtures.WalletAttempt1Developer.Length > 4000 && RealModelFixtures.WalletAttempt1Developer.Length <= QualityPipeline.MaxPreviousCodeChars, "gerçek 1. deneme (5.843 krk) artık sınırın içinde");
                Eq(GateStatus.Fail, p.FinalDecision.Status, "gerçek 2. deneme bozuk → fail-closed korunur");
                True(p.Attempts[1].BuildValidation!.Errors.Any(e => e.Code == "CS0019") && p.Attempts[1].BuildValidation!.Errors.Any(e => e.Code == "CS0103"), "gerçek 2. deneme hataları");
                True(!QualityPipeline.PublishIfApproved(p, TempDir()).Written, "yazılmaz");
            });
            T("SC-4: ELLE YAZILMIŞ dar düzeltme hedefi (yalnızca CWE-863 + CWE-327): gerçek SAST engelleyicisiz, gerçek BuildValidator 0 hata → Reviewer PASS ile 2. denemede PASS", () =>
            {
                ScanResult scan = StaticVulnerabilityScanner.Scan(RealModelFixtures.WalletNarrowFixHandWritten);
                True(scan.Completed && !scan.BlockingFindings.Any(), "SAST: " + string.Join(" | ", scan.BlockingFindings.Select(f => f.CweId + " " + f.Snippet)));
                BuildValidationResult b = BuildValidator.Validate(RealModelFixtures.WalletNarrowFixHandWritten);
                True(b.Status == BuildValidationStatus.Passed, string.Join(" | ", b.Diagnostics));
                var dev = new FakeAgent(RealModelFixtures.WalletAttempt1Developer, RealModelFixtures.WalletNarrowFixHandWritten);
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, new FakeAgent(RealModelFixtures.WalletAttempt1Security, "[SAST ONAYI] SAST temiz.\n[ÖNERİ] IslemKaydi - Gerçek sistemde açıklama alanı loglanacaksa kodlanmalı."),
                    new FakeAgent("KARAR: FAIL", "KARAR: PASS"), ScPlan, 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                Eq(GateStatus.Pass, p.FinalDecision.Status, string.Join(" | ", p.FinalDecision.Reasons));
                Eq(2, p.Attempts.Count, "2. denemede");
            });
            T("SC-5: yönerge seçimi yalnızca [CWE-...] satırlarından: [ÖNERİ]'deki IDOR/Base64 sözcükleri yönerge tetiklemez; derleme hatası yolunda derleme odaklı dar düzeltme; doğrulayıcısız eski yol değişmez", () =>
            {
                Eq(QualityPipeline.AuthorizationFixGuidance, QualityPipeline.SecurityFindingGuidance("[ÖNERİ] Transfer - IDOR'a karşı oturum düşünülebilir.\n[ÖNERİ] Anahtar - Base64 yerine HSM.").Single(),
                   "IDOR içerikten (yanlış [ÖNERİ] etiketiyle de) yönerge tetikler; Base64 [ÖNERİ]'de tetiklemez");
                Eq(QualityPipeline.AuthorizationFixGuidance, QualityPipeline.SecurityFindingGuidance("[CWE-639] Hesap - CVSS 6.5 - IDOR").Single(), "CWE-639");
                Eq(0, QualityPipeline.SecurityFindingGuidance(null).Count, "rapor yok");
                var built = new AttemptRecord { DeveloperOutput = "x", BuildValidation = new BuildValidationResult { Status = BuildValidationStatus.Failed } };
                string c = QualityPipeline.BuildRetryContext(built, "P");
                True(c.Contains(QualityPipeline.NarrowFixAfterBuild) && !c.Contains(QualityPipeline.NarrowFixAfterReview), "derleme yolu");
                string legacy = QualityPipeline.BuildRetryContext(new AttemptRecord { DeveloperOutput = "x" }, "P");
                True(!legacy.Contains("[DAR DÜZELTME]") && legacy.StartsWith("\n\n[ÖNCEKİ KODUN]"), "doğrulayıcısız: önceki davranış");
            });

            // ---- SD: kapsam taşması + hatalı satır geri bildirimi (gerçek qwen3.5 cüzdan günlüğü #2, çekirdek c0ba03e5)
            T("SD-1: Foreman/Planner prompt'u görevde istenmeyen varlık/özellik eklemeyi yasaklar; 'gizli anahtar' örneği yok (iki gerçek çalıştırmada AnahtarCifti buradan türedi)", () =>
            {
                string fo = rawPrompt("ForemanAgent"), pl = rawPrompt("PlannerAgent");
                True(!fo.Contains("gizli anahtar") && fo.Contains("KAPSAM KURALI: Kullanıcı görevinde açıkça geçmeyen hiçbir varlık, işlem veya ek özellik EKLEME") && fo.Contains("sayıyı doldurmak için varlık ekleme"), "Foreman");
                // Gerçek günlük (22.12.2026): talimattaki "(ör. bildirim, rol yönetimi, raporlama)" örneği çıktıya KAPSAM satırı olarak kopyalandı
                True(!fo.Contains("rol yönetimi") && !fo.Contains("bildirim") && !fo.Contains("raporlama"), "Foreman talimatında kopyalanabilecek özellik örneği yok");
                True(pl.Contains("KAPSAM: Yalnızca [KULLANICI GÖREVİ]'nde istenen varlık ve işlemleri planla") && pl.Contains("plana ALMA"), "Planner");
                True(fo.Contains("KOD YAZMA:") && pl.Contains("VERİ SÖZLEŞMESİ") && pl.Contains("SifreHash string ve SifreSalt string"), "önceki kurallar korunur");
            });
            T("SD-2: GERÇEK günlük #2: hata tek satırda (184, fazladan ')'); parantez düzeltilince derleniyor ama SAST 2×CWE-256 (parola AnahtariOku→GirisYap taşınıyor) — SAST değişmedi", () =>
            {
                BuildValidationResult b = BuildValidator.Validate(RealModelFixtures.WalletRun2Developer);
                True(b.Errors.All(e => e.Line == 184) && b.Errors.Select(e => e.Code).OrderBy(c => c).SequenceEqual(new[] { "CS1003", "CS1073" }), string.Join(" | ", b.Errors));
                string paren = RealModelFixtures.WalletRun2Developer.Replace("a.AnahtarVeri)))}", "a.AnahtarVeri))}");
                Eq(BuildValidationStatus.Passed, BuildValidator.Validate(paren).Status, "tek karakter düzeltme derlenir");
                ScanResult sc = StaticVulnerabilityScanner.Scan(paren);
                True(sc.BlockingFindings.Count() == 2 && sc.BlockingFindings.All(f => f.CweId == "CWE-256" && (f.Snippet.Contains("AnahtariOku") || f.Snippet.Contains("GirisYap(email, girisSifresi)"))), "SAST");
            });
            T("SD-3: GERÇEK günlük #2 → 2. deneme girdisi: [HATALI SATIRLAR] içinde 184. satırın KENDİSİ, parola taşıma/oturum yönergesi, 'aynen geri gönderme' ve istenmeyen özelliği kaldırma izni; aynı kod tekrar gelirse FAIL ve dosya yok", () =>
            {
                var dev = new FakeAgent(RealModelFixtures.WalletRun2Developer, RealModelFixtures.WalletRun2Developer);
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, new FakeAgent("r"), new FakeAgent("KARAR: PASS"), ScPlan, 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                string in2 = dev.Inputs[1];
                string line184 = RealModelFixtures.WalletRun2Developer.Split('\n').First(l => l.Contains("a.AnahtarVeri)))}")).Trim();
                int hl = in2.IndexOf("[HATALI SATIRLAR]", StringComparison.Ordinal);
                True(hl > 0 && in2.IndexOf("satır 184: " + line184.Substring(0, 120), hl, StringComparison.Ordinal) > hl, "hatalı satırın kendisi");
                True(in2.Contains(QualityPipeline.AuthorizationFixGuidance) && in2.Contains(QualityPipeline.PasswordFixGuidance), "parola yönergeleri");
                True(in2.Contains(QualityPipeline.NarrowFixAfterBuild) && in2.Contains("DEĞİŞTİRMEDEN geri gönderme") && in2.Contains("AnahtarCifti/anahtar saklama"), "aynen gönderme yasağı + kaldırma izni");
                True(in2.IndexOf("[ÖNCEKİ KODUN]", StringComparison.Ordinal) > in2.IndexOf(QualityPipeline.NarrowFixAfterBuild, StringComparison.Ordinal), "önceki kod (7.532 krk) sınırın içinde, talimattan sonra");
                Eq(GateStatus.Fail, p.FinalDecision.Status, "birebir aynı 2. deneme → FAIL");
                True(!QualityPipeline.PublishIfApproved(p, TempDir()).Written, "yazılmaz");
            });
            T("SD-4: ELLE YAZILMIŞ hedef: istenmeyen AnahtarCifti özelliği kaldırılınca gerçek SAST engelsiz + gerçek BuildValidator 0 hata → 2. denemede PASS", () =>
            {
                ScanResult sc = StaticVulnerabilityScanner.Scan(RealModelFixtures.WalletRun2ScopeFixHandWritten);
                True(sc.Completed && !sc.BlockingFindings.Any(), string.Join(" | ", sc.BlockingFindings.Select(f => f.CweId + " " + f.Snippet)));
                Eq(BuildValidationStatus.Passed, BuildValidator.Validate(RealModelFixtures.WalletRun2ScopeFixHandWritten).Status, "derlenir");
                var dev = new FakeAgent(RealModelFixtures.WalletRun2Developer, RealModelFixtures.WalletRun2ScopeFixHandWritten);
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, new FakeAgent("[SAST ONAYI] SAST temiz."), new FakeAgent("KARAR: PASS"), ScPlan, 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                Eq(GateStatus.Pass, p.FinalDecision.Status, string.Join(" | ", p.FinalDecision.Reasons));
            });
            T("SD-5: [HATALI SATIRLAR]: derleme başarılıysa boş; başka dosyadaki/aralık dışı tanılar atlanır; en fazla 8 satır; uzun satır kısaltılır; KDF yoksa parola taşıma yönergesi eklenmez", () =>
            {
                Eq(string.Empty, QualityPipeline.ErrorLinesText(new BuildValidationResult { Status = BuildValidationStatus.Passed }, BvOut(BvCs, BvSql)), "başarılı");
                var b = new BuildValidationResult { Status = BuildValidationStatus.Failed };
                string code = string.Join("\n", Enumerable.Range(1, 20).Select(i => i == 3 ? "var x = \"" + new string('a', 300) + "\";" : "// satır " + i));
                foreach (int n in new[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 99 }) b.Diagnostics.Add(new BuildDiagnostic { Category = BuildDiagnosticCategory.Compilation, IsError = true, Code = "CS1002", File = "Generated_Library.cs", Line = n, Message = "m" });
                b.Diagnostics.Add(new BuildDiagnostic { Category = BuildDiagnosticCategory.Compilation, IsError = true, Code = "CS1002", File = "GlobalUsings.g.cs", Line = 2, Message = "m" });
                string t = QualityPipeline.ErrorLinesText(b, BvOut(code + "\n", BvSql));
                Eq(QualityPipeline.MaxErrorLines, t.Split('\n').Count(l => l.StartsWith("satır ")), "en fazla 8");
                True(!t.Contains("satır 99") && !t.Contains("satır 9:") && t.Contains("satır 3: var x") && t.Contains(" …"), t);
                var rec = new AttemptRecord { DeveloperOutput = BvOut(BvCs.Replace("Rfc2898DeriveBytes.Pbkdf2", "SHA256.HashData"), BvSql), BuildValidation = b,
                                              Scan = StaticVulnerabilityScanner.Scan(BvOut(BvCs, BvSql)) };
                True(!QualityPipeline.BuildRetryContext(rec, "P").Contains(QualityPipeline.AuthorizationFixGuidance), "KDF/CWE-256 yoksa yönerge yok");
            });

            // ---- SE: içerik tabanlı Reviewer + Developer tutar/oturum kuralı (gerçek qwen3.5 cüzdan günlüğü #3, çekirdek a8f25db1)
            Func<string, System.Reflection.Assembly> compileWallet = src =>
            {
                string cs = CodeFenceParser.Parse(src).JoinKind("csharp");
                var refs = ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!).Split(Path.PathSeparator)
                    .Where(f => Path.GetFileName(f).StartsWith("System.") || Path.GetFileName(f) == "netstandard.dll" || Path.GetFileName(f) == "mscorlib.dll")
                    .Select(f => (Microsoft.CodeAnalysis.MetadataReference)Microsoft.CodeAnalysis.MetadataReference.CreateFromFile(f));
                var comp = Microsoft.CodeAnalysis.CSharp.CSharpCompilation.Create("Cuzdan" + Guid.NewGuid().ToString("N"),
                    new[] { Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree.ParseText(cs) }, refs,
                    new Microsoft.CodeAnalysis.CSharp.CSharpCompilationOptions(Microsoft.CodeAnalysis.OutputKind.DynamicallyLinkedLibrary));
                using var ms = new MemoryStream();
                var emit = comp.Emit(ms);
                if (!emit.Success) throw new Exception(string.Join(" | ", emit.Diagnostics.Where(d => d.Severity == Microsoft.CodeAnalysis.DiagnosticSeverity.Error)));
                return System.Runtime.Loader.AssemblyLoadContext.Default.LoadFromStream(new MemoryStream(ms.ToArray()));
            };
            Func<Action, string?> threw = a => { try { a(); return null; } catch (System.Reflection.TargetInvocationException e) { return e.InnerException!.Message; } };

            T("SE-1: Security: övgü [CWE] ile başlamaz, [CWE] yalnızca gerçek açık, SQL yoksa CWE-89 yok, uydurma API yok, IDOR/tutar ASLA [ÖNERİ]; Reviewer içeriğe bakar ([ÖNERİ] etiketli somut açık da FAIL; [SAST ONAYI] + yalnızca övgü/altyapı önerisi PASS); Developer tutar ve oturum kuralı", () =>
            {
                string sec = rawPrompt("SecurityAgent"), rev = rawPrompt("ReviewerAgent"), dev = rawPrompt("DeveloperAgent");
                True(sec.Contains("ETİKET KURALI: [CWE-XXX] etiketini YALNIZCA bu kodda gerçekten var olan, sömürülebilir somut bir açık için kullan") &&
                     sec.Contains("ASLA [CWE-XXX] ile başlatma; bunları yalnızca [SAST ONAYI] satırında") && sec.Contains("çalıştırılan SQL sorgusu yoksa [CWE-89] yazma") &&
                     sec.Contains("var olmayan bir API") && sec.Contains("bunlar ASLA [ÖNERİ] değildir"), "Security");
                True(sec.Contains("PROTOTİP KAPSAMI") && sec.Contains("[SAST ONAYI]") && sec.Contains("TOKEN EKONOMİSİ KURALI"), "önceki Security kuralları korunur");
                True(rev.Contains("ETİKETE DEĞİL İÇERİĞE BAK") && rev.Contains("etiketi [CWE-XXX], [ÖNERİ] veya etiketsiz olsun \"KARAR: FAIL\"") &&
                     rev.Contains("yetkilendirme/IDOR") && rev.Contains("negatif/sıfır tutar") &&
                     rev.Contains("Raporda [SAST ONAYI] varsa ve maddelerin hepsi yalnızca olumlu değerlendirme") && rev.Contains("başında [CWE-XXX] olsa bile") &&
                     rev.Contains("TEK satır") && rev.Contains("\"KARAR: PASS\" veya \"KARAR: FAIL\""), "Reviewer");
                True(dev.Contains("TUTAR KURALI: Tutar/miktar/adet alan her metot, değer <= 0 ise istisna fırlatsın") &&
                     dev.Contains("OTURUM KURALI") && dev.Contains("İşlemi yapan kullanıcı HER ZAMAN oturumdan gelen kullaniciId'dir; e-posta, kullanıcı ID'si veya kaynak hesap"), "Developer");
                True(dev.Contains("ZORUNLU ŞABLON") && dev.Contains("Rfc2898DeriveBytes.Pbkdf2") && dev.Contains("TEK BLOK KURALI"), "önceki Developer kuralları korunur");
            });
            T("SE-2: GERÇEK günlük #3'ün 'temiz' 2. deneme kodu ÇALIŞTIRILDI: e-postayı bilen kurbandan para çeker (IDOR) ve negatif tutarla para alır → Reviewer FAIL'i doğruydu (SAST/derleme bunu göremez)", () =>
            {
                Eq(BuildValidationStatus.Passed, BuildValidator.Validate(RealModelFixtures.WalletRun3Attempt2Developer).Status, "derleniyor");
                True(!StaticVulnerabilityScanner.Scan(RealModelFixtures.WalletRun3Attempt2Developer).BlockingFindings.Any(), "SAST temiz");
                var asm = compileWallet(RealModelFixtures.WalletRun3Attempt2Developer);
                Type t = asm.GetType("DijitalCuzdanSistemi")!;
                object s = Activator.CreateInstance(t)!;
                Func<string, object?[], object?> call = (n, a) => t.GetMethod(n)!.Invoke(s, a);
                call("KayitOl", new object?[] { "Saldirgan", "a@x.com", "parolaA1" });
                call("KayitOl", new object?[] { "Kurban", "k@x.com", "parolaK1" });
                // kurbanın bakiyesi (kodda para yatırma metodu yok; test için doğrudan 1000)
                var hesaplar = (System.Collections.IList)t.GetField("_hesaplar", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(s)!;
                hesaplar[1]!.GetType().GetProperty("Bakiye")!.SetValue(hesaplar[1], 1000m);
                call("GirişYap", new object?[] { "k@x.com", "parolaK1" });   // kurban bir kez giriş yapmış
                call("GirişYap", new object?[] { "a@x.com", "parolaA1" });   // saldırgan kendi hesabına giriyor
                call("ParaTransferEt", new object?[] { "k@x.com", "a@x.com", 300m });
                Eq(300m, (decimal)call("BakiyeSorgula", new object?[] { "a@x.com" })!, "IDOR: kurbanın parolası olmadan kurban adına 300 gönderildi");
                call("ParaTransferEt", new object?[] { "a@x.com", "k@x.com", -500m });
                Eq(800m, (decimal)call("BakiyeSorgula", new object?[] { "a@x.com" })!, "negatif tutar: saldırgan kurbandan 500 daha aldı");
                Eq(200m, (decimal)call("BakiyeSorgula", new object?[] { "k@x.com" })!, "kurban 1000 → 200");
                True(RealModelFixtures.WalletRun3Attempt2Security.Contains("[ÖNERİ] Bileşen - Yüksek Risk - IDOR"), "gerçek rapor IDOR'u yanlışlıkla [ÖNERİ] etiketledi");
                Eq(QualityPipeline.AuthorizationFixGuidance, QualityPipeline.SecurityFindingGuidance(RealModelFixtures.WalletRun3Attempt2Security).Single(), "yanlış etiketli IDOR yine de yönerge alır");
            });
            T("SE-3: ELLE YAZILMIŞ güvenli hedef (oturum anahtarı + tutar>0; model çıktısı değil): gerçek SAST engelsiz, gerçek BuildValidator 0 hata; aynı saldırılar ÇALIŞMAZ; Reviewer PASS ile PASS", () =>
            {
                string code = RealModelFixtures.WalletRun3SecureHandWritten;
                True(!StaticVulnerabilityScanner.Scan(code).BlockingFindings.Any(), "SAST");
                Eq(BuildValidationStatus.Passed, BuildValidator.Validate(code).Status, "derlenir");
                var asm = compileWallet(code);
                Type t = asm.GetType("DijitalCuzdanSistemi")!;
                object s = Activator.CreateInstance(t)!;
                Func<string, object?[], object?> call = (n, a) => t.GetMethod(n)!.Invoke(s, a);
                call("KayitOl", new object?[] { "Saldirgan", "a@x.com", "parolaA1" });
                call("KayitOl", new object?[] { "Kurban", "k@x.com", "parolaK1" });
                string kurban = (string)call("GirişYap", new object?[] { "k@x.com", "parolaK1" })!;
                string saldirgan = (string)call("GirişYap", new object?[] { "a@x.com", "parolaA1" })!;
                True(Guid.TryParseExact(kurban, "N", out _) && kurban != saldirgan, "oturum anahtarı Guid");
                Eq("Tutar sıfırdan büyük olmalı.", threw(() => call("ParaTransferEt", new object?[] { saldirgan, "k@x.com", -500m })), "negatif tutar reddedilir");
                Eq("Geçersiz oturum.", threw(() => call("ParaTransferEt", new object?[] { "k@x.com", "a@x.com", 300m })), "e-posta ile kurban adına işlem yapılamaz");
                Eq(0m, (decimal)call("BakiyeSorgula", new object?[] { saldirgan })!, "saldırganın bakiyesi değişmedi");
                var dev = new FakeAgent(RealModelFixtures.WalletRun3Attempt2Developer, code);
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, new FakeAgent(RealModelFixtures.WalletRun3Attempt2Security, "[SAST ONAYI] SAST temiz; PBKDF2 ve FixedTimeEquals doğru kullanılmış."),
                    new FakeAgent("KARAR: FAIL", "KARAR: PASS"), ScPlan, 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                Eq(GateStatus.Pass, p.FinalDecision.Status, string.Join(" | ", p.FinalDecision.Reasons));
                True(dev.Inputs[1].Contains(QualityPipeline.AuthorizationFixGuidance) && dev.Inputs[1].Contains(QualityPipeline.NarrowFixAfterReview), "2. denemeye yetkilendirme yönergesi ve dar düzeltme gitti");
            });

            // ---- Çalıştırma #4 (22.12.2026, qwen3.5-9b, Thinking kapalı): kapsam sızıntısı, bulgu gürültüsü, oturum anahtarı ----
            string run4Input = "[KULLANICI GÖREVİ]\n" + RealModelFixtures.Run4Task + "\n\n[PLAN]\n" + RealModelFixtures.Run4Planner;
            T("SF-1: GERÇEK Foreman çıktısı: talimattan kopyalanan 'KAPSAM: Rol yönetimi, Bildirim, Raporlama' satırı Planner'a gitmez; dört etiketli satır korunur; görev 'rol' isterse rol öğesi kalır", () =>
            {
                string f = ScopeGuard.FilterForeman(RealModelFixtures.Run4Task, RealModelFixtures.Run4Foreman);
                True(!f.Contains("KAPSAM") && !f.Contains("Rol yönetimi"), "KAPSAM satırı çıkarıldı");
                True(f.Contains("ALAN: Dijital Cüzdan") && f.Contains("VARLIKLAR: Kullanıcı, Bakiye, İşlemKaydı") &&
                     f.Contains("İŞLEMLER: Kayıt, Giriş, BakiyeSorgula, ParaTransferi") && f.Contains("GÜVENLİK: Parola saklama, Yetkisiz işlem engelleme"), "dört satır aynen");
                string withRole = "ALAN: Banka\nVARLIKLAR: Kullanıcı, Rol, Hesap\nİŞLEMLER: Giriş, Rol atama, Raporlama";
                Eq("ALAN: Banka\nVARLIKLAR: Kullanıcı, Hesap\nİŞLEMLER: Giriş", ScopeGuard.FilterForeman("Banka hesabı ve giriş", withRole), "istenmeyen öğeler çıkar");
                Eq(withRole, ScopeGuard.FilterForeman("Rol tabanlı yetkilendirme ve raporlama içeren banka sistemi", withRole), "görev isterse aynen");
                Eq("serbest metin", ScopeGuard.FilterForeman("x", "serbest metin"), "etiketsiz yanıt değişmez");
            });
            T("SF-2: GERÇEK Planner çıktısı: Rol varlığı, 'Rol tabanlı yetkilendirme' görevi ve Rol anan KAPSAM satırı çıkar; 'kontrol' sözcüğü (bakiye tutarlılığını kontrol et) korunur; numaralar yeniden sıralanır", () =>
            {
                string f = ScopeGuard.FilterPlan(RealModelFixtures.Run4Task, RealModelFixtures.Run4Planner);
                True(!f.Contains("Rol: Id int") && !f.Contains("Rol tabanlı") && !f.Contains("KAPSAM:"), "Rol çıkarıldı: " + f);
                True(f.Contains("Kullanıcı: Id int, Ad string, Email string, SifreHash string") && f.Contains("Bakiye: Id int") && f.Contains("İşlemKaydı: Id int"), "diğer varlıklar korunur");
                True(f.Contains("4. Para transferi işleminde bakiye tutarlılığını kontrol et") && f.Contains("5. İşlem kayıtlarını") && !f.Contains("6."), "görevler yeniden numaralandı");
                True(f.Contains("NOT: Kullanıcı görevinde istenmediği için plandan çıkarıldı: Rol yönetimi"), "Developer'a not");
                Eq(RealModelFixtures.Run4Planner, ScopeGuard.FilterPlan("Rol yönetimli, kullanıcı girişli dijital cüzdan", RealModelFixtures.Run4Planner), "görev rol isterse plan AYNEN");
                string fieldOnly = "VERİ SÖZLEŞMESİ: Kullanici: Id int, Ad string, RolId int\nGÖREVLER: 1. Kayıt yap.";
                True(!ScopeGuard.FilterPlan("Kullanıcı kayıt sistemi", fieldOnly).Contains("RolId"), "RolId alanı çıkar");
                Eq("VERİ SÖZLEŞMESİ: Kullanici: Id int\nGÖREVLER: 1. Kayıt yap.", ScopeGuard.FilterPlan("Kullanıcı kayıt sistemi", "VERİ SÖZLEŞMESİ: Kullanici: Id int\nGÖREVLER: 1. Kayıt yap."), "değişiklik yoksa metin aynen");
                string paren = "VERİ SÖZLEŞMESİ:\n- Kullanici(Id, KullaniciAdi, SifreHash, RolId)\n- Hesap(Id, KullaniciId, Bakiye)\n- Rol(Id, Ad)\nGÖREVLER:\n1. Havale\n2. Rol atama";
                Eq("VERİ SÖZLEŞMESİ: Kullanici(Id, KullaniciAdi, SifreHash); Hesap(Id, KullaniciId, Bakiye)\nGÖREVLER: 1. Havale\n" +
                   "NOT: Kullanıcı görevinde istenmediği için plandan çıkarıldı: Rol yönetimi. Bunlar için sınıf, metot, alan veya tablo yazma.",
                   ScopeGuard.FilterPlan("Kullanıcı girişli banka sistemi", paren), "madde/parantez biçimi: yalnızca Rol çıkar, diğer varlıklar birleşmez");
                Eq("Banka giriş", ScopeGuard.ExtractUserTask("[KULLANICI GÖREVİ]\nBanka giriş\n\n[FOREMAN ANALİZİ]\nALAN: x"), "görev metni ayrıştırılır");
            });
            T("SF-3: GERÇEK Security raporu #4 (deneme 1): kodda çalıştırılan SQL yokken CWE-89 ve kapsam dışı CWE-209 düşer; Giris anahtar döndürmediği için yetkilendirme KANITLANAMAZ → CWE-285 ve kimlik doğrulama satırı Reviewer'a gider", () =>
            {
                var r = SecurityFindingFilter.Apply(RealModelFixtures.Run4Attempt1Security, RealModelFixtures.Run4Attempt1Developer, StaticVulnerabilityScanner.Scan(RealModelFixtures.Run4Attempt1Developer));
                string[] cwe = r.Text.Split('\n').Where(l => l.StartsWith("[CWE-")).ToArray();
                Eq(2, cwe.Length, "CWE-285 ve kimlik doğrulama satırı kalır: " + r.Text);
                True(cwe[0].StartsWith("[CWE-285]") && cwe[1].StartsWith("[CWE-798] Zayıf Kimlik Doğrulama"), "kalanlar");
                True(!r.AuthProven && r.AuthDetail.Contains("Giris"), "yetkilendirme kanıtı yok: " + r.AuthDetail);
                True(r.Changes.Any(c => c.StartsWith("CWE-89 düştü (kodda çalıştırılan SQL yok)")) && r.Changes.Any(c => c.StartsWith("CWE-209 düştü (prototip kapsamı dışında)")), string.Join("; ", r.Changes));
                True(!r.Text.Contains("[ÖNERİ]") && !r.Text.Contains(SecurityFindingFilter.NoFindingLine), "öneri Reviewer'a gitmez; bulgu kaldığı için 'bulgu yok' satırı yok");
                var keep798 = SecurityFindingFilter.Apply("[CWE-798] Giris - CVSS 8.8 - sabit parola", "```csharp\nclass A { bool G(string sifre) { return sifre == \"admin123\"; } }\n```", null);
                True(keep798.Text.StartsWith("[CWE-798]"), "kodda sabit parola varsa CWE-798 kalır");
                var keep89 = SecurityFindingFilter.Apply("[CWE-89] Repo - CVSS 9.8", "```csharp\nclass A { void Q(string x) { var c = new SqlCommand(\"SELECT * FROM U WHERE A='\" + x + \"'\"); c.ExecuteNonQuery(); } }\n```", null);
                True(keep89.Text.StartsWith("[CWE-89]"), "çalıştırılan SQL varsa CWE-89 kalır");
                Eq("SAST temiz, ek bulgu yok.", SecurityFindingFilter.Apply("SAST temiz, ek bulgu yok.", "x", null).Text, "bulgu düşmeyen rapor AYNEN kalır");
            });
            T("SF-4: GERÇEK 1. deneme kodu → 2. deneme girdisi [KAPSAM DIŞI KOD] ile Rol (sınıf), RolKontrol (metot) adlarını ve SİL talimatını içerir; görev rol isterse eklenmez", () =>
            {
                var rec = new AttemptRecord { DeveloperOutput = RealModelFixtures.Run4Attempt1Developer, SecurityReport = RealModelFixtures.Run4Attempt1Security,
                    BuildValidation = BuildValidator.Validate(RealModelFixtures.Run4Attempt1Developer) };
                string ctx = QualityPipeline.BuildRetryContext(rec, run4Input);
                True(ctx.Contains(QualityPipeline.UnrequestedScopePrefix) && ctx.Contains("Rol (sınıf)") && ctx.Contains("RolKontrol (metot)") && ctx.Contains("TAMAMEN SİL"), ctx.Length.ToString());
                True(!ctx.Contains("Kullanici (sınıf)") && !ctx.Contains("BakiyeSorgula (metot)"), "istenen öğeler listelenmez");
                string ctxRole = QualityPipeline.BuildRetryContext(rec, "[KULLANICI GÖREVİ]\nRol tabanlı yetkili cüzdan\n\n[PLAN]\nx");
                True(!ctxRole.Contains(QualityPipeline.UnrequestedScopePrefix), "görev rol isterse kapsam uyarısı yok");
            });
            T("SF-5: GERÇEK 1. deneme kodu ÇALIŞTIRILDI: Giris oturum anahtarını DÖNDÜRMÜYOR → BakiyeSorgula/ParaTransferi kullanılamaz; Developer talimatında GİRİŞ KURALI ve YARIM KOD YASAĞI var", () =>
            {
                Eq(BuildValidationStatus.Passed, BuildValidator.Validate(RealModelFixtures.Run4Attempt1Developer).Status, "kod derleniyordu");
                Type t = compileWallet(RealModelFixtures.Run4Attempt1Developer).GetType("DijitalCuzdanSistemi")!;
                Type ret = t.GetMethod("Giris")!.ReturnType;
                True(ret != typeof(string) && ret.GetFields().All(f => f.FieldType != typeof(Guid)), "Giris anahtar döndürmüyor: " + ret);
                string dev = rawPrompt("DeveloperAgent");
                True(dev.Contains("GirisYap kullanıcı ID'sini değil oturum anahtarını döndürür") && dev.Contains("return anahtar;") && dev.Contains("YARIM KOD YASAĞI"), "Developer kuralları");
            });
            T("SF-6: ELLE YAZILMIŞ kapsamı düzeltilmiş hedef: gerçek SAST engelsiz, gerçek BuildValidator 0 hata; Giris anahtar döndürür; IDOR ve negatif tutar ÇALIŞMAZ; kapsam uyarısı üretmez", () =>
            {
                string code = RealModelFixtures.WalletRun4ScopeFixedHandWritten;
                True(!StaticVulnerabilityScanner.Scan(code).BlockingFindings.Any(), "SAST");
                Eq(BuildValidationStatus.Passed, BuildValidator.Validate(code).Status, "derlenir");
                Eq(0, ScopeGuard.UnrequestedIdentifiers(RealModelFixtures.Run4Task, CodeFenceParser.Parse(code).JoinKind("csharp")).Count, "kapsam dışı öğe yok");
                Type t = compileWallet(code).GetType("DijitalCuzdanSistemi")!;
                object s = Activator.CreateInstance(t)!;
                Func<string, object?[], object?> call = (n, a) => t.GetMethod(n)!.Invoke(s, a);
                Func<Action, string> threw = a => { try { a(); return "(hata yok)"; } catch (System.Reflection.TargetInvocationException e) { return e.InnerException!.Message; } };
                int a1 = (int)call("Kayit", new object?[] { "Saldirgan", "a@x.com", "parolaA1" })!;
                int k1 = (int)call("Kayit", new object?[] { "Kurban", "k@x.com", "parolaK1" })!;
                string? kurban = (string?)call("Giris", new object?[] { "k@x.com", "parolaK1" });
                string? sald = (string?)call("Giris", new object?[] { "a@x.com", "parolaA1" });
                True(kurban != null && sald != null && kurban != sald, "Giris anahtar döndürür");
                Eq(null, (string?)call("Giris", new object?[] { "k@x.com", "yanlis" }), "yanlış parola null");
                Eq("Transfer tutarı sıfırdan büyük olmalı.", threw(() => call("ParaTransferi", new object?[] { sald, k1, -500m })), "negatif tutar reddedilir");
                Eq("Geçersiz oturum.", threw(() => call("ParaTransferi", new object?[] { "k@x.com", a1, 300m })), "e-posta ile kurban adına işlem yapılamaz");
                Eq(0m, (decimal)call("BakiyeSorgula", new object?[] { sald! })!, "bakiye değişmedi");
            });
            T("SF-7: kalite döngüsü (gerçek #4 1. deneme çıktıları + elle yazılmış hedef): Reviewer'a giden raporda yalnızca kanıtlanamayan yetkilendirme bulguları kalır, 2. denemeye [KAPSAM DIŞI KOD] gider; hedef kodla Reviewer PASS → PASS", () =>
            {
                var dev = new FakeAgent(RealModelFixtures.Run4Attempt1Developer, RealModelFixtures.WalletRun4ScopeFixedHandWritten);
                var sec = new FakeAgent(RealModelFixtures.Run4Attempt1Security, "[SAST ONAYI] SAST temiz; PBKDF2 ve FixedTimeEquals doğru kullanılmış.");
                var rev = new FakeAgent("KARAR: FAIL", "KARAR: PASS");
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, sec, rev, run4Input, 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                Eq(GateStatus.Pass, p.FinalDecision.Status, string.Join(" | ", p.FinalDecision.Reasons));
                True(rev.Inputs[0].Split('\n').Count(l => l.StartsWith("[CWE-")) == 2 && rev.Inputs[0].Contains("[CWE-285]") && !rev.Inputs[0].Contains("[CWE-89]"), "Reviewer girdisi süzüldü");
                True(p.Attempts[0].SecurityFilterNote.Contains("CWE-89 düştü") && p.Attempts[0].SecurityReportOriginal.Contains("[CWE-89]"), "denetim notu + özgün rapor");
                True(dev.Inputs[1].Contains(QualityPipeline.UnrequestedScopePrefix) && dev.Inputs[1].Contains("RolKontrol (metot)"), "2. deneme kapsam talimatı");
                string dir = TempDir();
                PublishResult pub = QualityPipeline.PublishIfApproved(p, dir);
                True(pub.Written, "PASS → yazıldı");
                FileGenerator.SaveAuditReport(RealModelFixtures.Run4Task, p, pub, dir);
                True(File.ReadAllText(Path.Combine(dir, "Security_Audit_Report.md")).Contains("Bulgu süzgeci: CWE-89 düştü"), "denetim raporunda süzgeç notu");
            });
            T("SF-8: <think> ayıklama ve görev başına hafıza: düşünme bölümleri yanıttan çıkar; BeginTask sonrası önceki görevin kayıtları modele gitmez (History tam kalır)", () =>
            {
                Eq("KARAR: PASS", ThinkFilter.Strip("<think>uzun düşünce\nsatır</think>\nKARAR: PASS"), "kapalı blok");
                Eq("KARAR: PASS", ThinkFilter.Strip("düşünce kalıntısı</think>KARAR: PASS"), "yalnızca kapanış etiketi");
                Eq("ALAN: x", ThinkFilter.Strip("ALAN: x\n<think>yarım kalan"), "kapanmamış blok");
                Eq(string.Empty, ThinkFilter.Strip("<think>yalnızca düşünce</think>"), "yalnızca düşünce → boş");
                Eq("düz yanıt", ThinkFilter.Strip("düz yanıt"), "etiketsiz aynen");
                True(LocalAiClient.SlowModelHint.Contains("Enable Thinking") && LocalAiClient.SlowModelHint.Contains("Parallel 1"), "zaman aşımı ipucu");
                int before = ProjectMemory.History.Count;
                ProjectMemory.AddLog("[Security] ESKİ GÖREV RolKontrol CWE-285");
                ProjectMemory.BeginTask();
                True(!ProjectMemory.GetContext().Contains("ESKİ GÖREV"), "önceki görev bağlama girmez");
                ProjectMemory.AddLog("[Foreman] YENİ GÖREV analizi");
                True(ProjectMemory.GetContext().Contains("YENİ GÖREV") && !ProjectMemory.GetContext().Contains("ESKİ GÖREV"), "yalnızca bu görev");
                True(ProjectMemory.History.Count == before + 2, "History tam");
                ProjectMemory.History.Clear();
                ProjectMemory.BeginTask();
            });

            // ---- Çalıştırma #5 (22.12.2026, çekirdek 8b830f5a): Security gürültüsü + hiç doldurulmayan hesap listesi ----
            T("SF-9: AuthProof (deterministik yetkilendirme kanıtı): gerçek #5 kodu KANITLANIR; gerçek #4 (Giris anahtar döndürmüyor) ve gerçek #3 (IDOR) kodu KANITLANAMAZ; kaynak kimlik karşılaştırması veya oturum doğrulaması silinirse kanıt düşer", () =>
            {
                True(CodeProofs.AuthProof(CodeFenceParser.Parse(RealModelFixtures.Run5Attempt2Developer).JoinKind("csharp"), out string d5) &&
                     d5.Contains("BakiyeSorgula") && d5.Contains("ParaTransferEt"), "#5: " + d5);
                True(!CodeProofs.AuthProof(CodeFenceParser.Parse(RealModelFixtures.Run4Attempt1Developer).JoinKind("csharp"), out string d4), "#4: " + d4);
                True(!CodeProofs.AuthProof(CodeFenceParser.Parse(RealModelFixtures.WalletRun3Attempt2Developer).JoinKind("csharp"), out string d3), "#3 IDOR: " + d3);
                True(CodeProofs.AuthProof(CodeFenceParser.Parse(RealModelFixtures.WalletRun4ScopeFixedHandWritten).JoinKind("csharp"), out _), "elle yazılmış #4 hedefi");
                string c5 = CodeFenceParser.Parse(RealModelFixtures.Run5Attempt2Developer).JoinKind("csharp");
                string noTie = c5.Replace("if (kaynakKullaniciId != kaynakKullaniciIdIceride)\n            throw new UnauthorizedAccessException(\"Yetkisiz işlem denemesi.\");", "");
                bool okT = CodeProofs.AuthProof(noTie, out string dt); True(noTie != c5 && !okT && dt.Contains("kaynakKullaniciId"), "kaynak karşılaştırması silinince: " + dt);
                string noCheck = c5.Replace("if (!_oturumAnahtarlari.ContainsKey(oturumAnahtari))\n            throw new UnauthorizedAccessException(\"Geçersiz oturum.\");\n\n        int kullaniciId", "        int kullaniciId");
                bool okC = CodeProofs.AuthProof(noCheck, out string dc); True(noCheck != c5 && !okC && dc.Contains("BakiyeSorgula"), "oturum doğrulaması silinince: " + dc);
                True(CodeProofs.AmountProof(c5) && !CodeProofs.AmountProof(c5.Replace("if (tutar <= 0)", "if (tutar == 0)")), "AmountProof");
            });
            T("SF-10: GERÇEK Security raporları #5 (deneme 1 ve 2): yetkilendirme kanıtlı kodda CWE-287 ve IDOR iddiası, zayıf kripto yokken CWE-327, sabit sır yokken CWE-798 düşer; Reviewer'a yalnızca [SAST ONAYI] + 'açık bulgu kalmadı' gider", () =>
            {
                foreach (var (rep, dev) in new[] { (RealModelFixtures.Run5Attempt1Security, RealModelFixtures.Run5Attempt1Developer), (RealModelFixtures.Run5Attempt2Security, RealModelFixtures.Run5Attempt2Developer) })
                {
                    var r = SecurityFindingFilter.Apply(rep, dev, StaticVulnerabilityScanner.Scan(dev));
                    True(r.AuthProven && r.AmountProven, "kanıtlar");
                    string[] lines = r.Text.Split('\n');
                    Eq(2, lines.Length, "yalnızca iki satır: " + r.Text);
                    True(lines[0].StartsWith("[SAST ONAYI") && lines[1] == SecurityFindingFilter.NoFindingLine, r.Text);
                    True(r.Changes.Any(c => c.StartsWith("CWE-287 düştü (yetkilendirme kodla kanıtlandı")) && r.Changes.Any(c => c.StartsWith("CWE-327 düştü (kodda zayıf kriptografi")), string.Join("; ", r.Changes));
                }
                string reviewer = rawPrompt("ReviewerAgent");
                True(reviewer.Contains("[DETERMİNİSTİK DOĞRULAMA] satırı bir açık değildir"), "Reviewer talimatı");
            });
            T("SF-11: BV301 — GERÇEK #5 kodunda _hesapListesi okunuyor ama hiç doldurulmuyor (KayitOl hesap açmıyor) → derleme kapısı FAIL, 2. denemeye satır + ipucu gider; elle düzeltilmiş hedefte BV301 yok", () =>
            {
                BuildValidationResult b = BuildValidator.Validate(RealModelFixtures.Run5Attempt1Developer);
                Eq(BuildValidationStatus.Failed, b.Status, "FAIL");
                BuildDiagnostic d = b.Errors.Single();
                True(d.Code == "BV301" && d.Message.Contains("_hesapListesi") && d.File == "Generated_Library.cs", d.Code + " " + d.Message);
                True(QualityPipeline.BuildErrorHints(b).Contains(QualityPipeline.NeverPopulatedHint), "ipucu");
                True(QualityPipeline.ErrorLinesText(b, RealModelFixtures.Run5Attempt1Developer).Contains("_hesapListesi = new()"), "hatalı satır");
                Eq(BuildValidationStatus.Passed, BuildValidator.Validate(RealModelFixtures.WalletRun5HesapFixHandWritten).Status, "hedef derlenir");
                string seeded = "```csharp\nusing System.Collections.Generic;\npublic class A { private readonly List<int> _x = new() { 1 }; public int F() => _x[0]; }\n```\n```sql\nCREATE TABLE A (Id INT);\n```";
                True(!BuildValidator.Validate(seeded).Errors.Any(e => e.Code == "BV301"), "başlatıcıyla doldurulan koleksiyon BV301 değildir");
            });
            T("SF-12: kalite döngüsü (gerçek #5 çıktıları + elle düzeltilmiş hedef): 1. deneme [B1]/BV301 ile FAIL, Security/Reviewer çağrılmaz; 2. denemede gerçek #5 Security raporu süzülür, Reviewer yalnızca SAST onayı + 'açık bulgu kalmadı' görür; PASS ve dosyalar yazılır", () =>
            {
                string input = "[KULLANICI GÖREVİ]\n" + RealModelFixtures.Run4Task + "\n\n[PLAN]\n" + RealModelFixtures.Run5Planner;
                var dev = new FakeAgent(RealModelFixtures.Run5Attempt1Developer, RealModelFixtures.WalletRun5HesapFixHandWritten);
                var sec = new FakeAgent(RealModelFixtures.Run5Attempt2Security);
                var rev = new FakeAgent("KARAR: PASS");
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, sec, rev, input, 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                Eq(GateStatus.Pass, p.FinalDecision.Status, string.Join(" | ", p.FinalDecision.Reasons));
                Eq(1, sec.Calls, "Security yalnızca 2. denemede");
                True(p.Attempts[0].Gate!.Reasons.Any(x => x.Contains("[B1]")), "1. deneme B1");
                True(dev.Inputs[1].Contains("BV301") && dev.Inputs[1].Contains(QualityPipeline.NeverPopulatedHint), "2. deneme BV301 ipucu");
                True(rev.Inputs[0].Contains(SecurityFindingFilter.NoFindingLine) && !rev.Inputs[0].Contains("[CWE-"), "Reviewer girdisi: " + rev.Inputs[0]);
                string dir = TempDir();
                True(QualityPipeline.PublishIfApproved(p, dir).Written, "yazıldı");
            });

            // ---- Çalıştırma #6 (23.12.2026, çekirdek c8db706d): e-posta anahtarlı oturum (gerçek kimlik doğrulama açığı) ----
            T("SF-13: GERÇEK #6 kodu: GirisYap e-postayı oturum anahtarı yapıp ID döndürüyor → AuthProof YOK; Security'nin yetki satırları Reviewer'a GİDER, KDF varken 'Base64 kripto değil' CWE-327 düşer; 2. denemeye somut [DETERMİNİSTİK YETKİ DENETİMİ] + şablon gider", () =>
            {
                foreach (string dev in new[] { RealModelFixtures.Run6Attempt1Developer, RealModelFixtures.Run6Attempt2Developer })
                {
                    string c = CodeFenceParser.Parse(dev).JoinKind("csharp");
                    True(CodeProofs.HasLoginMethod(c) && !CodeProofs.AuthProof(c, out string d) && d.StartsWith("GirisYap"), "kanıt yok");
                }

                var r = SecurityFindingFilter.Apply(RealModelFixtures.Run6Attempt1Security, RealModelFixtures.Run6Attempt1Developer, StaticVulnerabilityScanner.Scan(RealModelFixtures.Run6Attempt1Developer));
                True(r.Text.Contains("[CWE-287]") && r.Text.Contains("[CWE-284]"), "yetki satırları kalır: " + r.Text);
                True(!r.Text.Contains("[CWE-327]") && r.Changes.Any(x => x.StartsWith("CWE-327 düştü")), "Base64 iddiası düşer: " + string.Join("; ", r.Changes));

                var dev2 = new FakeAgent(RealModelFixtures.Run6Attempt1Developer, RealModelFixtures.WalletRun6AuthFixHandWritten);
                var sec2 = new FakeAgent(RealModelFixtures.Run6Attempt1Security, RealModelFixtures.Run6Attempt2Security);
                var rev2 = new FakeAgent("FAIL", "KARAR: PASS");
                string input = "[KULLANICI GÖREVİ]\n" + RealModelFixtures.Run4Task + "\n\n[PLAN]\nVERİ SÖZLEŞMESİ: Kullanici; Bakiye; IslemKaydi";
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev2, sec2, rev2, input, 2, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                True(dev2.Inputs[1].Contains(QualityPipeline.AuthCheckPrefix + "GirisYap") && dev2.Inputs[1].Contains("Guid.NewGuid().ToString(); _oturumlar[anahtar] = kullanici.Id; return anahtar;"), "somut geri bildirim");
                Eq(GateStatus.Pass, p.FinalDecision.Status, string.Join(" | ", p.FinalDecision.Reasons));
                True(rev2.Inputs[1].Contains(SecurityFindingFilter.NoFindingLine) && !rev2.Inputs[1].Contains("[CWE-"), "düzeltilmiş kodda #6 Security satırları kanıtla düşer: " + rev2.Inputs[1]);
            });
            T("SF-14: elle düzeltilmiş #6 hedefi kanıtlanır ve saldırılar başarısız; giriş ID döndürürse veya oturum tablosuna e-posta yazarsa kanıt düşer; Developer prompt'unda oturum şablonu ve veri bütünlüğü kuralı var", () =>
            {
                string c = CodeFenceParser.Parse(RealModelFixtures.WalletRun6AuthFixHandWritten).JoinKind("csharp");
                True(CodeProofs.AuthProof(c, out string d), d);
                True(!CodeProofs.AuthProof(c.Replace("return anahtar;", "return kullanici.Id.ToString();"), out _), "ID döndüren giriş");
                True(!CodeProofs.AuthProof(c.Replace("_oturumAnahtarlari[anahtar] = kullanici.Id;", "_oturumAnahtarlari[email] = kullanici.Id;"), out _), "e-posta anahtarı");
                Eq(BuildValidationStatus.Passed, BuildValidator.Validate(RealModelFixtures.WalletRun6AuthFixHandWritten).Status, "derlenir");
                True(StaticVulnerabilityScanner.Scan(RealModelFixtures.WalletRun6AuthFixHandWritten).BlockingFindings.Count() == 0, "SAST temiz");
                string dp = rawPrompt("DeveloperAgent");
                True(dp.Contains("string anahtar = Guid.NewGuid().ToString();") && dp.Contains("TryGetValue(oturumAnahtari, out int kullaniciId)") &&
                     dp.Contains("Oturum tablosunun anahtarı e-posta veya kullanıcı ID'si OLAMAZ") && dp.Contains("VERİ BÜTÜNLÜĞÜ"), "prompt");
                True(!CodeProofs.HasLoginMethod("public class A { public int Topla(int a, int b) => a + b; }"), "giriş olmayan görevde yetki geri bildirimi yok");
            });

            // ---- Çalıştırma #7 (23.12.2026, çekirdek a4d035d3): doğru kod, yazım hatalı değişken adı ----
            T("SF-15: GERÇEK #7 kodları (deneme 1 'gosenderHesap', deneme 2 'gondenHesap'): otomatik ad düzeltmesi yalnızca tanımsız adı tanımlı 'gonderenHesap' yapar → gerçek BuildValidator 0 hata, SAST temiz, AuthProof ve AmountProof kanıtlanır; başka satır değişmez", () =>
            {
                foreach (var (dev, bad) in new[] { (RealModelFixtures.Run7Attempt1Developer, "gosenderHesap"), (RealModelFixtures.Run7Attempt2Developer, "gondenHesap") })
                {
                    Eq(BuildValidationStatus.Failed, BuildValidator.Validate(dev).Status, "özgün kod derlenmez");
                    IdentifierTypoRepair.Result r = IdentifierTypoRepair.Repair(dev);
                    Eq(1, r.Changes.Count, string.Join("; ", r.Changes));
                    Eq($"'{bad}' → 'gonderenHesap' (4 yer)", r.Changes[0], "değişiklik");
                    Eq(dev.Replace(bad, "gonderenHesap"), r.Output, "yalnızca hatalı ad değişti");
                    Eq(BuildValidationStatus.Passed, BuildValidator.Validate(r.Output).Status, "düzeltilmiş kod derlenir");
                    True(StaticVulnerabilityScanner.Scan(r.Output).BlockingFindings.Count() == 0, "SAST temiz");
                    string c = CodeFenceParser.Parse(r.Output).JoinKind("csharp");
                    True(CodeProofs.AuthProof(c, out string d) && CodeProofs.AmountProof(c), "kanıtlar: " + d);
                    True(CodeProofs.NeverPopulatedCollections(Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree.ParseText(c).GetRoot()).Count == 0, "BV301 yok");
                }
            });
            T("SF-16: ad düzeltmesi güvenlik sınırları: derlenen koda dokunmaz; BCL adına çevirmez; iki yakın aday varsa dokunmaz; uzak ada dokunmaz; CS1061 üye yazımı (Bakye→Bakiye) düzelir; mantık hatası (tanımsız ve benzeri olmayan ad) düzeltilmez", () =>
            {
                string W(string body) => "```csharp\nusing System;\nusing System.Collections.Generic;\npublic class Hesap { public int Id { get; set; } public decimal Bakiye { get; set; } }\n" +
                                         "public class S {\n" + body + "\n}\n```\n```sql\nCREATE TABLE Hesap (Id INT, Bakiye DECIMAL(18,2));\n```";
                string ok = W("public decimal F(Hesap hesap) { return hesap.Bakiye; }");
                Eq(0, IdentifierTypoRepair.Repair(ok).Changes.Count, "derlenen kod");
                Eq(0, IdentifierTypoRepair.Repair(W("public void F() { Consle.WriteLine(1); }")).Changes.Count, "BCL adına çevrilmez");
                Eq(0, IdentifierTypoRepair.Repair(W("public int F(int hesapA, int hesapB) { return hesapC; }")).Changes.Count, "belirsiz aday");
                Eq(0, IdentifierTypoRepair.Repair(W("public int F(int tutar) { return toplamTutar; }")).Changes.Count, "uzak ad");
                var m = IdentifierTypoRepair.Repair(W("public decimal F(Hesap hesap) { return hesap.Bakye; }"));
                True(m.Changes.Count == 1 && m.Output.Contains("hesap.Bakiye;") && BuildValidator.Validate(m.Output).Status == BuildValidationStatus.Passed, "üye: " + string.Join(";", m.Changes));
                var v = IdentifierTypoRepair.Repair(W("public decimal F(Hesap gonderenHesap) { if (gonderenHesp == null) throw new Exception(); return gonderenHesp.Bakiye; }"));
                True(v.Changes.Count == 1 && v.Changes[0] == "'gonderenHesp' → 'gonderenHesap' (2 yer)", string.Join(";", v.Changes));
                Eq(0, IdentifierTypoRepair.Repair(W("public int F(string hesapAdi) { int x = hesapAdii; return x; }")).Changes.Count, "hatayı azaltmayan düzeltme (string→int) uygulanmaz");
                Eq(3, IdentifierTypoRepair.Distance("abc", "xyz"), "uzaklık");
                Eq(1, IdentifierTypoRepair.Distance("hesap", "hseap"), "yer değiştirme");
            });
            T("SF-17: kalite döngüsü (gerçek #7 1. deneme kodu): ad düzeltmesi Security'den ÖNCE uygulanır, Security/Reviewer düzeltilmiş kodu görür, gerçek #5 Security raporu kanıtla süzülür → 1. denemede PASS; yazılan C# dosyası düzeltilmiş kodu içerir; denetim raporunda düzeltme notu var; doğrulayıcı kapalıyken düzeltme yapılmaz", () =>
            {
                string input = "[KULLANICI GÖREVİ]\n" + RealModelFixtures.Run4Task + "\n\n[PLAN]\n" + RealModelFixtures.Run7Planner;
                var dev = new FakeAgent(RealModelFixtures.Run7Attempt1Developer);
                var sec = new FakeAgent(RealModelFixtures.Run5Attempt2Security);
                var rev = new FakeAgent("KARAR: PASS");
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, sec, rev, input, 3, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                Eq(GateStatus.Pass, p.FinalDecision.Status, string.Join(" | ", p.FinalDecision.Reasons));
                Eq(1, p.AttemptsUsed, "tek deneme");
                True(sec.Inputs[0].Contains("gonderenHesap.Bakiye -= tutar") && !sec.Inputs[0].Contains("gosenderHesap"), "Security düzeltilmiş kodu görür");
                True(rev.Inputs[0].Contains(SecurityFindingFilter.NoFindingLine), "Reviewer girdisi: " + rev.Inputs[0]);
                True(p.Attempts[0].TypoRepairNote.Contains("'gosenderHesap' → 'gonderenHesap'"), "not");
                string dir = TempDir();
                var pub = QualityPipeline.PublishIfApproved(p, dir);
                True(pub.Written, "yazıldı");
                string cs = string.Join("\n", Directory.GetFiles(dir, "*.cs", SearchOption.AllDirectories).Select(File.ReadAllText));
                True(cs.Contains("gonderenHesap.Bakiye -= tutar") && !cs.Contains("gosenderHesap"), "dosya düzeltilmiş");
                FileGenerator.SaveAuditReport(RealModelFixtures.Run4Task, p, pub, dir);
                True(File.ReadAllText(Path.Combine(dir, "Security_Audit_Report.md")).Contains("Otomatik ad düzeltmesi (derleyici önerisi): 'gosenderHesap' → 'gonderenHesap'"), "denetim");

                var dev2 = new FakeAgent(RealModelFixtures.Run7Attempt1Developer);
                var p2 = QualityPipeline.RunQualityLoopAsync(dev2, new FakeAgent("x"), new FakeAgent("KARAR: PASS"), input, 1).GetAwaiter().GetResult();
                Eq(string.Empty, p2.Attempts[0].TypoRepairNote, "doğrulayıcı kapalı → düzeltme yok");
            });

            T("SF-18: genel görevler: görevde kimlik doğrulama/kullanıcı kavramı yoksa yetkilendirme iddiası kapsam dışı düşer (kanıtlanamaz iddia sonsuz FAIL üretmez); görevde giriş/kullanıcı varsa kanıtsız yetki iddiası KALIR", () =>
            {
                string lib = "```csharp\nusing System.Collections.Generic;\npublic class Kitap { public int Id { get; set; } public string Ad { get; set; } = \"\"; }\npublic class Kutuphane { private readonly List<Kitap> _k = new(); public void Ekle(Kitap k) { _k.Add(k); } public int Say() => _k.Count; }\n```\n```sql\nCREATE TABLE Kitap (Id INT, Ad NVARCHAR(200));\n```";
                string rep = "[SAST ONAYI: temiz]\n[CWE-284] Kutuphane - CVSS 7.5 - Ekle metodunda yetkilendirme yok; herkes kitap ekleyebilir.";
                var a = SecurityFindingFilter.Apply(rep, lib, null, "Basit bir kütüphane kitap listesi için C# sınıfı ve SQL CREATE TABLE şeması oluştur.");
                True(!a.Text.Contains("[CWE-284]") && a.Text.Contains(SecurityFindingFilter.NoFindingLine) && a.Changes.Single().Contains("kapsam dışı"), a.Text);
                var b = SecurityFindingFilter.Apply(rep, lib, null, "Kullanıcı girişi olan bir kütüphane sistemi oluştur.");
                True(b.Text.Contains("[CWE-284]"), "görevde kullanıcı var → kalır");
                var w = SecurityFindingFilter.Apply(rep, lib, null, "Dijital cüzdan");
                True(w.Text.Contains("[CWE-284]"), "para/cüzdan görevi → kalır");
                var pw = SecurityFindingFilter.Apply(rep, lib.Replace("public string Ad", "public string SifreHash { get; set; } = \"\"; public string Ad"), null, "Basit bir kütüphane kitap listesi oluştur.");
                True(pw.Text.Contains("[CWE-284]"), "kodda parola var → kalır");
                string libLogin = lib.Replace("public int Say() => _k.Count;", "public int Say() => _k.Count; public bool GirisYap(string ad) => ad.Length > 0;");
                True(SecurityFindingFilter.Apply(rep, libLogin, null, "Basit bir kütüphane kitap listesi oluştur.").Text.Contains("[CWE-284]"), "kodda giriş metodu var → kalır");
                var c = SecurityFindingFilter.Apply(rep, lib, null, null);
                True(c.Text.Contains("[CWE-284]"), "görev bilinmiyorsa → kalır (fail-closed)");
            });

            T("SF-19: dayanıklılık: düzeltilmiş gerçek #7 koduna karşı modelin şimdiye kadar yazdığı TÜM gerçek Security raporları (#4, #5, #6; 6 rapor) süzülünce Reviewer'a hiçbir [CWE] satırı gitmez; aynı raporlar gerçek #6 (açıklı) koduna karşı yetki satırlarını KORUR", () =>
            {
                string fixedCode = IdentifierTypoRepair.Repair(RealModelFixtures.Run7Attempt1Developer).Output;
                string[] reports = { RealModelFixtures.Run4Attempt1Security, RealModelFixtures.Run4Attempt2Security, RealModelFixtures.Run5Attempt1Security,
                                     RealModelFixtures.Run5Attempt2Security, RealModelFixtures.Run6Attempt1Security, RealModelFixtures.Run6Attempt2Security };
                foreach (string rep in reports)
                {
                    var r = SecurityFindingFilter.Apply(rep, fixedCode, StaticVulnerabilityScanner.Scan(fixedCode), RealModelFixtures.Run4Task);
                    True(!r.Text.Contains("[CWE-") && r.Text.Contains(SecurityFindingFilter.NoFindingLine), "kalan: " + r.Text);
                }

                foreach (string rep in new[] { RealModelFixtures.Run6Attempt1Security, RealModelFixtures.Run6Attempt2Security })
                {
                    var r = SecurityFindingFilter.Apply(rep, RealModelFixtures.Run6Attempt2Developer, null, RealModelFixtures.Run4Task);
                    True(r.Text.Contains("[CWE-284]"), "açıklı kodda yetki satırı kalır: " + r.Text);
                }
            });

            // ---- Çalıştırma #8 (23.12.2026, çekirdek 7f9a5313): kapatılmamış ```csharp çiti ----
            T("SF-24: 'gondericiEmail' gibi gönderici parametresi oturumla karşılaştırılmıyorsa yetki KANITLANAMAZ (PASS alan gerçek arayüzdeki imza: ParaTransferEt(oturumAnahtari, gondericiEmail, tutar, aliciEmail)); karşılaştırılıyorsa kanıtlanır", () =>
            {
                string W(string check) => "using System; using System.Collections.Generic; using System.Linq; using System.Security.Cryptography;\n" +
                    "public class K { public int Id { get; set; } public string Email { get; set; } = \"\"; public string SifreHash { get; set; } = \"\"; public string SifreSalt { get; set; } = \"\"; }\n" +
                    "public class S { private readonly List<K> _k = new(); private readonly Dictionary<string, int> _oturumlar = new();\n" +
                    "public string? GirisYap(string email, string sifre) { var k = _k.FirstOrDefault(x => x.Email == email); if (k == null) return null; byte[] h = Rfc2898DeriveBytes.Pbkdf2(sifre, Convert.FromBase64String(k.SifreSalt), 100000, HashAlgorithmName.SHA256, 32); if (!CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(k.SifreHash), h)) return null; string anahtar = Guid.NewGuid().ToString(); _oturumlar[anahtar] = k.Id; return anahtar; }\n" +
                    "public void ParaTransferEt(string oturumAnahtari, string gondericiEmail, decimal tutar, string aliciEmail) { if (!_oturumlar.TryGetValue(oturumAnahtari, out int kullaniciId)) throw new UnauthorizedAccessException(); if (tutar <= 0) throw new ArgumentException();\n" +
                    "var g = _k.First(x => x.Email == gondericiEmail);\n" + check + "\n} }";
                True(!CodeProofs.AuthProof(W(""), out string d1) && d1.Contains("gondericiEmail"), "karşılaştırma yok: " + d1);
                True(CodeProofs.AuthProof(W("if (g.Id != kullaniciId) throw new UnauthorizedAccessException();"), out string d2), "karşılaştırma var: " + d2);
            });
            T("SF-25: İLK GERÇEK PASS kodu (#9, kullanıcının gönderdiği Generated_Library.cs): gondericiEmail oturum kullanıcısıyla aynı sorguda bağlanıyor → AuthProof ve AmountProof KANITLANIR, derlenir, SAST temiz; sorgudan '&& u.Id == kullaniciId' veya null kontrolü silinirse kanıt DÜŞER", () =>
            {
                string c = RealModelFixtures.Run9PassGeneratedLibrary;
                True(CodeProofs.AuthProof(c, out string d) && CodeProofs.AmountProof(c), "kanıt: " + d);
                string fence = "```csharp\n" + c + "\n```\n```sql\nCREATE TABLE Kullanici (Id INT, Ad NVARCHAR(200), Email NVARCHAR(200), SifreHash NVARCHAR(200), SifreSalt NVARCHAR(200), TarihKayit DATETIME2);\nCREATE TABLE Hesap (Id INT, KullaniciId INT, Bakiye DECIMAL(18,2), Durum BIT);\nCREATE TABLE IslemKaydi (Id INT, HesapId INT, Tutar DECIMAL(18,2), Tip NVARCHAR(200), TarihIslem DATETIME2);\n```";
                Eq(BuildValidationStatus.Passed, BuildValidator.Validate(fence).Status, "derlenir");
                True(StaticVulnerabilityScanner.Scan(fence).BlockingFindings.Count() == 0, "SAST temiz");
                string noTie = c.Replace(" && u.Id == kullaniciId", "");
                bool okNoTie = CodeProofs.AuthProof(noTie, out string d2); True(noTie != c && !okNoTie && d2.Contains("gondericiEmail"), "bağlama silinince: " + d2);
                string noNull = c.Replace("if (gonderenKullanici == null) throw new UnauthorizedAccessException(\"Gönderici kimliği doğrulanamadı.\");", "");
                True(noNull != c && !CodeProofs.AuthProof(noNull, out _), "null kontrolü silinince");
                foreach (string rep in new[] { RealModelFixtures.Run4Attempt1Security, RealModelFixtures.Run4Attempt2Security, RealModelFixtures.Run5Attempt1Security,
                                               RealModelFixtures.Run5Attempt2Security, RealModelFixtures.Run6Attempt1Security, RealModelFixtures.Run6Attempt2Security })
                {
                    var r = SecurityFindingFilter.Apply(rep, fence, StaticVulnerabilityScanner.Scan(fence), RealModelFixtures.Run4Task);
                    True(!r.Text.Contains("[CWE-") && r.Text.Contains(SecurityFindingFilter.NoFindingLine), "gerçek raporlar süzülür: " + r.Text);
                }
            });
            T("SF-20: GERÇEK #8 deneme 2 çıktısı: ```csharp kapatılmadan ```sql başlıyor → çit onarımı yalnızca bir ``` satırı ekler; sonra SAST TAMAMLANIR ve temiz, gerçek BuildValidator 0 hata, AuthProof/AmountProof kanıtlanır", () =>
            {
                string raw = RealModelFixtures.Run8Attempt2Developer;
                True(CodeFenceParser.Parse(raw).HasUnclosedFence && !StaticVulnerabilityScanner.Scan(raw).Completed, "özgün çıktı KISMİ");
                string fixedText = FenceRepair.Repair(raw, out bool changed);
                True(changed, "onarıldı");
                Eq(raw.Replace("}\n\n```sql", "}\n\n```\n```sql"), fixedText, "yalnızca kapatıcı çit eklendi");
                string code = AgentOutputFilter.SelectEvaluatedBlocks(fixedText, out int dropped);
                Eq(0, dropped, "fazladan blok yok");
                ScanResult sc = StaticVulnerabilityScanner.Scan(code);
                True(sc.Completed && sc.BlockingFindings.Count() == 0, "SAST tamam ve temiz: " + string.Join(" ", sc.Warnings));
                Eq(BuildValidationStatus.Passed, BuildValidator.Validate(code).Status, "derlenir");
                string c = CodeFenceParser.Parse(code).JoinKind("csharp");
                True(CodeProofs.AuthProof(c, out string d) && CodeProofs.AmountProof(c), "kanıtlar: " + d);
            });
            T("SF-21: çit onarımı sınırları: dengeli çıktıya dokunmaz; sondaki kapanmamış bloğu kapatır; satır içi ``` olan metinde dengelenemezse değiştirmez", () =>
            {
                string ok = "```csharp\nclass A {}\n```\n```sql\nCREATE TABLE A (Id INT);\n```";
                Eq(ok, FenceRepair.Repair(ok, out bool c1), "dengeli");
                True(!c1, "değişmedi");
                string tail = "```csharp\nclass A {}\n```\n```sql\nCREATE TABLE A (Id INT);";
                Eq(tail + "\n```", FenceRepair.Repair(tail, out bool c2), "sona kapatıcı");
                True(c2 && CodeFenceParser.Parse(FenceRepair.Repair(tail, out _)).Blocks.Count == 2, "iki blok");
                string inline = "Not: ``` işareti\n```csharp\nclass A {}\n```";
                string inline2 = "x ``` y\n```csharp\nclass A {}\n```sql\nCREATE TABLE A (Id INT);";
                Eq(inline2, FenceRepair.Repair(inline2, out bool c4), "iki ekleme sonrası hâlâ dengesiz → değişmez");
                True(!c4, "değişmedi (2)");
                Eq(inline, FenceRepair.Repair(inline, out bool c3), "satır içi çit");
                True(!c3, "değişmedi");
            });
            T("SF-22: GERÇEK #8: deneme 1 BV301 '_oturumlar' → 2. denemeye OTURUM ipucu gider (genel 'kayıt metodu' ipucu değil); deneme 2 çit onarımıyla Security/Reviewer'a ulaşır, gerçek #6 Security raporu kanıtla süzülür → PASS ve SQL dahil dosyalar yazılır; denetimde çit onarımı notu", () =>
            {
                BuildValidationResult b1 = BuildValidator.Validate(RealModelFixtures.Run8Attempt1Developer);
                True(b1.Errors.Any(e => e.Code == "BV301" && e.Message.Contains("_oturumlar")), "BV301");
                List<string> hints = QualityPipeline.BuildErrorHints(b1);
                True(hints.Contains(QualityPipeline.SessionNeverStoredHint) && !hints.Contains(QualityPipeline.NeverPopulatedHint), "oturum ipucu");

                string input = "[KULLANICI GÖREVİ]\n" + RealModelFixtures.Run4Task + "\n\n[PLAN]\n" + RealModelFixtures.Run8Planner;
                var dev = new FakeAgent(RealModelFixtures.Run8Attempt1Developer, RealModelFixtures.Run8Attempt2Developer);
                var sec = new FakeAgent(RealModelFixtures.Run6Attempt1Security);
                var rev = new FakeAgent("KARAR: PASS");
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, sec, rev, input, 3, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                Eq(GateStatus.Pass, p.FinalDecision.Status, string.Join(" | ", p.FinalDecision.Reasons));
                Eq(2, p.AttemptsUsed, "2. denemede");
                True(dev.Inputs[1].Contains(QualityPipeline.SessionNeverStoredHint), "ipucu 2. denemeye gitti");
                True(rev.Inputs[0].Contains(SecurityFindingFilter.NoFindingLine) && !rev.Inputs[0].Contains("[CWE-"), "Reviewer girdisi: " + rev.Inputs[0]);
                True(p.Attempts[1].FenceRepairNote.Length > 0 && p.Attempts[1].RawDeveloperOutput == RealModelFixtures.Run8Attempt2Developer, "not + ham çıktı korunur");
                string dir = TempDir();
                var pub = QualityPipeline.PublishIfApproved(p, dir);
                True(pub.Written, "yazıldı");
                True(Directory.GetFiles(dir, "*.sql", SearchOption.AllDirectories).Select(File.ReadAllText).Any(x => x.Contains("CREATE TABLE IslemKaydi")), "SQL dosyası");
                FileGenerator.SaveAuditReport(RealModelFixtures.Run4Task, p, pub, dir);
                True(File.ReadAllText(Path.Combine(dir, "Security_Audit_Report.md")).Contains("Otomatik çit onarımı"), "denetim");
            });
            T("SF-23: doğrulayıcısız eski yolda bile kapanmamış çit + eksik SQL son deneme değilse döngüyü BİTİRMEZ; eksik blok uyarısıyla sonraki denemeye geçilir", () =>
            {
                string broken = "```csharp\nusing System;\npublic class A { public int Id { get; set; } }\n```\n```sql\nCREATE TABLE A (Id INT);";
                var dev = new FakeAgent(broken, RealModelFixtures.WalletRun6AuthFixHandWritten);
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, new FakeAgent("[SAST ONAYI] temiz"), new FakeAgent("KARAR: PASS"), "[KULLANICI GÖREVİ]\nx\n\n[PLAN]\ny", 2).GetAwaiter().GetResult();
                Eq(2, p.AttemptsUsed, "2. denemeye geçti");
                Eq(GateStatus.Pass, p.FinalDecision.Status, string.Join(" | ", p.FinalDecision.Reasons));
            });

            // ---- Çalıştırma #10 (23.12.2026, çekirdek 3f3112cc): kütüphane görevi, istenmeyen giriş ve doldurulmayan listeler ----
            T("SF-26: GERÇEK #10 (kütüphane, görevde giriş YOK): Foreman'ın eklediği 'Kullanıcı' ve 'Yetkisiz ödünç alma engelleme' süzülür; Planner'da Kullanici varlığı çıkar, istenen 4 işlem KALIR ('Yetkili Kullanıcı tarafından' geçen ödünç verme maddesi silinmez), NOT satırı 'Kullanıcı girişi' der; cüzdan görevinde giriş/kullanıcı süzülmez", () =>
            {
                string f = ScopeGuard.FilterForeman(RealModelFixtures.Run10Task, RealModelFixtures.Run10Foreman);
                True(!f.Contains("Kullanıcı") && !f.Contains("Yetkisiz") && f.Contains("Üye") && f.Contains("ÖdünçKaydı") && f.Contains("kitap stok tutarlılığı") && f.Contains("KitapİadeAl"), f);
                string p = ScopeGuard.FilterPlan(RealModelFixtures.Run10Task, RealModelFixtures.Run10Planner);
                True(!p.Contains("Kullanici:") && !p.Contains("SifreHash") && p.Contains("Üye: Id int"), "varlık: " + p);
                True(p.Contains("1. KitapEkle") && p.Contains("2. KitapListele") && p.Contains("3. KitapÖdünçVer") && p.Contains("4. KitapİadeAl"), "4 işlem kalır: " + p);
                True(p.Contains("NOT:") && p.Contains("Kullanıcı girişi"), "NOT: " + p);
                Eq(RealModelFixtures.Run5Planner, ScopeGuard.FilterPlan(RealModelFixtures.Run4Task, RealModelFixtures.Run5Planner), "cüzdan planı değişmez");
                Eq(0, ScopeGuard.DisallowedGroups(RealModelFixtures.Run4Task).Count(g => g.Name == "Kullanıcı girişi"), "cüzdan görevinde giriş izinli");
            });
            T("SF-27: GERÇEK #10 deneme 3 kodu: BV301 (_uyeler, _kullanicilar) → 4. deneme olsaydı girdide [KAPSAM DIŞI KOD] (Kullanici, GirisYap) + 'ekleme metodu kapsam dışı DEĞİLDİR' ipucu; Developer prompt'unda LİSTE KURALI; elle düzeltilmiş hedef derlenir, BV301 yok, SAST temiz, yetki iddiası kapsam dışı düşer", () =>
            {
                BuildValidationResult b = BuildValidator.Validate(RealModelFixtures.Run10Attempt3Developer);
                True(b.Errors.Count(e => e.Code == "BV301") == 2, "iki BV301");
                var rec = new AttemptRecord { Attempt = 1, DeveloperOutput = RealModelFixtures.Run10Attempt3Developer, BuildValidation = b };
                string ctx = QualityPipeline.BuildRetryContext(rec, "[KULLANICI GÖREVİ]\n" + RealModelFixtures.Run10Task + "\n\n[PLAN]\nx");
                True(ctx.Contains(QualityPipeline.UnrequestedScopePrefix) && ctx.Contains("Kullanici (sınıf)") && ctx.Contains("GirisYap (metot)"), "kapsam: " + ctx.Substring(0, Math.Min(600, ctx.Length)));
                True(QualityPipeline.BuildErrorHints(b).Contains(QualityPipeline.NeverPopulatedHint) && QualityPipeline.NeverPopulatedHint.Contains("kapsam dışı DEĞİLDİR"), "ipucu");
                True(rawPrompt("DeveloperAgent").Contains("LİSTE KURALI"), "prompt");
                string fix = RealModelFixtures.LibraryRun10FixHandWritten;
                Eq(BuildValidationStatus.Passed, BuildValidator.Validate(fix).Status, string.Join(" | ", BuildValidator.Validate(fix).Errors.Select(e => e.Code + " " + e.Message)));
                True(StaticVulnerabilityScanner.Scan(fix).Completed && StaticVulnerabilityScanner.Scan(fix).BlockingFindings.Count() == 0, "SAST");
                var r = SecurityFindingFilter.Apply("[SAST ONAYI] temiz\n[CWE-284] KütüphaneSistemi - CVSS 7.5 - KitapÖdünçVer yetkilendirme kontrolü yapmıyor.", fix, null, RealModelFixtures.Run10Task);
                True(!r.Text.Contains("[CWE-284]") && r.Text.Contains(SecurityFindingFilter.NoFindingLine), r.Text);
            });

            T("SF-28: GERÇEK #11 (kütüphane): görev giriş istemiyorsa 1. denemeden itibaren Developer'a [KAPSAM] giriş yazma talimatı gider (cüzdanda gitmez); sahte GirisYap'lı kodda 2. denemeye 'girişi düzelt' DEĞİL somut silme listesi gider; elle düzeltilmiş girişsiz kodda gerçek Security'nin IDOR satırı kapsam dışı düşer → PASS", () =>
            {
                True(ScopeGuard.LoginOutOfScope(RealModelFixtures.Run10Task) && !ScopeGuard.LoginOutOfScope(RealModelFixtures.Run4Task), "kapsam tespiti");
                string input = "[KULLANICI GÖREVİ]\n" + RealModelFixtures.Run10Task + "\n\n[PLAN]\nVERİ SÖZLEŞMESİ: Kitap; Uye; OduuncAlin; IadeTarihi";
                var dev = new FakeAgent(RealModelFixtures.Run11Attempt3Developer, RealModelFixtures.LibraryRun11FixHandWritten);
                var sec = new FakeAgent(RealModelFixtures.Run11Attempt3Security, RealModelFixtures.Run11Attempt3Security);
                var rev = new FakeAgent("FAIL", "KARAR: PASS");
                PipelineResult p = QualityPipeline.RunQualityLoopAsync(dev, sec, rev, input, 3, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                True(dev.Inputs[0].EndsWith(ScopeGuard.NoLoginDirective), "1. deneme talimatı");
                True(dev.Inputs[1].Contains(QualityPipeline.RemoveLoginAction) && !dev.Inputs[1].Contains(QualityPipeline.AuthCheckPrefix) &&
                     dev.Inputs[1].Contains("GirisYap (metot)"), "2. deneme: sil, düzeltme");
                True(rev.Inputs[0].Contains("[CWE-611]"), "sahte girişli kodda IDOR satırı Reviewer'a gider (doğru FAIL)");
                Eq(GateStatus.Pass, p.FinalDecision.Status, string.Join(" | ", p.FinalDecision.Reasons));
                True(rev.Inputs[1].Contains(SecurityFindingFilter.NoFindingLine) && !rev.Inputs[1].Contains("[CWE-"), "girişsiz kod: " + rev.Inputs[1]);
                True(StaticVulnerabilityScanner.Scan(RealModelFixtures.LibraryRun11FixHandWritten).BlockingFindings.Count() == 0, "SAST");

                var wdev = new FakeAgent(RealModelFixtures.WalletRun6AuthFixHandWritten);
                QualityPipeline.RunQualityLoopAsync(wdev, new FakeAgent("[SAST ONAYI] temiz"), new FakeAgent("KARAR: PASS"), "[KULLANICI GÖREVİ]\n" + RealModelFixtures.Run4Task + "\n\n[PLAN]\nx", 3, buildValidator: BuildValidator.Validate).GetAwaiter().GetResult();
                True(!wdev.Inputs[0].Contains("[KAPSAM] Kullanıcı görevi giriş"), "cüzdanda talimat yok");
            });

            // ---- Koşum ----
            foreach (KeyValuePair<string, Action> t in tests)
            {
                try
                {
                    Console.SetOut(TextWriter.Null);
                    t.Value();
                    Console.SetOut(realOut);
                    _passed++;
                    Console.WriteLine("[GEÇTİ] " + t.Key);
                }
                catch (Exception ex)
                {
                    Console.SetOut(realOut);
                    _failed++;
                    Failures.Add(t.Key + " -> " + ex.Message);
                    Console.WriteLine("[KALDI] " + t.Key + "\n        " + ex.Message.Replace("\n", "\n        "));
                }
            }

            Console.WriteLine($"\nToplam: {_passed + _failed} | Geçen: {_passed} | Kalan: {_failed}");
            return _failed == 0 ? 0 : 1;
        }

        private static string Wrap(string members)
        {
            return "```csharp\npublic class A\n{\n" + members + "\n}\n```\n```sql\nCREATE TABLE U (Id INT);\n```";
        }

        private static PipelineResult Run(IAgent dev, IAgent sec, IAgent rev)
        {
            return QualityPipeline.RunQualityLoopAsync(dev, sec, rev, "plan", 2).GetAwaiter().GetResult();
        }

        private static string TempDir()
        {
            string d = Path.Combine(Path.GetTempPath(), "foreman_tests_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(d);
            return d;
        }

        private static void True(bool cond, string msg)
        {
            if (!cond) throw new Exception("Beklenen koşul sağlanmadı: " + msg);
        }

        private static void Eq<T>(T expected, T actual, string msg)
        {
            if (!EqualityComparer<T>.Default.Equals(expected, actual))
                throw new Exception($"Beklenen: {expected} | Gerçek: {actual} ({msg})");
        }
    }
}
