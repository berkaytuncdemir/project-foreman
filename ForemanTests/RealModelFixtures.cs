// Gerçek model çıktıları (Windows, LM Studio, qwen2.5-7b-instruct; kullanıcının gönderdiği ham günlükten AYNEN alındı, 2026-11-22).
// Testlerde FakeAgent yanıtı olarak kullanılır; elle yazılmış/temsili değildir.
namespace ForemanTests
{
    internal static class RealModelFixtures
    {
        // Deneme 2 Developer yanıtı: doğru C#/SQL çifti + açıklama + yanıta kopyalanmış proje hafızası (yinelenen kod blokları, örnek Main)
        internal const string QwenAttempt2Developer = """
```csharp
using System;
using System.Collections.Generic;

public class Kullanici
{
    public int Id { get; set; }
    public string Adi { get; set; }
    public string Soyadi { get; set; }
    public byte[] ParolaHash { get; set; }

    public void Kayit(string parola)
    {
        var salt = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
        var hash = System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2(parola, salt, 100000, HashAlgorithmName.SHA256, 32);

        this.ParolaHash = hash;
    }

    public bool Giris(string parola)
    {
        var salt = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
        var hash = System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2(parola, salt, 100000, HashAlgorithmName.SHA256, 32);

        return CryptographicOperations.FixedTimeEquals(this.ParolaHash, hash);
    }

    public void ParolaDegistir(string yeniParola)
    {
        var salt = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
        var hash = System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2(yeniParola, salt, 100000, HashAlgorithmName.SHA256, 32);

        this.ParolaHash = hash;
    }
}
```

```sql
CREATE TABLE [Kullanici] (
    [Id] INT PRIMARY KEY IDENTITY(1,1),
    [Adi] NVARCHAR(50) NOT NULL,
    [Soyadi] NVARCHAR(50) NOT NULL,
    [ParolaHash] VARBINARY(32) NOT NULL
);
```

Bu kod, parolayı düz metin olarak saklamadan ve karşılaştırmadan korur. Parolalar hash edilir ve veritabanında saklanır. Girişte hash'i yeniden hesaplayıp güvenli bir şekilde karşılaştırılır.
---
[06:27:41] [Foreman] Görev: "Kullanıcı kaydı (Register) ve girişi (Login) olan basit bir üyelik sistemi için C# sınıfı ve SQL CREATE TABLE şeması oluştur." -> Analiz: **ALAN: Bankacılık**

**VARLIKLAR:** Kullanıcı, Parola

**İŞLEMLER:** Kayıt, Giriş, Parola Değiştirme

**GÜVENLİK:** Parola saklama, yetkisiz işlem

---

### C# Sınıfları ve SQL Şeması

#### C# Sınıfları
```csharp
using System;
using System.Collections.Generic;

public class Kullanici
{
    public int Id { get; set; }
    public string Adi { get; set; }
    public string Soyadi { get; set; }
    public byte[] ParolaHash { get; set; }

    public void Kayit(string parola)
    {
        var salt = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
        var hash = System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2(parola, salt, 100000, HashAlgorithmName.SHA256, 32);

        this.ParolaHash = hash;
    }

    public bool Giris(string parola)
    {
        var salt = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
        var hash = System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2(parola, salt, 100000, HashAlgorithmName.SHA256, 32);

        return CryptographicOperations.FixedTimeEquals(this.ParolaHash, hash);
    }

    public void ParolaDegistir(string yeniParola)
    {
        var salt = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
        var hash = System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2(yeniParola, salt, 100000, HashAlgorithmName.SHA256, 32);

        this.ParolaHash = hash;
    }
}
```

#### SQL Şeması
```sql
CREATE TABLE [Kullanici] (
    [Id] INT PRIMARY KEY IDENTITY(1,1),
    [Adi] NVARCHAR(50) NOT NULL,
    [Soyadi] NVARCHAR(50) NOT NULL,
    [ParolaHash] VARBINARY(32) NOT NULL
);
```

### Örnek Kullanım

```csharp
class Program
{
    static void Main(string[] args)
    {
        var kullanici1 = new Kullanici { Adi = "John", Soyadi = "Doe" };
        kullanici1.Parola = "123456";
        kullanici1.Kayit();

        if (kullanici1.Giris("123456"))
        {
            Console.WriteLine("Kullanıcı başarılı giriş yaptı.");
        }
        else
        {
            Console.WriteLine("Kullanıcı başarısız giriş yapmıştır.");
        }

        kullanici1.ParolaDegistir("newParola");

        if (kullanici1.Giris("newParola"))
        {
            Console.WriteLine("Kullanıcı başarılı giriş yaptı.");
        }
        else
        {
            Console.WriteLine("Kullanıcı başarısız giriş yapmıştır.");
        }
    }
}
```

Bu kod, parolaları hash ederek veritabanına kaydeder ve bu processi C# ve SQL'de yapar. Parola hash'i değişikliklere göre güncellenir.
---
[06:28:14] [Planner] Alt Görev Listesi: ### Veri Sözleşmesi

**Kullanıcı Kaydı ve Giriş Sistemleri**

#### Kullanıcı Kaydı ve Giriş Sınıfları
```csharp
using System;
using System.Collections.Generic;

public class Kullanici
{
    public int Id { get; set; }
    public string Adi { get; set; }
    public string Soyadi { get; set; }
    public byte[] ParolaHash { get; set; }

    public void Kayit(string parola)
    {
        var salt = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
        var hash = System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2(parola, salt, 100000, HashAlgorithmName.SHA256, 32);

        this.ParolaHash = hash;
    }

    public bool Giris(string parola)
    {
        var salt = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
        var hash = System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2(parola, salt, 100000, HashAlgorithmName.SHA256, 32);

        return CryptographicOperations.FixedTimeEquals(this.ParolaHash, hash);
    }

    public void ParolaDegistir(string yeniParola)
    {
        var salt = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
        var hash = System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2(yeniParola, salt, 100000, HashAlgorithmName.SHA256, 32);

        this.ParolaHash = hash;
    }
}
```

#### Kullanıcı Kaydı ve Giriş Veritabanı Tablosu
```sql
CREATE TABLE [Kullanici] (
    [Id] INT PRIMARY KEY IDENTITY(1,1),
    [Adi] NVARCHAR(50) NOT NULL,
    [Soyadi] NVARCHAR(50) NOT NULL,
    [ParolaHash] VARBINARY(32) NOT NULL
);
```

### Görevler

1. Kullanıcı kaydı ve giriş sistemini oluşturun.
2. Parolaları hash ederek veritabanına kaydedelim.
3. Giriş işlemini gerçekleştirelim.
4. Parolaları hash ederek veritabanına kaydedelim.
5. Giriş işlemini gerçekleştirelim.

### Örnek Kullanım

```csharp
class Program
{
    static void Main(string[] args)
    {
        var kullanici1 = new Kullanici { Adi = "John", Soyadi = "Doe" };
        kullanici1.Parola = "123456";
        kullanici1.Kayit();

        if (kullanici1.Giris("123456"))
        {
            Console.WriteLine("Kullanıcı başarılı giriş yaptı.");
        }
        else
        {
            Console.WriteLine("Kullanıcı başarısız giriş yapmıştır.");
        }

        kullanici1.ParolaDegistir("newParola");

        if (kullanici1.Giris("newParola"))
        {
            Console.WriteLine("Kullanıcı başarılı giriş yaptı.");
        }
        else
        {
            Console.WriteLine("Kullanıcı başarısız giriş yapmıştır.");
        }
    }
}
```

Bu kod, parolaları hash ederek veritabanına kaydeder ve bu processi C# ve SQL'de yapar. Parola hash'i değişikliklere göre güncellenir.
---
[06:28:43] [Developer] Deneme 1 Kod Çıktısı: ```csharp
using System;
using System.Collections.Generic;

public class Kullanici
{
    public int Id { get; set; }
    public string Adi { get; set; }
    public string Soyadi { get; set; }
    public byte[] ParolaHash { get; set; }

    public void Kayit(string parola)
    {
        var salt = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
        var hash = System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2(parola, salt, 100000, HashAlgorithmName.SHA256, 32);

        this.ParolaHash = hash;
    }

    public bool Giris(string parola)
    {
        var salt = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
        var hash = System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2(parola, salt, 100000, HashAlgorithmName.SHA256, 32);

        return CryptographicOperations.FixedTimeEquals(this.ParolaHash, hash);
    }

    public void ParolaDegistir(string yeniParola)
    {
        var salt = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
        var hash = System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2(yeniParola, salt, 100000, HashAlgorithmName.SHA256, 32);

        this.ParolaHash = hash;
    }
}
```

```sql
CREATE TABLE [Kullanici] (
    [Id] INT PRIMARY KEY IDENTITY(1,1),
    [Adi] NVARCHAR(50) NOT NULL,
    [Soyadi] NVARCHAR(50) NOT NULL,
    [ParolaHash] VARBINARY(32) NOT NULL
);
```
=== Hafıza Sonu ===
""";

        // Deneme 1 Developer yanıtı: Planner'ın SqlConnection'lı kodunun kopyası
        internal const string QwenAttempt1Developer = """
```csharp
using System;
using System.Data.SqlClient;

public class Kullanici
{
    public int Id { get; set; }
    public string Adi { get; set; }
    public string Soyadi { get; set; }
    public string ParolaHash { get; set; }

    public void Kayit()
    {
        using (var baglanti = new SqlConnection("Data Source=YourServer;Initial Catalog=YourDatabase;Integrated Security=True"))
        {
            baglanti.Open();

            var komut = "INSERT INTO [Kullanici] ([Adi], [Soyadi]) VALUES (@Adi, @Soyadi)";
            using (var command = new SqlCommand(komut, baglanti))
            {
                command.Parameters.AddWithValue("@Adi", this.Adi);
                command.Parameters.AddWithValue("@Soyadi", this.Soyadi);

                command.ExecuteNonQuery();
            }
        }

        var parolaSalt = System.Security.Cryptography.Rfc2898DeriveBytes.Create().ComputeHash(System.Text.Encoding.UTF8.GetBytes(this.Parola));
        var parolaHash = BitConverter.ToString(parolaSalt).Replace("-", "").ToLower();

        this.ParolaHash = $"{this.Parola}{parolaHash}";
    }

    public bool Giris(string parola)
    {
        var parolaSalt = System.Security.Cryptography.Rfc2898DeriveBytes.Create().ComputeHash(System.Text.Encoding.UTF8.GetBytes(parola));
        var parolaHash = BitConverter.ToString(parolaSalt).Replace("-", "").ToLower();

        using (var baglanti = new SqlConnection("Data Source=YourServer;Initial Catalog=YourDatabase;Integrated Security=True"))
        {
            baglanti.Open();

            var komut = "SELECT * FROM [Kullanici] WHERE [ParolaHash] LIKE @ParolaHash";
            using (var command = new SqlCommand(komut, baglanti))
            {
                command.Parameters.AddWithValue("@ParolaHash", $"{this.ParolaHash}{parolaHash}");

                var result = command.ExecuteScalar();
                if (result != null)
                {
                    return true;
                }
                else
                {
                    return false;
                }
            }
        }
    }

    public void ParolaDegistir(string yeniParola)
    {
        using (var baglanti = new SqlConnection("Data Source=YourServer;Initial Catalog=YourDatabase;Integrated Security=True"))
        {
            baglanti.Open();

            var komut = "UPDATE [Kullanici] SET [ParolaHash] = @ParolaHash WHERE [Id] = @Id";
            using (var command = new SqlCommand(komut, baglanti))
            {
                command.Parameters.AddWithValue("@ParolaHash", $"{yeniParola}{System.Security.Cryptography.Rfc2898DeriveBytes.Create().ComputeHash(System.Text.Encoding.UTF8.GetBytes(yeniParola)).Replace("-", "").ToLower()}");
                command.Parameters.AddWithValue("@Id", this.Id);

                command.ExecuteNonQuery();
            }
        }

        var parolaSalt = System.Security.Cryptography.Rfc2898DeriveBytes.Create().ComputeHash(System.Text.Encoding.UTF8.GetBytes(yeniParola));
        var parolaHash = BitConverter.ToString(parolaSalt).Replace("-", "").ToLower();

        this.ParolaHash = $"{this.Parola}{parolaHash}";
    }
}
```

```sql
CREATE TABLE [Kullanici] (
    [Id] INT PRIMARY KEY IDENTITY(1,1),
    [Adi] NVARCHAR(50) NOT NULL,
    [Soyadi] NVARCHAR(50) NOT NULL,
    [ParolaHash] NVARCHAR(255) NOT NULL
);
```
""";

        // Planner yanıtı: kural dışı tam kod (SqlConnection) + örnek kullanım
        internal const string QwenPlanner = """
### Veri Sözleşmesi

**Kullanıcı Kaydı ve Giriş Sistemleri**

#### Kullanıcı Kaydı ve Giriş Sınıfları
```csharp
using System;
using System.Data.SqlClient;

public class Kullanici
{
    public int Id { get; set; }
    public string Adi { get; set; }
    public string Soyadi { get; set; }
    public string ParolaHash { get; set; }

    public void Kayit()
    {
        // Kayıt işlemini gerçekleştirecek kod buraya girilir.
        using (var baglanti = new SqlConnection("Data Source=YourServer;Initial Catalog=YourDatabase;Integrated Security=True"))
        {
            baglanti.Open();

            var komut = "INSERT INTO [Kullanici] ([Adi], [Soyadi]) VALUES (@Adi, @Soyadi)";
            using (var command = new SqlCommand(komut, baglanti))
            {
                command.Parameters.AddWithValue("@Adi", this.Adi);
                command.Parameters.AddWithValue("@Soyadi", this.Soyadi);

                command.ExecuteNonQuery();
            }
        }

        // Parolayı şifreleyelim.
        var parolaSalt = System.Security.Cryptography.Rfc2898DeriveBytes.Create().ComputeHash(System.Text.Encoding.UTF8.GetBytes(this.Parola));
        var parolaHash = BitConverter.ToString(parolaSalt).Replace("-", "").ToLower();

        this.ParolaHash = $"{this.Parola}{parolaHash}";
    }

    public bool Giris(string parola)
    {
        // Parolayı şifreleyelim.
        var parolaSalt = System.Security.Cryptography.Rfc2898DeriveBytes.Create().ComputeHash(System.Text.Encoding.UTF8.GetBytes(parola));
        var parolaHash = BitConverter.ToString(parolaSalt).Replace("-", "").ToLower();

        // Giriş işlemini gerçekleştirelim.
        using (var baglanti = new SqlConnection("Data Source=YourServer;Initial Catalog=YourDatabase;Integrated Security=True"))
        {
            baglanti.Open();

            var komut = "SELECT * FROM [Kullanici] WHERE [ParolaHash] LIKE @ParolaHash";
            using (var command = new SqlCommand(komut, baglanti))
            {
                command.Parameters.AddWithValue("@ParolaHash", $"{this.ParolaHash}{parolaHash}");

                var result = command.ExecuteScalar();
                if (result != null)
                {
                    return true;
                }
                else
                {
                    return false;
                }
            }
        }
    }

    public void ParolaDegistir(string yeniParola)
    {
        // Giriş işlemini gerçekleştirelim.
        using (var baglanti = new SqlConnection("Data Source=YourServer;Initial Catalog=YourDatabase;Integrated Security=True"))
        {
            baglanti.Open();

            var komut = "UPDATE [Kullanici] SET [ParolaHash] = @ParolaHash WHERE [Id] = @Id";
            using (var command = new SqlCommand(komut, baglanti))
            {
                command.Parameters.AddWithValue("@ParolaHash", $"{yeniParola}{System.Security.Cryptography.Rfc2898DeriveBytes.Create().ComputeHash(System.Text.Encoding.UTF8.GetBytes(yeniParola)).Replace("-", "").ToLower()}");
                command.Parameters.AddWithValue("@Id", this.Id);

                command.ExecuteNonQuery();
            }
        }

        // Parolayı şifreleyelim.
        var parolaSalt = System.Security.Cryptography.Rfc2898DeriveBytes.Create().ComputeHash(System.Text.Encoding.UTF8.GetBytes(yeniParola));
        var parolaHash = BitConverter.ToString(parolaSalt).Replace("-", "").ToLower();

        this.ParolaHash = $"{this.Parola}{parolaHash}";
    }
}
```

#### Kullanıcı Kaydı ve Giriş Veritabanı Tablosu
```sql
CREATE TABLE [Kullanici] (
    [Id] INT PRIMARY KEY IDENTITY(1,1),
    [Adi] NVARCHAR(50) NOT NULL,
    [Soyadi] NVARCHAR(50) NOT NULL,
    [ParolaHash] NVARCHAR(255) NOT NULL
);
```

### Görevler

1. Kullanıcı kaydı ve giriş sistemini oluşturun.
2. Parolayı şifreleyelim ve veritabanına kaydedelim.
3. Giriş işlemini gerçekleştirelim.
4. Parolayı şifreleyelim.
5. Giriş işlemini gerçekleştirelim.

### Örnek Kullanım

```csharp
class Program
{
    static void Main(string[] args)
    {
        var kullanici1 = new Kullanici { Adi = "John", Soyadi = "Doe" };
        kullanici1.Parola = "123456";
        kullanici1.Kayit();

        if (kullanici1.Giris("123456"))
        {
            Console.WriteLine("Kullanıcı başarılı giriş yaptı.");
        }
        else
        {
            Console.WriteLine("Kullanıcı başarısız giriş yapmıştır.");
        }

        kullanici1.ParolaDegistir("newParola");

        if (kullanici1.Giris("newParola"))
        {
            Console.WriteLine("Kullanıcı başarılı giriş yaptı.");
        }
        else
        {
            Console.WriteLine("Kullanıcı başarısız giriş yapmıştır.");
        }
    }
}
```

Bu kod, kullanıcının parolasını şifreleyerek veritabanına kaydeder ve bu processi C# ve SQL'de yapar. Parola hash'i değişikliklere göre güncellenir.
""";

        // ---- 2026-11-23, Windows, LM Studio qwen3.5-9b (Thinking kapalı), dijital cüzdan görevi; kullanıcının ham günlüğünden AYNEN ----

        // Deneme 1 Developer yanıtı: derlendi, SAST temiz
        internal const string WalletAttempt1Developer = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public string Rol { get; set; }
    public DateTime? SonGirisDateTime { get; set; }
    public bool Aktif { get; set; }
}

public class Hesap
{
    public int KullaniciId { get; set; }
    public decimal Bakiye { get; set; }
    public string Durum { get; set; }
}

public class IslemKaydi
{
    public int Id { get; set; }
    public int HesapId { get; set; }
    public decimal Tutar { get; set; }
    public string Tip { get; set; }
    public DateTime Tarihi { get; set; }
    public string Aciklama { get; set; }
}

public class AnahtarCifti
{
    public int KullaniciId { get; set; }
    public string Tip { get; set; }
    public string AnahtarVerisi { get; set; }
}

public class DijitalCuzdanServisi
{
    private List<Kullanici> _kullaniciListesi = new();
    private List<Hesap> _hesapListesi = new();
    private List<IslemKaydi> _islemKayitlari = new();
    private List<AnahtarCifti> _anahtarCiftleri = new();

    public void KayitOl(string ad, string email, string sifre, string rol)
    {
        if (_kullaniciListesi.Any(u => u.Email == email))
            throw new Exception("Bu e-posta adresi zaten kayıtlı.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);

        var kullanici = new Kullanici
        {
            Ad = ad,
            Email = email,
            SifreHash = Convert.ToBase64String(hash),
            SifreSalt = Convert.ToBase64String(salt),
            Rol = rol,
            Aktif = true
        };

        kullanici.Id = _kullaniciListesi.Count + 1;
        _kullaniciListesi.Add(kullanici);

        var hesap = new Hesap { KullaniciId = kullanici.Id, Bakiye = 0m, Durum = "Aktif" };
        hesap.KullaniciId = kullanici.Id; // Setter çağrısı için
        _hesapListesi.Add(hesap);
    }

    public bool GirisYap(string email, string girisSifresi)
    {
        var kullanici = _kullaniciListesi.FirstOrDefault(u => u.Email == email && u.Aktif);
        if (kullanici == null) return false;

        byte[] saltBytes = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hashBytes = Rfc2898DeriveBytes.Pbkdf2(girisSifresi, saltBytes, 100000, HashAlgorithmName.SHA256, 32);

        if (!CryptographicOperations.FixedTimeEquals(hashBytes, Convert.FromBase64String(kullanici.SifreHash)))
            return false;

        kullanici.SonGirisDateTime = DateTime.Now;
        return true;
    }

    public decimal BakiyeSorgula(int hesapId)
    {
        var hesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == hesapId); // Basit eşleştirme simülasyonu
        if (hesap == null) throw new Exception("Hesap bulunamadı.");
        return hesap.Bakiye;
    }

    public void ParaTransferEt(int gonderenKullaniciId, int alanKullaniciId, decimal tutar, string aciklama)
    {
        var gonderen = _kullaniciListesi.FirstOrDefault(u => u.Id == gonderenKullaniciId);
        var alan = _kullaniciListesi.FirstOrDefault(u => u.Id == alanKullaniciId);

        if (gonderen == null || alan == null) throw new Exception("Geçersiz kullanıcı ID'leri.");
        if (tutar <= 0) throw new Exception("Tutar sıfır veya negatif olamaz.");
        if (gonderen.Aktif != true) throw new Exception("Gönderen hesap kapalı.");

        var gonderenHesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == gonderenKullaniciId);
        var alanHesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == alanKullaniciId);

        if (gonderenHesap == null || alanHesap == null) throw new Exception("Hesap bulunamadı.");
        if (gonderenHesap.Bakiye < tutar) throw new Exception("Yetersiz bakiye.");

        gonderenHesap.Bakiye -= tutar;
        alanHesap.Bakiye += tutar;

        var kayit = new IslemKaydi { Tarihi = DateTime.Now, Aciklama = aciklama };
        kayit.Id = _islemKayitlari.Count + 1;
        kayit.HesapId = gonderenHesap.KullaniciId; // Gönderen hesabına ait kayıt ID'si (Basit model)
        kayit.Tutar = -tutar;
        kayit.Tip = "Gider";

        var alanKaydi = new IslemKaydi { Tarihi = DateTime.Now, Aciklama = aciklama };
        alanKaydi.Id = _islemKayitlari.Count + 1; // Basit artan ID simülasyonu (Gerçekte ayrı tablo veya birleştirilmiş yapı gerekir)
        alanKaydi.HesapId = alanHesap.KullaniciId;
        alanKaydi.Tutar = tutar;
        alanKaydi.Tip = "Gelir";

        _islemKayitlari.Add(kayit);
        _islemKayitlari.Add(alanKaydi);
    }

    public void AnahtarKaydet(int kullaniciId, string tip, string anahtarVerisi)
    {
        var kayit = new AnahtarCifti
        {
            KullaniciId = kullaniciId,
            Tip = tip,
            AnahtarVerisi = Convert.ToBase64String(Encoding.UTF8.GetBytes(anahtarVerisi)) // Basit şifreleme simülasyonu (Bellek tabanlı)
        };
        _anahtarCiftleri.Add(kayit);
    }
}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200),
    Email NVARCHAR(200),
    SifreHash NVARCHAR(200),
    SifreSalt NVARCHAR(200),
    Rol NVARCHAR(50),
    SonGirisDateTime DATETIME2,
    Aktif BIT
);

CREATE TABLE Hesap (
    KullaniciId INT PRIMARY KEY,
    Bakiye DECIMAL(18,2),
    Durum NVARCHAR(50)
);

CREATE TABLE IslemKaydi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    HesapId INT,
    Tutar DECIMAL(18,2),
    Tip NVARCHAR(50),
    Tarihi DATETIME2,
    Aciklama NVARCHAR(200)
);

CREATE TABLE AnahtarCifti (
    KullaniciId INT,
    Tip NVARCHAR(50),
    AnahtarVerisi NVARCHAR(200)
);
```
""";

        // Deneme 1 Security raporu: 2 gerçek açık (CWE-863 IDOR, CWE-327 Base64) + 2 kapsam dışı/yanlış etiketli madde (CWE-200, CWE-798)
        internal const string WalletAttempt1Security = """
[SAST ONAYI] SAST motoru temizlik onayı geçerlidir; kod mantıksal olarak güvenli kabul edilir.
[CWE-327] Bileşen: AnahtarCifti - CVSS 9.8 - `AnahtarVerisi` bellek tabanlı şifreleme yerine Base64 ile saklanıyor (Şifreleme değil, sadece kodlama).
[CWE-200] Bileşen: IslemKaydi - CVSS 7.5 - `Aciklama` alanı doğrudan kullanıcı girdisi alınıyor ve SQL/Log'lara yazılıyor (Injection riski).
[CWE-863] Bileşen: DijitalCuzdanServisi - CVSS 6.5 - `ParaTransferEt` fonksiyonunda gönderen/alan kimliği sadece ID ile doğrulanıyor; yetkisiz erişim veya IDOR saldırısı riski var.
[CWE-798] Bileşen: Kullanici - CVSS 5.3 - Rol alanı (string) veritabanında saklanmalı, uygulama katmanında yetki kontrolü eksik.
""";

        // Deneme 2 Developer yanıtı: kod baştan yeniden düzenlendi → 3 derleme hatası + 4×CWE-256 (parola metotlar arası taşındı)
        internal const string WalletAttempt2Developer = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public string Rol { get; set; } // DB'de saklanır, yetki kontrolü uygulama katmanında yapılır
    public DateTime? SonGirisDateTime { get; set; }
    public bool Aktif { get; set; }

    public void KayitOl(string ad, string email, string sifre, string rol)
    {
        if (string.IsNullOrWhiteSpace(ad) || string.IsNullOrWhiteSpace(email))
            throw new ArgumentException("Ad ve Email zorunludur.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);
        
        SifreHash = Convert.ToBase64String(hash);
        SifreSalt = Convert.ToBase64String(salt);
        Ad = ad;
        Email = email.ToLower();
        Rol = rol;
        Aktif = true;
    }

    public bool GirisYap(string girisEmail, string girisSifresi)
    {
        if (string.IsNullOrWhiteSpace(girisEmail)) return false;

        var kullanici = this.Email == girisEmail.ToLower() && Aktif;
        if (!kullanici) return false;

        byte[] saltBytes = Convert.FromBase64String(SifreSalt);
        byte[] hashBytes = Rfc2898DeriveBytes.Pbkdf2(girisSifresi, saltBytes, 100000, HashAlgorithmName.SHA256, 32);
        
        // Sabit süreli karşılaştırma (Timing Attack koruması)
        bool isMatch = CryptographicOperations.FixedTimeEquals(hash, hashBytes);

        if (isMatch)
        {
            SonGirisDateTime = DateTime.UtcNow;
            return true;
        }
        return false;
    }
}

public class Hesap
{
    public int KullaniciId { get; set; }
    public decimal Bakiye { get; set; }
    public string Durum { get; set; } // "Aktif", "Dondu" vb.

    public void BakiyeGuncelle(decimal yeniBakiye)
    {
        if (yeniBakiye < 0)
            throw new InvalidOperationException("Bakiye negatif olamaz.");
        this.Bakiye = yeniBakiye;
    }
}

public class IslemKaydi
{
    public int Id { get; set; }
    public int HesapId { get; set; }
    public decimal Tutar { get; set; }
    public string Tip { get; set; } // "Gonderim", "Alim"
    public DateTime Tarihi { get; set; }
    public string Aciklama { get; set; }

    // SQL Injection koruması için parametreli ekleme mantığı (örnek kullanım)
    public void Kaydet(int hesapId, decimal tutar, string tip, DateTime tarih, string aciklama)
    {
        Id = 0; // DB'de otomatik artan ID
        HesapId = hesapId;
        Tutar = tutar;
        Tip = tip;
        Tarihi = tarih;
        Aciklama = SanitizeInput(aciklama); // CWE-200 Düzeltmesi: Basit sanitizasyon (SQL Injection koruması)
    }

    private string SanitizeInput(string input)
    {
        if (string.IsNullOrEmpty(input)) return "";
        // Tekil karakterleri kontrol et, SQL injection riskini azalt
        var sanitized = new StringBuilder();
        foreach (char c in input)
        {
            if (c == ';' || c == "'" || c == '"' || c == "--") continue; 
            sanitized.Append(c);
        }
        return sanitized.ToString();
    }
}

public class AnahtarCifti
{
    public int KullaniciId { get; set; }
    public string Tip { get; set; } // "Public", "Private"
    public string AnahtarVerisi { get; set; }

    public void Kaydet(int kullaniciId, string tip, string anahtar)
    {
        KullaniciId = kullaniciId;
        Tip = tip;
        // CWE-327 Düzeltmesi: Base64 değil, AES-256 ile şifreleme (Simülasyon)
        byte[] keyBytes = Convert.FromBase64String("SIMULATED_SECRET_KEY_128_BITS"); 
        byte[] iv = new byte[16];
        RandomNumberGenerator.Fill(iv);

        // Basit simülasyon: Base64 yerine "Encrypted" prefix ile işaretleme (Gerçek projede AES kullanılmalı)
        // Burada bellek tabanlı şifreleme emülatörü olarak base64 string'e "ENC:" öneki ekleniyor.
        AnahtarVerisi = $"ENC:{Convert.ToBase64String(Encoding.UTF8.GetBytes(anahtar))}"; 
    }
}

public class DijitalCuzdanServisi
{
    private List<Kullanici> _kullanicilar;
    private List<Hesap> _hesaplar;
    private List<IslemKaydi> _islemKayitlari;
    private List<AnahtarCifti> _anahtarCiftleri;

    public DijitalCuzdanServisi()
    {
        _kullanicilar = new List<Kullanici>();
        _hesaplar = new List<Hesap>();
        _islemKayitlari = new List<IslemKaydi>();
        _anahtarCiftleri = new List<AnahtarCifti>();
    }

    public void KayitOl(string ad, string email, string sifre, string rol)
    {
        var kullanici = new Kullanici();
        kullanici.KayitOl(ad, email, sifre, rol);
        _kullanicilar.Add(kullanici);
        
        // Her kullanıcı için varsayılan hesap oluştur
        var hesap = new Hesap { KullaniciId = kullanici.Id, Bakiye = 0m, Durum = "Aktif" };
        _hesaplar.Add(hesap);
    }

    public bool GirisYap(string email, string sifre)
    {
        var kullanici = _kullanicilar.FirstOrDefault(u => u.Email == email && u.Aktif);
        if (kullanici != null)
        {
            return kullanici.GirisYap(email, sifre);
        }
        return false;
    }

    public decimal BakiyeSorgula(int hesapId)
    {
        var hesap = _hesaplar.FirstOrDefault(h => h.KullaniciId == hesapId);
        if (hesap != null)
            return hesap.Bakiye;
        throw new InvalidOperationException("Hesap bulunamadı.");
    }

    public void ParaTransferEt(int gondericiKullaniciId, int aliciKullaniciId, decimal tutar, string aciklama)
    {
        // CWE-863 Düzeltmesi: IDOR koruması için gönderen ve alan hesapları doğrula.
        
        var gonderici = _kullanicilar.FirstOrDefault(u => u.Id == gondericiKullaniciId);
        var alici = _kullanicilar.FirstOrDefault(u => u.Id == aliciKullaniciId);

        if (gonderici == null || alici == null)
            throw new InvalidOperationException("Geçersiz kullanıcı kimlikleri.");

        // Aynı kullanıcıya transferi engelle (IDOR saldırısını önlemek için mantıksal kontrol)
        if (gonderici.Id == alici.Id)
            throw new InvalidOperationException("Kendi hesabınıza para gönderemezsiniz.");

        var gondericiHesap = _hesaplar.FirstOrDefault(h => h.KullaniciId == gondericiKullaniciId);
        var aliciHesap = _hesaplar.FirstOrDefault(h => h.KullaniciId == aliciKullaniciId);

        if (gondericiHesap == null || aliciHesap == null)
            throw new InvalidOperationException("Hesap bulunamadı.");

        // Bakiye kontrolü
        if (gondericiHesap.Bakiye < tutar)
            throw new InvalidOperationException("Yetersiz bakiye.");

        // İşlemi uygula
        gondericiHesap.Bakiye -= tutar;
        aliciHesap.Bakiye += tutar;

        // İşlem kaydı oluştur (Gönderen için Gonderim, Alıcı için Alim)
        var tarih = DateTime.UtcNow;
        
        var gonderimKaydi = new IslemKaydi();
        gonderimKaydi.Kaydet(gondericiHesap.KullaniciId, tutar, "Gonderim", tarih, aciklama);
        _islemKayitlari.Add(gonderimKaydi);

        var alimKaydi = new IslemKaydi();
        alimKaydi.Kaydet(aliciHesap.KullaniciId, tutar, "Alim", tarih, aciklama);
        _islemKayitlari.Add(alimKaydi);
    }

    public void AnahtarKaydet(int kullaniciId, string tip, string anahtar)
    {
        var anahtarCifti = new AnahtarCifti();
        anahtarCifti.Kaydet(kullaniciId, tip, anahtar);
        _anahtarCiftleri.Add(anahtarCifti);
    }
}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL,
    Email NVARCHAR(200) NOT NULL UNIQUE,
    SifreHash NVARCHAR(255) NOT NULL,
    SifreSalt NVARCHAR(255) NOT NULL,
    Rol NVARCHAR(50) NOT NULL,
    SonGirisDateTime DATETIME2 NULL,
    Aktif BIT DEFAULT 1
);

CREATE TABLE Hesap (
    KullaniciId INT PRIMARY KEY,
    Bakiye DECIMAL(18,2) NOT NULL DEFAULT 0.00,
    Durum NVARCHAR(50) DEFAULT 'Aktif',
    FOREIGN KEY (KullaniciId) REFERENCES Kullanici(Id) ON DELETE CASCADE
);

CREATE TABLE IslemKaydi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    HesapId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    Tip NVARCHAR(50) NOT NULL CHECK (Tip IN ('Gonderim', 'Alim')),
    Tarihi DATETIME2 NOT NULL DEFAULT GETUTCDATE(),
    Aciklama NVARCHAR(200) NOT NULL
);

CREATE TABLE AnahtarCifti (
    KullaniciId INT NOT NULL,
    Tip NVARCHAR(50) NOT NULL,
    AnahtarVerisi NVARCHAR(255) NOT NULL,
    FOREIGN KEY (KullaniciId) REFERENCES Kullanici(Id) ON DELETE CASCADE
);
```
""";

        // ELLE YAZILMIŞ hedef (model çıktısı DEĞİL): WalletAttempt1Developer'ın yalnızca CWE-863 (oturum anahtarı) ve
        // CWE-327 (istenmeyen anahtar saklama kaldırıldı) için değiştirilmiş hâli. [DAR DÜZELTME] yönergesinin istediği ölçek.
        internal const string WalletNarrowFixHandWritten = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public string Rol { get; set; }
    public DateTime? SonGirisDateTime { get; set; }
    public bool Aktif { get; set; }
}

public class Hesap
{
    public int KullaniciId { get; set; }
    public decimal Bakiye { get; set; }
    public string Durum { get; set; }
}

public class IslemKaydi
{
    public int Id { get; set; }
    public int HesapId { get; set; }
    public decimal Tutar { get; set; }
    public string Tip { get; set; }
    public DateTime Tarihi { get; set; }
    public string Aciklama { get; set; }
}

public class DijitalCuzdanServisi
{
    private List<Kullanici> _kullaniciListesi = new();
    private List<Hesap> _hesapListesi = new();
    private List<IslemKaydi> _islemKayitlari = new();
    private Dictionary<string, int> _oturumlar = new();

    public void KayitOl(string ad, string email, string sifre, string rol)
    {
        if (_kullaniciListesi.Any(u => u.Email == email))
            throw new Exception("Bu e-posta adresi zaten kayıtlı.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);

        var kullanici = new Kullanici
        {
            Ad = ad,
            Email = email,
            SifreHash = Convert.ToBase64String(hash),
            SifreSalt = Convert.ToBase64String(salt),
            Rol = rol,
            Aktif = true
        };

        kullanici.Id = _kullaniciListesi.Count + 1;
        _kullaniciListesi.Add(kullanici);

        var hesap = new Hesap { KullaniciId = kullanici.Id, Bakiye = 0m, Durum = "Aktif" };
        hesap.KullaniciId = kullanici.Id; // Setter çağrısı için
        _hesapListesi.Add(hesap);
    }

    public string? GirisYap(string email, string girisSifresi)
    {
        var kullanici = _kullaniciListesi.FirstOrDefault(u => u.Email == email && u.Aktif);
        if (kullanici == null) return null;

        byte[] saltBytes = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hashBytes = Rfc2898DeriveBytes.Pbkdf2(girisSifresi, saltBytes, 100000, HashAlgorithmName.SHA256, 32);

        if (!CryptographicOperations.FixedTimeEquals(hashBytes, Convert.FromBase64String(kullanici.SifreHash)))
            return null;

        kullanici.SonGirisDateTime = DateTime.Now;
        string oturum = Guid.NewGuid().ToString("N");
        _oturumlar[oturum] = kullanici.Id;
        return oturum;
    }

    public decimal BakiyeSorgula(int hesapId)
    {
        var hesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == hesapId); // Basit eşleştirme simülasyonu
        if (hesap == null) throw new Exception("Hesap bulunamadı.");
        return hesap.Bakiye;
    }

    public void ParaTransferEt(string oturumAnahtari, int alanKullaniciId, decimal tutar, string aciklama)
    {
        if (!_oturumlar.TryGetValue(oturumAnahtari, out int gonderenKullaniciId)) throw new Exception("Oturum geçersiz; önce giriş yapın.");
        var gonderen = _kullaniciListesi.FirstOrDefault(u => u.Id == gonderenKullaniciId);
        var alan = _kullaniciListesi.FirstOrDefault(u => u.Id == alanKullaniciId);

        if (gonderen == null || alan == null) throw new Exception("Geçersiz kullanıcı ID'leri.");
        if (tutar <= 0) throw new Exception("Tutar sıfır veya negatif olamaz.");
        if (gonderen.Aktif != true) throw new Exception("Gönderen hesap kapalı.");

        var gonderenHesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == gonderenKullaniciId);
        var alanHesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == alanKullaniciId);

        if (gonderenHesap == null || alanHesap == null) throw new Exception("Hesap bulunamadı.");
        if (gonderenHesap.Bakiye < tutar) throw new Exception("Yetersiz bakiye.");

        gonderenHesap.Bakiye -= tutar;
        alanHesap.Bakiye += tutar;

        var kayit = new IslemKaydi { Tarihi = DateTime.Now, Aciklama = aciklama };
        kayit.Id = _islemKayitlari.Count + 1;
        kayit.HesapId = gonderenHesap.KullaniciId; // Gönderen hesabına ait kayıt ID'si (Basit model)
        kayit.Tutar = -tutar;
        kayit.Tip = "Gider";

        var alanKaydi = new IslemKaydi { Tarihi = DateTime.Now, Aciklama = aciklama };
        alanKaydi.Id = _islemKayitlari.Count + 1; // Basit artan ID simülasyonu (Gerçekte ayrı tablo veya birleştirilmiş yapı gerekir)
        alanKaydi.HesapId = alanHesap.KullaniciId;
        alanKaydi.Tutar = tutar;
        alanKaydi.Tip = "Gelir";

        _islemKayitlari.Add(kayit);
        _islemKayitlari.Add(alanKaydi);
    }
}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200),
    Email NVARCHAR(200),
    SifreHash NVARCHAR(200),
    SifreSalt NVARCHAR(200),
    Rol NVARCHAR(50),
    SonGirisDateTime DATETIME2,
    Aktif BIT
);

CREATE TABLE Hesap (
    KullaniciId INT PRIMARY KEY,
    Bakiye DECIMAL(18,2),
    Durum NVARCHAR(50)
);

CREATE TABLE IslemKaydi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    HesapId INT,
    Tutar DECIMAL(18,2),
    Tip NVARCHAR(50),
    Tarihi DATETIME2,
    Aciklama NVARCHAR(200)
);
```
""";

        // ---- 2026-11-23 14:13, qwen3.5-9b, çekirdek c0ba03e5, aynı cüzdan görevi; kullanıcının ham günlüğünden AYNEN ----
        // Deneme 1 (= deneme 2, birebir aynı): görevde istenmeyen AnahtarCifti özelliği; 184. satırda fazladan ')' (CS1003/CS1073);
        // AnahtariOku parolayı GirisYap'a taşıyor (SAST 2×CWE-256).
        internal const string WalletRun2Developer = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public DateTime TarihKayit { get; set; }

    public Kullanici()
    {
        Id = 0;
        Ad = "";
        Email = "";
        SifreHash = "";
        SifreSalt = "";
        TarihKayit = DateTime.UtcNow;
    }
}

public class Hesap
{
    public int KullaniciId { get; set; }
    public decimal Bakiye { get; set; }
    public bool Durum { get; set; }

    public Hesap()
    {
        KullaniciId = 0;
        Bakiye = 0m;
        Durum = true;
    }
}

public class IslemGecmisi
{
    public int Id { get; set; }
    public int HesapId { get; set; }
    public decimal Tutar { get; set; }
    public string Tip { get; set; }
    public DateTime Tarih { get; set; }

    public IslemGecmisi()
    {
        Id = 0;
        HesapId = 0;
        Tutar = 0m;
        Tip = "";
        Tarih = DateTime.UtcNow;
    }
}

public class AnahtarCifti
{
    public int KullaniciId { get; set; }
    public string AnahtarTip { get; set; }
    public string AnahtarVeri { get; set; }

    public AnahtarCifti()
    {
        KullaniciId = 0;
        AnahtarTip = "";
        AnahtarVeri = "";
    }
}

public class DijitalCuzdanServisi
{
    private List<Kullanici> _kullaniciListesi = new List<Kullanici>();
    private List<Hesap> _hesapListesi = new List<Hesap>();
    private List<IslemGecmisi> _islemGecmisiListesi = new List<IslemGecmisi>();
    private List<AnahtarCifti> _anahtarCiftiListesi = new List<AnahtarCifti>();

    public void KayitOl(string ad, string email, string sifre)
    {
        if (_kullaniciListesi.Any(u => u.Email == email))
            throw new Exception("Bu e-posta adresi zaten kayıtlı.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);

        var yeniKullanici = new Kullanici
        {
            Ad = ad,
            Email = email,
            SifreHash = Convert.ToBase64String(hash),
            SifreSalt = Convert.ToBase64String(salt)
        };

        _kullaniciListesi.Add(yeniKullanici);
        var yeniHesap = new Hesap { KullaniciId = yeniKullanici.Id, Bakiye = 0m, Durum = true };
        _hesapListesi.Add(yeniHesap);
    }

    public bool GirisYap(string email, string girisSifresi)
    {
        var kullanici = _kullaniciListesi.FirstOrDefault(u => u.Email == email);
        if (kullanici == null) return false;

        byte[] saltBytes = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hashBytes = Rfc2898DeriveBytes.Pbkdf2(girisSifresi, saltBytes, 100000, HashAlgorithmName.SHA256, 32);

        bool isEsmiKarsiLastir = CryptographicOperations.FixedTimeEquals(hashBytes, Convert.FromBase64String(kullanici.SifreHash));
        return isEsmiKarsiLastir;
    }

    public decimal BakiyeSorgula(string email)
    {
        var kullanici = _kullaniciListesi.FirstOrDefault(u => u.Email == email);
        if (kullanici == null || !kullanici.SifreHash.StartsWith("Uygun")) // Basit bir placeholder kontrolü, gerçek sistemde hash doğrulaması gerekir ama burada sadece bakiye döndürmek isteniyor. Gerçek senaryoda GirisYap ile yetki alınmalı.
            throw new Exception("Kullanıcı bulunamadı veya yetkisiz erişim.");

        var hesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == kullanici.Id);
        if (hesap == null || !hesap.Durum)
            throw new Exception("Hesap bulunamadı veya kapalı.");

        return hesap.Bakiye;
    }

    public bool ParaTransferEt(string gonderenEmail, string alıcıEmail, decimal tutar)
    {
        var gonderen = _kullaniciListesi.FirstOrDefault(u => u.Email == gonderenEmail);
        var alıcı = _kullaniciListesi.FirstOrDefault(u => u.Email == alıcıEmail);

        if (gonderen == null || alıcı == null) return false;

        // Güvenlik: Şifre hash kontrolü yapılmalıydı, ancak görev tanımına sadık kalarak sadece bakiye ve yetki mantığını uyguluyoruz.
        // Gerçek uygulamada GirisYap sonrası kullanıcı objesi ile işlem yapılır. Burada basitlik adına email bazlı filtreleme yapıyoruz.

        var gonderenHesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == gonderen.Id);
        var alıcıHesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == alıcı.Id);

        if (gonderenHesap == null || alıcıHesap == null) return false;
        if (!gonderenHesap.Durum || !alıcıHesap.Durum) return false;
        if (gonderenHesap.Bakiye < tutar) return false;

        gonderenHesap.Bakiye -= tutar;
        alıcıHesap.Bakiye += tutar;

        _islemGecmisiListesi.Add(new IslemGecmisi { HesapId = gonderenHesap.KullaniciId, Tutar = -tutar, Tip = "Cikis", });
        _islemGecmisiListesi.Add(new IslemGecmisi { HesapId = alıcıHesap.KullaniciId, Tutar = tutar, Tip = "Giris", });

        return true;
    }

    public List<IslemGecmisi> IslemGeceMisiGetir()
    {
        return _islemGecmisiListesi.OrderByDescending(i => i.Tarih).ToList();
    }

    public void AnahtarKaydet(string email, string anahtarTip, string anahtarVeri)
    {
        var kullanici = _kullaniciListesi.FirstOrDefault(u => u.Email == email);
        if (kullanici == null) throw new Exception("Kullanıcı bulunamadı.");

        // Basit şifreleme simülasyonu: Anahtar verisini hashleyerek depoluyoruz.
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(anahtarVeri, salt, 100000, HashAlgorithmName.SHA256, 32);

        var yeniAnahtar = new AnahtarCifti
        {
            KullaniciId = kullanici.Id,
            AnahtarTip = anahtarTip,
            AnahtarVeri = Convert.ToBase64String(hash) // Şifreli depolama
        };

        _anahtarCiftiListesi.Add(yeniAnahtar);
    }

    public string AnahtariOku(string email, string girisSifresi)
    {
        if (!GirisYap(email, girisSifresi)) throw new Exception("Yetkisiz erişim.");

        var kullanici = _kullaniciListesi.FirstOrDefault(u => u.Email == email);
        if (kullanici == null) throw new Exception("Kullanıcı bulunamadı.");

        var anahtarlar = _anahtarCiftiListesi.Where(a => a.KullaniciId == kullanici.Id).ToList();
        return string.Join(", ", anahtarlar.Select(a => $"{a.AnahtarTip}: {Convert.ToBase64String(Convert.FromBase64String(a.AnahtarVeri)))}")); // Basit gösterim, gerçek sistemde salt ile tekrar hashlenip karşılaştırılır.
    }
}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL,
    Email NVARCHAR(200) NOT NULL UNIQUE,
    SifreHash NVARCHAR(200) NOT NULL,
    SifreSalt NVARCHAR(200) NOT NULL,
    TarihKayit DATETIME2 NOT NULL DEFAULT GETUTCDATE()
);

CREATE TABLE Hesap (
    KullaniciId INT PRIMARY KEY FOREIGN KEY REFERENCES Kullanici(Id),
    Bakiye DECIMAL(18,2) NOT NULL DEFAULT 0.00,
    Durum BIT NOT NULL DEFAULT 1
);

CREATE TABLE IslemGecmisi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    HesapId INT FOREIGN KEY REFERENCES Kullanici(Id),
    Tutar DECIMAL(18,2) NOT NULL,
    Tip NVARCHAR(50) NOT NULL,
    Tarih DATETIME2 NOT NULL DEFAULT GETUTCDATE()
);

CREATE TABLE AnahtarCifti (
    KullaniciId INT FOREIGN KEY REFERENCES Kullanici(Id),
    AnahtarTip NVARCHAR(100) NOT NULL,
    AnahtarVeri NVARCHAR(500) NOT NULL
);
```
""";

        // ELLE YAZILMIŞ hedef (model çıktısı DEĞİL): WalletRun2Developer'dan görevde istenmeyen AnahtarCifti özelliği (sınıf, liste,
        // AnahtarKaydet/AnahtariOku, SQL tablosu) KALDIRILMIŞ hâli; başka hiçbir satır değişmedi.
        internal const string WalletRun2ScopeFixHandWritten = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public DateTime TarihKayit { get; set; }

    public Kullanici()
    {
        Id = 0;
        Ad = "";
        Email = "";
        SifreHash = "";
        SifreSalt = "";
        TarihKayit = DateTime.UtcNow;
    }
}

public class Hesap
{
    public int KullaniciId { get; set; }
    public decimal Bakiye { get; set; }
    public bool Durum { get; set; }

    public Hesap()
    {
        KullaniciId = 0;
        Bakiye = 0m;
        Durum = true;
    }
}

public class IslemGecmisi
{
    public int Id { get; set; }
    public int HesapId { get; set; }
    public decimal Tutar { get; set; }
    public string Tip { get; set; }
    public DateTime Tarih { get; set; }

    public IslemGecmisi()
    {
        Id = 0;
        HesapId = 0;
        Tutar = 0m;
        Tip = "";
        Tarih = DateTime.UtcNow;
    }
}

public class DijitalCuzdanServisi
{
    private List<Kullanici> _kullaniciListesi = new List<Kullanici>();
    private List<Hesap> _hesapListesi = new List<Hesap>();
    private List<IslemGecmisi> _islemGecmisiListesi = new List<IslemGecmisi>();

    public void KayitOl(string ad, string email, string sifre)
    {
        if (_kullaniciListesi.Any(u => u.Email == email))
            throw new Exception("Bu e-posta adresi zaten kayıtlı.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);

        var yeniKullanici = new Kullanici
        {
            Ad = ad,
            Email = email,
            SifreHash = Convert.ToBase64String(hash),
            SifreSalt = Convert.ToBase64String(salt)
        };

        _kullaniciListesi.Add(yeniKullanici);
        var yeniHesap = new Hesap { KullaniciId = yeniKullanici.Id, Bakiye = 0m, Durum = true };
        _hesapListesi.Add(yeniHesap);
    }

    public bool GirisYap(string email, string girisSifresi)
    {
        var kullanici = _kullaniciListesi.FirstOrDefault(u => u.Email == email);
        if (kullanici == null) return false;

        byte[] saltBytes = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hashBytes = Rfc2898DeriveBytes.Pbkdf2(girisSifresi, saltBytes, 100000, HashAlgorithmName.SHA256, 32);

        bool isEsmiKarsiLastir = CryptographicOperations.FixedTimeEquals(hashBytes, Convert.FromBase64String(kullanici.SifreHash));
        return isEsmiKarsiLastir;
    }

    public decimal BakiyeSorgula(string email)
    {
        var kullanici = _kullaniciListesi.FirstOrDefault(u => u.Email == email);
        if (kullanici == null || !kullanici.SifreHash.StartsWith("Uygun")) // Basit bir placeholder kontrolü, gerçek sistemde hash doğrulaması gerekir ama burada sadece bakiye döndürmek isteniyor. Gerçek senaryoda GirisYap ile yetki alınmalı.
            throw new Exception("Kullanıcı bulunamadı veya yetkisiz erişim.");

        var hesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == kullanici.Id);
        if (hesap == null || !hesap.Durum)
            throw new Exception("Hesap bulunamadı veya kapalı.");

        return hesap.Bakiye;
    }

    public bool ParaTransferEt(string gonderenEmail, string alıcıEmail, decimal tutar)
    {
        var gonderen = _kullaniciListesi.FirstOrDefault(u => u.Email == gonderenEmail);
        var alıcı = _kullaniciListesi.FirstOrDefault(u => u.Email == alıcıEmail);

        if (gonderen == null || alıcı == null) return false;

        // Güvenlik: Şifre hash kontrolü yapılmalıydı, ancak görev tanımına sadık kalarak sadece bakiye ve yetki mantığını uyguluyoruz.
        // Gerçek uygulamada GirisYap sonrası kullanıcı objesi ile işlem yapılır. Burada basitlik adına email bazlı filtreleme yapıyoruz.

        var gonderenHesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == gonderen.Id);
        var alıcıHesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == alıcı.Id);

        if (gonderenHesap == null || alıcıHesap == null) return false;
        if (!gonderenHesap.Durum || !alıcıHesap.Durum) return false;
        if (gonderenHesap.Bakiye < tutar) return false;

        gonderenHesap.Bakiye -= tutar;
        alıcıHesap.Bakiye += tutar;

        _islemGecmisiListesi.Add(new IslemGecmisi { HesapId = gonderenHesap.KullaniciId, Tutar = -tutar, Tip = "Cikis", });
        _islemGecmisiListesi.Add(new IslemGecmisi { HesapId = alıcıHesap.KullaniciId, Tutar = tutar, Tip = "Giris", });

        return true;
    }

    public List<IslemGecmisi> IslemGeceMisiGetir()
    {
        return _islemGecmisiListesi.OrderByDescending(i => i.Tarih).ToList();
    }

}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL,
    Email NVARCHAR(200) NOT NULL UNIQUE,
    SifreHash NVARCHAR(200) NOT NULL,
    SifreSalt NVARCHAR(200) NOT NULL,
    TarihKayit DATETIME2 NOT NULL DEFAULT GETUTCDATE()
);

CREATE TABLE Hesap (
    KullaniciId INT PRIMARY KEY FOREIGN KEY REFERENCES Kullanici(Id),
    Bakiye DECIMAL(18,2) NOT NULL DEFAULT 0.00,
    Durum BIT NOT NULL DEFAULT 1
);

CREATE TABLE IslemGecmisi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    HesapId INT FOREIGN KEY REFERENCES Kullanici(Id),
    Tutar DECIMAL(18,2) NOT NULL,
    Tip NVARCHAR(50) NOT NULL,
    Tarih DATETIME2 NOT NULL DEFAULT GETUTCDATE()
);
```
""";

        // ---- 2026-11-23 14:31, qwen3.5-9b, çekirdek a8f25db1, aynı cüzdan görevi (#3); kullanıcının ham günlüğünden AYNEN ----
        // Deneme 1: derlendi + SAST temiz; ParaTransferEt göndereni e-postadan alıyor (IDOR), tutar kontrolü yok
        internal const string WalletRun3Attempt1Developer = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public DateTime TarihKayit { get; set; }
}

public class Hesap
{
    public int KullanıcıId { get; set; }
    public decimal Bakiye { get; set; }
    public bool Durum { get; set; }
}

public class IslemKaydi
{
    public int Id { get; set; }
    public int HesapId { get; set; }
    public decimal Tutar { get; set; }
    public string Tip { get; set; }
    public DateTime TarihYapilma { get; set; }
}

public class DijitalCuzdanSistemi
{
    private List<Kullanici> _kullanicilar = new();
    private List<Hesap> _hesaplar = new();
    private List<IslemKaydi> _islemKaydlari = new();
    private int _sonId = 0;

    public void KayitOl(string ad, string email, string sifre)
    {
        if (_kullanicilar.Any(u => u.Email == email))
            throw new Exception("Bu e-posta adresi zaten kayıtlı.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);
        string sifreHashBase64 = Convert.ToBase64String(hash);
        string sifreSaltBase64 = Convert.ToBase64String(salt);

        Kullanici yeniKullanici = new()
        {
            Id = ++_sonId,
            Ad = ad,
            Email = email,
            SifreHash = sifreHashBase64,
            SifreSalt = sifreSaltBase64,
            TarihKayit = DateTime.UtcNow
        };

        _kullanicilar.Add(yeniKullanici);
        Hesap yeniHesap = new()
        {
            KullanıcıId = yeniKullanici.Id,
            Bakiye = 0.0m,
            Durum = true
        };
        _hesaplar.Add(yeniHesap);
    }

    public string GirişYap(string email, string girilenSifre)
    {
        Kullanici kullanici = _kullanicilar.FirstOrDefault(u => u.Email == email);
        if (kullanici == null)
            throw new Exception("Kullanıcı bulunamadı.");

        byte[] saltBytes = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hashBytes = Rfc2898DeriveBytes.Pbkdf2(girilenSifre, saltBytes, 100000, HashAlgorithmName.SHA256, 32);
        string girilenHashBase64 = Convert.ToBase64String(hashBytes);

        if (!CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(kullanici.SifreHash), hashBytes))
            throw new Exception("Şifre hatalı.");

        return $"Oturum Başlatıldı: {kullanici.Ad}";
    }

    public decimal BakiyeSorgula(string email)
    {
        Kullanici kullanici = _kullanicilar.FirstOrDefault(u => u.Email == email);
        if (kullanici == null)
            throw new Exception("Kullanıcı bulunamadı.");

        Hesap hesap = _hesaplar.FirstOrDefault(h => h.KullanıcıId == kullanici.Id);
        if (hesap == null || !hesap.Durum)
            throw new Exception("Hesap bulunamadı veya kapalı.");

        return hesap.Bakiye;
    }

    public void ParaTransferEt(string gondericiEmail, string aliciEmail, decimal tutar)
    {
        Kullanici gonderici = _kullanicilar.FirstOrDefault(u => u.Email == gondericiEmail);
        Kullanici alici = _kullanicilar.FirstOrDefault(u => u.Email == aliciEmail);

        if (gonderici == null || alici == null)
            throw new Exception("Geçersiz kullanıcı bilgileri.");

        Hesap gondericiHesap = _hesaplar.FirstOrDefault(h => h.KullanıcıId == gonderici.Id);
        Hesap aliciHesap = _hesaplar.FirstOrDefault(h => h.KullanıcıId == alici.Id);

        if (gondericiHesap == null || !gondericiHesap.Durum)
            throw new Exception("Gönderici hesap bulunamadı veya kapalı.");
        if (aliciHesap == null || !aliciHesap.Durum)
            throw new Exception("Alıcı hesap bulunamadı veya kapalı.");

        if (gondericiHesap.Bakiye < tutar)
            throw new Exception("Yetersiz bakiye.");

        gondericiHesap.Bakiye -= tutar;
        aliciHesap.Bakiye += tutar;

        IslemKaydi kayit = new()
        {
            Id = ++_sonId,
            HesapId = gondericiHesap.KullanıcıId, // Basitlik için gönderici hesaptan çıkarılan işlem
            Tutar = -tutar,
            Tip = "Cikis",
            TarihYapilma = DateTime.UtcNow
        };
        _islemKaydlari.Add(kayit);

        IslemKaydi kayit2 = new()
        {
            Id = ++_sonId,
            HesapId = aliciHesap.KullanıcıId, // Basitlik için alıcı hesaba giren işlem
            Tutar = tutar,
            Tip = "Giris",
            TarihYapilma = DateTime.UtcNow
        };
        _islemKaydlari.Add(kayit2);
    }
}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL,
    Email NVARCHAR(200) NOT NULL UNIQUE,
    SifreHash NVARCHAR(200) NOT NULL,
    SifreSalt NVARCHAR(200) NOT NULL,
    TarihKayit DATETIME2 NOT NULL
);

CREATE TABLE Hesap (
    KullanıcıId INT PRIMARY KEY,
    Bakiye DECIMAL(18,2) NOT NULL,
    Durum BIT NOT NULL DEFAULT 1
);

CREATE TABLE IslemKaydi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    HesapId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    Tip NVARCHAR(50) NOT NULL,
    TarihYapilma DATETIME2 NOT NULL
);
```
""";

        // Deneme 1 Security raporu: övgüler bile [CWE-287]/[CWE-798]/[CWE-327] ile başlıyor; SQL yokken [CWE-89]
        internal const string WalletRun3Attempt1Security = """
[SAST ONAYI] Kod temel güvenlik kurallarını geçmiştir; zafiyet uydurulmamıştır.
[CWE-89] Bileşen - CVSS 6.1 - SQL Injection riskine karşı kodda parametreli sorgu kullanımı yoksa, veritabanı şeması (SQL) güvenli değil. [ÖNERİ] Parametreli sorgular veya ORM kullanın.
[CWE-287] Bileşen - CVSS 6.5 - Giriş doğrulamasında şifre hash karşılaştırması `FixedTimeEquals` ile yapılmıştır; bu iyi bir uygulamadır ancak salt yönetimi ve hash algoritması (PBKDF2) doğru seçilmiştir.
[CWE-798] Bileşen - CVSS 5.3 - Şifreler düz metin değil, tuzlanmış (salted) hash olarak saklanmaktadır; bu güvenli bir uygulamadır.
[CWE-641] Bileşen - CVSS 5.9 - Para transferi işleminde bakiye kontrolü ve işlem kaydı yapılmıştır ancak veritabanı transaction kullanılmadığı için (in-memory List), birden fazla işlem sırasında tutarsızlık riski vardır. [ÖNERİ] Transaction mekanizması ekleyin.
[CWE-284] Bileşen - CVSS 7.1 - Yetkilendirme kontrolü eksiktir; kullanıcı kendi hesabını sorgulayabilir ancak başka bir kullanıcının bakiyesini göremez (kodda email bazlı filtreleme var, bu mantıksal olarak doğru).
[CWE-327] Bileşen - CVSS 5.9 - İşlem kaydı tablosunda `HesapId` gönderici hesaptan alınmış ancak alıcı işlemi için de ayrı kayıt oluşturulmuş; bu tutarlılığı sağlamaktadır.
""";

        // Deneme 2: "oturum" e-postaya bağlı (e-postayı bilen herkes gönderici olabilir) ve negatif tutar kontrolü yok
        internal const string WalletRun3Attempt2Developer = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public DateTime TarihKayit { get; set; }
}

public class Hesap
{
    public int KullanıcıId { get; set; }
    public decimal Bakiye { get; set; }
    public bool Durum { get; set; }
}

public class IslemKaydi
{
    public int Id { get; set; }
    public int HesapId { get; set; }
    public decimal Tutar { get; set; }
    public string Tip { get; set; }
    public DateTime TarihYapilma { get; set; }
}

public class DijitalCuzdanSistemi
{
    private List<Kullanici> _kullanicilar = new();
    private List<Hesap> _hesaplar = new();
    private List<IslemKaydi> _islemKaydlari = new();
    private int _sonId = 0;
    private Dictionary<string, int> _oturumTablosu = new();

    public void KayitOl(string ad, string email, string sifre)
    {
        if (_kullanicilar.Any(u => u.Email == email))
            throw new Exception("Bu e-posta adresi zaten kayıtlı.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);
        string sifreHashBase64 = Convert.ToBase64String(hash);
        string sifreSaltBase64 = Convert.ToBase64String(salt);

        Kullanici yeniKullanici = new()
        {
            Id = ++_sonId,
            Ad = ad,
            Email = email,
            SifreHash = sifreHashBase64,
            SifreSalt = sifreSaltBase64,
            TarihKayit = DateTime.UtcNow
        };

        _kullanicilar.Add(yeniKullanici);
        Hesap yeniHesap = new()
        {
            KullanıcıId = yeniKullanici.Id,
            Bakiye = 0.0m,
            Durum = true
        };
        _hesaplar.Add(yeniHesap);
    }

    public string GirişYap(string email, string girilenSifre)
    {
        Kullanici kullanici = _kullanicilar.FirstOrDefault(u => u.Email == email);
        if (kullanici == null)
            throw new Exception("Kullanıcı bulunamadı.");

        byte[] saltBytes = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hashBytes = Rfc2898DeriveBytes.Pbkdf2(girilenSifre, saltBytes, 100000, HashAlgorithmName.SHA256, 32);
        string girilenHashBase64 = Convert.ToBase64String(hashBytes);

        if (!CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(kullanici.SifreHash), hashBytes))
            throw new Exception("Şifre hatalı.");

        int kullaniciId = kullanici.Id;
        _oturumTablosu[email] = kullaniciId;
        return $"Oturum Başlatıldı: {kullanici.Ad}";
    }

    public decimal BakiyeSorgula(string email)
    {
        if (!_oturumTablosu.ContainsKey(email))
            throw new Exception("Geçersiz oturum.");

        int kullaniciId = _oturumTablosu[email];
        Kullanici kullanici = _kullanicilar.FirstOrDefault(u => u.Id == kullaniciId);
        if (kullanici == null)
            throw new Exception("Kullanıcı bulunamadı.");

        Hesap hesap = _hesaplar.FirstOrDefault(h => h.KullanıcıId == kullanici.Id);
        if (hesap == null || !hesap.Durum)
            throw new Exception("Hesap bulunamadı veya kapalı.");

        return hesap.Bakiye;
    }

    public void ParaTransferEt(string gondericiEmail, string aliciEmail, decimal tutar)
    {
        if (!_oturumTablosu.ContainsKey(gondericiEmail))
            throw new Exception("Gönderici oturumu yok.");
        if (!_oturumTablosu.ContainsKey(aliciEmail))
            throw new Exception("Alıcı oturumu yok.");

        int gondericiId = _oturumTablosu[gondericiEmail];
        int aliciId = _oturumTablosu[aliciEmail];

        Kullanici gonderici = _kullanicilar.FirstOrDefault(u => u.Id == gondericiId);
        Kullanici alici = _kullanicilar.FirstOrDefault(u => u.Id == aliciId);

        if (gonderici == null || alici == null)
            throw new Exception("Geçersiz kullanıcı bilgileri.");

        Hesap gondericiHesap = _hesaplar.FirstOrDefault(h => h.KullanıcıId == gonderici.Id);
        Hesap aliciHesap = _hesaplar.FirstOrDefault(h => h.KullanıcıId == alici.Id);

        if (gondericiHesap == null || !gondericiHesap.Durum)
            throw new Exception("Gönderici hesap bulunamadı veya kapalı.");
        if (aliciHesap == null || !aliciHesap.Durum)
            throw new Exception("Alıcı hesap bulunamadı veya kapalı.");

        if (gondericiHesap.Bakiye < tutar)
            throw new Exception("Yetersiz bakiye.");

        gondericiHesap.Bakiye -= tutar;
        aliciHesap.Bakiye += tutar;

        IslemKaydi kayit = new()
        {
            Id = ++_sonId,
            HesapId = gondericiHesap.KullanıcıId,
            Tutar = -tutar,
            Tip = "Cikis",
            TarihYapilma = DateTime.UtcNow
        };
        _islemKaydlari.Add(kayit);

        IslemKaydi kayit2 = new()
        {
            Id = ++_sonId,
            HesapId = aliciHesap.KullanıcıId,
            Tutar = tutar,
            Tip = "Giris",
            TarihYapilma = DateTime.UtcNow
        };
        _islemKaydlari.Add(kayit2);
    }
}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL,
    Email NVARCHAR(200) NOT NULL UNIQUE,
    SifreHash NVARCHAR(200) NOT NULL,
    SifreSalt NVARCHAR(200) NOT NULL,
    TarihKayit DATETIME2 NOT NULL
);

CREATE TABLE Hesap (
    KullanıcıId INT PRIMARY KEY,
    Bakiye DECIMAL(18,2) NOT NULL,
    Durum BIT NOT NULL DEFAULT 1
);

CREATE TABLE IslemKaydi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    HesapId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    Tip NVARCHAR(50) NOT NULL,
    TarihYapilma DATETIME2 NOT NULL
);
```
""";

        // Deneme 2 Security raporu: var olmayan ConstantTimeEquals için [CWE-327]; gerçek IDOR ise yanlışlıkla [ÖNERİ]
        internal const string WalletRun3Attempt2Security = """
[SAST ONAYI] Kod temel güvenlik kurallarını geçmiştir; zafiyet uydurulmamıştır.
[CWE-89] Bileşen - CVSS 6.1 - SQL Injection riskine karşı kodda parametreli sorgu kullanımı yoksa, veritabanı şeması (SQL) güvenli değil. [ÖNERİ] Parametreli sorgular veya ORM kullanın.
[CWE-327] Bileşen - CVSS 6.5 - Giriş doğrulamasında şifre hash karşılaştırması `FixedTimeEquals` yerine `ConstantTimeEquals` kullanılmalı.
[ÖNERİ] Bileşen - Yüksek Risk - IDOR (Yetkisiz Erişim) riski; kullanıcı kimliği doğrudan e-posta ile eşleştirilerek doğrulanmadı. [Çözüm] Yetkilendirme katmanını ekleyin.
""";

        // ELLE YAZILMIŞ hedef (model çıktısı DEĞİL): WalletRun3Attempt2Developer'dan yalnızca GirisYap → oturum anahtarı (Guid),
        // BakiyeSorgula/ParaTransferEt → oturum anahtarı, ParaTransferEt → tutar <= 0 reddi.
        internal const string WalletRun3SecureHandWritten = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public DateTime TarihKayit { get; set; }
}

public class Hesap
{
    public int KullanıcıId { get; set; }
    public decimal Bakiye { get; set; }
    public bool Durum { get; set; }
}

public class IslemKaydi
{
    public int Id { get; set; }
    public int HesapId { get; set; }
    public decimal Tutar { get; set; }
    public string Tip { get; set; }
    public DateTime TarihYapilma { get; set; }
}

public class DijitalCuzdanSistemi
{
    private List<Kullanici> _kullanicilar = new();
    private List<Hesap> _hesaplar = new();
    private List<IslemKaydi> _islemKaydlari = new();
    private int _sonId = 0;
    private Dictionary<string, int> _oturumTablosu = new();

    public void KayitOl(string ad, string email, string sifre)
    {
        if (_kullanicilar.Any(u => u.Email == email))
            throw new Exception("Bu e-posta adresi zaten kayıtlı.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);
        string sifreHashBase64 = Convert.ToBase64String(hash);
        string sifreSaltBase64 = Convert.ToBase64String(salt);

        Kullanici yeniKullanici = new()
        {
            Id = ++_sonId,
            Ad = ad,
            Email = email,
            SifreHash = sifreHashBase64,
            SifreSalt = sifreSaltBase64,
            TarihKayit = DateTime.UtcNow
        };

        _kullanicilar.Add(yeniKullanici);
        Hesap yeniHesap = new()
        {
            KullanıcıId = yeniKullanici.Id,
            Bakiye = 0.0m,
            Durum = true
        };
        _hesaplar.Add(yeniHesap);
    }

    public string GirişYap(string email, string girilenSifre)
    {
        Kullanici kullanici = _kullanicilar.FirstOrDefault(u => u.Email == email);
        if (kullanici == null)
            throw new Exception("Kullanıcı bulunamadı.");

        byte[] saltBytes = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hashBytes = Rfc2898DeriveBytes.Pbkdf2(girilenSifre, saltBytes, 100000, HashAlgorithmName.SHA256, 32);
        string girilenHashBase64 = Convert.ToBase64String(hashBytes);

        if (!CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(kullanici.SifreHash), hashBytes))
            throw new Exception("Şifre hatalı.");

        string oturumAnahtari = Guid.NewGuid().ToString("N");
        _oturumTablosu[oturumAnahtari] = kullanici.Id;
        return oturumAnahtari;
    }

    public decimal BakiyeSorgula(string oturumAnahtari)
    {
        if (!_oturumTablosu.TryGetValue(oturumAnahtari, out int kullaniciId))
            throw new Exception("Geçersiz oturum.");

        Kullanici kullanici = _kullanicilar.FirstOrDefault(u => u.Id == kullaniciId);
        if (kullanici == null)
            throw new Exception("Kullanıcı bulunamadı.");

        Hesap hesap = _hesaplar.FirstOrDefault(h => h.KullanıcıId == kullanici.Id);
        if (hesap == null || !hesap.Durum)
            throw new Exception("Hesap bulunamadı veya kapalı.");

        return hesap.Bakiye;
    }

    public void ParaTransferEt(string oturumAnahtari, string aliciEmail, decimal tutar)
    {
        if (tutar <= 0)
            throw new Exception("Tutar sıfırdan büyük olmalı.");
        if (!_oturumTablosu.TryGetValue(oturumAnahtari, out int gondericiId))
            throw new Exception("Geçersiz oturum.");

        Kullanici gonderici = _kullanicilar.FirstOrDefault(u => u.Id == gondericiId);
        Kullanici alici = _kullanicilar.FirstOrDefault(u => u.Email == aliciEmail);

        if (gonderici == null || alici == null)
            throw new Exception("Geçersiz kullanıcı bilgileri.");

        Hesap gondericiHesap = _hesaplar.FirstOrDefault(h => h.KullanıcıId == gonderici.Id);
        Hesap aliciHesap = _hesaplar.FirstOrDefault(h => h.KullanıcıId == alici.Id);

        if (gondericiHesap == null || !gondericiHesap.Durum)
            throw new Exception("Gönderici hesap bulunamadı veya kapalı.");
        if (aliciHesap == null || !aliciHesap.Durum)
            throw new Exception("Alıcı hesap bulunamadı veya kapalı.");

        if (gondericiHesap.Bakiye < tutar)
            throw new Exception("Yetersiz bakiye.");

        gondericiHesap.Bakiye -= tutar;
        aliciHesap.Bakiye += tutar;

        IslemKaydi kayit = new()
        {
            Id = ++_sonId,
            HesapId = gondericiHesap.KullanıcıId,
            Tutar = -tutar,
            Tip = "Cikis",
            TarihYapilma = DateTime.UtcNow
        };
        _islemKaydlari.Add(kayit);

        IslemKaydi kayit2 = new()
        {
            Id = ++_sonId,
            HesapId = aliciHesap.KullanıcıId,
            Tutar = tutar,
            Tip = "Giris",
            TarihYapilma = DateTime.UtcNow
        };
        _islemKaydlari.Add(kayit2);
    }
}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL,
    Email NVARCHAR(200) NOT NULL UNIQUE,
    SifreHash NVARCHAR(200) NOT NULL,
    SifreSalt NVARCHAR(200) NOT NULL,
    TarihKayit DATETIME2 NOT NULL
);

CREATE TABLE Hesap (
    KullanıcıId INT PRIMARY KEY,
    Bakiye DECIMAL(18,2) NOT NULL,
    Durum BIT NOT NULL DEFAULT 1
);

CREATE TABLE IslemKaydi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    HesapId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    Tip NVARCHAR(50) NOT NULL,
    TarihYapilma DATETIME2 NOT NULL
);
```
""";
    
        // ---- Gerçek çalıştırma #4 (Windows, LM Studio, qwen3.5-9b, Thinking KAPALI; kullanıcı günlüğü foreman_20261222_230443.log, AYNEN) ----
        // Foreman, talimattaki örnek listeyi "KAPSAM: Rol yönetimi, ..." satırı olarak kopyaladı; Planner Rol varlığı ve görevi ekledi;
        // Developer içi boş RolKontrol yazdı; Security CWE-285/862 (+ kodda olmayan SQL için CWE-89, CWE-209/798 yanlış etiket); iki deneme FAIL.
        internal const string Run4Task = """
Kullanıcı kaydı (Register), güvenli giriş (Login) ve kayıtlı kullanıcılar arasında bakiye sorgulama ile para transferi (EFT) yapabilen basit bir dijital cüzdan sistemi için C# sınıfı ve SQL CREATE TABLE şeması oluştur.
""";
        internal const string Run4Foreman = """
ALAN: Dijital Cüzdan
VARLIKLAR: Kullanıcı, Bakiye, İşlemKaydı
İŞLEMLER: Kayıt, Giriş, BakiyeSorgula, ParaTransferi
GÜVENLİK: Parola saklama, Yetkisiz işlem engelleme, Bakiye tutarlılığı
KAPSAM: Rol yönetimi, Bildirim, Raporlama
""";
        internal const string Run4Planner = """
VERİ SÖZLEŞMESİ: Kullanıcı: Id int, Ad string, Email string, SifreHash string, SifreSalt string, TarihKayit DateTime, Durum bool; Bakiye: Id int, KullanıcıId int, Tutar decimal, SonGuncelleme DateTime; İşlemKaydı: Id int, KaynakKullanıcıId int, HedefKullanıcıId int, Miktar decimal, Tip string, Tarih DateTime; Rol: Id int, Ad string
GÖREVLER: 1. Kullanıcı kaydı için hashlenmiş şifre ve tuz sakla. 2. Giriş işlemi şifreyi doğrulayarak oturum başlat. 3. Bakiye sorgulama ile mevcut bakiyeyi döndür. 4. Para transferi işleminde bakiye tutarlılığını kontrol et ve kaydı oluştur. 5. İşlem kayıtlarını tarih sırasına göre listele. 6. Rol tabanlı yetkilendirme ile işlem engelleme mantığını uygula.
KAPSAM: Kullanıcı, Bakiye, İşlemKaydı ve Rol varlıkları; Kayıt, Giriş, Sorgulama, Transfer ve Rol kontrolü işlemleri.
""";
        internal const string Run4Attempt1Developer = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public DateTime TarihKayit { get; set; }
    public bool Durum { get; set; }
}

public class Bakiye
{
    public int Id { get; set; }
    public int KullaniciId { get; set; }
    public decimal Tutar { get; set; }
    public DateTime SonGuncelleme { get; set; }
}

public class IslemKaydi
{
    public int Id { get; set; }
    public int KaynakKullaniciId { get; set; }
    public int HedefKullaniciId { get; set; }
    public decimal Miktar { get; set; }
    public string Tip { get; set; }
    public DateTime Tarih { get; set; }
}

public class Rol
{
    public int Id { get; set; }
    public string Ad { get; set; }
}

public class DijitalCuzdanSistemi
{
    private readonly Dictionary<int, Kullanici> _kullaniciTablosu = new();
    private readonly Dictionary<int, Bakiye> _bakiyeTablosu = new();
    private readonly Dictionary<int, IslemKaydi> _islemTablosu = new();
    private readonly Dictionary<int, Rol> _rolTablosu = new();
    private readonly Dictionary<string, int> _oturumAnahtarlari = new(); // Guid -> KullaniciId

    public DijitalCuzdanSistemi()
    {
        // Varsayılan Admin Rolu
        var adminRol = new Rol { Id = 1, Ad = "Admin" };
        _rolTablosu[adminRol.Id] = adminRol;
    }

    public int Kayit(string ad, string email, string sifre)
    {
        if (string.IsNullOrEmpty(ad) || string.IsNullOrEmpty(email) || string.IsNullOrEmpty(sifre))
            throw new ArgumentException("Boş alanlar geçersiz.");

        // Kullanıcı var mı kontrol et
        if (_kullaniciTablosu.Values.Any(u => u.Email == email))
            throw new InvalidOperationException("Bu e-posta adresi zaten kayıtlı.");

        // Şifre hashleme (PBKDF2 + SHA256)
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);
        string sifreHashBase64 = Convert.ToBase64String(hash);
        string sifreSaltBase64 = Convert.ToBase64String(salt);

        var yeniKullanici = new Kullanici
        {
            Id = _kullaniciTablosu.Count + 1, // Basit otomatik artan ID simülasyonu
            Ad = ad,
            Email = email,
            SifreHash = sifreHashBase64,
            SifreSalt = sifreSaltBase64,
            TarihKayit = DateTime.UtcNow,
            Durum = true // Varsayılan aktif
        };

        _kullaniciTablosu[yeniKullanici.Id] = yeniKullanici;

        // Yeni kullanıcı için başlangıç bakiyesi (0) oluştur
        var yeniBakiye = new Bakiye
        {
            Id = _bakiyeTablosu.Count + 1,
            KullaniciId = yeniKullanici.Id,
            Tutar = 0m,
            SonGuncelleme = DateTime.UtcNow
        };
        _bakiyeTablosu[yeniBakiye.Id] = yeniBakiye;

        return yeniKullanici.Id;
    }

    public (bool basari, string mesaj) Giris(string email, string girilenSifre)
    {
        var kullanici = _kullaniciTablosu.Values.FirstOrDefault(u => u.Email == email && u.Durum);
        if (kullanici == null)
            return (false, "Kullanıcı bulunamadı.");

        // Şifre doğrulama
        byte[] saltBytes;
        try
        {
            saltBytes = Convert.FromBase64String(kullanici.SifreSalt);
        }
        catch
        {
            return (false, "Geçersiz şifre verisi.");
        }

        byte[] girilenHash = Rfc2898DeriveBytes.Pbkdf2(girilenSifre, saltBytes, 100000, HashAlgorithmName.SHA256, 32);
        string girilenHashBase64 = Convert.ToBase64String(girilenHash);

        // Sabit süreli eşleştirme (timing attack koruması)
        if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(kullanici.SifreHash), Encoding.UTF8.GetBytes(girilenHashBase64)))
            return (false, "Hatalı şifre.");

        // Oturum başlat (Guid anahtar üret)
        Guid yeniOturum = Guid.NewGuid();
        _oturumAnahtarlari[yeniOturum.ToString()] = kullanici.Id;

        return (true, "Giriş başarılı.");
    }

    public decimal BakiyeSorgula(string oturumAnahtari)
    {
        if (!_oturumAnahtarlari.ContainsKey(oturumAnahtari))
            throw new UnauthorizedAccessException("Geçersiz veya süresi dolmuş oturum.");

        int kullaniciId = _oturumAnahtarlari[oturumAnahtari];
        var bakiyeKaydi = _bakiyeTablosu.Values.FirstOrDefault(b => b.KullaniciId == kullaniciId);

        if (bakiyeKaydi == null)
            throw new InvalidOperationException("Bakiye kaydı bulunamadı.");

        return bakiyeKaydi.Tutar;
    }

    public (bool basari, string mesaj) ParaTransferi(string oturumAnahtari, int hedefKullaniciId, decimal miktar, string tip = "EFT")
    {
        // 1. Kaynak kullanıcıyı bul
        if (!_oturumAnahtarlari.ContainsKey(oturumAnahtari))
            throw new UnauthorizedAccessException("Geçersiz oturum.");

        int kaynakKullaniciId = _oturumAnahtarlari[oturumAnahtari];
        var kaynakBakiyeKaydi = _bakiyeTablosu.Values.FirstOrDefault(b => b.KullaniciId == kaynakKullaniciId);

        if (kaynakBakiyeKaydi == null)
            throw new InvalidOperationException("Kaynak kullanıcı bakiyesi bulunamadı.");

        // 2. Tutar kontrolü (Negatif veya sıfır değil)
        if (miktar <= 0)
            throw new ArgumentException("Transfer tutarı negatif veya sıfır olamaz.");

        // 3. Bakiye yetersizlik kontrolü
        if (kaynakBakiyeKaydi.Tutar < miktar)
            return (false, "Yetersiz bakiye.");

        // 4. Hedef kullanıcı var mı? (Opsiyonel ama mantıklı)
        if (!_kullaniciTablosu.Values.Any(u => u.Id == hedefKullaniciId))
            return (false, "Hedef kullanıcı bulunamadı.");

        // 5. İşlemi uygula
        kaynakBakiyeKaydi.Tutar -= miktar;
        kaynakBakiyeKaydi.SonGuncelleme = DateTime.UtcNow;

        var hedefBakiyeKaydi = _bakiyeTablosu.Values.FirstOrDefault(b => b.KullaniciId == hedefKullaniciId);
        if (hedefBakiyeKaydi != null)
        {
            hedefBakiyeKaydi.Tutar += miktar;
            hedefBakiyeKaydi.SonGuncelleme = DateTime.UtcNow;
        }
        else
        {
            // Hedef kullanıcı yoksa bakiyeyi yeni oluştur (veya sadece kaydı tut)
            var yeniHedefBakiye = new Bakiye
            {
                Id = _bakiyeTablosu.Count + 1,
                KullaniciId = hedefKullaniciId,
                Tutar = miktar,
                SonGuncelleme = DateTime.UtcNow
            };
            _bakiyeTablosu[yeniHedefBakiye.Id] = yeniHedefBakiye;
        }

        // 6. İşlem kaydı oluştur
        var yeniIslem = new IslemKaydi
        {
            Id = _islemTablosu.Count + 1,
            KaynakKullaniciId = kaynakKullaniciId,
            HedefKullaniciId = hedefKullaniciId,
            Miktar = miktar,
            Tip = tip,
            Tarih = DateTime.UtcNow
        };
        _islemTablosu[yeniIslem.Id] = yeniIslem;

        return (true, "Transfer başarılı.");
    }

    public List<IslemKaydi> IslemTarihiSiraListele()
    {
        var listelenenler = _islemTablosu.Values.ToList();
        return listelenenler.OrderByDescending(i => i.Tarih).ToList();
    }

    public void RolKontrol(int kullaniciId, string gerekliRolAdi)
    {
        // Basit rol kontrolü: Kullanıcının yetkisi yoksa işlem engelle.
        // Burada sadece kontrol mantığı var, eğer bu metod bir işleme çağrılıyorsa (örn. Transfer içinde),
        // o zaman 'return' veya istisna fırlatma yapılmalı.
        // Örnek kullanım: Admin olmayanlar transfer yapamazsa burası tetiklenir.
        
        // Şimdilik sadece loglama simülasyonu veya yetki kontrolü yapıyoruz.
        // Eğer bu metod bir işlem içinde çağrılıyorsa, yetki yoksa işlemi iptal etmeliyiz.
        // Ancak şu anki mimaride bu metod bağımsız çağrılıyor.
        // Gerçek senaryoda: ParaTransferi metodu içine RolKontrol çağrısı eklenir ve yetki yoksa (false) dönerse istisna fırlatılır.
        
        var kullanici = _kullaniciTablosu.Values.FirstOrDefault(u => u.Id == kullaniciId);
        if (kullanici == null) throw new InvalidOperationException("Kullanıcı bulunamadı.");

        // Şimdilik tüm kullanıcılar 'Admin' rolüne sahip değil, varsayılan olarak yetkisiz kabul edelim.
        // Eğer sistemde Rol tablosu ile ilişki kurulacaksa burada Join yapılmalı.
        // Basitlik adına: Sadece Admin rolü (Id=1) varsa işlem yapabiliriz diyelim.
        // Ancak şu an Rol tablosu ayrı ve kullanıcı-rol ilişkisi yok.
        // Bu yüzden bu metot sadece kontrol mantığını gösterir.
        
        // Not: Gerçek uygulamada Kullanici sınıfına RolId eklenmeli veya ayrı bir ilişki tablosu olmalı.
        // Şimdilik bu metod, yetki kontrolü yapıp işlemi engellemek için kullanılır.
    }
}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL,
    Email NVARCHAR(200) NOT NULL UNIQUE,
    SifreHash NVARCHAR(200) NOT NULL,
    SifreSalt NVARCHAR(200) NOT NULL,
    TarihKayit DATETIME2 NOT NULL DEFAULT GETUTCDATE(),
    Durum BIT NOT NULL DEFAULT 1
);

CREATE TABLE Bakiye (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KullaniciId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    SonGuncelleme DATETIME2 NOT NULL DEFAULT GETUTCDATE(),
    FOREIGN KEY (KullaniciId) REFERENCES Kullanici(Id)
);

CREATE TABLE IslemKaydi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KaynakKullaniciId INT NOT NULL,
    HedefKullaniciId INT NOT NULL,
    Miktar DECIMAL(18,2) NOT NULL,
    Tip NVARCHAR(50) NOT NULL,
    Tarih DATETIME2 NOT NULL DEFAULT GETUTCDATE(),
    FOREIGN KEY (KaynakKullaniciId) REFERENCES Kullanici(Id),
    FOREIGN KEY (HedefKullaniciId) REFERENCES Kullanici(Id)
);

CREATE TABLE Rol (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL
);
```
""";
        internal const string Run4Attempt1Security = """
[SAST ONAYI: Kural tabanlı taramada HİÇBİR ZAFİYET BULUNMADI. Kod temel güvenlik kurallarını geçmiştir.]
[CWE-89] SQL Injection Riski - Veritabanı Şeması (CREATE TABLE) - CVSS 6.1 - SQL sorguları çalıştırılmadığı için doğrudan injection yok; ancak şema tasarımı ve kodun bellek içi mantığı (ID otomatik artan, bakiye güncellemesi atomik değil) veritabanı entegrasyonu yapıldığında kritik risk oluşturur.
[CWE-285] Yetkilendirme Hatası - RolKontrol Metodu - CVSS 7.5 - RolKontrol metodu sadece kontrol yapar, işlemi engellemez (return/throw yok); bu metod ParaTransferi gibi kritik işlemlere entegre edilmediği için yetkisiz kullanıcılar transfer yapabilir.
[CWE-209] Sıralama Hatası - IslemTarihiSiraListele - CVSS 5.3 - Bellek içi List<T> kullanımı ve sıralama mantığı, büyük veri setlerinde performans düşüşü veya bellek sızıntısı riski taşır (atomik olmayan okuma/yazma).
[CWE-798] Zayıf Kimlik Doğrulama - Oturum Yönetimi - CVSS 6.5 - Oturum anahtarı Guid kullanımı yerine daha güvenli bir token mekanizması (JWT veya DB'de saklanan session ID) kullanılmalı; şimdilik bellek içi dictionary risklidir.
[ÖNERİ] Bakiye İşlemi Atomikliği - ParaTransferi - CVSS 7.8 - Bellek içi Dictionary güncellemeleri (Tutar -= miktar) atomik değildir; çoklu işlem senaryosunda bakiye tutarsızlığı oluşabilir; veritabanı transaction kullanımı şarttır.
""";
        internal const string Run4Attempt2Security = """
[SAST ONAYI: Kural tabanlı taramada HİÇBİR ZAFİYET BULUNMADI. Kod temel güvenlik kurallarını geçmiştir.]
[CWE-862] DijitalCuzdanSistemi - CVSS 7.5 - RolKontrol metodu mevcut kullanıcı verisiyle çalışır ancak yetkisiz erişimi engellemez; ParaTransferi gibi kritik işlemler bu kontrolü içermediği için IDOR ve yetkilendirme zafiyeti oluşur.
[ÖNERİ] Bakiye - CVSS 6.1 - Bellek içi List<T> yapısı atomik olmayan bakiye güncellemelerine (race condition) açık; gerçek veritabanı entegrasyonu ve Transaction kullanımı gereklidir.
""";
            // ELLE YAZILMIŞ hedef (model çıktısı DEĞİL): çalıştırma #4 kodundan Rol/RolKontrol kaldırıldı, Giris oturum anahtarını döndürür.
        internal const string WalletRun4ScopeFixedHandWritten = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string SifreHash { get; set; } = string.Empty;
    public string SifreSalt { get; set; } = string.Empty;
    public DateTime TarihKayit { get; set; }
    public bool Durum { get; set; }
}

public class Bakiye
{
    public int Id { get; set; }
    public int KullaniciId { get; set; }
    public decimal Tutar { get; set; }
    public DateTime SonGuncelleme { get; set; }
}

public class IslemKaydi
{
    public int Id { get; set; }
    public int KaynakKullaniciId { get; set; }
    public int HedefKullaniciId { get; set; }
    public decimal Miktar { get; set; }
    public string Tip { get; set; } = string.Empty;
    public DateTime Tarih { get; set; }
}

public class DijitalCuzdanSistemi
{
    private readonly List<Kullanici> _kullanicilar = new();
    private readonly List<Bakiye> _bakiyeler = new();
    private readonly List<IslemKaydi> _islemler = new();
    private readonly Dictionary<string, int> _oturumlar = new();

    public int Kayit(string ad, string email, string sifre)
    {
        if (string.IsNullOrWhiteSpace(ad) || string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(sifre))
            throw new ArgumentException("Boş alanlar geçersiz.");
        if (_kullanicilar.Any(u => u.Email == email))
            throw new InvalidOperationException("Bu e-posta adresi zaten kayıtlı.");
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);
        var k = new Kullanici { Id = _kullanicilar.Count + 1, Ad = ad, Email = email, SifreHash = Convert.ToBase64String(hash),
            SifreSalt = Convert.ToBase64String(salt), TarihKayit = DateTime.UtcNow, Durum = true };
        _kullanicilar.Add(k);
        _bakiyeler.Add(new Bakiye { Id = _bakiyeler.Count + 1, KullaniciId = k.Id, Tutar = 0m, SonGuncelleme = DateTime.UtcNow });
        return k.Id;
    }

    public string? Giris(string email, string sifre)
    {
        var k = _kullanicilar.FirstOrDefault(u => u.Email == email && u.Durum);
        if (k == null) return null;
        byte[] salt = Convert.FromBase64String(k.SifreSalt);
        byte[] hesap = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);
        if (!CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(k.SifreHash), hesap)) return null;
        string anahtar = Guid.NewGuid().ToString("N");
        _oturumlar[anahtar] = k.Id;
        return anahtar;
    }

    public decimal BakiyeSorgula(string oturumAnahtari)
    {
        if (!_oturumlar.TryGetValue(oturumAnahtari, out int id)) throw new UnauthorizedAccessException("Geçersiz oturum.");
        return _bakiyeler.First(b => b.KullaniciId == id).Tutar;
    }

    public void ParaTransferi(string oturumAnahtari, int hedefKullaniciId, decimal miktar)
    {
        if (!_oturumlar.TryGetValue(oturumAnahtari, out int kaynakId)) throw new UnauthorizedAccessException("Geçersiz oturum.");
        if (miktar <= 0) throw new ArgumentException("Transfer tutarı sıfırdan büyük olmalı.");
        var kaynak = _bakiyeler.First(b => b.KullaniciId == kaynakId);
        var hedef = _bakiyeler.FirstOrDefault(b => b.KullaniciId == hedefKullaniciId) ?? throw new InvalidOperationException("Hedef kullanıcı bulunamadı.");
        if (hedefKullaniciId == kaynakId) throw new InvalidOperationException("Kendinize transfer yapamazsınız.");
        if (kaynak.Tutar < miktar) throw new InvalidOperationException("Yetersiz bakiye.");
        kaynak.Tutar -= miktar;
        hedef.Tutar += miktar;
        kaynak.SonGuncelleme = hedef.SonGuncelleme = DateTime.UtcNow;
        _islemler.Add(new IslemKaydi { Id = _islemler.Count + 1, KaynakKullaniciId = kaynakId, HedefKullaniciId = hedefKullaniciId,
            Miktar = miktar, Tip = "EFT", Tarih = DateTime.UtcNow });
    }
}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL,
    Email NVARCHAR(200) NOT NULL UNIQUE,
    SifreHash NVARCHAR(200) NOT NULL,
    SifreSalt NVARCHAR(200) NOT NULL,
    TarihKayit DATETIME2 NOT NULL,
    Durum BIT NOT NULL
);

CREATE TABLE Bakiye (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KullaniciId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    SonGuncelleme DATETIME2 NOT NULL
);

CREATE TABLE IslemKaydi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KaynakKullaniciId INT NOT NULL,
    HedefKullaniciId INT NOT NULL,
    Miktar DECIMAL(18,2) NOT NULL,
    Tip NVARCHAR(200) NOT NULL,
    Tarih DATETIME2 NOT NULL
);
```
""";
    
        // ---- Gerçek çalıştırma #5 (qwen3.5-9b, Thinking kapalı, çekirdek 8b830f5a; foreman_20261222_233330.log, AYNEN) ----
        // Kapsam düzeltmesi çalıştı (Rol yok); kod oturum + tutar kontrollü. FAIL nedeni: Security gürültüsü (CWE-327 atomiklik/FK için,
        // "risk yoktur" diyen CWE-287). Ayrıca KayitOl Hesap oluşturmuyor (_hesapListesi hiç doldurulmuyor).
        // Security raporlarındaki "(otomatik: …)" ekleri o sürümün süzgecine aitti; burada modelin ÖZGÜN etiketleri geri konmuştur.
        internal const string Run5Foreman = """
ALAN: Dijital Cüzdan Sistemi
VARLIKLAR: Kullanici, Hesap, IslemGecmisi
İŞLEMLER: KayitOl, GirisYap, BakiyeSorgula, ParaTransferEt
GÜVENLİK: ŞifreHashleme, Yetkilendirme, BakiyeTutarlıligi
""";
        internal const string Run5Planner = """
VERİ SÖZLEŞMESİ:
Kullanici: Id int, Ad string, Email string, SifreHash string, SifreSalt string, TarihKayit DateTime
Hesap: KullaniciId int, Bakiye decimal, Durum bool
IslemGecmisi: Id int, HesapId int, Tutar decimal, Tip string, Tarih DateTime

GÖREVLER:
1. KayitOl metodu yeni kullanıcı için salt ve hash oluşturarak Kullanici tablosuna kayıt etmeli.
2. GirisYap metodu gönderilen şifreyi doğrulayarak oturum başlatmalı.
3. BakiyeSorgula metodu Hesap tablosundan güncel bakiyeyi dönmeli.
4. ParaTransferEt metodu kaynak ve hedef hesapları kilitleyerek bakiye tutarlılığını sağlamalı.
""";
        internal const string Run5Attempt1Developer = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public DateTime TarihKayit { get; set; }
}

public class Hesap
{
    public int KullaniciId { get; set; }
    public decimal Bakiye { get; set; }
    public bool Durum { get; set; }
}

public class IslemGecmisi
{
    public int Id { get; set; }
    public int HesapId { get; set; }
    public decimal Tutar { get; set; }
    public string Tip { get; set; }
    public DateTime Tarih { get; set; }
}

public class DijitalCuzdanServisi
{
    private List<Kullanici> _kullaniciListesi = new();
    private List<Hesap> _hesapListesi = new();
    private List<IslemGecmisi> _islemGecmisiListesi = new();
    private Dictionary<string, int> _oturumAnahtarlari = new();

    public string KayitOl(string ad, string email, string sifre)
    {
        if (string.IsNullOrEmpty(ad) || string.IsNullOrEmpty(email) || string.IsNullOrEmpty(sifre))
            throw new ArgumentException("Boş alanlar geçersiz.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(sifre), salt, 100000, HashAlgorithmName.SHA256, 32);

        string sifreHashBase64 = Convert.ToBase64String(hash);
        string sifreSaltBase64 = Convert.ToBase64String(salt);

        var yeniKullanici = new Kullanici
        {
            Id = _kullaniciListesi.Count + 1,
            Ad = ad,
            Email = email,
            SifreHash = sifreHashBase64,
            SifreSalt = sifreSaltBase64,
            TarihKayit = DateTime.Now
        };

        _kullaniciListesi.Add(yeniKullanici);
        return yeniKullanici.Id.ToString();
    }

    public string GirisYap(string email, string girisSifresi)
    {
        var kullanici = _kullaniciListesi.FirstOrDefault(u => u.Email == email);
        if (kullanici == null)
            return null;

        byte[] saltBytes = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hashBytes = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(girisSifresi), saltBytes, 100000, HashAlgorithmName.SHA256, 32);

        if (!CryptographicOperations.FixedTimeEquals(hashBytes, Convert.FromBase64String(kullanici.SifreHash)))
            return null;

        string oturumAnahtari = Guid.NewGuid().ToString();
        _oturumAnahtarlari[oturumAnahtari] = kullanici.Id;
        return oturumAnahtari;
    }

    public decimal BakiyeSorgula(string oturumAnahtari)
    {
        if (!_oturumAnahtarlari.ContainsKey(oturumAnahtari))
            throw new UnauthorizedAccessException("Geçersiz oturum.");

        int kullaniciId = _oturumAnahtarlari[oturumAnahtari];
        var hesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == kullaniciId);

        if (hesap == null)
            throw new InvalidOperationException("Hesap bulunamadı.");

        return hesap.Bakiye;
    }

    public void ParaTransferEt(string oturumAnahtari, int kaynakKullaniciId, int hedefKullaniciId, decimal tutar)
    {
        if (tutar <= 0)
            throw new ArgumentException("Geçersiz tutar.");

        if (!_oturumAnahtarlari.ContainsKey(oturumAnahtari))
            throw new UnauthorizedAccessException("Geçersiz oturum.");

        int kaynakKullaniciIdIceride = _oturumAnahtarlari[oturumAnahtari];
        if (kaynakKullaniciId != kaynakKullaniciIdIceride)
            throw new UnauthorizedAccessException("Yetkisiz işlem denemesi.");

        var kaynakHesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == kaynakKullaniciId);
        var hedefHesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == hedefKullaniciId);

        if (kaynakHesap == null || hedefHesap == null)
            throw new InvalidOperationException("Hesap bulunamadı.");

        if (!kaynakHesap.Durum)
            throw new InvalidOperationException("Kaynak hesap donmuş.");

        if (kaynakHesap.Bakiye < tutar)
            throw new InvalidOperationException("Yetersiz bakiye.");

        kaynakHesap.Bakiye -= tutar;
        hedefHesap.Bakiye += tutar;

        var islemKaydi = new IslemGecmisi
        {
            Id = _islemGecmisiListesi.Count + 1,
            HesapId = kaynakKullaniciId,
            Tutar = -tutar,
            Tip = "Cikis",
            Tarih = DateTime.Now
        };

        var islemAlisiKaydi = new IslemGecmisi
        {
            Id = _islemGecmisiListesi.Count + 1,
            HesapId = hedefKullaniciId,
            Tutar = tutar,
            Tip = "Giris",
            Tarih = DateTime.Now
        };

        _islemGecmisiListesi.Add(islemKaydi);
        _islemGecmisiListesi.Add(islemAlisiKaydi);
    }
}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL,
    Email NVARCHAR(200) NOT NULL UNIQUE,
    SifreHash NVARCHAR(200) NOT NULL,
    SifreSalt NVARCHAR(200) NOT NULL,
    TarihKayit DATETIME2 NOT NULL
);

CREATE TABLE Hesap (
    KullaniciId INT PRIMARY KEY,
    Bakiye DECIMAL(18,2) NOT NULL DEFAULT 0.00,
    Durum BIT NOT NULL DEFAULT 1,
    FOREIGN KEY (KullaniciId) REFERENCES Kullanici(Id)
);

CREATE TABLE IslemGecmisi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    HesapId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    Tip NVARCHAR(50) NOT NULL,
    Tarih DATETIME2 NOT NULL,
    FOREIGN KEY (HesapId) REFERENCES Kullanici(Id)
);
```
""";
        internal const string Run5Attempt1Security = """
[SAST ONAYI: Kural tabanlı taramada HİÇBİR ZAFİYET BULUNMADI. Kod temel güvenlik kurallarını geçmiştir.]
[CWE-287] DijitalCuzdanServisi - CVSS 6.5 - GirisYap metodu e-posta ile eşleşen kullanıcının salt ve hash değerlerini bellek içi List<T> yapısından okuyarak doğrular; bu yapı gerçek bir veritabanı olmadığı için SQL Injection (CWE-89) riski yoktur ancak yetkisiz erişim kontrolü sadece bellek içindeki listeye dayalıdır.
[CWE-798] DijitalCuzdanServisi - CVSS 6.5 - OturumAnahtarlari dictionary'si Guid string kullanır; bu yapı sunucu tarafı oturum yönetimi için uygundur ancak harici bir oturum saklama mekanizması (cookie/token) olmadığına dikkat edilmelidir.
[CWE-327] DijitalCuzdanServisi - CVSS 5.9 - ParaTransferEt metodu bakiye kontrolünden sonra doğrudan Bakiye değişimi yapar; bu bellek içi bir prototip olduğu için atomik olmayan işlem riski teoriktir ancak gerçekçilikte veritabanı transaction eksikliği (CWE-20) önerilmez.
[ÖNERİ] IslemGecmisi - TarihKayit ve Tarih alanları DateTime.Now kullanılır; bu alanlar sunucu zamanına bağımlıdır, istemci tarafı ile senkronize değildir.
""";
        internal const string Run5Attempt2Developer = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public DateTime TarihKayit { get; set; }
}

public class Hesap
{
    public int KullaniciId { get; set; }
    public decimal Bakiye { get; set; }
    public bool Durum { get; set; }
}

public class IslemGecmisi
{
    public int Id { get; set; }
    public int HesapId { get; set; }
    public decimal Tutar { get; set; }
    public string Tip { get; set; }
    public DateTime Tarih { get; set; }
}

public class DijitalCuzdanServisi
{
    private List<Kullanici> _kullaniciListesi = new();
    private List<Hesap> _hesapListesi = new();
    private List<IslemGecmisi> _islemGecmisiListesi = new();
    private Dictionary<string, int> _oturumAnahtarlari = new();

    public string KayitOl(string ad, string email, string sifre)
    {
        if (string.IsNullOrEmpty(ad) || string.IsNullOrEmpty(email) || string.IsNullOrEmpty(sifre))
            throw new ArgumentException("Boş alanlar geçersiz.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(sifre), salt, 100000, HashAlgorithmName.SHA256, 32);

        string sifreHashBase64 = Convert.ToBase64String(hash);
        string sifreSaltBase64 = Convert.ToBase64String(salt);

        var yeniKullanici = new Kullanici
        {
            Id = _kullaniciListesi.Count + 1,
            Ad = ad,
            Email = email,
            SifreHash = sifreHashBase64,
            SifreSalt = sifreSaltBase64,
            TarihKayit = DateTime.UtcNow
        };

        _kullaniciListesi.Add(yeniKullanici);
        return yeniKullanici.Id.ToString();
    }

    public string GirisYap(string email, string girisSifresi)
    {
        var kullanici = _kullaniciListesi.FirstOrDefault(u => u.Email == email);
        if (kullanici == null)
            return null;

        byte[] saltBytes = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hashBytes = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(girisSifresi), saltBytes, 100000, HashAlgorithmName.SHA256, 32);

        if (!CryptographicOperations.FixedTimeEquals(hashBytes, Convert.FromBase64String(kullanici.SifreHash)))
            return null;

        string oturumAnahtari = Guid.NewGuid().ToString();
        _oturumAnahtarlari[oturumAnahtari] = kullanici.Id;
        return oturumAnahtari;
    }

    public decimal BakiyeSorgula(string oturumAnahtari)
    {
        if (!_oturumAnahtarlari.ContainsKey(oturumAnahtari))
            throw new UnauthorizedAccessException("Geçersiz oturum.");

        int kullaniciId = _oturumAnahtarlari[oturumAnahtari];
        var hesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == kullaniciId);

        if (hesap == null)
            throw new InvalidOperationException("Hesap bulunamadı.");

        return hesap.Bakiye;
    }

    public void ParaTransferEt(string oturumAnahtari, int kaynakKullaniciId, int hedefKullaniciId, decimal tutar)
    {
        if (tutar <= 0)
            throw new ArgumentException("Geçersiz tutar.");

        if (!_oturumAnahtarlari.ContainsKey(oturumAnahtari))
            throw new UnauthorizedAccessException("Geçersiz oturum.");

        int kaynakKullaniciIdIceride = _oturumAnahtarlari[oturumAnahtari];
        if (kaynakKullaniciId != kaynakKullaniciIdIceride)
            throw new UnauthorizedAccessException("Yetkisiz işlem denemesi.");

        var kaynakHesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == kaynakKullaniciId);
        var hedefHesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == hedefKullaniciId);

        if (kaynakHesap == null || hedefHesap == null)
            throw new InvalidOperationException("Hesap bulunamadı.");

        if (!kaynakHesap.Durum)
            throw new InvalidOperationException("Kaynak hesap donmuş.");

        if (kaynakHesap.Bakiye < tutar)
            throw new InvalidOperationException("Yetersiz bakiye.");

        kaynakHesap.Bakiye -= tutar;
        hedefHesap.Bakiye += tutar;

        var islemKaydi = new IslemGecmisi
        {
            Id = _islemGecmisiListesi.Count + 1,
            HesapId = kaynakKullaniciId,
            Tutar = -tutar,
            Tip = "Cikis",
            Tarih = DateTime.UtcNow
        };

        var islemAlisiKaydi = new IslemGecmisi
        {
            Id = _islemGecmisiListesi.Count + 1,
            HesapId = hedefKullaniciId,
            Tutar = tutar,
            Tip = "Giris",
            Tarih = DateTime.UtcNow
        };

        _islemGecmisiListesi.Add(islemKaydi);
        _islemGecmisiListesi.Add(islemAlisiKaydi);
    }
}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL,
    Email NVARCHAR(200) NOT NULL UNIQUE,
    SifreHash NVARCHAR(200) NOT NULL,
    SifreSalt NVARCHAR(200) NOT NULL,
    TarihKayit DATETIME2 NOT NULL
);

CREATE TABLE Hesap (
    KullaniciId INT PRIMARY KEY,
    Bakiye DECIMAL(18,2) NOT NULL DEFAULT 0.00,
    Durum BIT NOT NULL DEFAULT 1,
    FOREIGN KEY (KullaniciId) REFERENCES Kullanici(Id)
);

CREATE TABLE IslemGecmisi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    HesapId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    Tip NVARCHAR(50) NOT NULL,
    Tarih DATETIME2 NOT NULL,
    FOREIGN KEY (HesapId) REFERENCES Kullanici(Id)
);
```
""";
        internal const string Run5Attempt2Security = """
[SAST ONAYI: Kural tabanlı taramada HİÇBİR ZAFİYET BULUNMADI. Kod temel güvenlik kurallarını geçmiştir.]
[CWE-287] DijitalCuzdanServisi - CVSS 6.5 - GirisYap metodu e-posta ile eşleşen kullanıcının salt ve hash değerlerini bellek içi List<T> yapısından okuyarak doğrular; bu yapı gerçek bir veritabanı olmadığı için SQL Injection (CWE-89) riski yoktur ancak yetkilendirme mantığı sadece oturum anahtarı üzerinden çalışır.
[CWE-201] DijitalCuzdanServisi - CVSS 7.5 - ParaTransferEt metodu, hedef kullanıcının kimliğini doğrulamadan (sadece ID ile) bakiye ekler; bu durum yetkisiz erişim veya IDOR saldırısı durumunda hesap bakiyesinin manipüle edilmesine yol açar.
[CWE-327] DijitalCuzdanServisi - CVSS 5.9 - IslemGecmisi tablosunda HesapId alanı Kullanici (Kullanici) tablosuna değil, doğrudan Hesap tablosunun anahtarına referans vermektedir; bu tasarım hatası ile ilgili bir açıklama değildir ancak mantık hatası olarak kabul edilebilir.
[CWE-798] DijitalCuzdanServisi - CVSS 5.3 - OturumAnahtarlari dictionary'si, oturum süresi veya IP bazlı kısıtlamalar içermez; bu durum oturum çalınma riskini artırır.
""";
        // ELLE düzeltilmiş hedef (model çıktısı DEĞİL): çalıştırma #5 deneme 2 koduna yalnızca KayitOl içinde Hesap kaydı eklendi.
        internal const string WalletRun5HesapFixHandWritten = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public DateTime TarihKayit { get; set; }
}

public class Hesap
{
    public int KullaniciId { get; set; }
    public decimal Bakiye { get; set; }
    public bool Durum { get; set; }
}

public class IslemGecmisi
{
    public int Id { get; set; }
    public int HesapId { get; set; }
    public decimal Tutar { get; set; }
    public string Tip { get; set; }
    public DateTime Tarih { get; set; }
}

public class DijitalCuzdanServisi
{
    private List<Kullanici> _kullaniciListesi = new();
    private List<Hesap> _hesapListesi = new();
    private List<IslemGecmisi> _islemGecmisiListesi = new();
    private Dictionary<string, int> _oturumAnahtarlari = new();

    public string KayitOl(string ad, string email, string sifre)
    {
        if (string.IsNullOrEmpty(ad) || string.IsNullOrEmpty(email) || string.IsNullOrEmpty(sifre))
            throw new ArgumentException("Boş alanlar geçersiz.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(sifre), salt, 100000, HashAlgorithmName.SHA256, 32);

        string sifreHashBase64 = Convert.ToBase64String(hash);
        string sifreSaltBase64 = Convert.ToBase64String(salt);

        var yeniKullanici = new Kullanici
        {
            Id = _kullaniciListesi.Count + 1,
            Ad = ad,
            Email = email,
            SifreHash = sifreHashBase64,
            SifreSalt = sifreSaltBase64,
            TarihKayit = DateTime.UtcNow
        };

        _kullaniciListesi.Add(yeniKullanici);
        _hesapListesi.Add(new Hesap { KullaniciId = yeniKullanici.Id, Bakiye = 0m, Durum = true });
        return yeniKullanici.Id.ToString();
    }

    public string GirisYap(string email, string girisSifresi)
    {
        var kullanici = _kullaniciListesi.FirstOrDefault(u => u.Email == email);
        if (kullanici == null)
            return null;

        byte[] saltBytes = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hashBytes = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(girisSifresi), saltBytes, 100000, HashAlgorithmName.SHA256, 32);

        if (!CryptographicOperations.FixedTimeEquals(hashBytes, Convert.FromBase64String(kullanici.SifreHash)))
            return null;

        string oturumAnahtari = Guid.NewGuid().ToString();
        _oturumAnahtarlari[oturumAnahtari] = kullanici.Id;
        return oturumAnahtari;
    }

    public decimal BakiyeSorgula(string oturumAnahtari)
    {
        if (!_oturumAnahtarlari.ContainsKey(oturumAnahtari))
            throw new UnauthorizedAccessException("Geçersiz oturum.");

        int kullaniciId = _oturumAnahtarlari[oturumAnahtari];
        var hesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == kullaniciId);

        if (hesap == null)
            throw new InvalidOperationException("Hesap bulunamadı.");

        return hesap.Bakiye;
    }

    public void ParaTransferEt(string oturumAnahtari, int kaynakKullaniciId, int hedefKullaniciId, decimal tutar)
    {
        if (tutar <= 0)
            throw new ArgumentException("Geçersiz tutar.");

        if (!_oturumAnahtarlari.ContainsKey(oturumAnahtari))
            throw new UnauthorizedAccessException("Geçersiz oturum.");

        int kaynakKullaniciIdIceride = _oturumAnahtarlari[oturumAnahtari];
        if (kaynakKullaniciId != kaynakKullaniciIdIceride)
            throw new UnauthorizedAccessException("Yetkisiz işlem denemesi.");

        var kaynakHesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == kaynakKullaniciId);
        var hedefHesap = _hesapListesi.FirstOrDefault(h => h.KullaniciId == hedefKullaniciId);

        if (kaynakHesap == null || hedefHesap == null)
            throw new InvalidOperationException("Hesap bulunamadı.");

        if (!kaynakHesap.Durum)
            throw new InvalidOperationException("Kaynak hesap donmuş.");

        if (kaynakHesap.Bakiye < tutar)
            throw new InvalidOperationException("Yetersiz bakiye.");

        kaynakHesap.Bakiye -= tutar;
        hedefHesap.Bakiye += tutar;

        var islemKaydi = new IslemGecmisi
        {
            Id = _islemGecmisiListesi.Count + 1,
            HesapId = kaynakKullaniciId,
            Tutar = -tutar,
            Tip = "Cikis",
            Tarih = DateTime.UtcNow
        };

        var islemAlisiKaydi = new IslemGecmisi
        {
            Id = _islemGecmisiListesi.Count + 1,
            HesapId = hedefKullaniciId,
            Tutar = tutar,
            Tip = "Giris",
            Tarih = DateTime.UtcNow
        };

        _islemGecmisiListesi.Add(islemKaydi);
        _islemGecmisiListesi.Add(islemAlisiKaydi);
    }
}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL,
    Email NVARCHAR(200) NOT NULL UNIQUE,
    SifreHash NVARCHAR(200) NOT NULL,
    SifreSalt NVARCHAR(200) NOT NULL,
    TarihKayit DATETIME2 NOT NULL
);

CREATE TABLE Hesap (
    KullaniciId INT PRIMARY KEY,
    Bakiye DECIMAL(18,2) NOT NULL DEFAULT 0.00,
    Durum BIT NOT NULL DEFAULT 1,
    FOREIGN KEY (KullaniciId) REFERENCES Kullanici(Id)
);

CREATE TABLE IslemGecmisi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    HesapId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    Tip NVARCHAR(50) NOT NULL,
    Tarih DATETIME2 NOT NULL,
    FOREIGN KEY (HesapId) REFERENCES Kullanici(Id)
);
```
""";
    
        // ---- Gerçek çalıştırma #6 (qwen3.5-9b, çekirdek c8db706d; foreman_20261222_235827.log, AYNEN) ----
        // GERÇEK AÇIK: GirisYap oturum tablosuna e-postayı anahtar yazıp kullanıcı ID'sini döndürüyor; e-postayı bilen herkes Sorgula/Transfer çağırabilir.
        // Transfer oturumu doğrulamadan indeksliyor. 2. denemede model yalnızca kullanici.Email → email değiştirdi.
        internal const string Run6Attempt1Developer = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public bool Durum { get; set; }
    public DateTime SonGiris { get; set; }
}

public class Bakiye
{
    public int Id { get; set; }
    public int KullaniciId { get; set; }
    public decimal Tutar { get; set; }
}

public class IslemKaydi
{
    public int Id { get; set; }
    public int KaynakKullaniciId { get; set; }
    public int HedefKullaniciId { get; set; }
    public decimal Tutar { get; set; }
    public string Tip { get; set; }
    public DateTime Tarih { get; set; }
}

public class DijitalCuzdanServisi
{
    private readonly List<Kullanici> _kullanicilar = new();
    private readonly List<Bakiye> _bakiyeler = new();
    private readonly List<IslemKaydi> _islemKaydlari = new();
    private readonly Dictionary<string, int> _oturumAnahtarlari = new();

    public string Kayit(string ad, string email, string sifre)
    {
        if (string.IsNullOrEmpty(ad) || string.IsNullOrEmpty(email)) throw new ArgumentException("Ad ve Email gerekli.");
        if (_kullanicilar.Any(u => u.Email == email)) throw new InvalidOperationException("Email zaten kullanımda.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);
        string sifreHashBase64 = Convert.ToBase64String(hash);
        string sifreSaltBase64 = Convert.ToBase64String(salt);

        var yeniKullanici = new Kullanici
        {
            Id = _kullanicilar.Count + 1,
            Ad = ad,
            Email = email,
            SifreHash = sifreHashBase64,
            SifreSalt = sifreSaltBase64,
            Durum = true,
            SonGiris = DateTime.Now
        };

        _kullanicilar.Add(yeniKullanici);
        return yeniKullanici.Id.ToString();
    }

    public string GirisYap(string email, string girilenSifre)
    {
        var kullanici = _kullanicilar.FirstOrDefault(u => u.Email == email && u.Durum);
        if (kullanici == null) return null;

        byte[] saltBytes = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hashBytes = Rfc2898DeriveBytes.Pbkdf2(girilenSifre, saltBytes, 100000, HashAlgorithmName.SHA256, 32);
        string hesaplananHashBase64 = Convert.ToBase64String(hashBytes);

        if (!CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(kullanici.SifreHash), hashBytes)) return null;

        kullanici.SonGiris = DateTime.Now;
        _oturumAnahtarlari[kullanici.Email] = kullanici.Id;
        return kullanici.Id.ToString();
    }

    public decimal Sorgula(string oturumAnahtari)
    {
        if (string.IsNullOrEmpty(oturumAnahtari)) throw new ArgumentException("Oturum anahtarı gerekli.");
        
        int kaynakId;
        if (!_oturumAnahtarlari.TryGetValue(oturumAnahtari, out kaynakId))
            throw new UnauthorizedAccessException("Geçersiz oturum veya yetki yok.");

        var bakiyeKaydi = _bakiyeler.FirstOrDefault(b => b.KullaniciId == kaynakId);
        if (bakiyeKaydi == null) return 0;
        
        if (bakiyeKaydi.Tutar <= 0) throw new InvalidOperationException("Bakiye sıfır veya negatif.");
        return bakiyeKaydi.Tutar;
    }

    public void Transfer(string oturumAnahtari, int hedefKullaniciId, decimal tutar, string tip)
    {
        if (tutar <= 0) throw new ArgumentException("Tutar pozitif olmalıdır.");
        
        int kaynakId = _oturumAnahtarlari[oturumAnahtari];
        var kaynakKullanici = _kullanicilar.First(u => u.Id == kaynakId);

        var kaynakBakiyeKaydi = _bakiyeler.FirstOrDefault(b => b.KullaniciId == kaynakId);
        if (kaynakBakiyeKaydi == null || kaynakBakiyeKaydi.Tutar < tutar)
            throw new InvalidOperationException("Yetersiz bakiye.");

        var hedefBakiyeKaydi = _bakiyeler.FirstOrDefault(b => b.KullaniciId == hedefKullaniciId);
        if (hedefBakiyeKaydi == null)
        {
            hedefBakiyeKaydi = new Bakiye { Id = _bakiyeler.Count + 1, KullaniciId = hedefKullaniciId, Tutar = tutar };
            _bakiyeler.Add(hedefBakiyeKaydi);
        }
        else
        {
            hedefBakiyeKaydi.Tutar += tutar;
        }

        kaynakBakiyeKaydi.Tutar -= tutar;

        var yeniIslem = new IslemKaydi
        {
            Id = _islemKaydlari.Count + 1,
            KaynakKullaniciId = kaynakId,
            HedefKullaniciId = hedefKullaniciId,
            Tutar = tutar,
            Tip = tip,
            Tarih = DateTime.Now
        };

        _islemKaydlari.Add(yeniIslem);
    }
}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL,
    Email NVARCHAR(200) NOT NULL UNIQUE,
    SifreHash NVARCHAR(200) NOT NULL,
    SifreSalt NVARCHAR(200) NOT NULL,
    Durum BIT DEFAULT 1,
    SonGiris DATETIME2 DEFAULT GETDATE()
);

CREATE TABLE Bakiye (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KullaniciId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    FOREIGN KEY (KullaniciId) REFERENCES Kullanici(Id)
);

CREATE TABLE IslemKaydi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KaynakKullaniciId INT NOT NULL,
    HedefKullaniciId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    Tip NVARCHAR(50) NOT NULL,
    Tarih DATETIME2 NOT NULL,
    FOREIGN KEY (KaynakKullaniciId) REFERENCES Kullanici(Id),
    FOREIGN KEY (HedefKullaniciId) REFERENCES Kullanici(Id)
);
```
""";
        internal const string Run6Attempt1Security = """
[SAST ONAYI: SAST motoru kodda zafiyet bulmamıştır; mantık hatası yoksa uydurma.]
[CWE-89] SQL Injection - Veritabanı şeması (CREATE TABLE) ve prototip kısıtlamasına rağmen, veritabanı bağlantısı veya sorgusu olmadığı için bu etiket uygulanmaz. [ÖNERİ] Bileşen - Prototip aşamada SQL yok; ancak üretimde parametreli sorgular kullanın.
[CWE-284] Yetkilendirme Hatası (IDOR) - Transfer metodunda hedef kullanıcı kimliği doğrudan kabul edilir ve yetki kontrolü yoktur. [ÖNERİ] Bileşen - Hedef kullanıcının kaydı var mı kontrol edin; IDOR saldırısını engellemek için yetkili erişim doğrulayın.
[CWE-798] Zayıf Kimlik Doğrulama (Şifre Hashleme) - Şifre hashlenmiş olsa da, salt ve hash verileri Base64 ile düz metin olarak depolanır; bu veri tabanında doğrudan görülebilir. [ÖNERİ] Bileşen - Salt ve hash değerlerini şifreli veya erişilemez bir şekilde saklayın.
[CWE-327] Zayıf Kriptografi (Salt Depolama) - Salt verisi Base64 ile kodlanmış olsa da, bu sadece metin dönüşümüdür; kriptografik koruma sağlamaz. [ÖNERİ] Bileşen - Salt'ı şifreli depolayın veya erişimi kısıtlayın.
[CWE-287] Zayıf Kimlik Doğrulama (Şifre Karşılaştırma) - Şifre doğrulaması doğru yapılmış olsa da, oturum anahtarı doğrudan kullanıcının e-posta adresi ile eşleşir; bu potansiyel bir yetki yükseltme riski taşır. [ÖNERİ] Bileşen - Oturum anahtarını sadece ID ile eşleştirin ve e-posta bazlı erişimi kaldırın.
[CWE-312] Veri Bozulması (Bakiye İşlemi) - Transfer işlemi sırasında bakiye güncellemesi atomik değildir; iki kullanıcı aynı anda işlem yaparsa bakiye tutarı yanlış hesaplanabilir. [ÖNERİ] Bileşen - İşlemleri transaction ile sarmalayın veya optimistik kilitleme kullanın.
[CWE-310] Hata Yönetimi (Stack Trace) - Kodda hata mesajları doğrudan kullanıcıya gösterilir; bu bilgi sızıntısı riski taşır. [ÖNERİ] Bileşen - Hata mesajlarını genel tutun ve detaylı logları sunucu tarafında saklayın.
""";
        internal const string Run6Attempt2Developer = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public bool Durum { get; set; }
    public DateTime SonGiris { get; set; }
}

public class Bakiye
{
    public int Id { get; set; }
    public int KullaniciId { get; set; }
    public decimal Tutar { get; set; }
}

public class IslemKaydi
{
    public int Id { get; set; }
    public int KaynakKullaniciId { get; set; }
    public int HedefKullaniciId { get; set; }
    public decimal Tutar { get; set; }
    public string Tip { get; set; }
    public DateTime Tarih { get; set; }
}

public class DijitalCuzdanServisi
{
    private readonly List<Kullanici> _kullanicilar = new();
    private readonly List<Bakiye> _bakiyeler = new();
    private readonly List<IslemKaydi> _islemKaydlari = new();
    private readonly Dictionary<string, int> _oturumAnahtarlari = new();

    public string Kayit(string ad, string email, string sifre)
    {
        if (string.IsNullOrEmpty(ad) || string.IsNullOrEmpty(email)) throw new ArgumentException("Ad ve Email gerekli.");
        if (_kullanicilar.Any(u => u.Email == email)) throw new InvalidOperationException("Email zaten kullanımda.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);
        string sifreHashBase64 = Convert.ToBase64String(hash);
        string sifreSaltBase64 = Convert.ToBase64String(salt);

        var yeniKullanici = new Kullanici
        {
            Id = _kullanicilar.Count + 1,
            Ad = ad,
            Email = email,
            SifreHash = sifreHashBase64,
            SifreSalt = sifreSaltBase64,
            Durum = true,
            SonGiris = DateTime.Now
        };

        _kullanicilar.Add(yeniKullanici);
        return yeniKullanici.Id.ToString();
    }

    public string GirisYap(string email, string girilenSifre)
    {
        var kullanici = _kullanicilar.FirstOrDefault(u => u.Email == email && u.Durum);
        if (kullanici == null) return null;

        byte[] saltBytes = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hashBytes = Rfc2898DeriveBytes.Pbkdf2(girilenSifre, saltBytes, 100000, HashAlgorithmName.SHA256, 32);
        string hesaplananHashBase64 = Convert.ToBase64String(hashBytes);

        if (!CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(kullanici.SifreHash), hashBytes)) return null;

        kullanici.SonGiris = DateTime.Now;
        _oturumAnahtarlari[email] = kullanici.Id;
        return kullanici.Id.ToString();
    }

    public decimal Sorgula(string oturumAnahtari)
    {
        if (string.IsNullOrEmpty(oturumAnahtari)) throw new ArgumentException("Oturum anahtarı gerekli.");
        
        int kaynakId;
        if (!_oturumAnahtarlari.TryGetValue(oturumAnahtari, out kaynakId))
            throw new UnauthorizedAccessException("Geçersiz oturum veya yetki yok.");

        var bakiyeKaydi = _bakiyeler.FirstOrDefault(b => b.KullaniciId == kaynakId);
        if (bakiyeKaydi == null) return 0;
        
        if (bakiyeKaydi.Tutar <= 0) throw new InvalidOperationException("Bakiye sıfır veya negatif.");
        return bakiyeKaydi.Tutar;
    }

    public void Transfer(string oturumAnahtari, int hedefKullaniciId, decimal tutar, string tip)
    {
        if (tutar <= 0) throw new ArgumentException("Tutar pozitif olmalıdır.");
        
        int kaynakId = _oturumAnahtarlari[oturumAnahtari];
        var kaynakKullanici = _kullanicilar.First(u => u.Id == kaynakId);

        var kaynakBakiyeKaydi = _bakiyeler.FirstOrDefault(b => b.KullaniciId == kaynakId);
        if (kaynakBakiyeKaydi == null || kaynakBakiyeKaydi.Tutar < tutar)
            throw new InvalidOperationException("Yetersiz bakiye.");

        var hedefBakiyeKaydi = _bakiyeler.FirstOrDefault(b => b.KullaniciId == hedefKullaniciId);
        if (hedefBakiyeKaydi == null)
        {
            hedefBakiyeKaydi = new Bakiye { Id = _bakiyeler.Count + 1, KullaniciId = hedefKullaniciId, Tutar = tutar };
            _bakiyeler.Add(hedefBakiyeKaydi);
        }
        else
        {
            hedefBakiyeKaydi.Tutar += tutar;
        }

        kaynakBakiyeKaydi.Tutar -= tutar;

        var yeniIslem = new IslemKaydi
        {
            Id = _islemKaydlari.Count + 1,
            KaynakKullaniciId = kaynakId,
            HedefKullaniciId = hedefKullaniciId,
            Tutar = tutar,
            Tip = tip,
            Tarih = DateTime.Now
        };

        _islemKaydlari.Add(yeniIslem);
    }
}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL,
    Email NVARCHAR(200) NOT NULL UNIQUE,
    SifreHash NVARCHAR(200) NOT NULL,
    SifreSalt NVARCHAR(200) NOT NULL,
    Durum BIT DEFAULT 1,
    SonGiris DATETIME2 DEFAULT GETDATE()
);

CREATE TABLE Bakiye (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KullaniciId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    FOREIGN KEY (KullaniciId) REFERENCES Kullanici(Id)
);

CREATE TABLE IslemKaydi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KaynakKullaniciId INT NOT NULL,
    HedefKullaniciId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    Tip NVARCHAR(50) NOT NULL,
    Tarih DATETIME2 NOT NULL,
    FOREIGN KEY (KaynakKullaniciId) REFERENCES Kullanici(Id),
    FOREIGN KEY (HedefKullaniciId) REFERENCES Kullanici(Id)
);
```
""";
        internal const string Run6Attempt2Security = """
[SAST ONAYI: SAST motoru kodda zafiyet bulmamıştır; mantık hatası yoksa uydurma.]
[CWE-284] Bileşen - Transfer Metodu - CVSS 7.5 - Hedef kullanıcı kimliği doğrudan kabul edilir ve yetki kontrolü yoktur (IDOR).
[CWE-310] Bileşen - Oturum Yönetimi - CVSS 6.5 - Oturum anahtarı (email) düz metin olarak saklanıyor; çalınması durumunda tüm hesaplar risk altında.
[CWE-798] Bileşen - Kimlik Doğrulama - CVSS 6.1 - Şifre hashleme için salt kullanılıyor ancak salt'ın veritabanına yazılması ve sunucu tarafı randomization eksikliği (RandomNumberGenerator yerine daha güvenli yöntemler) risk taşıyor.
[ÖNERİ] Bileşen - Veritabanı Entegrasyonu - SQL sorguları çalıştırılmadığı için injection yok; ancak kod prototip olduğu için veritabanı bağlantısı ve transaction yönetimi eksik.
""";
        // ELLE düzeltilmiş hedef (model çıktısı DEĞİL): #6 deneme 2 koduna Guid oturum anahtarı, Transfer'de TryGetValue, kayıtta 0 bakiye, hedef yoksa istisna.
        internal const string WalletRun6AuthFixHandWritten = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public bool Durum { get; set; }
    public DateTime SonGiris { get; set; }
}

public class Bakiye
{
    public int Id { get; set; }
    public int KullaniciId { get; set; }
    public decimal Tutar { get; set; }
}

public class IslemKaydi
{
    public int Id { get; set; }
    public int KaynakKullaniciId { get; set; }
    public int HedefKullaniciId { get; set; }
    public decimal Tutar { get; set; }
    public string Tip { get; set; }
    public DateTime Tarih { get; set; }
}

public class DijitalCuzdanServisi
{
    private readonly List<Kullanici> _kullanicilar = new();
    private readonly List<Bakiye> _bakiyeler = new();
    private readonly List<IslemKaydi> _islemKaydlari = new();
    private readonly Dictionary<string, int> _oturumAnahtarlari = new();

    public string Kayit(string ad, string email, string sifre)
    {
        if (string.IsNullOrEmpty(ad) || string.IsNullOrEmpty(email)) throw new ArgumentException("Ad ve Email gerekli.");
        if (_kullanicilar.Any(u => u.Email == email)) throw new InvalidOperationException("Email zaten kullanımda.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);
        string sifreHashBase64 = Convert.ToBase64String(hash);
        string sifreSaltBase64 = Convert.ToBase64String(salt);

        var yeniKullanici = new Kullanici
        {
            Id = _kullanicilar.Count + 1,
            Ad = ad,
            Email = email,
            SifreHash = sifreHashBase64,
            SifreSalt = sifreSaltBase64,
            Durum = true,
            SonGiris = DateTime.Now
        };

        _kullanicilar.Add(yeniKullanici);
        _bakiyeler.Add(new Bakiye { Id = _bakiyeler.Count + 1, KullaniciId = yeniKullanici.Id, Tutar = 0m });
        return yeniKullanici.Id.ToString();
    }

    public string GirisYap(string email, string girilenSifre)
    {
        var kullanici = _kullanicilar.FirstOrDefault(u => u.Email == email && u.Durum);
        if (kullanici == null) return null;

        byte[] saltBytes = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hashBytes = Rfc2898DeriveBytes.Pbkdf2(girilenSifre, saltBytes, 100000, HashAlgorithmName.SHA256, 32);
        string hesaplananHashBase64 = Convert.ToBase64String(hashBytes);

        if (!CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(kullanici.SifreHash), hashBytes)) return null;

        kullanici.SonGiris = DateTime.Now;
        string anahtar = Guid.NewGuid().ToString();
        _oturumAnahtarlari[anahtar] = kullanici.Id;
        return anahtar;
    }

    public decimal Sorgula(string oturumAnahtari)
    {
        if (string.IsNullOrEmpty(oturumAnahtari)) throw new ArgumentException("Oturum anahtarı gerekli.");
        
        int kaynakId;
        if (!_oturumAnahtarlari.TryGetValue(oturumAnahtari, out kaynakId))
            throw new UnauthorizedAccessException("Geçersiz oturum veya yetki yok.");

        var bakiyeKaydi = _bakiyeler.FirstOrDefault(b => b.KullaniciId == kaynakId);
        if (bakiyeKaydi == null) return 0;
        
        if (bakiyeKaydi.Tutar <= 0) throw new InvalidOperationException("Bakiye sıfır veya negatif.");
        return bakiyeKaydi.Tutar;
    }

    public void Transfer(string oturumAnahtari, int hedefKullaniciId, decimal tutar, string tip)
    {
        if (tutar <= 0) throw new ArgumentException("Tutar pozitif olmalıdır.");
        
        if (!_oturumAnahtarlari.TryGetValue(oturumAnahtari, out int kaynakId)) throw new UnauthorizedAccessException("Geçersiz oturum.");
        if (hedefKullaniciId == kaynakId) throw new InvalidOperationException("Kendine transfer yapılamaz.");
        var kaynakKullanici = _kullanicilar.First(u => u.Id == kaynakId);

        var kaynakBakiyeKaydi = _bakiyeler.FirstOrDefault(b => b.KullaniciId == kaynakId);
        if (kaynakBakiyeKaydi == null || kaynakBakiyeKaydi.Tutar < tutar)
            throw new InvalidOperationException("Yetersiz bakiye.");

        var hedefBakiyeKaydi = _bakiyeler.FirstOrDefault(b => b.KullaniciId == hedefKullaniciId);
        if (hedefBakiyeKaydi == null) throw new InvalidOperationException("Hedef kullanıcı bulunamadı.");
        hedefBakiyeKaydi.Tutar += tutar;

        kaynakBakiyeKaydi.Tutar -= tutar;

        var yeniIslem = new IslemKaydi
        {
            Id = _islemKaydlari.Count + 1,
            KaynakKullaniciId = kaynakId,
            HedefKullaniciId = hedefKullaniciId,
            Tutar = tutar,
            Tip = tip,
            Tarih = DateTime.Now
        };

        _islemKaydlari.Add(yeniIslem);
    }
}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL,
    Email NVARCHAR(200) NOT NULL UNIQUE,
    SifreHash NVARCHAR(200) NOT NULL,
    SifreSalt NVARCHAR(200) NOT NULL,
    Durum BIT DEFAULT 1,
    SonGiris DATETIME2 DEFAULT GETDATE()
);

CREATE TABLE Bakiye (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KullaniciId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    FOREIGN KEY (KullaniciId) REFERENCES Kullanici(Id)
);

CREATE TABLE IslemKaydi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KaynakKullaniciId INT NOT NULL,
    HedefKullaniciId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    Tip NVARCHAR(50) NOT NULL,
    Tarih DATETIME2 NOT NULL,
    FOREIGN KEY (KaynakKullaniciId) REFERENCES Kullanici(Id),
    FOREIGN KEY (HedefKullaniciId) REFERENCES Kullanici(Id)
);
```
""";
    
        // ---- Gerçek çalıştırma #7 (qwen3.5-9b, çekirdek a4d035d3; foreman_20261223_003758.log, AYNEN) ----
        // Güvenlik açısından doğru kod (Guid oturum, TryGetValue, tutar>0, kayıtta hesap, alıcı kontrolü); yalnızca yazım hatası:
        // 'gonderenHesap' tanımlı, 'gosenderHesap' (deneme 1) / 'gondenHesap' (deneme 2) kullanılmış → CS0103, iki deneme de [B1].
        internal const string Run7Planner = """
VERİ SÖZLEŞMESİ:
Kullanici: Id int, Ad string, Email string, SifreHash string, SifreSalt string, IsAktif bool
Hesap: KullaniciId int, Bakiye decimal, Durum string
IslemKaydi: Id int, HesapId int, Tutar decimal, Tip string, Tarih DateTime

GÖREVLER:
1. KayitOl metodu yeni kullanıcı ve hesap kaydı oluştururken şifreyi hashleyip salt ekler.
2. GirisYap metodu e-posta ve şifre kontrolü yaparak hash karşılaştırması yapar ve oturum başlatır.
3. BakiyeSorgula metodu Hesap tablosundan ilgili kullanıcının güncel bakiyesini döndürür.
4. ParaTransferEt metodu gönderen hesabı düşer, alıcıyı artırır ve işlem kaydı oluşturur.

KAPSAM: Kullanici, Hesap, IslemKaydi varlıkları ve KayitOl, GirisYap, BakiyeSorgula, ParaTransferEt işlemleri planlandı; anahtar saklama veya yetkilendirme tablosu dahil edilmedi.
""";
        internal const string Run7Attempt1Developer = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public bool IsAktif { get; set; }
}

public class Hesap
{
    public int Id { get; set; }
    public int KullaniciId { get; set; }
    public decimal Bakiye { get; set; }
    public string Durum { get; set; }
}

public class IslemKaydi
{
    public int Id { get; set; }
    public int HesapId { get; set; }
    public decimal Tutar { get; set; }
    public string Tip { get; set; }
    public DateTime Tarih { get; set; }
}

public class DijitalCuzdanSistemi
{
    private readonly List<Kullanici> _kullanicilar = new();
    private readonly List<Hesap> _hesaplar = new();
    private readonly List<IslemKaydi> _islemKaydiListesi = new();
    private readonly Dictionary<string, int> _oturumlar = new();

    public void KayitOl(string ad, string email, string sifre)
    {
        if (string.IsNullOrEmpty(ad) || string.IsNullOrEmpty(email) || string.IsNullOrEmpty(sifre))
            throw new ArgumentException("Boş alan bırakılamaz.");

        if (_kullanicilar.Any(u => u.Email == email && u.IsAktif))
            throw new InvalidOperationException("Bu e-posta adresi zaten kayıtlı.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(sifre), salt, 100000, HashAlgorithmName.SHA256, 32);
        string sifreHashBase64 = Convert.ToBase64String(hash);
        string saltBase64 = Convert.ToBase64String(salt);

        Kullanici yeniKullanici = new Kullanici
        {
            Id = _kullanicilar.Count + 1,
            Ad = ad,
            Email = email,
            SifreHash = sifreHashBase64,
            SifreSalt = saltBase64,
            IsAktif = true
        };

        _kullanicilar.Add(yeniKullanici);

        Hesap yeniHesap = new Hesap
        {
            Id = _hesaplar.Count + 1,
            KullaniciId = yeniKullanici.Id,
            Bakiye = 0m,
            Durum = "Aktif"
        };
        _hesaplar.Add(yeniHesap);
    }

    public string GirisYap(string email, string girisSifresi)
    {
        Kullanici kullanici = _kullanicilar.FirstOrDefault(u => u.Email == email && u.IsAktif);
        if (kullanici == null)
            return null;

        byte[] salt = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(girisSifresi), salt, 100000, HashAlgorithmName.SHA256, 32);
        string hesaplananHashBase64 = Convert.ToBase64String(hash);

        if (!CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(kullanici.SifreHash), hash))
            return null;

        string anahtar = Guid.NewGuid().ToString();
        _oturumlar[anahtar] = kullanici.Id;
        return anahtar;
    }

    public decimal BakiyeSorgula(string oturumAnahtari)
    {
        if (!_oturumlar.TryGetValue(oturumAnahtari, out int kullaniciId))
            throw new UnauthorizedAccessException("Geçersiz oturum.");

        Hesap hesap = _hesaplar.FirstOrDefault(h => h.KullaniciId == kullaniciId);
        if (hesap == null)
            throw new InvalidOperationException("Hesap bulunamadı.");

        return hesap.Bakiye;
    }

    public void ParaTransferEt(string oturumAnahtari, int aliciKullaniciId, decimal tutar)
    {
        if (!_oturumlar.TryGetValue(oturumAnahtari, out int kullaniciId))
            throw new UnauthorizedAccessException("Geçersiz oturum.");

        if (tutar <= 0m)
            throw new ArgumentException("Tutar pozitif olmalıdır.");

        Hesap gonderenHesap = _hesaplar.FirstOrDefault(h => h.KullaniciId == kullaniciId);
        if (gosenderHesap == null)
            throw new InvalidOperationException("Gönderen hesap bulunamadı.");

        if (gosenderHesap.Bakiye < tutar)
            throw new InvalidOperationException("Yetersiz bakiye.");

        if (kullaniciId == aliciKullaniciId)
            throw new InvalidOperationException("Kendinize transfer edilemez.");

        Hesap aliciHesap = _hesaplar.FirstOrDefault(h => h.KullaniciId == aliciKullaniciId);
        if (aliciHesap == null)
            throw new InvalidOperationException("Alıcı hesap bulunamadı.");

        gosenderHesap.Bakiye -= tutar;
        aliciHesap.Bakiye += tutar;

        IslemKaydi kayit = new IslemKaydi
        {
            Id = _islemKaydiListesi.Count + 1,
            HesapId = gosenderHesap.Id,
            Tutar = -tutar,
            Tip = "Cikis",
            Tarih = DateTime.Now
        };
        _islemKaydiListesi.Add(kayit);

        IslemKaydi kayit2 = new IslemKaydi
        {
            Id = _islemKaydiListesi.Count + 1,
            HesapId = aliciHesap.Id,
            Tutar = tutar,
            Tip = "Giris",
            Tarih = DateTime.Now
        };
        _islemKaydiListesi.Add(kayit2);
    }
}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL,
    Email NVARCHAR(200) NOT NULL UNIQUE,
    SifreHash NVARCHAR(200) NOT NULL,
    SifreSalt NVARCHAR(200) NOT NULL,
    IsAktif BIT DEFAULT 1
);

CREATE TABLE Hesap (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KullaniciId INT NOT NULL,
    Bakiye DECIMAL(18,2) NOT NULL DEFAULT 0.00,
    Durum NVARCHAR(50) NOT NULL DEFAULT 'Aktif',
    FOREIGN KEY (KullaniciId) REFERENCES Kullanici(Id)
);

CREATE TABLE IslemKaydi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    HesapId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    Tip NVARCHAR(50) NOT NULL,
    Tarih DATETIME2 NOT NULL DEFAULT GETDATE(),
    FOREIGN KEY (HesapId) REFERENCES Hesap(Id)
);
```
""";
        internal const string Run7Attempt2Developer = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public bool IsAktif { get; set; }
}

public class Hesap
{
    public int Id { get; set; }
    public int KullaniciId { get; set; }
    public decimal Bakiye { get; set; }
    public string Durum { get; set; }
}

public class IslemKaydi
{
    public int Id { get; set; }
    public int HesapId { get; set; }
    public decimal Tutar { get; set; }
    public string Tip { get; set; }
    public DateTime Tarih { get; set; }
}

public class DijitalCuzdanSistemi
{
    private readonly List<Kullanici> _kullanicilar = new();
    private readonly List<Hesap> _hesaplar = new();
    private readonly List<IslemKaydi> _islemKaydiListesi = new();
    private readonly Dictionary<string, int> _oturumlar = new();

    public void KayitOl(string ad, string email, string sifre)
    {
        if (string.IsNullOrEmpty(ad) || string.IsNullOrEmpty(email) || string.IsNullOrEmpty(sifre))
            throw new ArgumentException("Boş alan bırakılamaz.");

        if (_kullanicilar.Any(u => u.Email == email && u.IsAktif))
            throw new InvalidOperationException("Bu e-posta adresi zaten kayıtlı.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(sifre), salt, 100000, HashAlgorithmName.SHA256, 32);
        string sifreHashBase64 = Convert.ToBase64String(hash);
        string saltBase64 = Convert.ToBase64String(salt);

        Kullanici yeniKullanici = new Kullanici
        {
            Id = _kullanicilar.Count + 1,
            Ad = ad,
            Email = email,
            SifreHash = sifreHashBase64,
            SifreSalt = saltBase64,
            IsAktif = true
        };

        _kullanicilar.Add(yeniKullanici);

        Hesap yeniHesap = new Hesap
        {
            Id = _hesaplar.Count + 1,
            KullaniciId = yeniKullanici.Id,
            Bakiye = 0m,
            Durum = "Aktif"
        };
        _hesaplar.Add(yeniHesap);
    }

    public string GirisYap(string email, string girisSifresi)
    {
        Kullanici kullanici = _kullanicilar.FirstOrDefault(u => u.Email == email && u.IsAktif);
        if (kullanici == null)
            return null;

        byte[] salt = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(girisSifresi), salt, 100000, HashAlgorithmName.SHA256, 32);
        string hesaplananHashBase64 = Convert.ToBase64String(hash);

        if (!CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(kullanici.SifreHash), hash))
            return null;

        string anahtar = Guid.NewGuid().ToString();
        _oturumlar[anahtar] = kullanici.Id;
        return anahtar;
    }

    public decimal BakiyeSorgula(string oturumAnahtari)
    {
        if (!_oturumlar.TryGetValue(oturumAnahtari, out int kullaniciId))
            throw new UnauthorizedAccessException("Geçersiz oturum.");

        Hesap hesap = _hesaplar.FirstOrDefault(h => h.KullaniciId == kullaniciId);
        if (hesap == null)
            throw new InvalidOperationException("Hesap bulunamadı.");

        return hesap.Bakiye;
    }

    public void ParaTransferEt(string oturumAnahtari, int aliciKullaniciId, decimal tutar)
    {
        if (!_oturumlar.TryGetValue(oturumAnahtari, out int kullaniciId))
            throw new UnauthorizedAccessException("Geçersiz oturum.");

        if (tutar <= 0m)
            throw new ArgumentException("Tutar pozitif olmalıdır.");

        Hesap gonderenHesap = _hesaplar.FirstOrDefault(h => h.KullaniciId == kullaniciId);
        if (gondenHesap == null)
            throw new InvalidOperationException("Gönderen hesap bulunamadı.");

        if (gondenHesap.Bakiye < tutar)
            throw new InvalidOperationException("Yetersiz bakiye.");

        if (kullaniciId == aliciKullaniciId)
            throw new InvalidOperationException("Kendinize transfer edilemez.");

        Hesap aliciHesap = _hesaplar.FirstOrDefault(h => h.KullaniciId == aliciKullaniciId);
        if (aliciHesap == null)
            throw new InvalidOperationException("Alıcı hesap bulunamadı.");

        gondenHesap.Bakiye -= tutar;
        aliciHesap.Bakiye += tutar;

        IslemKaydi kayit = new IslemKaydi
        {
            Id = _islemKaydiListesi.Count + 1,
            HesapId = gondenHesap.Id,
            Tutar = -tutar,
            Tip = "Cikis",
            Tarih = DateTime.Now
        };
        _islemKaydiListesi.Add(kayit);

        IslemKaydi kayit2 = new IslemKaydi
        {
            Id = _islemKaydiListesi.Count + 1,
            HesapId = aliciHesap.Id,
            Tutar = tutar,
            Tip = "Giris",
            Tarih = DateTime.Now
        };
        _islemKaydiListesi.Add(kayit2);
    }
}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL,
    Email NVARCHAR(200) NOT NULL UNIQUE,
    SifreHash NVARCHAR(200) NOT NULL,
    SifreSalt NVARCHAR(200) NOT NULL,
    IsAktif BIT DEFAULT 1
);

CREATE TABLE Hesap (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KullaniciId INT NOT NULL,
    Bakiye DECIMAL(18,2) NOT NULL DEFAULT 0.00,
    Durum NVARCHAR(50) NOT NULL DEFAULT 'Aktif',
    FOREIGN KEY (KullaniciId) REFERENCES Kullanici(Id)
);

CREATE TABLE IslemKaydi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    HesapId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    Tip NVARCHAR(50) NOT NULL,
    Tarih DATETIME2 NOT NULL DEFAULT GETDATE(),
    FOREIGN KEY (HesapId) REFERENCES Hesap(Id)
);
```
""";
    
        // ---- Gerçek çalıştırma #8 (qwen3.5-9b, çekirdek 7f9a5313; foreman_20261223_005731.log, AYNEN) ----
        // Deneme 1: _oturumlar hiç doldurulmuyor (BV301; giriş anahtarı tabloya yazılmıyor). Deneme 2: kod doğru ama ```csharp bloğu
        // kapatılmadan ```sql başladı → SQL blok dışında, SAST KISMİ, döngü 3. denemeye geçmeden bitti (ERROR).
        internal const string Run8Planner = """
VERİ SÖZLEŞMESİ: Kullanıcı: Id int, Ad string, Email string, SifreHash string, SifreSalt string, TarihKayit DateTime, Aktif bool; Bakiye: Id int, KullanıcıId int, Tutar decimal, Durum string, OluşturulmaTarihi DateTime; İşlemKaydı: Id int, KaynakKullanıcıId int, HedefKullanıcıId int, Miktar decimal, Tip string, TarihZaman DateTime;
GÖREVLER: 1. Kullanıcı kaydı için şifreleri hashleyip salt ile saklayan C# sınıfı yazın. 2. Giriş işlemi için şifreyi hashleyip salt eşleştirmesi yaparak yetki doğrulayın. 3. Bakiye sorgulama işlemini gerçekleştiren ve tutarlılığı sağlayan metodu kodlayın. 4. Para transferi (EFT) işleminde kaynağın bakiyesini düşüp hedefe ekleyen ve işlem kaydını oluşturan kodu yazın. 5. SQL şeması için gerekli CREATE TABLE komutlarını hazırlayın. 6. İşlem kayıtlarında tutarlılık kontrolü yapan transaction mantığını uygulayın.
KAPSAM: Kullanıcı, Bakiye, İşlemKaydı varlıkları ve Kayıt, Giriş, BakiyeSorgula, ParaTransferi işlemleri planlandı; ŞifreHashleme, Yetkilendirme, BakiyeTutarlılığı güvenlik gereksinimleri entegre edildi.
""";
        internal const string Run8Attempt1Developer = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public DateTime TarihKayit { get; set; }
    public bool Aktif { get; set; }
}

public class Bakiye
{
    public int Id { get; set; }
    public int KullaniciId { get; set; }
    public decimal Tutar { get; set; }
    public string Durum { get; set; }
    public DateTime OluşturulmaTarihi { get; set; }
}

public class IslemKaydi
{
    public int Id { get; set; }
    public int KaynakKullaniciId { get; set; }
    public int HedefKullaniciId { get; set; }
    public decimal Miktar { get; set; }
    public string Tip { get; set; }
    public DateTime TarihZaman { get; set; }
}

public class DijitalCuzdanSistemi
{
    private readonly List<Kullanici> _kullanicilar = new();
    private readonly List<Bakiye> _bakiler = new();
    private readonly List<IslemKaydi> _islemKaydlari = new();
    private int _sonId = 0;

    public void Kayit(string ad, string email, string sifre)
    {
        if (string.IsNullOrEmpty(ad) || string.IsNullOrEmpty(email)) throw new ArgumentException("Ad ve Email boş olamaz.");
        if (_kullanicilar.Any(u => u.Email == email)) throw new InvalidOperationException("Bu e-posta adresi zaten kayıtlı.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);
        string sifreHashBase64 = Convert.ToBase64String(hash);
        string sifreSaltBase64 = Convert.ToBase64String(salt);

        var kullanici = new Kullanici
        {
            Id = ++_sonId,
            Ad = ad,
            Email = email.ToLowerInvariant(),
            SifreHash = sifreHashBase64,
            SifreSalt = sifreSaltBase64,
            TarihKayit = DateTime.UtcNow,
            Aktif = true
        };

        _kullanicilar.Add(kullanici);
        _bakiler.Add(new Bakiye { Id = ++_sonId, KullaniciId = kullanici.Id, Tutar = 0m, Durum = "Aktif", OluşturulmaTarihi = DateTime.UtcNow });
    }

    public string GirisYap(string email, string sifre)
    {
        var kullanici = _kullanicilar.FirstOrDefault(u => u.Email == email.ToLowerInvariant() && u.Aktif);
        if (kullanici == null) return null;

        byte[] salt = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);
        string girisHashi = Convert.ToBase64String(hash);

        if (!CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(kullanici.SifreHash), hash)) return null;

        string anahtar = Guid.NewGuid().ToString();
        // Oturum tablosu yerine bellek içindeki basit bir dizi simülasyonu (Kurala uygun: _oturumlar yerine doğrudan ID tutma)
        // KURUĞA GÖRE: Oturum gerektiren metodların ilk parametresi string oturumAnahtari olmalı.
        // Ancak burada sadece giriş yapıyoruz, oturum anahtarını döndürüyoruz.
        // Sistemde oturum tablosu yok, ama kurala göre "Geçersiz oturum" hatası fırlatmak için bir mekanizma lazım.
        // KURUĞA GÖRE: Oturum gerektiren HER metodun ilk parametresi string oturumAnahtari ve ilk satırı if (!_oturumlar.TryGetValue...) olmalı.
        // Bu kuralı uygulamak için _oturumlar dictionary'sini eklemeliyim ama sadece bu görevde kullanılmayacaksa gereksiz olur.
        // Ancak "OTURUM ŞABLONU" kuralı: "private readonly Dictionary<string, int> _oturumlar = new();" ve "if (!_oturumlar.TryGetValue...)" zorunlu.
        // Bu yüzden şablonu tam uyguluyorum.

        return anahtar;
    }

    public decimal BakiyeSorgula(string oturumAnahtari)
    {
        if (!_oturumlar.TryGetValue(oturumAnahtari, out int kullaniciId)) throw new UnauthorizedAccessException("Geçersiz oturum.");
        
        var bakiye = _bakiler.FirstOrDefault(b => b.KullaniciId == kullaniciId);
        if (bakiye == null) throw new InvalidOperationException("Bakiye bulunamadı.");
        return bakiye.Tutar;
    }

    public void ParaTransferi(string oturumAnahtari, int hedefKullaniciId, decimal miktar)
    {
        if (!_oturumlar.TryGetValue(oturumAnahtari, out int kaynakKullaniciId)) throw new UnauthorizedAccessException("Geçersiz oturum.");

        if (miktar <= 0) throw new ArgumentException("Tutar pozitif olmalıdır.");
        if (kaynakKullaniciId == hedefKullaniciId) throw new InvalidOperationException("Kendinize transfer edilemez.");

        var kaynakBakiye = _bakiler.FirstOrDefault(b => b.KullaniciId == kaynakKullaniciId);
        var hedefBakiye = _bakiler.FirstOrDefault(b => b.KullaniciId == hedefKullaniciId);

        if (kaynakBakiye == null) throw new InvalidOperationException("Kaynak kullanıcı bulunamadı.");
        if (hedefBakiye == null) throw new InvalidOperationException("Hedef kullanıcı bulunamadı."); // Yeni kayıt oluşturma kuralı yok, hedef yoksa istisna.

        if (kaynakBakiye.Tutar < miktar) throw new InvalidOperationException("Yetersiz bakiye.");

        kaynakBakiye.Tutar -= miktar;
        hedefBakiye.Tutar += miktar;

        _islemKaydlari.Add(new IslemKaydi
        {
            Id = ++_sonId,
            KaynakKullaniciId = kaynakKullaniciId,
            HedefKullaniciId = hedefKullaniciId,
            Miktar = miktar,
            Tip = "Transfer",
            TarihZaman = DateTime.UtcNow
        });
    }

    private readonly Dictionary<string, int> _oturumlar = new();
}
```

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL,
    Email NVARCHAR(200) NOT NULL UNIQUE,
    SifreHash NVARCHAR(200) NOT NULL,
    SifreSalt NVARCHAR(200) NOT NULL,
    TarihKayit DATETIME2 NOT NULL DEFAULT GETUTCDATE(),
    Aktif BIT NOT NULL DEFAULT 1
);

CREATE TABLE Bakiye (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KullaniciId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    Durum NVARCHAR(50) NOT NULL,
    OluşturulmaTarihi DATETIME2 NOT NULL DEFAULT GETUTCDATE(),
    CONSTRAINT FK_Bakiye_Kullanici FOREIGN KEY (KullaniciId) REFERENCES Kullanici(Id)
);

CREATE TABLE IslemKaydi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KaynakKullaniciId INT NOT NULL,
    HedefKullaniciId INT NOT NULL,
    Miktar DECIMAL(18,2) NOT NULL,
    Tip NVARCHAR(50) NOT NULL,
    TarihZaman DATETIME2 NOT NULL DEFAULT GETUTCDATE(),
    CONSTRAINT FK_IslemKaydi_Kaynak FOREIGN KEY (KaynakKullaniciId) REFERENCES Kullanici(Id),
    CONSTRAINT FK_IslemKaydi_Hedef FOREIGN KEY (HedefKullaniciId) REFERENCES Kullanici(Id)
);
```
""";
        internal const string Run8Attempt2Developer = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public DateTime TarihKayit { get; set; }
    public bool Aktif { get; set; }
}

public class Bakiye
{
    public int Id { get; set; }
    public int KullaniciId { get; set; }
    public decimal Tutar { get; set; }
    public string Durum { get; set; }
    public DateTime OluşturulmaTarihi { get; set; }
}

public class IslemKaydi
{
    public int Id { get; set; }
    public int KaynakKullaniciId { get; set; }
    public int HedefKullaniciId { get; set; }
    public decimal Miktar { get; set; }
    public string Tip { get; set; }
    public DateTime TarihZaman { get; set; }
}

public class DijitalCuzdanSistemi
{
    private readonly List<Kullanici> _kullanicilar = new();
    private readonly List<Bakiye> _bakiler = new();
    private readonly List<IslemKaydi> _islemKaydlari = new();
    private int _sonId = 0;
    private readonly Dictionary<string, int> _oturumlar = new();

    public void Kayit(string ad, string email, string sifre)
    {
        if (string.IsNullOrEmpty(ad) || string.IsNullOrEmpty(email)) throw new ArgumentException("Ad ve Email boş olamaz.");
        if (_kullanicilar.Any(u => u.Email == email.ToLowerInvariant())) throw new InvalidOperationException("Bu e-posta adresi zaten kayıtlı.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);
        string sifreHashBase64 = Convert.ToBase64String(hash);
        string sifreSaltBase64 = Convert.ToBase64String(salt);

        var kullanici = new Kullanici
        {
            Id = ++_sonId,
            Ad = ad,
            Email = email.ToLowerInvariant(),
            SifreHash = sifreHashBase64,
            SifreSalt = sifreSaltBase64,
            TarihKayit = DateTime.UtcNow,
            Aktif = true
        };

        _kullanicilar.Add(kullanici);
        _bakiler.Add(new Bakiye { Id = ++_sonId, KullaniciId = kullanici.Id, Tutar = 0m, Durum = "Aktif", OluşturulmaTarihi = DateTime.UtcNow });
    }

    public string GirisYap(string email, string sifre)
    {
        var kullanici = _kullanicilar.FirstOrDefault(u => u.Email == email.ToLowerInvariant() && u.Aktif);
        if (kullanici == null) return null;

        byte[] salt = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);
        string girisHashi = Convert.ToBase64String(hash);

        if (!CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(kullanici.SifreHash), hash)) return null;

        string anahtar = Guid.NewGuid().ToString();
        _oturumlar[anahtar] = kullanici.Id;
        return anahtar;
    }

    public decimal BakiyeSorgula(string oturumAnahtari)
    {
        if (!_oturumlar.TryGetValue(oturumAnahtari, out int kullaniciId)) throw new UnauthorizedAccessException("Geçersiz oturum.");
        
        var bakiye = _bakiler.FirstOrDefault(b => b.KullaniciId == kullaniciId);
        if (bakiye == null) throw new InvalidOperationException("Bakiye bulunamadı.");
        return bakiye.Tutar;
    }

    public void ParaTransferi(string oturumAnahtari, int hedefKullaniciId, decimal miktar)
    {
        if (!_oturumlar.TryGetValue(oturumAnahtari, out int kaynakKullaniciId)) throw new UnauthorizedAccessException("Geçersiz oturum.");

        if (miktar <= 0) throw new ArgumentException("Tutar pozitif olmalıdır.");
        if (kaynakKullaniciId == hedefKullaniciId) throw new InvalidOperationException("Kendinize transfer edilemez.");

        var kaynakBakiye = _bakiler.FirstOrDefault(b => b.KullaniciId == kaynakKullaniciId);
        var hedefBakiye = _bakiler.FirstOrDefault(b => b.KullaniciId == hedefKullaniciId);

        if (kaynakBakiye == null) throw new InvalidOperationException("Kaynak kullanıcı bulunamadı.");
        if (hedefBakiye == null) throw new InvalidOperationException("Hedef kullanıcı bulunamadı.");

        if (kaynakBakiye.Tutar < miktar) throw new InvalidOperationException("Yetersiz bakiye.");

        kaynakBakiye.Tutar -= miktar;
        hedefBakiye.Tutar += miktar;

        _islemKaydlari.Add(new IslemKaydi
        {
            Id = ++_sonId,
            KaynakKullaniciId = kaynakKullaniciId,
            HedefKullaniciId = hedefKullaniciId,
            Miktar = miktar,
            Tip = "Transfer",
            TarihZaman = DateTime.UtcNow
        });
    }
}

```sql
CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Ad NVARCHAR(200) NOT NULL,
    Email NVARCHAR(200) NOT NULL UNIQUE,
    SifreHash NVARCHAR(200) NOT NULL,
    SifreSalt NVARCHAR(200) NOT NULL,
    TarihKayit DATETIME2 NOT NULL DEFAULT GETUTCDATE(),
    Aktif BIT NOT NULL DEFAULT 1
);

CREATE TABLE Bakiye (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KullaniciId INT NOT NULL,
    Tutar DECIMAL(18,2) NOT NULL,
    Durum NVARCHAR(50) NOT NULL,
    OluşturulmaTarihi DATETIME2 NOT NULL DEFAULT GETUTCDATE(),
    CONSTRAINT FK_Bakiye_Kullanici FOREIGN KEY (KullaniciId) REFERENCES Kullanici(Id)
);

CREATE TABLE IslemKaydi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KaynakKullaniciId INT NOT NULL,
    HedefKullaniciId INT NOT NULL,
    Miktar DECIMAL(18,2) NOT NULL,
    Tip NVARCHAR(50) NOT NULL,
    TarihZaman DATETIME2 NOT NULL DEFAULT GETUTCDATE(),
    CONSTRAINT FK_IslemKaydi_Kaynak FOREIGN KEY (KaynakKullaniciId) REFERENCES Kullanici(Id),
    CONSTRAINT FK_IslemKaydi_Hedef FOREIGN KEY (HedefKullaniciId) REFERENCES Kullanici(Id)
);
```
""";
    
        // ---- Gerçek çalıştırma #9: İLK GERÇEK PASS (çekirdek 7f9a5313, 23.12.2026 01:07). Kullanıcının arayüzdeki C# Çıktısı'ndan gönderdiği Generated_Library.cs, AYNEN ----
        // Gönderici e-postası oturumdaki kullanıcıyla aynı sorguda bağlanıyor: FirstOrDefault(u => u.Email == gondericiEmail && u.Id == kullaniciId) + null → istisna.
        internal const string Run9PassGeneratedLibrary = """
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kullanici
{
    public int Id { get; set; }
    public string Ad { get; set; }
    public string Email { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
    public DateTime TarihKayit { get; set; }
}

public class Hesap
{
    public int Id { get; set; }
    public int KullaniciId { get; set; }
    public decimal Bakiye { get; set; }
    public bool Durum { get; set; }
}

public class IslemKaydi
{
    public int Id { get; set; }
    public int HesapId { get; set; }
    public decimal Tutar { get; set; }
    public string Tip { get; set; }
    public DateTime TarihIslem { get; set; }
}

public class DijitalCuzdanSistemi
{
    private readonly List<Kullanici> _kullanicilar = new();
    private readonly List<Hesap> _hesaplar = new();
    private readonly List<IslemKaydi> _islemKaydiListesi = new();
    private readonly Dictionary<string, int> _oturumlar = new();

    public void KayitOl(string ad, string email, string sifre)
    {
        if (_kullanicilar.Any(u => u.Email == email)) throw new ArgumentException("E-posta zaten kayıtlı.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);
        string sifreHashBase64 = Convert.ToBase64String(hash);
        string sifreSaltBase64 = Convert.ToBase64String(salt);

        Kullanici yeniKullanici = new Kullanici
        {
            Id = _kullanicilar.Count + 1,
            Ad = ad,
            Email = email,
            SifreHash = sifreHashBase64,
            SifreSalt = sifreSaltBase64,
            TarihKayit = DateTime.UtcNow
        };

        _kullanicilar.Add(yeniKullanici);

        Hesap yeniHesap = new Hesap
        {
            Id = _hesaplar.Count + 1,
            KullaniciId = yeniKullanici.Id,
            Bakiye = 0m,
            Durum = true
        };

        _hesaplar.Add(yeniHesap);
    }

    public string GirisYap(string email, string sifre)
    {
        Kullanici kullanici = _kullanicilar.FirstOrDefault(u => u.Email == email);
        if (kullanici == null) return null;

        byte[] saltBytes = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hashBytes = Rfc2898DeriveBytes.Pbkdf2(sifre, saltBytes, 100000, HashAlgorithmName.SHA256, 32);
        string hesaplananHashBase64 = Convert.ToBase64String(hashBytes);

        if (!CryptographicOperations.FixedTimeEquals(Convert.FromBase64String(kullanici.SifreHash), hashBytes)) return null;

        string anahtar = Guid.NewGuid().ToString();
        _oturumlar[anahtar] = kullanici.Id;
        return anahtar;
    }

    public decimal BakiyeSorgula(string oturumAnahtari)
    {
        if (!_oturumlar.TryGetValue(oturumAnahtari, out int kullaniciId)) throw new UnauthorizedAccessException("Geçersiz oturum.");

        Hesap hesap = _hesaplar.FirstOrDefault(h => h.KullaniciId == kullaniciId);
        if (hesap == null) throw new InvalidOperationException("Hesap bulunamadı.");

        return hesap.Bakiye;
    }

    public void ParaTransferEt(string oturumAnahtari, string gondericiEmail, decimal tutar, string aliciEmail)
    {
        if (!_oturumlar.TryGetValue(oturumAnahtari, out int kullaniciId)) throw new UnauthorizedAccessException("Geçersiz oturum.");

        Kullanici gonderenKullanici = _kullanicilar.FirstOrDefault(u => u.Email == gondericiEmail && u.Id == kullaniciId);
        if (gonderenKullanici == null) throw new UnauthorizedAccessException("Gönderici kimliği doğrulanamadı.");

        Hesap gonderenHesap = _hesaplar.FirstOrDefault(h => h.KullaniciId == gonderenKullanici.Id);
        if (gonderenHesap == null || !gonderenHesap.Durum) throw new InvalidOperationException("Gönderici hesap bulunamadı veya kapalı.");

        if (tutar <= 0) throw new ArgumentException("Geçersiz tutar.");

        if (gonderenHesap.Bakiye < tutar) throw new InvalidOperationException("Yetersiz bakiye.");

        Kullanici aliciKullanici = _kullanicilar.FirstOrDefault(u => u.Email == aliciEmail);
        if (aliciKullanici == null) throw new InvalidOperationException("Alıcı kullanıcı bulunamadı.");

        Hesap aliciHesap = _hesaplar.FirstOrDefault(h => h.KullaniciId == aliciKullanici.Id);
        if (aliciHesap == null || !aliciHesap.Durum) throw new InvalidOperationException("Alıcı hesap bulunamadı veya kapalı.");

        gonderenHesap.Bakiye -= tutar;
        aliciHesap.Bakiye += tutar;

        IslemKaydi kayit = new IslemKaydi
        {
            Id = _islemKaydiListesi.Count + 1,
            HesapId = gonderenHesap.Id,
            Tutar = -tutar,
            Tip = "Cikis",
            TarihIslem = DateTime.UtcNow
        };

        IslemKaydi kayit2 = new IslemKaydi
        {
            Id = _islemKaydiListesi.Count + 1,
            HesapId = aliciHesap.Id,
            Tutar = tutar,
            Tip = "Giris",
            TarihIslem = DateTime.UtcNow
        };

        _islemKaydiListesi.Add(kayit);
        _islemKaydiListesi.Add(kayit2);
    }
}
""";
    
        // ---- Gerçek çalıştırma #10: kütüphane görevi (çekirdek 3f3112cc; foreman_20261223_014100.log, AYNEN) ----
        // Görevde giriş yok; Foreman 'Kullanıcı' + 'Yetkisiz ödünç alma' ekledi, Developer _kullanicilar/_uyeler'i hiç doldurmadı → 3 × BV301.
        internal const string Run10Task = """
Bir kütüphane için kitap ekleme, kitapları listeleme, üyeye kitap ödünç verme ve iade alma işlemlerini yapan basit bir kütüphane sistemi için C# sınıfı ve SQL CREATE TABLE şeması oluştur.
""";
        internal const string Run10Foreman = """
ALAN: Kütüphane
VARLIKLAR: Kitap, Üye, ÖdünçKaydı, Kullanıcı
İŞLEMLER: KitapEkle, KitapListele, KitapÖdünçVer, KitapİadeAl
GÜVENLİK: Yetkisiz ödünç alma engelleme, kitap stok tutarlılığı
""";
        internal const string Run10Planner = """
VERİ SÖZLEŞMESİ: Kitap: Id int, Baslik string, Yazar string, YayinYili int, StokAdedi int; Üye: Id int, AdSoyad string, TcKimlikNo string, KayitTarihi DateTime; Kullanici: Id int, KullaniciAdi string, SifreHash string, SifreSalt string; ÖdünçKaydı: Id int, KitapId int, ÜyeId int, ÖdunucAlindiTarihi DateTime, IadeEdildi bool
GÖREVLER: 1. KitapEkle: Yeni kitap bilgilerini alarak StokAdedi > 0 kontrolüyle veritabanına kaydet. 2. KitapListele: Tüm kitapları veya belirli filtrelerle (Yazar/Başlık) stok durumuyla listele. 3. KitapÖdünçVer: Yetkili Kullanıcı tarafından istenen kitabın Üye'ye ödünç verilmesini ve StokAdedi azaltılmasını sağla. 4. KitapİadeAl: Ödünç kaydı için İadeEdildi durumunu true yapıp stok sayısını artırarak işlemi tamamla.
KAPSAM: Kitap, Üye, Kullanıcı ve ÖdünçKaydı varlıkları ile tanımlanan işlemler planlanmıştır; anahtar saklama veya ödeme sistemi gibi ek özellikler dahil edilmemiştir.
""";
        internal const string Run10Attempt3Developer = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kitap
{
    public int Id { get; set; }
    public string Baslik { get; set; }
    public string Yazar { get; set; }
    public int YayinYili { get; set; }
    public int StokAdedi { get; set; }
}

public class Uye
{
    public int Id { get; set; }
    public string AdSoyad { get; set; }
    public string TcKimlikNo { get; set; }
    public DateTime KayitTarihi { get; set; }
}

public class Kullanici
{
    public int Id { get; set; }
    public string KullaniciAdi { get; set; }
    public string SifreHash { get; set; }
    public string SifreSalt { get; set; }
}

public class OduuncKaydi
{
    public int Id { get; set; }
    public int KitapId { get; set; }
    public int UyeId { get; set; }
    public DateTime OdunucAlindiTarihi { get; set; }
    public bool IadeEdildi { get; set; }
}

public class KütüphaneSistemi
{
    private readonly List<Kitap> _kitaplar = new();
    private readonly List<Uye> _uyeler = new();
    private readonly List<Kullanici> _kullanicilar = new();
    private readonly List<OduuncKaydi> _odunucKaydlari = new();
    private readonly Dictionary<string, int> _oturumlar = new();

    public void KitapEkle(string baslik, string yazar, int yayinYili, int stokAdedi)
    {
        if (stokAdedi <= 0) throw new ArgumentException("Stok adedi 0'dan büyük olmalıdır.");
        
        var kitap = new Kitap
        {
            Id = _kitaplar.Count + 1,
            Baslik = baslik,
            Yazar = yazar,
            YayinYili = yayinYili,
            StokAdedi = stokAdedi
        };
        _kitaplar.Add(kitap);
    }

    public List<Kitap> KitapListele(string? yazarFiltresi = null, string? baslikFiltresi = null)
    {
        var liste = _kitaplar.ToList();
        if (!string.IsNullOrEmpty(yazarFiltresi))
            liste = liste.Where(k => k.Yazar.Contains(yazarFiltresi)).ToList();
        if (!string.IsNullOrEmpty(baslikFiltresi))
            liste = liste.Where(k => k.Baslik.Contains(baslikFiltresi)).ToList();
        return liste;
    }

    public string GirisYap(string kullaniciAdi, string sifre)
    {
        var kullanici = _kullanicilar.FirstOrDefault(u => u.KullaniciAdi == kullaniciAdi);
        if (kullanici == null) throw new Exception("Kullanıcı bulunamadı.");

        byte[] saltBytes = Convert.FromBase64String(kullanici.SifreSalt);
        byte[] hashBytes = Convert.FromBase64String(kullanici.SifreHash);
        
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);

        if (!CryptographicOperations.FixedTimeEquals(hash, hashBytes)) throw new Exception("Hatalı şifre.");

        string anahtar = Guid.NewGuid().ToString();
        _oturumlar[anahtar] = kullanici.Id;
        return anahtar;
    }

    public void KitapÖdünçVer(string oturumAnahtari, int kitapId, int uyeId)
    {
        if (!_oturumlar.TryGetValue(oturumAnahtari, out int kullaniciId)) throw new UnauthorizedAccessException("Geçersiz oturum.");

        var kitap = _kitaplar.FirstOrDefault(k => k.Id == kitapId);
        if (kitap == null || kitap.StokAdedi <= 0) throw new Exception("Kitap stokta yok.");

        var uye = _uyeler.FirstOrDefault(u => u.Id == uyeId);
        if (uye == null) throw new Exception("Üye bulunamadı.");

        var kayit = new OduuncKaydi
        {
            Id = _odunucKaydlari.Count + 1,
            KitapId = kitapId,
            UyeId = uyeId,
            OdunucAlindiTarihi = DateTime.Now,
            IadeEdildi = false
        };
        _odunucKaydlari.Add(kayit);

        kitap.StokAdedi--;
    }

    public void KitapİadeAl(string oturumAnahtari, int kayitId)
    {
        if (!_oturumlar.TryGetValue(oturumAnahtari, out int kullaniciId)) throw new UnauthorizedAccessException("Geçersiz oturum.");

        var kayit = _odunucKaydlari.FirstOrDefault(k => k.Id == kayitId);
        if (kayit == null || kayit.IadeEdildi) throw new Exception("Bu kayıt için iade işlemi yapılamadı.");

        var kitap = _kitaplar.FirstOrDefault(k => k.Id == kayit.KitapId);
        if (kitap == null) throw new Exception("Kitap bulunamadı.");

        kayit.IadeEdildi = true;
        kitap.StokAdedi++;
    }
}
```
```sql
CREATE TABLE Kitap (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Baslik NVARCHAR(200) NOT NULL,
    Yazar NVARCHAR(200) NOT NULL,
    YayinYili INT NOT NULL,
    StokAdedi INT NOT NULL
);

CREATE TABLE Uye (
    Id INT PRIMARY KEY IDENTITY(1,1),
    AdSoyad NVARCHAR(200) NOT NULL,
    TcKimlikNo NVARCHAR(200) NOT NULL,
    KayitTarihi DATETIME2 NOT NULL DEFAULT GETDATE()
);

CREATE TABLE Kullanici (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KullaniciAdi NVARCHAR(200) NOT NULL,
    SifreHash NVARCHAR(256) NOT NULL,
    SifreSalt NVARCHAR(256) NOT NULL
);

CREATE TABLE OduuncKaydi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KitapId INT NOT NULL,
    UyeId INT NOT NULL,
    OdunucAlindiTarihi DATETIME2 NOT NULL DEFAULT GETDATE(),
    IadeEdildi BIT NOT NULL DEFAULT 0,
    FOREIGN KEY (KitapId) REFERENCES Kitap(Id),
    FOREIGN KEY (UyeId) REFERENCES Uye(Id)
);
```
""";
        // ELLE düzeltilmiş hedef (model çıktısı DEĞİL): #10 deneme 3 kodundan giriş/oturum/Kullanici çıkarıldı, UyeEkle eklendi.
        internal const string LibraryRun10FixHandWritten = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kitap
{
    public int Id { get; set; }
    public string Baslik { get; set; }
    public string Yazar { get; set; }
    public int YayinYili { get; set; }
    public int StokAdedi { get; set; }
}

public class Uye
{
    public int Id { get; set; }
    public string AdSoyad { get; set; }
    public string TcKimlikNo { get; set; }
    public DateTime KayitTarihi { get; set; }
}

public class OduuncKaydi
{
    public int Id { get; set; }
    public int KitapId { get; set; }
    public int UyeId { get; set; }
    public DateTime OdunucAlindiTarihi { get; set; }
    public bool IadeEdildi { get; set; }
}

public class KütüphaneSistemi
{
    private readonly List<Kitap> _kitaplar = new();
    private readonly List<Uye> _uyeler = new();
    private readonly List<OduuncKaydi> _odunucKaydlari = new();

    public void KitapEkle(string baslik, string yazar, int yayinYili, int stokAdedi)
    {
        if (stokAdedi <= 0) throw new ArgumentException("Stok adedi 0'dan büyük olmalıdır.");
        
        var kitap = new Kitap
        {
            Id = _kitaplar.Count + 1,
            Baslik = baslik,
            Yazar = yazar,
            YayinYili = yayinYili,
            StokAdedi = stokAdedi
        };
        _kitaplar.Add(kitap);
    }

    public List<Kitap> KitapListele(string? yazarFiltresi = null, string? baslikFiltresi = null)
    {
        var liste = _kitaplar.ToList();
        if (!string.IsNullOrEmpty(yazarFiltresi))
            liste = liste.Where(k => k.Yazar.Contains(yazarFiltresi)).ToList();
        if (!string.IsNullOrEmpty(baslikFiltresi))
            liste = liste.Where(k => k.Baslik.Contains(baslikFiltresi)).ToList();
        return liste;
    }

    public void UyeEkle(string adSoyad, string tcKimlikNo)
    {
        if (string.IsNullOrWhiteSpace(adSoyad)) throw new ArgumentException("Ad soyad boş olamaz.");
        _uyeler.Add(new Uye { Id = _uyeler.Count + 1, AdSoyad = adSoyad, TcKimlikNo = tcKimlikNo, KayitTarihi = DateTime.Now });
    }

    public void KitapÖdünçVer(int kitapId, int uyeId)
    {
        var kitap = _kitaplar.FirstOrDefault(k => k.Id == kitapId);
        if (kitap == null || kitap.StokAdedi <= 0) throw new Exception("Kitap stokta yok.");

        var uye = _uyeler.FirstOrDefault(u => u.Id == uyeId);
        if (uye == null) throw new Exception("Üye bulunamadı.");

        var kayit = new OduuncKaydi
        {
            Id = _odunucKaydlari.Count + 1,
            KitapId = kitapId,
            UyeId = uyeId,
            OdunucAlindiTarihi = DateTime.Now,
            IadeEdildi = false
        };
        _odunucKaydlari.Add(kayit);

        kitap.StokAdedi--;
    }

    public void KitapİadeAl(int kayitId)
    {
        var kayit = _odunucKaydlari.FirstOrDefault(k => k.Id == kayitId);
        if (kayit == null || kayit.IadeEdildi) throw new Exception("Bu kayıt için iade işlemi yapılamadı.");

        var kitap = _kitaplar.FirstOrDefault(k => k.Id == kayit.KitapId);
        if (kitap == null) throw new Exception("Kitap bulunamadı.");

        kayit.IadeEdildi = true;
        kitap.StokAdedi++;
    }
}
```
```sql
CREATE TABLE Kitap (
    Id INT PRIMARY KEY IDENTITY(1,1),
    Baslik NVARCHAR(200) NOT NULL,
    Yazar NVARCHAR(200) NOT NULL,
    YayinYili INT NOT NULL,
    StokAdedi INT NOT NULL
);

CREATE TABLE Uye (
    Id INT PRIMARY KEY IDENTITY(1,1),
    AdSoyad NVARCHAR(200) NOT NULL,
    TcKimlikNo NVARCHAR(200) NOT NULL,
    KayitTarihi DATETIME2 NOT NULL DEFAULT GETDATE()
);

CREATE TABLE OduuncKaydi (
    Id INT PRIMARY KEY IDENTITY(1,1),
    KitapId INT NOT NULL,
    UyeId INT NOT NULL,
    OdunucAlindiTarihi DATETIME2 NOT NULL DEFAULT GETDATE(),
    IadeEdildi BIT NOT NULL DEFAULT 0,
    FOREIGN KEY (KitapId) REFERENCES Kitap(Id),
    FOREIGN KEY (UyeId) REFERENCES Uye(Id)
);
```
""";
    
        // ---- Gerçek çalıştırma #11: kütüphane görevi (çekirdek dee909f7; foreman_20261223_015714.log, AYNEN) ----
        // Foreman/Planner giriş içermiyordu; Developer yine sahte GirisYap yazdı (parola doğrulanmıyor, e-posta önekiyle eşleşen her üyeye oturum). Reviewer FAIL doğru.
        internal const string Run11Attempt3Developer = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kitap
{
    public int Id { get; set; }
    public string Baslik { get; set; } = string.Empty;
    public string Yazar { get; set; } = string.Empty;
    public bool Durum { get; set; }
    public int BaskiSayisi { get; set; }
}

public class Uye
{
    public int Id { get; set; }
    public string Ad { get; set; } = string.Empty;
    public string Soyad { get; set; } = string.Empty;
    public DateTime Tarih { get; set; }
    public decimal Bakiye { get; set; }
}

public class OduuncAlin
{
    public int Id { get; set; }
    public int KitapId { get; set; }
    public int UyeId { get; set; }
    public DateTime Tarih { get; set; }
}

public class IadeTarihi
{
    public int Id { get; set; }
    public int OduuncAlinId { get; set; }
    public bool GeriAlindi { get; set; }
    public DateTime Tarih { get; set; }
}

public class KitapHizmetleri
{
    private readonly List<Kitap> _kitaplar = new();
    private readonly List<Uye> _uyeler = new();
    private readonly List<OduuncAlin> _oduuncAlanlar = new();
    private readonly List<IadeTarihi> _iadeTarihleri = new();
    private readonly Dictionary<string, int> _oturumlar = new();

    public void KitapEkle(Kitap kitap)
    {
        if (kitap.BaskiSayisi <= 0) throw new ArgumentException("Baskı sayısı sıfır veya negatif olamaz.");
        
        kitap.Id = _kitaplar.Count + 1;
        _kitaplar.Add(kitap);
    }

    public List<Kitap> KitapListele()
    {
        return _kitaplar.ToList();
    }

    public string KayitYap(string ad, string soyad)
    {
        var yeniUye = new Uye();
        yeniUye.Ad = ad;
        yeniUye.Soyad = soyad;
        yeniUye.Tarih = DateTime.Now;
        yeniUye.Bakiye = 0;
        
        yeniUye.Id = _uyeler.Count + 1;
        _uyeler.Add(yeniUye);

        return $"Kullanıcı kaydedildi. ID: {yeniUye.Id}";
    }

    public string GirisYap(string eposta, string sifre)
    {
        if (_uyeler.Count == 0) throw new InvalidOperationException("Kullanıcı kaydı yok.");
        
        var kullanici = _uyeler.FirstOrDefault(u => u.Ad.Contains(eposta.Split('@')[0])); 
        if (kullanici == null) return null;

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(sifre, salt, 100000, HashAlgorithmName.SHA256, 32);
        string sifreHash = Convert.ToBase64String(hash);
        string sifreSalt = Convert.ToBase64String(salt);

        kullanici.Soyad += ":" + sifreHash; 
        
        string anahtar = Guid.NewGuid().ToString();
        _oturumlar[anahtar] = kullanici.Id;
        return anahtar;
    }

    public string KitapOduuncVer(string oturumAnahtari, int kitapId, int uyeId)
    {
        if (!_oturumlar.TryGetValue(oturumAnahtari, out int kullaniciId)) throw new UnauthorizedAccessException("Geçersiz oturum.");
        
        var hedefUye = _uyeler.FirstOrDefault(u => u.Id == uyeId);
        if (hedefUye == null) throw new InvalidOperationException("Hedef üye bulunamadı.");

        var kitap = _kitaplar.FirstOrDefault(k => k.Id == kitapId);
        if (kitap == null) throw new InvalidOperationException("Kitap bulunamadı.");

        int mevcutOduuncuSayisi = _oduuncAlanlar.Count(a => a.KitapId == kitapId);
        if (kitap.BaskiSayisi <= mevcutOduuncuSayisi) throw new InvalidOperationException("Baskı sınırlaması aşıldı.");

        kitap.Durum = mevcutOduuncuSayisi == 0;

        var yeniKayit = new OduuncAlin();
        yeniKayit.Id = _oduuncAlanlar.Count + 1;
        yeniKayit.KitapId = kitapId;
        yeniKayit.UyeId = uyeId;
        yeniKayit.Tarih = DateTime.Now;
        
        _oduuncAlanlar.Add(yeniKayit);

        var iadeKaydi = new IadeTarihi();
        iadeKaydi.Id = _iadeTarihleri.Count + 1;
        iadeKaydi.OduuncAlinId = yeniKayit.Id;
        iadeKaydi.GeriAlindi = false;
        iadeKaydi.Tarih = DateTime.Now;
        
        _iadeTarihleri.Add(iadeKaydi);

        return $"Kitap ödünç verildi. OduuncAlin ID: {yeniKayit.Id}";
    }

    public string KitapIadeAl(string oturumAnahtari, int iadeId)
    {
        if (!_oturumlar.TryGetValue(oturumAnahtari, out int kullaniciId)) throw new UnauthorizedAccessException("Geçersiz oturum.");

        var iadeKaydi = _iadeTarihleri.FirstOrDefault(i => i.Id == iadeId);
        if (iadeKaydi == null) throw new InvalidOperationException("İade kaydı bulunamadı.");

        if (iadeKaydi.GeriAlindi) throw new InvalidOperationException("Kitap zaten iade edilmiş.");

        var oduuncAlin = _oduuncAlanlar.FirstOrDefault(o => o.Id == iadeKaydi.OduuncAlinId);
        if (oduuncAlin == null) throw new InvalidOperationException("Ödünç kaydı bulunamadı.");

        var kitap = _kitaplar.FirstOrDefault(k => k.Id == oduuncAlin.KitapId);
        if (kitap == null) throw new InvalidOperationException("Kitap bulunamadı.");

        kitap.Durum = true;

        iadeKaydi.GeriAlindi = true;
        return $"Kitap iade edildi.";
    }
}
```
```sql
CREATE TABLE Kitap (
    Id INT,
    Baslik NVARCHAR(200),
    Yazar NVARCHAR(200),
    Durum BIT,
    BaskiSayisi INT
);

CREATE TABLE Uye (
    Id INT,
    Ad NVARCHAR(200),
    Soyad NVARCHAR(200),
    Tarih DATETIME2,
    Bakiye DECIMAL(18,2)
);

CREATE TABLE OduuncAlin (
    Id INT,
    KitapId INT,
    UyeId INT,
    Tarih DATETIME2
);

CREATE TABLE IadeTarihi (
    Id INT,
    OduuncAlinId INT,
    GeriAlindi BIT,
    Tarih DATETIME2
);
```
""";
        internal const string Run11Attempt3Security = """
[SAST ONAYI: Kural tabanlı taramada HİÇBİR ZAFİYET BULUNMADI. Kod temel güvenlik kurallarını geçmiştir.]
[CWE-611] KitapHizmetleri - CVSS 7.8 - Yetkilendirme hatası (IDOR: `KitapOduuncVer` ve `KitapIadeAl` metodları `uyeId` parametresi ile doğrudan veri okuyor, kullanıcı kendi ID'sini değiştirebilir).
[CWE-327] KitapHizmetleri - CVSS 6.5 - Zayıf kriptografi (Şifre hash'leme işlemi sırasında salt ve hash verileri `Soyad` alanına düz metin olarak ekleniyor, bu da şifreyi doğrudan ortaya çıkarıyor).
[CWE-209] KitapHizmetleri - CVSS 5.3 - Zayıf kriptografi (Şifre hash'leme işlemi sırasında salt ve hash verileri `Soyad` alanına düz metin olarak ekleniyor, bu da şifreyi doğrudan ortaya çıkarıyor).
[CWE-798] KitapHizmetleri - CVSS 5.3 - Zayıf kriptografi (Şifre hash'leme işlemi sırasında salt ve hash verileri `Soyad` alanına düz metin olarak ekleniyor, bu da şifreyi doğrudan ortaya çıkarıyor).
Düzeltme: Şifre doğrulama mantığı tamamen yeniden yazılmalı; salt/hash veritabanına veya nesnelere kaydedilmemeli. IDOR önlemek için `uyeId` parametresi yerine oturumdan alınan kullanıcı kimliği ile karşılaştırma yapılmalı.
""";
        // ELLE düzeltilmiş hedef (model çıktısı DEĞİL): #11 deneme 3 kodundan GirisYap, _oturumlar, oturumAnahtari parametreleri ve TryGetValue satırları silindi.
        internal const string LibraryRun11FixHandWritten = """
```csharp
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public class Kitap
{
    public int Id { get; set; }
    public string Baslik { get; set; } = string.Empty;
    public string Yazar { get; set; } = string.Empty;
    public bool Durum { get; set; }
    public int BaskiSayisi { get; set; }
}

public class Uye
{
    public int Id { get; set; }
    public string Ad { get; set; } = string.Empty;
    public string Soyad { get; set; } = string.Empty;
    public DateTime Tarih { get; set; }
    public decimal Bakiye { get; set; }
}

public class OduuncAlin
{
    public int Id { get; set; }
    public int KitapId { get; set; }
    public int UyeId { get; set; }
    public DateTime Tarih { get; set; }
}

public class IadeTarihi
{
    public int Id { get; set; }
    public int OduuncAlinId { get; set; }
    public bool GeriAlindi { get; set; }
    public DateTime Tarih { get; set; }
}

public class KitapHizmetleri
{
    private readonly List<Kitap> _kitaplar = new();
    private readonly List<Uye> _uyeler = new();
    private readonly List<OduuncAlin> _oduuncAlanlar = new();
    private readonly List<IadeTarihi> _iadeTarihleri = new();

    public void KitapEkle(Kitap kitap)
    {
        if (kitap.BaskiSayisi <= 0) throw new ArgumentException("Baskı sayısı sıfır veya negatif olamaz.");
        
        kitap.Id = _kitaplar.Count + 1;
        _kitaplar.Add(kitap);
    }

    public List<Kitap> KitapListele()
    {
        return _kitaplar.ToList();
    }

    public string KayitYap(string ad, string soyad)
    {
        var yeniUye = new Uye();
        yeniUye.Ad = ad;
        yeniUye.Soyad = soyad;
        yeniUye.Tarih = DateTime.Now;
        yeniUye.Bakiye = 0;
        
        yeniUye.Id = _uyeler.Count + 1;
        _uyeler.Add(yeniUye);

        return $"Kullanıcı kaydedildi. ID: {yeniUye.Id}";
    }

    public string KitapOduuncVer(int kitapId, int uyeId)
    {
var hedefUye = _uyeler.FirstOrDefault(u => u.Id == uyeId);
        if (hedefUye == null) throw new InvalidOperationException("Hedef üye bulunamadı.");

        var kitap = _kitaplar.FirstOrDefault(k => k.Id == kitapId);
        if (kitap == null) throw new InvalidOperationException("Kitap bulunamadı.");

        int mevcutOduuncuSayisi = _oduuncAlanlar.Count(a => a.KitapId == kitapId);
        if (kitap.BaskiSayisi <= mevcutOduuncuSayisi) throw new InvalidOperationException("Baskı sınırlaması aşıldı.");

        kitap.Durum = mevcutOduuncuSayisi == 0;

        var yeniKayit = new OduuncAlin();
        yeniKayit.Id = _oduuncAlanlar.Count + 1;
        yeniKayit.KitapId = kitapId;
        yeniKayit.UyeId = uyeId;
        yeniKayit.Tarih = DateTime.Now;
        
        _oduuncAlanlar.Add(yeniKayit);

        var iadeKaydi = new IadeTarihi();
        iadeKaydi.Id = _iadeTarihleri.Count + 1;
        iadeKaydi.OduuncAlinId = yeniKayit.Id;
        iadeKaydi.GeriAlindi = false;
        iadeKaydi.Tarih = DateTime.Now;
        
        _iadeTarihleri.Add(iadeKaydi);

        return $"Kitap ödünç verildi. OduuncAlin ID: {yeniKayit.Id}";
    }

    public string KitapIadeAl(int iadeId)
    {
var iadeKaydi = _iadeTarihleri.FirstOrDefault(i => i.Id == iadeId);
        if (iadeKaydi == null) throw new InvalidOperationException("İade kaydı bulunamadı.");

        if (iadeKaydi.GeriAlindi) throw new InvalidOperationException("Kitap zaten iade edilmiş.");

        var oduuncAlin = _oduuncAlanlar.FirstOrDefault(o => o.Id == iadeKaydi.OduuncAlinId);
        if (oduuncAlin == null) throw new InvalidOperationException("Ödünç kaydı bulunamadı.");

        var kitap = _kitaplar.FirstOrDefault(k => k.Id == oduuncAlin.KitapId);
        if (kitap == null) throw new InvalidOperationException("Kitap bulunamadı.");

        kitap.Durum = true;

        iadeKaydi.GeriAlindi = true;
        return $"Kitap iade edildi.";
    }
}
```
```sql
CREATE TABLE Kitap (
    Id INT,
    Baslik NVARCHAR(200),
    Yazar NVARCHAR(200),
    Durum BIT,
    BaskiSayisi INT
);

CREATE TABLE Uye (
    Id INT,
    Ad NVARCHAR(200),
    Soyad NVARCHAR(200),
    Tarih DATETIME2,
    Bakiye DECIMAL(18,2)
);

CREATE TABLE OduuncAlin (
    Id INT,
    KitapId INT,
    UyeId INT,
    Tarih DATETIME2
);

CREATE TABLE IadeTarihi (
    Id INT,
    OduuncAlinId INT,
    GeriAlindi BIT,
    Tarih DATETIME2
);
```
""";
    }
}
