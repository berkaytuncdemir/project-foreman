# Project Foreman WinForms: teslim raporu (Aşama 1–6 + Windows düzeltmesi 1)

## 0r. Kütüphane görevi #11: süzülmüş plana rağmen sahte giriş (çekirdek dee909f7)

**Kanıt:** `foreman_20261223_015714.log`. Foreman ve Planner bu kez giriş içermiyordu. Developer yine de Developer prompt'undaki oturum şablonunu görüp sahte bir `GirisYap` yazdı: parola hiç doğrulanmıyor, e-posta öneki adla eşleşen her üyeye oturum açılıyor ve hash `Soyad` alanına ekleniyor.
- Security'nin IDOR satırı Reviewer'a gitti ve Reviewer FAIL verdi. Bu karar doğruydu: kod gerçek bir kimlik doğrulama açığı içeriyordu.
- 3. denemede düzelmemesinin nedeni çelişen geri bildirimdi: `[KAPSAM DIŞI KOD]` "sil" derken `[DETERMİNİSTİK YETKİ DENETİMİ]` "girişi düzelt" diyordu.

**Düzeltmeler (çekirdek):**
- Görev giriş istemiyorsa Developer girdisine 1. denemeden itibaren `[KAPSAM] Kullanıcı görevi giriş/kullanıcı hesabı İSTEMİYOR …` talimatı eklenir. Bu talimat yeniden denemelerdeki "özgün görev ve plan" bölümünde de bulunur. Cüzdan gibi giriş isteyen görevlerde eklenmez.
- Girişsiz görevde "girişi düzelt" geri bildirimi verilmez; yerine somut silme listesi gider (GirisYap, `_oturumlar`, `oturumAnahtari` parametreleri, TryGetValue satırları).
- Süzgeçte koddaki `Bakiye` alanı artık kimlik doğrulama kapsamı sayılmaz. Model kütüphane üyesine gereksiz bir bakiye eklemişti.

**Testler:**
- SF-28 (209 → 210). #11 çıktıları AYNEN eklendi; `LibraryRun11FixHandWritten` ELLE düzeltilmiştir.
- SR-1 beklentisi talimata göre güncellendi.
- Mutasyon AJ/AK/AL yakalandı.

**Sürüm:** `dee909f7…` → `d0089917…`; çekirdek 210/210, uygulama 104/104.

## 0q. İkinci görev türü: kütüphane (çekirdek 3f3112cc ile gerçek çalıştırma #10)

**Kanıt:** `foreman_20261223_014100.log`. Görev ("kitap ekleme, listeleme, üyeye ödünç verme, iade alma") giriş istemiyordu.
- Foreman `Kullanıcı` varlığını ve "Yetkisiz ödünç alma engelleme" güvenlik maddesini kendiliğinden ekledi.
- Developer giriş/oturum kodu yazdı, ama ne kullanıcı ne de üye ekleyen bir metot yazdı. GirisYap ayrıca her girişte yeni rastgele tuz ürettiği için hiçbir parolayı doğrulayamazdı.
- Üç deneme de BV301 (`_uyeler`, `_kullanicilar` hiç doldurulmuyor) ile bitti. BV301 doğruydu: üye eklenemeyen bir kütüphanede ödünç verme hiç çalışamaz.
- Model düzeltemedi, çünkü kurallar çelişiyordu: BV301 ipucu "doldur" diyor, YARIM KOD YASAĞI ise "planda olmayan metot ekleme" diyordu.

**Düzeltmeler (çekirdek):**
- **ScopeGuard'a "Kullanıcı girişi" grubu eklendi** (kullanıcı/giriş/login/oturum/şifre/parola/yetki…). Görevde bu kavramlar yoksa:
  - Foreman'ın VARLIKLAR/İŞLEMLER/GÜVENLİK maddelerinden süzülür.
  - Planner'ın varlık ve alanlarından çıkarılır.
  - Kodda kalırsa `[KAPSAM DIŞI KOD]` olarak bildirilir.
  - Cüzdan görevinde (kullanıcı/giriş geçiyor) hiçbir şey değişmez.
- **Görev maddeleri:** istenen bir işlemi de anlatan madde ("KitapÖdünçVer: Yetkili Kullanıcı tarafından …") artık silinmez. Kullanıcı görevindeki bir sözcüğü paylaşıyorsa kalır; NOT satırı yeterlidir.
- **Çelişki giderildi:**
  - Developer prompt'una LİSTE KURALI eklendi: okunan her listenin ekleme metodu olsun ve bu metot kapsam dışı sayılmaz.
  - BV301 ipucu iki yolu açıkça söyler: ekleme metodu yaz ya da kapsam dışıysa sil.
- **Security süzgeci:** "üye" ve "kayıt" sözcükleri artık kimlik doğrulama kapsamı sayılmaz (üye kaydı ≠ giriş). Girişsiz görevlerde yetki iddiası kapsam dışı düşer.

**Testler:**
- SF-26, SF-27 (207 → 209). #10 çıktıları AYNEN eklendi; `LibraryRun10FixHandWritten` ELLE düzeltilmiştir.
- SF-2 görev metinleri kullanıcı/giriş içerecek şekilde güncellendi.
- Mutasyon AG/AH/AI yakalandı.

**Sürüm:** `3f3112cc…` → `dee909f7…`; çekirdek 209/209, uygulama 104/104.

## 0p. İlk gerçek PASS ve gönderici parametresi kanıtı (çekirdek 7f9a5313 ile cüzdan görevi #9)

**Kanıt (kullanıcı ekran görüntüleri, 23.12.2026 01:07):** Çekirdek 7f9a5313 ile cüzdan görevi 1. denemede PASS aldı (Derleme 0 hata, SAST temiz, Security çalıştı, Reviewer PASS). `Generated_Library.cs` ve `Generated_Database.sql` yazıldı. Otomatik üretilen arayüz (GeneratedApp.exe; 4 sınıf, 4 işlem) açıldı.

**Gözlem:** Üretilen imza `ParaTransferEt(string oturumAnahtari, string gondericiEmail, decimal tutar, string aliciEmail)`. AuthProof'un "işlemi yapan" parametre listesinde `gonderici` yoktu. Bu nedenle böyle bir parametre oturumla karşılaştırılmasa da yetki kanıtlanmış sayılabilirdi.

**Düzeltme:**
- AuthProof aktör listesine `gonderici/gönderici/odeyen/ödeyen/payer` eklendi.
- Parametreden türetilen değişkenle yapılan karşılaştırma da tanınır (ör. `var g = _k.First(x => x.Email == gondericiEmail); if (g.Id != kullaniciId) throw …`).
- Karşılaştırma yoksa kanıt yoktur ve yetki satırları Reviewer'a gider.
- SF-24 eklendi (205 → 206). Mutasyon AC/AD yakalandı.

**Sürüm:** `c8b2a4fb…` → `d85f7bfa…`; çekirdek 206/206, uygulama 104/104.

**Ek (aynı gün, kullanıcının gönderdiği PASS kodu ile):** İlk gerçek PASS'in `Generated_Library.cs` dosyası incelendi. Gönderici, oturum kullanıcısına aynı sorguda bağlanıyor ve sonuç boşsa istisna fırlatılıyor:

```csharp
_kullanicilar.FirstOrDefault(u => u.Email == gondericiEmail && u.Id == kullaniciId);
if (gonderenKullanici == null) throw …
```

Kod GÜVENLİ. Ancak d85f7bfa'daki AuthProof bu kalıbı tanımıyordu; böyle bir kod gereksiz FAIL alabilirdi. Düzeltme: bu kalıp (aynı ifadede aktör ve oturum karşılaştırması + `== null` ise `throw`) bağlama sayılır.
- SF-25: gerçek PASS kodu AYNEN fixture olarak eklendi. Bu kodda kanıt kurulur, kod derlenir ve SAST temizdir. 6 gerçek Security raporunun hepsi süzülür. `&& u.Id == kullaniciId` veya null kontrolü silinirse kanıt düşer.
- Mutasyon AE/AF yakalandı.
- Sürüm `d85f7bfa…` → `3f3112cc…`; çekirdek 207/207, uygulama 104/104.
- PASS kodundaki küçük işlevsel kusurlar (güvenlik açığı değil): bir transferin iki işlem kaydı aynı Id'yi alıyor; kendine transfer engellenmiyor (bakiye değişmez).

## 0o. Gerçek model düzeltmesi 11: kapatılmamış kod çiti ve erken biten döngü (çekirdek 7f9a5313 ile cüzdan görevi #8)

**Kanıt:** `foreman_20261223_005731.log`.
- **Deneme 1:** Model `_oturumlar` tablosunu sınıfın sonunda tanımladı ama girişte hiç doldurmadı; giriş metoduna kurala dair uzun yorumlar yazdı. BV301 bunu doğru yakaladı (giriş hiçbir oturum üretemiyordu).
- **Deneme 2:** Kod güvenlik ve derleme açısından doğruydu, ancak ```` ```csharp ```` bloğu kapatılmadan ```` ```sql ```` başladı. Ayrıştırıcı SQL'i blok dışında gördü, SAST KISMİ kaldı. Kısmi taramanın bu nedeni "yalnızca eksik blok" sayılmadığı için döngü 3. denemeye geçmeden ERROR ile bitti.

**Düzeltmeler (çekirdek):**
- **`FenceRepair`:** yalnızca çit sayısı tekken çalışır.
  - Açık blok içinde dilli yeni bir çit (```` ```sql ````) görülürse önce kapatıcı ```` ``` ```` eklenir.
  - Sonda açık blok kalırsa ```` ``` ```` eklenir.
  - Onarım çitleri dengeleyemezse hiçbir şey değişmez. Kod içeriğine dokunulmaz.
  - Ham çıktı `RawDeveloperOutput` olarak korunur; not konsola ve denetim raporuna yazılır.
- **Kendini onarma genişletildi:** kapanmamış çit uyarısı da "eksik blok" sayılır. Deneme hakkı varsa döngü bitmez, eksik blok uyarısıyla sonraki denemeye geçilir (son denemede davranış aynı: ERROR).
- **Oturuma özgü BV301 ipucu:** doldurulmayan koleksiyon oturum tablosuysa 2. denemeye "GirisYap içinde `_oturumlar[anahtar] = kullanici.Id; return anahtar;`" ipucu gider. Genel "kayıt metodunda Add" ipucu gitmez.

**Testler:**
- SF-20…SF-23 (201 → 205). #8 çıktıları AYNEN eklendi.
- SF-22: deneme 1 → oturum ipucu, deneme 2 → çit onarımı → gerçek #6 Security raporu kanıtla süzülür → PASS; SQL dahil dosyalar yazılır.
- SR-4 yeni davranışa göre güncellendi.
- Mutasyon Y/Z/AA/AB yakalandı (`kanitlar/mutasyon_0o.txt`).

**Sürüm:** `7f9a5313…` → `c8b2a4fb…`; çekirdek 205/205, uygulama 104/104.

## 0n. Gerçek model düzeltmesi 10: yazım hatalı değişken adı, genel görev kapsamı ve deneme sayısı (çekirdek a4d035d3 ile cüzdan görevi #7)

**Kanıt:** `foreman_20261223_003758.log`. Oturum şablonu çalıştı: kodun güvenlik tarafı tamamen doğru (Guid oturum anahtarı, her metotta `TryGetValue`, `tutar <= 0` reddi, kayıtta 0 bakiyeli hesap, alıcı ve kendine transfer kontrolü). FAIL'in TEK nedeni yazım hatasıydı:
- Deneme 1: `gonderenHesap` tanımlandı, `gosenderHesap` diye kullanıldı (4 × CS0103).
- Deneme 2: model bunu düzeltirken `gondenHesap` yazdı.
- Security ve Reviewer hiç çalışmadı ([B1]).

**Düzeltmeler (çekirdek):**
- **`IdentifierTypoRepair`:** IDE'deki "Did you mean …?" düzeltmesinin deterministik karşılığıdır. Developer çıktısı SAST'tan ÖNCE yalnızca şu durumlarda düzeltilir:
  - CS0103 ve CS1061 hataları;
  - aday, kaynakta tanımlı ve o noktada kapsamda olan bir sembol (BCL adına asla çevrilmez);
  - aynı ilk harf, düzenleme uzaklığı ≤ max(2, uzunluk/3), tek ve açık ara en iyi aday;
  - derleme hata sayısı azalmazsa hiçbir şey değişmez.
  Mantık değişmez. SAST, BuildValidator, Security, Reviewer ve yazılan dosya düzeltilmiş kodu kullanır. Değişiklik konsola ve denetim raporuna ("Otomatik ad düzeltmesi (derleyici önerisi): 'gosenderHesap' → 'gonderenHesap' (4 yer)") yazılır.
- **Genel görevler için süzgeç kapsamı:** görevde ve kodda kullanıcı/giriş/parola/oturum/para kavramı yoksa (ör. "kütüphane kitap listesi") yetkilendirme iddiası kapsam dışı sayılır. Aksi halde kanıtlanamayan bir iddia her görevi kalıcı olarak FAIL ettirirdi. Görev bilinmiyorsa, kodda giriş metodu veya parola varsa iddia KALIR.
- **Developer prompt'u:**
  - VERİ BÜTÜNLÜĞÜ kuralı yalnızca bakiye/hesap/transfer içeren görevlerde geçerlidir (başka görevlere bakiye eklenmez).
  - Yeni AD KURALI: kısa ASCII adlar, tanımlanan ad aynen kullanılır.
- **maxAttempts 2 → 3** (Main, `ForemanOrchestrator`, `CoreInfo`). Her denemede aynı kapı ve aynı kurallar geçerlidir; güvenlik eşiği değişmedi. 9B model rastgele hatalar (yazım, belirsiz düzeltme) yaptığı için bir ek deneme hakkı tanındı.

**Testler:**
- Çekirdek: SF-15…SF-19 (196 → 201). SF-19, düzeltilmiş #7 koduna karşı #4/#5/#6'daki 6 gerçek Security raporunun tamamının süzüldüğünü ve aynı raporların açıklı #6 kodunda yetki satırlarını koruduğunu doğrular.
- Uygulama: 3 denemeye göre güncellendi (104/104).
- Mutasyon S…X yakalandı (`kanitlar/mutasyon_0n.txt`).

**Sürüm:** `a4d035d3…` → `7f9a5313…`; çekirdek 201/201, uygulama 104/104.

**Rapor etkisi:** Bitirme raporundaki "×2 deneme" anlatımı PASS sonrası "×3" olarak güncellenmelidir.

## 0m. Gerçek model düzeltmesi 9: e-posta anahtarlı oturum (gerçek açık) ve somut yetki geri bildirimi (çekirdek c8db706d ile cüzdan görevi #6)

**Kanıt:** `foreman_20261222_235827.log`. Bu çalıştırmadaki FAIL yanlış alarm DEĞİLDİR, model gerçek bir kimlik doğrulama açığı yazdı:
- `GirisYap`, oturum tablosuna e-postayı anahtar olarak yazıp kullanıcı ID'sini döndürdü. E-postayı bilen herkes `Sorgula(email)` ve `Transfer(email, …)` çağırarak başkasının adına işlem yapabilirdi.
- `Transfer` oturumu doğrulamadan indeksledi.
- Kayıt bakiye oluşturmadığı için kimse para gönderemezdi. Transfer, var olmayan hedef için yeni bakiye açtı.

Yeni süzgeç yetki satırlarını doğru biçimde Reviewer'a iletti (AuthProof kurulamadı) ve Reviewer FAIL verdi. Ancak 2. denemede Developer yalnızca `kullanici.Email` → `email` değiştirdi: Security bulgusu ("oturum anahtarı e-posta ile eşleşir") 9B model için fazla belirsizdi.

**Düzeltmeler (çekirdek):**
- **Developer prompt'u:** soyut OTURUM/GİRİŞ kuralları yerine aynen uygulanacak kısa bir **oturum şablonu** geldi (`Guid.NewGuid` anahtar, `_oturumlar[anahtar] = kullanici.Id; return anahtar;`, her metodun başında `TryGetValue`). Ayrıca açık yasaklar eklendi: tablo anahtarı e-posta/ID olamaz, giriş ID döndürmez. **VERİ BÜTÜNLÜĞÜ** kuralı: kayıtta 0 bakiyeli kayıt, hedef yoksa istisna, kendine transfer yok.
- **Deterministik yetki geri bildirimi:** kod derlenmiş, giriş metodu var ama AuthProof kurulamıyorsa 2. denemeye `[DETERMİNİSTİK YETKİ DENETİMİ]` gider. İçinde kanıtın hangi metotta neden kurulamadığı (ör. "GirisYap: oturum anahtarını KDF doğrulamasıyla üretip döndürmüyor") ve zorunlu düzeltme kalıbı bulunur.
- **AuthProof sıkılaştırıldı:** giriş metodu, oturum tablosuna ANAHTAR olarak yazdığı değişkeni döndürmelidir (`ReturnsStoredSessionKey`).
- **Süzgeç:** KDF çıktısının (hash/salt) Base64 ile saklandığını "zayıf kripto" sayan CWE-327 satırı düşer. Başka bir verinin Base64 ile "şifrelenmesi" iddiası (gerçek günlük #1) korunur.

**Testler:** SF-13, SF-14 (194 → 196); SE-1 ve SF-5 yeni prompt metnine göre güncellendi. #6 çıktıları AYNEN eklendi. `WalletRun6AuthFixHandWritten` ELLE düzeltilmiştir; SF-13'te Reviewer sahte ajandır. Mutasyon P/Q/R yakalandı.

**Sürüm:** `c8db706d…` → `a4d035d3…`; çekirdek 196/196, uygulama 104/104.

## 0l. Gerçek model düzeltmesi 8: Security iddialarının kodla doğrulanması ve hiç doldurulmayan koleksiyon (qwen3.5-9b, Thinking kapalı, çekirdek 8b830f5a ile cüzdan görevi #5)

**Kanıt:** `foreman_20261222_233330.log` ve aynı çalıştırmanın `Security_Audit_Report.md` dosyası. Kapsam düzeltmesi çalıştı: Rol yok, `GirisYap` Guid oturum anahtarı döndürüyor, `ParaTransferEt` oturumu doğruluyor, kaynak kullanıcıyı oturumla karşılaştırıyor ve `tutar <= 0` reddediyor; kod derleniyor ve SAST temiz. Buna rağmen iki deneme de R5 (Reviewer FAIL) ile bitti.

**Kök nedenler:**
1. Security ajanı kodda dayanağı olmayan satırlar yazdı: kendi içinde "risk yoktur" diyen `[CWE-287]`; atomiklik ve tablo ilişkisi için yanlış etiketli `[CWE-327]` ("teoriktir", "açıklama değildir ancak"); oturum süresi için `[CWE-798]`. Önceki süzgeç yalnızca CWE numarasına baktığı için 287/327 engelleyici kaldı ve Reviewer FAIL verdi.
2. Hiçbir ajanın yakalamadığı gerçek işlevsel hata: `KayitOl` hesap kaydı oluşturmuyor, `_hesapListesi` hiç doldurulmuyor. Bu yüzden `BakiyeSorgula` ve `ParaTransferEt` her zaman "Hesap bulunamadı" ile duruyor.

**Düzeltmeler (çekirdek):**
- **`CodeProofs.AuthProof`:** Roslyn sözdizimi ağacıyla deterministik yetkilendirme kanıtı. Şunlar aranır: oturum tablosu (`Dictionary<string, …>`); giriş metodunun KDF ve `FixedTimeEquals` ile doğrulayıp `Guid.NewGuid` anahtarı tabloya yazması ve döndürmesi; kayıt/giriş dışındaki her public metodun oturum parametresini `ContainsKey`/`TryGetValue` ile doğrulaması; işlemi yapanı seçen parametrenin (kaynak…, kullanici…, hesap…, email…) bir `if` içinde oturumdan alınan değerle karşılaştırılması. Tek bir koşul eksikse kanıt yoktur.
- **`CodeProofs.AmountProof`:** her sayısal tutar/miktar parametresi için `<= 0` (veya `< 0`) denetimi.
- **`SecurityFindingFilter` yeniden yazıldı:**
  - Yetkilendirme ve tutar iddiaları ancak ilgili kanıt BAŞARILIYSA düşer. Kanıt yoksa (ör. gerçek #3 IDOR kodu, gerçek #4 anahtar döndürmeyen `Giris`) satır, etiketi ne olursa olsun Reviewer'a gider.
  - Kripto iddiaları kodda zayıf algoritma, SAST bulgusu, KDF'siz parola veya Base64 yoksa düşer. CWE-89 ve CWE-798 iddiaları çalıştırılan SQL veya sabit sır yoksa düşer.
  - Prototip kapsamı dışındaki CWE'ler ve `[ÖNERİ]` satırları Reviewer'a gitmez.
  - Bulgu kalmazsa rapora `[DETERMİNİSTİK DOĞRULAMA] … açık bulgu kalmadı` satırı eklenir; Reviewer talimatı bu satırın açık olmadığını söyler.
  - Özgün rapor konsolda ve denetim kaydında (`SecurityReportOriginal`) olduğu gibi kalır; düşen her satır gerekçesiyle "Bulgu süzgeci" notuna yazılır.
- **BuildValidator BV301:** okunan ama hiçbir yerde doldurulmayan koleksiyon alanı (List/Dictionary/HashSet…) derleme hatası sayılır. 2. denemeye satırı ve "kayıt metodunda hesabı Add ile oluştur" ipucu gider. Uygulama kod kataloğuna BV301 eklendi.
- SAST, SecurityGate kuralları ve fail-closed davranış değişmedi.

**Testler:**
- Çekirdek: SF-9…SF-12 (190 → 194); SF-3 ve SF-7 yeni süzgeç davranışına göre güncellendi.
- Gerçek günlük #5 çıktıları `RealModelFixtures` içine AYNEN eklendi. O sürümün süzgecinin eklediği "(otomatik: …)" ekleri çıkarılıp modelin özgün etiketleri geri konmuştur.
- `WalletRun5HesapFixHandWritten` ELLE düzeltilmiştir: #5 deneme 2 koduna yalnızca `KayitOl` içinde hesap ekleme satırı eklendi. SF-12'de Reviewer sahte bir ajandır.
- Mutasyon denetimi: AuthProof/AmountProof/BV301/süzgeç kuralları bozulduğunda testler kırmızıya döner (`kanitlar/mutasyon_0l.txt`).

**Sürüm:** `Program.cs` SHA-256 `8b830f5a…` → `c8db706d…`; çekirdek 194/194, uygulama 104/104.

**Sınır:** Bu değişiklikler gerçek modelin #5 çıktılarında PASS yolunu açar (yetkilendirme kanıtlı, gürültü süzülür, eksik hesap BV301 ile geri bildirilir). Gerçek LM Studio çalıştırmasında PASS ise ancak Windows'ta yeniden çalıştırılarak doğrulanabilir.

## 0k. Gerçek model düzeltmesi 7: kapsam sızıntısı, Security bulgu gürültüsü, oturum anahtarı (qwen3.5-9b, Thinking kapalı, çekirdek 7595cba0 ile cüzdan görevi #4)

- **Kanıt (kullanıcının ham günlüğü `foreman_20261222_230443.log`):**
  - **Zaman aşımı çözüldü:** Thinking kapatılınca görev 4 dk 33 sn sürdü; iki deneme de derlendi ve SAST temiz geçti.
  - **Kapsam sızıntısı:** Foreman, kendi talimatındaki "(ör. bildirim, rol yönetimi, raporlama)" örneğini `KAPSAM: Rol yönetimi, Bildirim, Raporlama` satırı olarak kopyaladı. Planner bunu kapsam sanıp Rol varlığı ve "rol tabanlı yetkilendirme" görevi ekledi; Developer içi boş `RolKontrol` yazdı; Security CWE-285/862 dedi ve iki deneme FAIL oldu. 2. deneme 1. denemenin neredeyse aynısıydı.
  - **Security gürültüsü:** Kodda çalıştırılan SQL yokken CWE-89, sabit sır yokken CWE-798 (Guid oturum için), sıralama için CWE-209 yazıldı.
  - **İşlevsel hata (SF-5):** `Giris` oturum anahtarını döndürmüyordu; `BakiyeSorgula`/`ParaTransferi` hiç kullanılamazdı.
  - **Hafıza kirlenmesi:** Aynı oturumdaki önceki görevlerin kayıtları (ör. önceki Security raporları) her ajanın bağlamına giriyordu.
- **Değişiklikler (çekirdek):**
  - **`ScopeGuard`:** Foreman çıktısından yalnızca ALAN/VARLIKLAR/İŞLEMLER/GÜVENLİK satırları Planner'a gider. Planner planından görevde geçmeyen rol yönetimi, bildirim, raporlama ve anahtar saklama varlıkları, alanları ve görevleri deterministik olarak çıkarılır; Developer'a not eklenir. Görev bunları açıkça isterse hiçbir şey çıkarılmaz.
  - **Foreman talimatı:** Kopyalanabilecek özellik örnek listesi kaldırıldı.
  - **`SecurityFindingFilter`:** Reviewer'a gitmeden önce `[CWE-89]` (kodda çalıştırılan SQL ve SAST CWE-89 bulgusu yoksa), `[CWE-798]` (SAST bulgusu ve koddaki sabit parola/anahtar değeri yoksa) ve prototipte engelleyici olmayan CWE'ler (ör. 209, 203, 362, 400) gerekçeli `[ÖNERİ]`'ye çevrilir. SAST, BuildValidator ve `SecurityGate.Decide` değişmedi. Dönüşümler denetim raporuna "Bulgu süzgeci" olarak yazılır.
  - **Developer talimatı:** GİRİŞ KURALI (giriş metodu oturum anahtarını döndürür) ve YARIM KOD YASAĞI (içi boş/hiçbir şeyi engellemeyen metot ve plan dışı özellik yok).
  - **2. deneme:** Koddaki görevde istenmeyen sınıf/metot adları `[KAPSAM DIŞI KOD]` olarak listelenir ve silinmeleri istenir.
  - **Hafıza:** `ProjectMemory.BeginTask()`; modele giden bağlam yalnızca geçerli görevin kayıtlarıdır (History tam kalır). Main ve orkestratör çağırır.
  - **İstemci:** `<think>` bölümleri ayıklanır; yalnızca düşünme metni dönerse ve zaman aşımında LM Studio ayar ipucu verilir.
- **Testler:** SF-1…SF-8 (çekirdek, 182 → 190) ve H-11 (uygulama, 103 → 104). Gerçek günlük #4 çıktıları `RealModelFixtures` içine AYNEN eklendi. SF-6/SF-7'deki hedef kod ELLE yazılmıştır (model çıktısı değil); SF-7'de Reviewer sahte bir ajandır.
- **Kırmızı kontrol:** 8 bozma yakalandı (Foreman/Planner süzgeci → H-11; bulgu süzgeci, kapsam talimatı, görev başına hafıza, think ayıklama, CWE-89 ve CWE-798 kuralları → SF-3/4/7/8).
- **Doğrulanmayan:** Gerçek modelin yeni kurallarla PASS'e ulaşıp ulaşmadığı henüz ölçülmedi (Windows'ta yeniden çalıştırma gerekiyor). Testler Linux'ta .NET SDK 8.0.134 ile çalıştırıldı.
- **Sürüm:** `Program.cs` SHA-256 `7595cba0…` → `8b830f5a…`; `CoreInfo` ve V-1/P-7 güncellendi.

## 0j. Gerçek model düzeltmesi 6: içerik tabanlı Reviewer + Developer tutar/oturum kuralı (qwen3.5-9b, çekirdek a8f25db1 ile cüzdan görevi #3)

- **Kanıt (kullanıcının ham günlüğü):**
  - Foreman artık istenmeyen varlık eklemiyor (yalnızca Kullanıcı, Hesap ve İşlemKaydı).
  - İki deneme de derlendi ve SAST temiz geçti; Reviewer iki denemede de FAIL verdi.
  - **Security etiketleri bozuk:**
    - Övgüler `[CWE-287]` / `[CWE-798]` / `[CWE-327]` etiketiyle yazıldı.
    - SQL çalıştırılmadığı hâlde `[CWE-89]` yazıldı.
    - 2. denemede .NET'te olmayan `ConstantTimeEquals` önerildi (`[CWE-327]`).
    - **Gerçek IDOR ise yanlışlıkla `[ÖNERİ]` olarak etiketlendi.**
- **Kod gerçekten çalıştırıldı (SE-2):** 2. denemenin "temiz" kodu iki açık içeriyor.
  - **IDOR:** "Oturum" e-postaya bağlı. Kurban bir kez giriş yaptıysa, saldırgan kurbanın e-postasıyla onun adına kendine 300 TL gönderebildi.
  - **Negatif tutar:** `ParaTransferEt(saldırgan, kurban, -500)` saldırgana 500 TL kazandırdı. Kurbanın bakiyesi 1.000'den 200'e düştü.
  - **Sonuç:** Reviewer'ın FAIL'i doğruydu; yanlış olan Security'nin etiketleriydi.
  - Bu yüzden kullanıcının 2. maddesi etikete göre değil, kendi ifadesindeki gibi **içeriğe göre** ("kodda somut, doğrulanabilir CWE açığı yoksa PASS") uygulandı. Kullanıcı ayrıca Developer kuralını da onayladı.
- **Düzeltmeler (yalnızca `Program.cs`; SAST kuralları, BuildValidator, `SecurityGate.Decide` ve FileGenerator değişmedi):**
  - **SecurityAgent:**
    - Övgüler `[CWE]` ile başlamaz, yalnızca `[SAST ONAYI]` satırına yazılır.
    - `[CWE]` yalnızca kodda gerçekten var olan, sömürülebilir açık için kullanılır.
    - SQL yoksa `[CWE-89]` yazılmaz; var olmayan bir API önerilmez.
    - Yetkilendirme/IDOR ve tutar açıkları asla `[ÖNERİ]` olarak yazılmaz.
  - **ReviewerAgent:** "Etikete değil içeriğe bak" kuralı.
    - Somut bir açık anlatan madde, etiketi `[CWE]`, `[ÖNERİ]` ya da hiçbiri olsun, FAIL sebebidir.
    - `[SAST ONAYI]` varken maddelerin hepsi övgü (başında `[CWE]` olsa bile) veya kodda olmayan altyapıya ait bir öneriyse PASS.
  - **DeveloperAgent:**
    - TUTAR KURALI: değer ≤ 0 ise istisna fırlatılır.
    - OTURUM KURALI: işlemi yapan kullanıcı, e-posta/ID yerine `GirisYap`'ın ürettiği Guid oturum anahtarından bulunur; parola başka metoda taşınmaz.
  - **Yönerge seçimi:**
    - Yetkilendirme yönergesi içeriğe göre seçilir: "IDOR" geçen her satır, yanlış `[ÖNERİ]` etiketli olsa da yönergeyi tetikler.
    - Base64 yönergesi yalnızca Base64'ten söz eden bir `[CWE]` satırında tetiklenir; uydurma CWE-327 maddesi artık tetiklemiyor.
- **Testler:** SE-1…SE-3 eklendi (179 → 182).
  - **SC-1 ve SC-5'in beklentisi yeni spesifikasyona göre güncellendi:** SC-1 Reviewer'ın yeni içerik kuralını, SC-5 ise yanlış `[ÖNERİ]` etiketli IDOR'un da yönerge tetiklediğini bekliyor. Diğer testler değişmedi.
  - **SE-2:** Gerçek kod Roslyn ile derlenip çalıştırıldı ve iki saldırı da başarılı oldu.
  - **SE-3:** **Elle yazılmış** güvenli hedef (oturum anahtarı + tutar > 0; model çıktısı değil) SAST'tan engelsiz geçiyor ve derleniyor. Aynı iki saldırı başarısız oluyor; Reviewer PASS ile sonuç PASS.
  - **Kırmızı kontrol:** Şu bozmaların her biri ilgili testlere yakalandı: Security etiket kuralını kaldırmak, Reviewer'ı eski kurala döndürmek, tutar kuralını kaldırmak, IDOR'u yalnızca `[CWE]` satırlarında aramak, CWE-327'nin her zaman Base64 yönergesini tetiklemesi.
- **Doğrulanmayan:** Gerçek modelin bu kurallara uyup uymadığı ölçülmedi.
- **Sürüm:** `Program.cs` SHA-256 `a8f25db1…` → `7595cba0…`; `CoreInfo` ve V-1/P-7 güncellendi.

## 0i. Gerçek model düzeltmesi 5: görev kapsamı taşması + hatalı satır geri bildirimi (qwen3.5-9b, çekirdek c0ba03e5 ile cüzdan görevi #2)

- **Kanıt (kullanıcının ham günlüğü):**
  - **Kod yarıda kesilmemiş:** 187 satır, düzgün kapanıyor.
  - **Tek derleme hatası 184. satırda:** interpolasyonda fazladan `)` var (CS1003/CS1073). Yalnızca bu karakter silinince kod derleniyor (SD-2).
  - **2. deneme, 1. denemenin birebir aynısı (7.532 karakter).** Modele yalnızca "satır 184" bilgisi gitti; satırın kendisi gitmedi.
  - **2 SAST CWE-256 bulgusu** `AnahtariOku(email, girisSifresi)` metodundan geliyor: parola `GirisYap`'a taşınıyor; SAST'ın sezgisi metotlar arası akışı izlemiyor.
  - **Hatalı satır da SAST bulguları da görevde istenmeyen "anahtar saklama" (AnahtarCifti) özelliğinin içinde.** Bu özellik iki çalıştırmada da Foreman prompt'undaki GÜVENLİK örnek listesindeki "gizli anahtar" ifadesinden türedi.
- **Düzeltmeler (yalnızca `Program.cs`; SAST kuralları, BuildValidator, `SecurityGate.Decide` ve FileGenerator değişmedi):**
  - **Foreman:** "gizli anahtar" örneği kaldırıldı. VARLIKLAR/İŞLEMLER/GÜVENLİK satırları "yalnızca görevin gerektirdiği" diye sınırlandı ve bir KAPSAM kuralı eklendi.
  - **Planner:** KAPSAM kuralı eklendi; Foreman'ın görevde olmayan bir varlık eklemesi plana alınmaz.
  - **2. deneme girdisi (derleme hatası yolu):**
    - `[HATALI SATIRLAR]`: BuildValidator'ın satır numaralarıyla, hatalı satırların kendisi gönderilir (en fazla 8 satır, satır başına en fazla 240 karakter).
    - Kodda PBKDF2 zaten varken SAST CWE-256 çıkarsa yetkilendirme yönergesi eklenir: parolayı başka metoda taşıma, oturum anahtarı kullan.
  - **Dar düzeltme metinleri:** "Önceki kodu değiştirmeden geri gönderme" uyarısı ve "görevde istenmeyen bir özellik hataya yol açıyorsa onu sınıfı, metotları ve SQL tablosuyla birlikte kaldır" izni eklendi.
- **Testler:** SD-1…SD-5 eklendi (174 → 179); gerçek günlük çıktısı `RealModelFixtures.WalletRun2Developer` içinde aynen saklandı.
  - **SD-4:** **Elle yazılmış** hedef, yani istenmeyen özelliğin kaldırılmış hâli; gerçek SAST'tan engelsiz ve 0 derleme hatasıyla geçiyor, sonuç PASS. Bu bir model çıktısı değildir.
  - **Kırmızı kontrol:** Şu bozmaların her biri ilgili testlere yakalandı: eski Foreman örneğini geri koymak, Planner kapsam kuralını kaldırmak, hatalı satırları göndermemek, parola taşıma yönergesini kaldırmak, "aynen gönderme" uyarısını kaldırmak.
- **Doğrulanmayan:** Gerçek modelin yeni kurallara uyup uymadığı ölçülmedi.
- **Ayrıca görülen, düzeltilmeyen mantık hatası:** `BakiyeSorgula` metodundaki `SifreHash.StartsWith("Uygun")` koşulu her zaman istisna atar. Derlenir ve SAST'tan geçer; bunu yakalamak Reviewer'a kalır.
- **Sürüm:** `Program.cs` SHA-256 `c0ba03e5…` → `a8f25db1…` (sonraki değişiklik için bkz. 0j).

## 0h. Gerçek model düzeltmesi 4: prototip kapsamı + dar düzeltme (Windows, qwen3.5-9b, dijital cüzdan görevi)

- **Kanıt (kullanıcının ham günlüğü):**
  - **1. deneme temizdi:** kod derlendi, SAST temiz. Reviewer FAIL verdi.
  - **Security raporundaki 4 madde:**
    - Gerçek açıklar:
      - **CWE-863:** `ParaTransferEt`, göndereni çağıranın verdiği ID'ye güvenerek seçiyor (IDOR).
      - **CWE-327:** `AnahtarVerisi` Base64 ile "şifreleniyor"; bu özelliği kullanıcı istemedi, Foreman/Planner ekledi.
    - Kapsam dışı / yanlış etiketli:
      - **CWE-200:** Kodda olmayan SQL ve log için injection uyarısı.
      - **CWE-798:** Rol alanı; sabit kimlik bilgisi yok.
  - **1. denemedeki FAIL bu yüzden haklıydı.**
  - **2. denemede kod bozuldu:**
    - Developer kodu baştan yeniden düzenledi.
    - Uydurma CWE-200 için yazılan `SanitizeInput` metodu CS0019 hatası üretti; ayrıca bir CS0103 hatası çıktı.
    - Parola metotlar arası taşındığı için SAST 4 adet CWE-256 buldu.
  - **Ek kök neden:** 1. denemenin kodu 5.843 karakterdi; "önceki kod" sınırı 4.000 olduğu için Developer kendi kodunu hiç görmedi.
- **Düzeltmeler (yalnızca `Program.cs`; SAST kuralları, BuildValidator, `SecurityGate.Decide` ve FileGenerator değişmedi):**
  - **SecurityAgent:** "PROTOTİP KAPSAMI" kuralı eklendi.
    - Riski kodda bulunmayan bir bileşene bağlı maddeler `[ÖNERİ]` olarak yazılır: çalıştırılmayan SQL, HTTPS, rate limiting, DB transaction, harici log.
    - Somut açıklar her zaman `[CWE]` kalır: yetkilendirme/IDOR, girdi doğrulama, kriptografi, parola, bakiye/tutar.
  - **ReviewerAgent:** Bir `[CWE]` maddesi veya etiketsiz ama somut bir açık FAIL sebebidir. Yalnızca `[ÖNERİ]` maddeleri tek başına FAIL sebebi değildir. Ayrıştırıcı ve kapı aynı.
  - **2. deneme girdisi:**
    - Önceki deneme derlendiyse `[DAR DÜZELTME]` bloğu eklenir: kodu baştan yazma, yalnızca listelenen bulguları düzelt, yapıyı ve PBKDF2 kodunu koru, `[ÖNERİ]` için kod değiştirme. Derleme hatasında ise derleme odaklı bir dar düzeltme bloğu eklenir.
    - Yalnızca `[CWE]` satırlarından seçilen kısa yönergeler eklenir:
      - **CWE-863/639/284/285 veya IDOR:** Göndereni oturum anahtarından bul; parolayı metotlar arası taşıma. SAST'ın CWE-256 sezgisi bu taşımayı yakalıyor.
      - **CWE-327/311/312 veya Base64:** Base64 şifreleme değildir; istenmeyen gizli veri saklamayı kaldır.
    - "Önceki kod" sınırı 4.000'den 10.000 karaktere çıkarıldı (yaklaşık 3.300 token; 12K+ bağlam gerekir).
- **Testler:** SC-1…SC-5 eklendi (169 → 174); gerçek günlük çıktıları `RealModelFixtures` içinde aynen saklandı.
  - **SC-3:** Gerçek 1. deneme + gerçek Security raporu → 2. deneme girdisinde yönergeler, dar düzeltme ve önceki kod var. Gerçek 2. deneme yine FAIL (fail-closed).
  - **SC-4:** **Elle yazılmış** dar düzeltme hedefi (yalnızca CWE-863 oturum anahtarı + CWE-327 kaldırma) gerçek SAST'tan engelsiz, gerçek BuildValidator'dan 0 hatayla geçiyor; Reviewer PASS ile sonuç PASS. Bu bir model çıktısı değildir; hedefin ulaşılabilir olduğunu gösterir.
  - **Kırmızı kontrol:** Şu bozmaların her biri ilgili testlere yakalandı: Security kapsamını kaldırmak, Reviewer'ı eski kurala döndürmek, dar düzeltmeyi kaldırmak, sınırı 4.000'e döndürmek, `[ÖNERİ]` satırlarını yönerge seçimine katmak.
- **Doğrulanmayan:** Gerçek modelin bu yönergelere uyup uymadığı ölçülmedi.
- **Tasarım notu:** Foreman/Planner'ın görevde istenmeyen varlık eklemesi (`AnahtarCifti`) ayrıca ele alınmadı.
- **Sürüm:** `Program.cs` SHA-256 `079a6b1a…` → `c0ba03e5…` (sonraki değişiklik için bkz. 0i).

## 0g. "Arayüz Oluştur ve Çalıştır (.exe)": PASS almış koddan otomatik WinForms uygulaması (yalnızca App + WinForms)

- **Çekirdek değişmedi (bu bölümde):** `ProjectForeman/Program.cs` SHA-256 o sırada `079a6b1a…`; ForemanTests 169/169 (sonraki değişiklik için bkz. 0h). SAST, BuildValidator, SecurityGate ve FileGenerator değişmedi.
- **Fail-closed uygunluk (`AppGen/GeneratedAppEligibility`):** Düğme yalnızca şu koşulların hepsi sağlanınca etkindir:
  - görev bitmiş ve nihai karar PASS;
  - çekirdek dosyaları yazmış;
  - karar, onaylı kodun parmak iziyle (`GateDecision.Fingerprint`) eşleşiyor;
  - diskteki `Generated_Library.cs` onaylı C# bloğuyla birebir aynı.
  Denetim hem düğme durumunda hem de tıklama anında yeniden yapılır. Kapı kararı burada üretilmez; yalnızca okunur.
- **Okuma (`LibraryApiReader`):** Roslyn SyntaxTree ile public sınıfları, kurucuları (record birincil kurucusu dahil), metotları ve ayarlanabilir özellik/alanları çıkarır. Kodu çalıştırmaz. Generic tür ve metotlar, object geçersiz kılmaları ve Main atlanır. Etiketler `TurkishLabels` ile üretilir (ör. kullaniciAdi → "Kullanıcı adı", Register → "Kayıt ol"); parola/şifre adlı alanlar maskelenir.
- **Üretilen proje (`GeneratedAppSources`, şablonlar `AppGen/Templates/*.template`):**
  - `GeneratedApp.csproj`: WinExe, net8.0-windows, UseWindowsForms, `StartupObject`; PackageReference yok.
  - `GlobalUsings.cs`: BuildValidator ile aynı örtük using kümesi. Bu eşitlik AG-4'te yansıma ile doğrulanır.
  - Onaylı `Generated_Library.cs` değiştirilmeden kopyalanır.
  - `UiManifest.cs` kütüphaneden okunan listedir. `MainForm.cs` (koyu tema; sol menü, kartlar, sonuç ve bellek içi kayıtlar) ve `ForemanRuntime.cs` üyeleri yansıma ile çözer.
  - **Derleme güvenliği:** Kütüphanedeki hiçbir imza üretilen kodun derlenmesini bozamaz. Form/Label/Button/MainForm/UiManifest adlı türler, kütüphanenin kendi Main'i, ref/out, params, generic, record, struct, iç içe sınıf, Türkçe karakterli adlar ve özel karakterli görev başlığı AG-5'te denendi.
  - Kullanıcı kodu arayüz iş parçacığında değil, arka planda çalışır.
- **Derleme (`GeneratedAppBuilder`, `SystemProcessRunner`):**
  - `dotnet build <csproj> -c Release -nologo -v minimal` komutu kabuk kullanılmadan, ArgumentList ile çalıştırılır.
  - Zaman aşımı 5 dakikadır; aşılırsa süreç ağacı sonlandırılır. Aynı anda tek derleme yapılır.
  - Derleme günlüğü proje klasörüne yazılır. Exe yalnızca başarılı sonuçta ve kullanıcı onayından sonra başlatılır (AppHost).
- **Yazma sınırı (`GeneratedAppProjectWriter`):**
  - Yalnızca `<çıktı>\Uygulama_Paketi\GeneratedApp_<tarih>_<rastgele>` altına, her seferinde yeni bir klasöre yazar.
  - `FileMode.CreateNew` kullanır; var olan klasörün veya dosyanın üzerine yazmaz, silmez.
  - Çıktı kökündeki `Generated_*` dosyalarına dokunmaz. OutputDirectoryPolicy bozulmaz (AG-7).
- **Mevcut testte bir değişiklik:** A-4'ün (App/WinForms dosya yazma izin listesi) listesine tek dosya eklendi: `ProjectForeman.App/AppGen/GeneratedAppProjectWriter.cs`. Kuralın geri kalanı aynı. Yazıcının sınırlarını AG-7 ayrıca doğrular. Diğer 91 mevcut test değişmedi.
- **Şablonların kapsamı:** A-2'deki yansıma yasağı Foreman'ın kendi kodu içindir. Şablonlar (üretilen uygulamanın kodu) yansımayı yalnızca üretilen kütüphane üzerinde kullanır. AG-10, şablonların çekirdeğe, kapıya, ağa, dosya yazma API'lerine ve Process'e erişmediğini doğrular.
- **Bağımlılık:** App artık Roslyn'i doğrudan kullanıyor. Teslim paketinde bu, çekirdekle aynı sürümde bir PackageReference (`Microsoft.CodeAnalysis.CSharp 4.8.0`) demektir; yeni bir paket eklenmedi. WinForms projesinde hâlâ NuGet yok (A-6).
- **Testler:** ForemanAppTests 92 → 103.
  - AG-1…AG-11:
    - uygunluk ve FAIL/ERROR/çalışırken engelleme;
    - değiştirilmiş veya silinmiş dosya;
    - Roslyn okuyucu ve etiketler;
    - csproj ve using eşitliği;
    - WinForms derlenebilirliği;
    - çalışma zamanı (Havale, kurucu, Register/Login, async, istisna, maske);
    - sahte dotnet ile derleyici servis;
    - hata/zaman aşımı/SDK yok/eşzamanlılık;
    - gerçek süreç çalıştırıcı;
    - şablon güvenliği;
    - arayüz bağlantısı.
  - PB-1 genişletildi: SDK denetimi ve `cmd` blok parantezi kuralı.
  - **Kırmızı kontrol:** Şu bozmaların her biri ilgili testlere yakalandı: PASS denetimi, disk karşılaştırması, StartupObject, parola maskesi, üzerine yazma, onay penceresi, kütüphaneyi değiştiren şablon.
- **Doğrulanmayanlar:**
  - Gerçek `dotnet build` ile `GeneratedApp.exe` üretimi bu ortamda yapılamadı (.NET Windows Desktop paketi yok, NuGet kapalı).
  - Yerine:
    - Roslyn ile Mono WinForms başvurularına karşı derleme yapıldı (Windows'ta testler yüklü .NET Desktop çalışma zamanını kullanır);
    - çalışma zamanı mantığı gerçekten çalıştırıldı;
    - arayüz Mono+Xvfb'de açılıp programla tıklandı (`kanitlar/onizleme/uretilen_arayuz_*.png`, **ÖRNEK** kütüphane).
  - `Publish_WinForms.bat` bu ortamda çalıştırılamadı (cmd.exe yok); içeriği PB-1 ile denetlendi.

## 0f. Jüri sunumu: imza, klasörü tek tıkla açma, tek tıkla EXE (yalnızca arayüz katmanı)

- **Çekirdek değişmedi:**
  - `ProjectForeman/Program.cs` SHA-256 hâlâ `079a6b1a…`; ForemanTests 169/169.
  - SAST, BuildValidator, SecurityGate ve FileGenerator değişmedi.
- **İmza:**
  - `Branding` (App/ViewModels) tek kaynaktır: "Berkay Tunçdemir tarafından geliştirilmiştir • Geliştirme Aşamasında".
  - Pencere başlığı "Project Foreman — Berkay Tunçdemir".
  - Yeni `SignatureBadge` denetimi iki yerde: kenar çubuğunun altında kompakt kart, Genel Bakış'ın üstünde geniş şerit (baş harf rozeti + turuncu "Geliştirme Aşamasında" hapı).
  - İmza kartı sığsın diye pencerenin en küçük yüksekliği 680'den 740'a çıktı.
- **Çıktı Klasörünü Aç / Klasörde Göster:**
  - Karar mantığı App'te, yeni `OutputLocation` sınıfında. Bu sınıf yalnızca okur (Directory/File.Exists); dosya yazmaz, silmez, taşımaz.
  - WinForms yalnızca `explorer.exe /select,"<dosya>"` (dosya yoksa `explorer.exe "<klasör>"`) çağırır.
  - **Ajan Akışı:**
    - Nihai karar rozetinin yanında birincil "Çıktı Klasörünü Aç" düğmesi, Adımlar kartının altında ("Dosya yayını" satırının hemen altında) ikinci bir düğme.
    - Panelde klasörün tam yolu ve yazılan dosyalar görünür.
    - PASS'ta `Generated_Library.cs`, FAIL'de `Security_Audit_Report.md` seçili açılır. FAIL'de klasördeki eski bir `Generated_*` dosyası gösterilmez.
  - **C# Çıktısı / SQL Şeması:** "Klasörde Göster" ilgili dosyayı seçer. Dosya bu çalıştırmada yazılmadıysa "önceki onaylı çalıştırmaya ait" notu gösterilir.
  - Görev çalışırken veya klasör yokken düğmeler pasiftir ve nedenleri ipucunda yazar. Çıktı klasörü dışındaki bir yol asla seçilmez.
- **EXE:**
  - `Publish_WinForms.bat` (CRLF, UTF-8): `dotnet publish … -c Release -o Publish`, ardından masaüstü kısayolu (`cscript` + VBScript, PowerShell yok; yollar bağımsız değişken olarak geçtiği için Türkçe karakterli klasörlerde de çalışır).
  - EXE çerçeveye bağımlıdır ve tek dosya değildir. Bu bilinçli bir tercih: BuildValidator, BCL başvurularını `typeof(object).Assembly.Location` üzerinden bulur; bu yol tek dosya paketinde sorun çıkarabilir.
  - **Doğrulanmadı:** Bu ortamda NuGet erişimi olmadığı için Windows hedefli publish çalıştırılamadı.
- **Testler:**
  - ForemanAppTests 87 → 92: 87 mevcut test değişmeden geçiyor; yeni testler BR-1, RV-1, RV-2, RV-3, PB-1.
  - Kırmızı kontrol: pencere başlığı → BR-1; klasör dışı seçim → RV-3; çalışırken etkin düğme → RV-2.
  - WinForms Mono API derleme kontrolü 0 hata, 0 uyarı.
  - `kanitlar/onizleme/sunum_*.png`: Mono+Xvfb ile **örnek verilerle** çizildi; gerçek çalıştırma değildir.

## 0e. Gerçek model düzeltmesi 3: hafıza yankısı ve kör 2. deneme (Windows, qwen2.5-7b ve Llama 3.2 3B)

- **Kanıt.** Kullanıcının gönderdiği ham günlük ve C# çıktısı incelendi.
  - **Developer 1. deneme:** Planner'ın kural dışı yazdığı SqlConnection'lı kodun harfiyen kopyası.
  - **Developer 2. deneme:** ilk C#/SQL çifti neredeyse doğruydu; tek eksiği `using System.Security.Cryptography;`. Ama model yanıtın sonuna proje hafızasını (Foreman/Planner kodu, "Örnek Kullanım" Main'i) kopyaladı.
  - Çekirdek tüm ```csharp bloklarını tek dosyada birleştirdiği için 4 ayrı `Kullanici` sınıfı oluştu. Sonuç: 62 derleme hatası (CS0101/CS0111/CS0229/CS1529) ve örnek koddaki `"123456"` için CWE-798.
- **Kök nedenler:**
  1. **Hafıza zehirlenmesi.** `ProjectMemory.GetContext()`, önceki adımların ve önceki görevlerin ham çıktısını (kod dahil) her ajanın system prompt'una ekliyordu.
  2. **Foreman/Planner'ın kodu Developer'a gidiyordu.** İki ajan kod yazıyordu; bu kod hem Developer girdisine hem hafızaya taşınıyordu.
  3. **Fazladan bloklar birleşiyordu.** Developer yanıtındaki fazladan bloklar ilk blokla tek dosyada birleştiriliyordu.
  4. **2. deneme kördü.** Developer yalnızca hata listesini alıyordu; görevi, planı ve kendi kodunu görmüyordu.
- **Düzeltmeler (yalnızca `Program.cs`):**
  - **`AgentOutputFilter.StripCodeBlocks`:**
    - Foreman ve Planner çıktısındaki kod blokları çıkarılır. Prompt'larına "KOD YAZMA" kuralı eklendi.
    - Modele giden hafıza bağlamında kod blokları çıkarılır; kayıt başına 400, toplam 2400 karakter sınırı vardır; "KOPYALAMA" uyarısı eklenir.
    - `ProjectMemory.History` tam kalır.
  - **`AgentOutputFilter.SelectEvaluatedBlocks`:**
    - Developer yanıtında birden fazla ```csharp/```sql bloğu varsa yalnızca ilk ```csharp ve ilk ```sql bloğu değerlendirilir.
    - Taranan (SAST), derlenen (BuildValidator), Security/Reviewer'a giden ve PASS ise diske yazılan metin aynıdır. Yok sayılan bloklar hiçbir yere yazılmaz; ham yanıt `AttemptRecord.RawDeveloperOutput` alanında ve konsolda kalır.
    - Kapanmamış çit, tanınmayan dil veya eksik blok varsa metin değişmez; mevcut fail-closed yollar aynen geçerli.
  - **2. deneme girdisi:** mevcut düzeltme talimatı + `[ÖNCEKİ KODUN]` (değerlendirilen kod, en fazla 4000 karakter) + `[ÖZGÜN GÖREV VE PLAN]`. Hem derleme hatası hem Security FAIL yolunda.
  - **Yeni ipuçları:**
    - CS1529/CS0101/CS0111/CS0229/CS0121 → "TEK ```csharp bloğu".
    - CS0117/CS1061'de Rfc2898DeriveBytes → "Create/ComputeHash yok; Pbkdf2 kullan".
  - **Developer prompt'u:** "TEK BLOK KURALI" eklendi (Program/Main/örnek kullanım yok; hafızayı kopyalama).
- **Değişmeyenler:** SAST kuralları, BuildValidator, `SecurityGate.Decide`, FileGenerator, maxAttempts (2), timeout (300 sn).
- **Gerçek çıktıyla ölçüm (bu ortam, gerçek SAST + gerçek BuildValidator):**
  - Qwen'in 2. deneme yanıtı artık 62 hata + CWE-798 yerine **yalnızca 4 adet CS0103** (eksik kripto `using`) veriyor ve doğru ipucu 2. denemeye gidiyor.
  - Aynı kod `using` satırı eklenince PASS alıyor; diske tek sınıf yazılıyor.
  - Gerçek model çıktıları `ForemanTests/RealModelFixtures.cs` dosyasında aynen saklandı.
- **Testler:**
  - ForemanTests: QM-1…QM-8 eklendi (169/169).
  - ForemanAppTests: H-10 eklendi (87/87). H-10, gerçek ForemanAgent/PlannerAgent ile Main ↔ orkestratör karşılaştırmalı.
  - Kırmızı kontrol: her düzeltme ayrı ayrı bozulunca ilgili testler kalıyor (QM-1/2/3, QM-6, QM-2/8, QM-7, H-10).
- **Bilinen sınır:** Qwen'in `Giris` metodu her girişte yeni tuz üretiyor; bu kod derlenir ve SAST'tan geçer ama işlevsel olarak yanlıştır (giriş hiç başarılı olmaz). Bunu yakalamak Reviewer'a kalır; gerçek Reviewer'ın yakalayıp yakalamadığı ölçülmedi.
- **Sürüm.** `Program.cs` SHA-256 değeri 10432270… → 079a6b1a… oldu; `CoreInfo` ve V-1/P-7 güncellendi.

## 0d. Gerçek model düzeltmesi 2: CS0246/CS0103 (kripto using) ve CS1069 (SqlConnection)

- **Sorun.** Windows'taki canlı çalıştırmada iki deneme de derleme kapısında kaldı. İki neden vardı:
  - `using System.Security.Cryptography;` eksikti; Rfc2898DeriveBytes, RandomNumberGenerator ve HashAlgorithmName için CS0103/CS0246 çıktı.
  - Model SqlConnection/SqlCommand kullandı; CS1069 çıktı.
- **Bu ortamda aynı hatalar üretildi.** BuildValidator ile aynı Roslyn hataları elde edildi: using eksik → 3×CS0103, SqlConnection/SqlCommand → 2×CS1069.
- **Developer prompt'u (yalnızca metin):**
  - USING KURALI: dosya `using System; using System.Collections.Generic; using System.Linq; using System.Security.Cryptography; using System.Text;` satırlarıyla başlar.
  - Şablondaki ```csharp bloğu bu beş satırla başlıyor.
  - VERİTABANI YASAĞI: SqlConnection, SqlCommand, System.Data.SqlClient ve Microsoft.Data.SqlClient ASLA kullanılmaz. Veri yalnızca bellek içi `List<T>`'de tutulur; SQL yalnızca ayrı ```sql bloğunda şemadır.
  - PBKDF2 kuralı ve "en fazla 4 varlık" korundu.
- **2. deneme geri bildirimi.** `QualityPipeline.BuildFixInput` içinde, BuildValidator'ın hata listesinin hemen arkasına Türkçe `[İPUCU]` satırları ekleniyor:
  - CS1069, ya da SqlConnection/SqlCommand/SqlClient adı geçen CS0246/CS0103/CS0234 → "SqlConnection kullanma, bellek içi List kullan …"
  - Rfc2898DeriveBytes/RandomNumberGenerator/HashAlgorithmName/CryptographicOperations adı geçen CS0246/CS0103/CS0234 → "dosyanın en üstüne using System.Security.Cryptography; ekle …"
  - Diğer CS0246 → genel ipucu (türü tanımla ya da BCL using'i ekle; NuGet yok).
  - İlgisiz hatalarda (ör. CS0103 CombineHashAndPassword) ipucu eklenmiyor.
  - Eşleştirme tür adlarına göre yapılıyor, bu yüzden Roslyn mesajı Türkçe olsa da çalışıyor.
- **Değişmeyenler:** BuildValidator (hata raporu dahil), SAST kuralları, `SecurityGate.Decide`, FileGenerator, derleme kapısı, maxAttempts (2), timeout (300 sn).
- **Testler.** ForemanTests'e SR-8…SR-13 eklendi; mevcut 155 test değişmedi.
  - SR-8: prompt kuralları.
  - SR-9: gerçek validator ile CS1069 → ipucu, 2. deneme PASS.
  - SR-10: eksik kripto using → ipucu, 2. deneme PASS.
  - SR-11: ilgisiz hata → ipucu yok, fail-closed ve dosya yazılmaz.
  - SR-12: ipucu seçimi.
  - SR-13: beş using ile başlayan kod tanısız derlenir.
- **Kırmızı kontrol.** Prompt değişikliği ve ipucu ekleme geri alınınca SR-8, SR-9 ve SR-10 kalıyor (158/161).
- **Sonuç (bu ortamda).** ForemanTests 161/161, ForemanAppTests 86/86. Gerçek modelin bu kurallara uyup uymadığı ölçülmedi; Windows'ta canlı çalıştırmayla doğrulanmalı.
- **Sürüm.** `Program.cs` SHA-256 değeri 8620370e… → 10432270… oldu; `CoreInfo` ve V-1/P-7 güncellendi.

## 0c. Gerçek model düzeltmesi: eksik ```sql bloğu (Windows, Llama 3.2 3B)

- **Sorun.** Developer yalnızca ```csharp bloğu üretti. SAST taraması "SQL kod bloğu yok" uyarısıyla kısmi kaldı. Döngü her kısmi taramada deneme sayısına bakmadan durduğu için 2. deneme hiç başlamadı (1/2, ERROR).
- **Döngü düzeltmesi (dar kapsam).** Yeni dal yalnızca şu durumda devreye giriyor: kısmi taramanın TEK nedeni eksik ```csharp ve/veya ```sql bloğu ve deneme hakkı var.
  - Denemenin kaydı yine `SecurityGate.Decide` ile ERROR olarak yazılıyor.
  - 2. denemenin girdisi: "[EKSİK KOD BLOĞU] Yanıtında ```sql kod bloğu eksik; mutlaka hem ```csharp hem de ```sql kod bloğu üret." + mevcut `BuildFixInput` (SAST engelleyici bulguları, parola yönergesi) + özgün görev ve plan.
  - Son denemede ve kısmi taramanın diğer nedenlerinde (kapanmamış kod çiti, tanınmayan dil, hiç blok olmaması) eski fail-closed davranış korunuyor; dosya yazılmıyor.
- **Developer prompt'u.** "ÇIKTI (ZORUNLU ŞABLON)": iki blok zorunlu, önce C# sonra SQL, örnek şablonla. Diğer kurallar değişmedi.
- **Değişmeyenler:** SAST kuralları, BuildValidator, `SecurityGate.Decide`, FileGenerator, maxAttempts ve timeout.
- **Testler:**
  - ForemanTests: 148 mevcut test değişmedi, SR-1…SR-7 eklendi (155).
  - ForemanAppTests: H-8 (eksik SQL → PASS) ve H-9 (iki denemede eksik → ERROR) eklendi; Main ve orkestratör karşılaştırmalı (86).
  - Eski çekirdekle SR-1/2/3/6/7 kalıyor, SR-4/5 (eski davranış) geçiyor.
- **Sürüm.** `Program.cs` SHA-256 değeri 8620370e… oldu; `CoreInfo` ve V-1/P-7 güncellendi.

## 0b. Windows düzeltmesi 2: Normalizer #9 (Windows'ta 147/148)

- **Kök neden.** `SecurityReportNormalizer.Normalize` bütçeyi satır başına 1 karakterlik satır sonuyla hesaplıyor, ama satırları `AppendLine` ile birleştiriyordu. Windows'ta `AppendLine` iki karakter (`\r\n`) ekliyor. Sonuç 4000'i aşınca son güvence metni sondan kesiyor ve en sondaki bulgu satırı kayboluyordu.
- **Kanıt.** Linux'ta yalnızca bu 3 çağrı `\r\n` yapılınca aynı test aynı mesajla kaldı.
- **Düzeltme.** 3 satır: `sb.AppendLine(x)` → `sb.Append(x).Append('\n')`. Sınır, bütçe, bulgu önceliği ve test aynı kaldı.
- **Zorunlu yan etki.** `Program.cs` SHA-256 değeri 3e1c3135… → 5acc0b0f… oldu. `CoreInfo.ExpectedProgramSha256` ve V-1/P-7 testlerindeki sürüm metni bu yeni değere güncellendi.

## 0. Windows düzeltmesi 1 (ilk Windows çalıştırması: ForemanAppTests 27/79)

- **Kök neden.** `OutputDirectoryPolicy`, çıktı klasörünün kendisinde ve tüm üst klasörlerinde `*.csproj`, `*.sln`, `*.slnx`, `*.vbproj` veya `*.fsproj` arar. Testlerin geçici klasörü `%TEMP%` = `%USERPROFILE%\AppData\Local\Temp` altındaydı. kullanıcı klasörünün (`%USERPROFILE%`) kökündeki bir proje/çözüm dosyası bu yüzden 63 test çağrısının hepsini reddetti.
- **Yeniden üretim.** Bu ortamda geçici klasörün üstüne tek bir `.csproj` koyarak 26/79 elde edildi (Windows'ta 27/79). 53 hatanın her biri tek tek incelendi; hepsi aynı zincirin sonucu. Bir testlik fark Windows çıktısı olmadan açıklanamadı.
- **Kural gevşetilmedi.** Yalnızca ret mesajına engelleyen dosyanın adı eklendi.
- **Testler:**
  - Test kökü, aynı kuralla doğrulanarak seçiliyor: `FOREMAN_TEST_TMP` → `%TEMP%` → Ortak Belgeler → ProgramData.
  - Her test kendi benzersiz alt klasörünü kullanıyor; kök test sonunda siliniyor.
  - Geçerli kök yoksa ENV-0 tek ve açık bir hatayla durduruyor.
- **Atlama kaldırıldı.** H testleri port yerine çekirdeğin HttpClient'ına süreç içinde takılan sahte işleyiciyi kullanıyor (yalnızca test kodu; yansıma ile). Doğrulama: 1234 portunda istekleri kaydeden bir sunucu açıkken 84/84 geçti ve o sunucuya 0 istek gitti.
- **Varsayılan klasör.** `Belgeler\ProjectForeman\Çıktılar`. Kurala takılırsa ilk geçerli aday (`%PUBLIC%\Documents\ProjectForeman\Çıktılar`) seçiliyor ve kullanıcıya nedeni gösteriliyor. Hiçbiri geçmezse görev başlatılamıyor.
- **Yeni testler:** ENV-0 ve CK-1…CK-4. ForemanAppTests 84 teste çıktı.
- **Windows'ta henüz doğrulanmadı.**



**Durum:** Aşama 1–6 kodlandı ve bu ortamda doğrulanabildiği kadar doğrulandı. **Aşama 7 (Windows'ta derleme ve gerçek model testi) yapılmadı.** Windows'ta doğrulanana kadar hiçbir arayüz özelliği "tamamlandı" sayılmamalıdır.

## 1. Değişmeyenler

| Dosya | SHA-256 | Durum |
|---|---|---|
| ProjectForeman/Program.cs | 079a6b1a… | normalizer + eksik blokta yeniden deneme + using/SqlClient kuralları + hafıza/kod bloğu ayıklama ve bağlamlı 2. deneme (yukarıda) |
| ForemanTests/TestRunner.cs | 272f245b… | 148 özgün test aynı; SR-1…SR-13, QM-1…QM-8 eklendi (169); gerçek çıktılar RealModelFixtures.cs |
| ProjectForeman.csproj, ForemanTests.csproj | — | review kopyasında aynı. Pakette yalnızca HintPath → PackageReference |

- Main, SecurityGate, BuildValidator, SAST, FileGenerator, timeout (300 sn), maxAttempts (2) ve denetim raporu yapısına dokunulmadı. Yeni ajan eklenmedi.
- ForemanTests her aşamadan sonra temiz derlemeyle çalıştırıldı ve her seferinde **148/148** geçti.

## 2. Mimari

```
ProjectForeman (çekirdek, Exe) ← ProjectReference ← ProjectForeman.App (net8.0) ← ProjectReference ← ProjectForeman.WinForms (net8.0-windows)
                                                       ↑
                                                ForemanAppTests
```

- **ProjectReference kullanıldı, `Compile Include` değil.** `GateDecision`'ın `internal` kurucusuna App ve arayüzden erişilemez. Bu katmanda bir kapı kararı üretmeye çalışan kod **derlenmiyor** (CS1729, denendi).
- **Orkestratör (`ForemanOrchestrator`), Main'in 1–5. adımlarının kopyasıdır; Main değiştirilmedi.** Main'den bilinçli farklar:
  - "exit" ve ayraç gibi konsol döngüsüne özgü satırlar yazılmaz.
  - Çıktı klasörü açıkça verilir ve denetlenir.
  - Aynı anda tek çalıştırma yapılabilir.
  - Beklenmeyen bir istisna programı kapatmaz.
- **Canlı durum, gerçek çağrılardan gelir.**
  - Ajanlar, SAST ve BuildValidator bir gözlemciyle sarılır. Gözlemci girdiyi ve çıktıyı değiştirmez; yeni bir ajan değildir.
  - Kapı kararı yalnızca işlem sonunda, çekirdeğin kaydından gösterilir.
- **Arayüz yalnızca bağımsız görünüm modelleri alır.** Çekirdek türlerinden dönüşüm App'teki sunucularda yapılır ve test edilir.

## 3. Ekranlar

| Ekran | Kaynak | Not |
|---|---|---|
| Genel Bakış | `run_history.jsonl` (yalnızca bu arayüzün kayıtları) | Kayıt yoksa "—"; pipeline şeması sabit (veri değil) |
| Yeni Görev | `TaskPresenter` | Çalıştırma koşulları salt okunur; iptal düğmesi yok |
| Ajan Akışı | `StepObserver` olayları + `AttemptRecord` | Kapı canlı gösterilmez; ham günlük salt okunur |
| C# Çıktısı / SQL Şeması | `PublishResult` + diskteki `Generated_*` | "Onaylı" yalnızca PASS + yazıldıysa; onaysız kodda kırmızı şerit; kaydetme düğmesi yok |
| Derleme Doğrulama | `BuildValidationResult` | Tanılar ve kod açıklamaları; kaydı yoksa "Çalışmadı" |
| Güvenlik Denetimi | `ScanResult`, `GateDecision`, `Security_Audit_Report.md` | Kod parçaları çekirdeğin AuditRedactor'ı ile maskelenir; rapor yalnızca okunur |
| Ayarlar | `CoreInfo` | Yalnızca çıktı klasörü değiştirilebilir |

## 4. Doğrulama (bu ortam)

1. **ForemanAppTests: 86/86** (bu ortamda; atlama mekanizması yok).
   - **Mimari:** kapıyı atlatan çağrı yok; dosyalara yalnızca izinli yerlerden yazılıyor; WinForms çekirdeğe doğrudan bağlanmıyor; iptal düğmesi yok.
   - **Eşdeğerlik (3 düzey):**
     - çağrı sırası ve tam girdiler
     - `AttemptRecord` alanları (doğrudan çekirdek çağrısıyla 7 senaryoda karşılaştırma)
     - gerçek Main ile süreç düzeyinde karşılaştırma (sahte LM sunucusu, 6 senaryo): model istek gövdeleri, konsol çıktısı ve dosyalar aynı
   - **Sunucular:**
     - Kapı satırı, çalışan bir sürecin hiçbir ara noktasında sonuç göstermiyor.
     - Onaylı kod diskteki dosyayla aynı.
     - Kod ve gerekçe katalogları çekirdekle iki yönlü eşleşiyor.
     - Denetim raporu okunduktan sonra baytları değişmiyor.
   - **Uçtan uca (H-7):** `RunCoordinator` → orkestratör → bütün ekran modelleri, gerçek ajanlar ve sahte sunucu ile çalıştırıldı.
2. **Mutasyon:** orkestratöre kasıtlı olarak eklenen 14 bozulmanın 14'ü yakalandı (`kanitlar/mutasyon.txt`).
3. **Mono WinForms API kontrolü: 0 hata, 0 uyarı.**
   - WinForms kaynakları Mono'nun WinForms kütüphanesine (≈ .NET Framework 4.x API) karşı derlendi.
   - Bu yöntemin yanlış API'yi gerçekten yakaladığı kasıtlı bir hatayla doğrulandı.
   - **Gerçek .NET 8 derlemesinin yerini tutmaz.**
4. **Mono + Xvfb önizlemesi:** ekranlar örnek görünüm modelleriyle çizildi (`kanitlar/onizleme`).
5. **Paket doğrulaması:** bu klasörün kopyası derlendi. Sonuç: 148/148 ve 79/79 (yalnızca kopyada, iki csproj yerel DLL yollu sürümle değiştirilerek).

## 5. Geliştirme sırasında bulunan ve düzeltilen sorunlar

1. **Reviewer'ın ham çıktısı kayboluyordu.** Çekirdek bu çıktıyı `(reviewer as ReviewerAgent)?.LastRawOutput` ile alıyor; ilk yazdığım gözlemci türü gizlediği için denetim raporuna normalize karar yazılıyordu. Süreç düzeyi test bunu yakaladı. Gözlemci artık `ReviewerAgent`'tan türüyor.
2. **Kenar çubuğu açılışta çöküyordu.** Kurucudaki `Controls.Add`, henüz oluşturulmamış bir alanla yerleşimi tetikliyordu (NullReferenceException). Önizleme bunu yakaladı.
3. **`ConsoleCapture.WriteLine` atomik değildi.** Paralel yazımda satırlar birbirine karışıyordu.
4. **Ortalama süre yanlış hesaplanıyordu.** Süreler 0,1 sn'ye yuvarlandığı için kısa çalıştırmalar ortalamaya girmiyordu.
5. **Test açıkları (negatif kontrollerle bulundu):**
   - tam ad alanıyla yazılmış yazma çağrısı (`new System.IO.FileStream`)
   - ad alanı önekli düğme kurucusu
   - Türkçe "İ" harfi
   - `RichTextBox.AppendText` yanlış pozitifi
6. **Görsel kusurlar:** renklendirmenin gizli ekranda kaybolması, tablo satır yüksekliği, kırpılan kartlar.
7. **Benim hatam:** ilk mutasyon turunda M9 bozulması depo köküne iki `Generated_*` dosyası bıraktı. Dosyalar silindi; testler artık geçici bir klasörde çalışıyor ve Z-1 testi depoda üretilmiş dosya kalmadığını doğruluyor.

## 6. Kararınıza bırakılanlar

1. **Onaylanmamış kodun kopyalanması.** Şu an kopyalanabiliyor; panoya giden metnin başına `// ONAYLANMAMIŞ KOD …` satırları ekleniyor. Hiç kopyalanmaması istenirse bu küçük bir değişiklik.
2. **AuditRedactor sınırı (çekirdek).** `AdminPassword` ve `dbSifre` gibi birleşik adlardaki değerler denetim raporunda açık kalıyor. Düzeltmesi ayrı bir çekirdek değişikliği olur.
3. **Oturum içi ProjectMemory birikimi.** Davranış konsolla aynı. İstenirse arayüze "yeni oturum" seçeneği eklenebilir, ancak bu pipeline davranışını değiştirir.

## 7. Doğrulanmayanlar (Aşama 7)

- .NET 8 WinForms derlemesi
- Windows'ta görünüm: DWM koyu başlık çubuğu, yazı tipleri, yüksek DPI
- `Progress<T>` olaylarının arayüz iş parçacığına gerçek aktarımı
- Klasör seçme ve kaydetme pencereleri, pano
- Gerçek Llama 3.2 3B ile uçtan uca çalıştırma

Adımlar ve kontrol listesi için `BENIOKU_WINDOWS.md` dosyasına bakın.
