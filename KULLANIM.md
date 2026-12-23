# JournalScanner Kullanım Kılavuzu

Bu kılavuz, bilgisayarlardan pek anlamayan biri için yazıldı. Baştan sona okumanız 10 dakikanızı alır; sonunda programı rahatça kullanabilirsiniz.

---

## 1. JournalScanner nedir?

JournalScanner, bir bilgisayarda **Minecraft hilesi olup olmadığını** kontrol eden bir programdır.

Hile dosyaları genelde adını değiştirerek ya da başka dosyaların içine saklanarak gizlenir. JournalScanner dosyaların **adına değil, içine** bakar. Yani `hile.jar` dosyasının adı `ödev.txt` yapılmış olsa bile içeriğinden tanır.

Program **sadece okur**. Hiçbir dosyayı silmez, değiştirmez, internete bir şey göndermez.

---

## 2. Programı indirmek

1. [Releases](../../releases) sayfasını açın.
2. En üstteki sürümde **`JournalScanner.exe`** dosyasına tıklayıp indirin.

Kurulum yoktur. İndirdiğiniz tek dosya programın kendisidir.

### İndirdiğim dosya gerçekten doğru dosya mı?

Release sayfasında her sürümün altında bir **SHA-256** kodu ve bir **VirusTotal** bağlantısı vardır.

- **SHA-256**, dosyanın parmak izi gibidir. Dosyanın bir harfi bile değişse bu kod tamamen değişir. Kontrol etmek isterseniz, dosyanın bulunduğu klasörde boş bir yere Shift + sağ tık yapıp "PowerShell penceresini burada açın" seçin ve şunu yazın:

  ```
  Get-FileHash JournalScanner.exe
  ```

  Çıkan kod, Release sayfasındaki kodla aynıysa dosya doğrudur.

- **VirusTotal** bağlantısı, dosyanın 70'ten fazla antivirüs programıyla taranmış sonucunu gösterir.

---

## 3. Programı açmak

1. `JournalScanner.exe` dosyasına **sağ tıklayın**.
2. **"Yönetici olarak çalıştır"** seçin.
3. "Bu uygulamanın cihazınızda değişiklik yapmasına izin vermek istiyor musunuz?" sorusuna **Evet** deyin.

**Neden yönetici izni?** Çalışan programların belleğine, Windows'un olay kayıtlarına ve diskin tamamına bakabilmek için gerekir. İzin vermezseniz program yine açılır ama bazı taramalar eksik kalır; sol alttaki sarı **"Yönetici izni yok"** yazısı bunu hatırlatır.

**"Windows bilgisayarınızı korudu" uyarısı çıkarsa:** Bu, programın yeni olduğu ve dijital imzası olmadığı içindir. **"Ek bilgi"** yazısına, sonra **"Yine de çalıştır"** düğmesine tıklayın.

---

## 4. Ekranı tanıyalım

- **Sol menü:** Tarama türleri. Her birinin yanında küçük bir durum etiketi vardır: taranmadı, taranıyor, temiz ya da kaç bulgu çıktığı.
- **Üst şerit:** Genel karar ve toplam sayılar (Toplam, Kesin, Yasaklı, Şüpheli, Temiz).
- **Orta alan:** Seçtiğiniz taramanın sonuç listesi.
- **Alt panel (Kanıt / Ayrıntı):** Listeden bir satıra tıkladığınızda o dosyanın neden işaretlendiğini burada okursunuz.
- **En alt şerit:** O an ne yapıldığı ve ilerleme çubuğu.

---

## 5. Tarama yapmak

Program açılınca **kendiliğinden tarama başlatmaz**. İki seçeneğiniz var:

### Her şeyi taramak (önerilen)

Sol alttaki **"Tüm taramaları başlat"** düğmesine basın. Bütün taramalar aynı anda başlar.

### Sadece bir şeyi taramak

Sol menüden bir kategori seçin (örneğin **Mod Taraması**) ve sayfanın üstündeki **"Tara"** düğmesine basın. Sadece o kategori taranır. Daha önce taradıysanız düğme **"Yeniden tara"** olur.

### İpuçları

- **Oyun açıkken tarayın.** Aktif Client, DLL ve String Scanner taramaları çalışan oyuna bakar. Oyun kapalıysa bu taramalar bir şey bulamaz.
- **Sonuçlar bekletmez.** Bir şey bulunduğu anda listede görünür; taramanın bitmesini beklemeniz gerekmez.
- **Genel Tarama (eski adı: Disk Taraması) uzun sürebilir.** Diskteki her dosyanın içine baktığı için, dosya sayısına göre birkaç dakikadan yarım saate kadar sürebilir. Ekranda kaç dosya tarandığı ve **tahmini kalan süre** yazar. İsterseniz **"Durdur"** ile kesebilirsiniz. Daha kısa bir tarama için **"Hızlı (kullanıcı klasörleri)"** seçeneğini kullanın.

---

## 6. Kararlar ne anlama geliyor?

| Karar | Renk | Anlamı |
|---|---|---|
| **Kesin hile** | Kırmızı | Dosyanın hile olduğu kanıtlandı: bilinen bir hile programının kodu, hile modül adları, oyuna kod sokan yükleyici ya da en az iki bağımsız kanıt bir arada (örneğin hile davranışı + kod gizleme). |
| **Yasaklı işlev** | Turuncu | Tam bir hile istemcisi değil ama sunucuda yasak bir özellik içeriyor (örneğin otomatik tıklama). |
| **Şüpheli** | Sarı | Kesin değil. Elle bakmak gerekir. |
| **Temiz** | Yeşil | Sorun bulunmadı. |
| **Bilgi** | Gri | Hile kararı değil, sadece bilgi (örneğin takılı bir USB cihazı). |

Bulgular yalnızca **işleve** göre adlandırılır (ne yaptığı: geri tepme kaldırma, otomatik vuruş, enjeksiyon ...). Ayrıca "Private" gibi bir etiket / bulgu eklenmez.

**Önemli:** "Şüpheli" bir sonuç, tek başına birinin hile kullandığı anlamına gelmez. Alt paneldeki açıklamayı okuyup karar verin.

**Kesinlik kuralı:** Program, bir dosya hakkında emin olmadan "Kesin hile" demez. Masum bir açıklaması olmayan işlevler (çevredeki oyunculara otomatik saldırı, nişana girene otomatik vuruş, otomatik kristal patlatma) tek başına **Kesin hile**dir. Menzil, geri tepme, yavaşlamama gibi davranışlar meşru modlarda da görülebilir; böyle tek bir işaret **Bilgi** olarak yazılır ve hile sayılmaz. **Şüpheli** için aynı dosyada birbirinden bağımsız en az iki işaret (ya da bütün işi o davranış olan küçük bir mod) gerekir.

**Seviye, sebep ve durum:** Dosya ayrıntısında ve kaydedilen raporda her dosya için şu satırlar yazar:

- **Seviye:** Kesin hile, Hile izi, Kurala bağlı, Şüpheli, Bilgi ya da Temiz. "Kurala bağlı", tablodaki **Yasaklı işlev** ile aynı şeydir. "Hile izi", içeriği hile olduğu kanıtlanan ama silinmiş ya da kapatılmış dosyadır; yalnızca dosya adına bakılarak verilmez.
- **Sebep:** Kararın tek cümlelik nedeni ("Kesin hile, çünkü kodunda nişan alınan rakibe otomatik vuruş (TriggerBot) var.").
- **Durum:** Dosya mods klasöründe açık mı, kapatılmış mı, silinmiş mi, başka yerde mi.
- **Etiket:** "İncelenemedi" (dosya açılamadı ya da bir kısmı okunamadı; temiz demek değildir) ve "İz silinmiş". Bunlar seviye değildir.

**Doğrulama (sınıfın tamamı okunur):** Oyuncu eylemi sayılan bir kod bulunduğunda (elytra kalkışı, zıplama, bakış çevirme, uçma yetkisi, adım yüksekliği gibi) program yalnızca o çağrıya bakmaz. Bulgunun geçtiği sınıfın bytecode'u baştan sona okunur ve çağrının **kim üzerinde** ve **hangi bağlamda** yapıldığı çıkarılır:
- Oyuncunun kendisi (`MinecraftClient.player`) ya da oyuncu sınıfına uygulanan mixin üzerindeyse eylem gerçektir; bulgunun altında `doğrulama: OYUNCUNUN KENDİSİ üzerinde ...` satırı yazar.
- Kodla oluşturulmuş bir önizleme / kozmetik modeli (`new ...`), modun kendi sahte varlık sınıfı ya da çizim (render) kodunda ekranda çizilen model üzerindeyse eylem değildir; bulgu sayılmaz ve dosyanın notlarında `Doğrulama: ...` satırı nedenini yazar.
- Sınıf ayrıştırılamıyorsa ya da üye başka yoldan (yöntem tutamacı / yansıma) da kullanılıyorsa hiçbir eşleşme düşürülmez; tarama gücü azalmaz.
- Mixin ile bildirilen ama moddan hiç çağrılmayan erişimciler (@Accessor / @Invoker) tek başına kanıt sayılmaz.
- **Gömülü kütüphane kodu:** Birçok mod Javassist, ByteBuddy gibi kütüphaneleri kendi paketinin içine gömer (ör. KubeJS Offline: `pie/ilikepiefoo/kubejsoffline/javassist/...`). Bu kütüphanelerde Attach API / Instrumentation kullanan yardımcı sınıflar bulunur (Javassist `HotSwapAgent`). Program, modun giriş noktalarından (mod ana sınıfı, mixin'ler, olay dinleyicileri, mod tanımı / manifest / servis dosyaları, yansıma ile adı geçen sınıflar) başlayıp sınıf başvurularını izleyerek hangi sınıflara erişilebildiğini çıkarır. Hiçbir yerden çağrılmayan kütüphane yardımcısındaki Attach kodu "oyuna kod enjekte eden yükleyici" kanıtı sayılmaz; notta yazar. Mod bu kodu kendisi çağırıyorsa, kod şifreli / gizliyse ya da sınıflar okunamıyorsa bu ayıklama yapılmaz ve bulgu korunur.
- **Geri tepme iki ayrı bulgudur:** **Geri tepme kaldırma (Velocity / Anti-Knockback)** vuruş, ok ve itilmeden gelen hareket paketini (`onEntityVelocityUpdate`) değiştiren kod içindir. **Patlama geri tepmesini kaldırma (Anti-Explosion Knockback)** TNT, end kristali ve respawn anchor patlamasının itme paketini (`onExplosion`) değiştiren kod içindir. Bulgunun altında hangi paketin değiştirildiği yazar.
- **Gözlem kancası eylem değildir:** `@Inject(cancellable = true)` ile pakete kancalanan bir metodun gövdesi baştan sona okunur. Gövdede iptal (`cancel()` / `setReturnValue`) yoksa ve iptal nesnesi başka bir yere de aktarılmıyorsa kanca yalnızca gözlemdir (ör. istemcinin vuruş efekti, istatistik); bulgu sayılmaz, notta `yalnızca gözlem` yazar. Gövde iptal ediyorsa ya da okunamıyorsa bulgu korunur.
- **Profil / izleme agent'ı:** Bazı istemciler (ör. Dawn / Feather) içine performans ölçme aracı (Java agent) koyar. Agent'ın tüm sınıfları, gömülü yerel kütüphaneleri ve hedef listeleri okunur. Agent Minecraft'ın hiçbir sınıfını / üyesini hedeflemiyorsa (Minecraft başvurusu, eşleme adı yok; hedef listelerinde Minecraft tipi yalnızca metot imzasında geçiyor), dizge adıyla yansıma yapmıyorsa, kod gizlemiyor / indirmiyor / bellekte tanımlamıyorsa ve yalnızca kendi içindeki jar'ı yüklüyorsa genel araçtır; bulgu sayılmaz, notta yazar. Bunlardan biri bile tutmazsa agent bulgusu korunur.
- **Gecikme telafisi (tahmin):** Bazı istemciler (ör. Dawn) kendi kristal / anchor / mace / rüzgâr şarjı patlamasının ve fişeğin etkisini sunucuyu beklemeden önceden uygular, sonra sunucudan gelen AYNI olayı ikinci kez uygulamamak için o paketi iptal eder. Program iptalin bağlı olduğu kontrolü baştan sona okur: iptal yalnızca modun yerel tahmin kuyruğundaki birebir eşleşen kaydı tüketince oluyorsa (aynı konum / güç, çok küçük tolerans) ve itmeyi oyuncuya modun kendisi uyguluyorsa bu geri tepme kaldırma değildir; notta yazar. Düz bir aç / kapa ayarıyla iptal eden kod **Geri tepme kaldırma** bulgusu verir.
- **Sunucu izni:** Bir değişiklik (ör. Animatium'un eski 1.8 vuruş kutusu payı) yalnızca sunucu, modun özel paketiyle o özelliği açtığında (ya da tek oyunculu modda) çalışıyorsa sunucunun izin verdiği bir ayardır; bulgu sayılmaz. Özellik listesi kodda başka bir yerden (tuş / ayar) doldurulabiliyorsa bulgu korunur.
- **Gölge / tahmin oyuncusu:** Kod bir eylemi (elytra kalkışı, zıplama, can) oyuncunun kendisine değil, modun kendi oluşturduğu sunucu tarafı oyuncu nesnesine (ServerPlayerEntity) uyguluyorsa eylem değildir. Başka bir varlığa yalnızca yerel oyuncunun kendi (değişmemiş) değerini yansıtan kod (ör. `isClimbing` sonucunu kopyalama) da fizik değişikliği sayılmaz.
- **Gözlemci kanca:** Elytra kalkış metodunun SONUNDA çalışan, iptal edemeyen kanca kalkışa müdahale edemez; bulgu sayılmaz. Yalnızca "süzülebilir mi" kontrolünü okumak (`canGlide`) da müdahale değildir; kontrolün sonucunu değiştiren kod bulgu verir.
- **Fişek:** Elytra + fişek bulgusu için ya blok kullanma yolunun değiştirilmesi (bloğa tıklamayı boost'a çevirme, ör. Firework Fixed) ya da fişeğin KODLA kullanılması / ele alınması (eşya kullanmayı başlatma, hotbar seçimi, slot takası, tuş ataması) gerekir. Oyuncunun kendi fişek kullanımını yalnızca işleyen kod bu değildir.
- **Kendi sürecine bağlanan mod:** Oyunun mod yükleyicisiyle yüklenen (mod listesinde görünen) bir mod, Attach API ile yalnızca oyunun KENDİ sürecine bağlanıyorsa (ör. Dawn'ın "canlı mod" özelliği) bu dışarıdan enjeksiyon değildir. Başka Java süreçlerini arıyorsa, bağlanan kod internetten veri alıyor / şifre çözüyorsa ya da kod gizliyorsa **enjektör** bulgusu korunur.
- **Windows / imzalı yerel dosyalar:** Yerel (DLL / EXE) dosyada KESİN bulgu için elle tutulur kanıt gerekir: bilinen hile kimliği (aynı dosya, hile yükleyicisinin sürüm bilgisi, hile ailesinin kod imzası) ya da gerçek Java / Minecraft bağlantısı + hile işlevi. Büyük programların kodunda tesadüfen geçen bir sayı (ör. JVMTI sürüm sabiti), JVM'e giriş yolu (jvm.dll, JNI_GetCreatedJavaVMs, Agent_OnLoad ...) yoksa kanıt sayılmaz (wmp.dll, windows.storage.dll yanlış bulgusu böyle kapandı). Ayrıca Windows'ta Microsoft gibi güvenilir bir yayıncının GEÇERLİ imzasını (Authenticode / katalog) taşıyan dosya, bilinen hile kimliği yoksa işaretlenmez: imza içeriğin değiştirilmediğini kanıtlar.
- **Hile tarayıcıları:** Birbirine rakip birçok hile ailesinin adını / sınıf yolunu imza olarak taşıyan, yalnızca okuyan (süreç listeleme / bellek okuma) bir EXE hile değil tespit aracıdır (ör. ekran paylaşımı tarayıcıları). JVM'e bağlanan, belleğe yazan, kod enjekte eden, girdi taklit eden ya da içinde Java yükü olan program bu sayılmaz.

**Açıklamaları okumak:** Her dosyanın en üstünde **Özet** satırı kararı tek cümlede anlatır. Her bulgunun altında önce **Kısaca** (herkesin anlayacağı açıklama), sonra **Ne yapıyor** (teknik ayrıntı) ve kodun neresinde bulunduğu yazar.

---

## 7. Her tarama ne yapar?

- **Mod Taraması:** Minecraft'ın `mods` klasörlerindeki dosyaları inceler. Karartılmış (obfuscated) modlarda şifreli metinler güvenli sanal makinede çözülüp taramaya katılır; kod inceleme ekranındaki çözme gücü taramada da kullanılır. Prism, MultiMC, CurseForge, Modrinth, Lunar, Feather, Badlion gibi başlatıcıların klasörlerini kendisi bulur.
- **Genel Tarama (eski adı: Disk Taraması):** Bütün diskte gizlenmiş hile dosyası arar. Adı değiştirilmiş, arşivin (zip, rar, 7z...) içine konmuş ya da başka bir dosyanın içine gömülmüş olsa da bulur. Dosya taraması bitince **Bütünlük Analizi** çalışır (listede `[Kütüphane bütünlüğü]`, `[Java (JRE) bütünlüğü]` ... satırları):
  - **Oyun kütüphaneleri:** Minecraft / Fabric / Forge kütüphaneleri ve oyun jar'ı, başlatıcının sürüm dosyasındaki **SHA1** ile karşılaştırılır. Tutmayan dosya "Değiştirilmiş oyun dosyası" olur: içeriğinde hile varsa içeriğin kararı (KESİN / YASAKLI), yoksa ŞÜPHELİ. Yalnızca beklenenden küçük ve açılamayan dosya "yarım inmiş" (BİLGİ) sayılır; içerik her durumda önce taranır.
  - **Native DLL'ler:** Oyunun çıkardığı `glfw.dll`, `lwjgl.dll`, `OpenAL.dll` ... oyunun kendi native jar'larındaki orijinallerle karşılaştırılır. Aynı klasördeki diğer DLL'ler birebir orijinalken biri farklıysa ŞÜPHELİ, içeriği hileyse KESİN.
  - **Java (JRE):** Başlatıcının Java'sı kendi dosya listesiyle (SHA1) doğrulanır; değiştirilmiş ya da kurulumdan sonra eklenmiş DLL / jar yakalanır. Dosya listesi olmayan Java'da imzasız ve sonradan değişmiş dosyaya bakılır. `JAVA_TOOL_OPTIONS` / `_JAVA_OPTIONS` / `JDK_JAVA_OPTIONS` ile tüm Java programlarına eklenen ajanlar ve başlatıcı profillerindeki `-javaagent` / `-Xbootclasspath` argümanlarının içeriği taranır; ajan dosyası tarama öncesi silinmişse ŞÜPHELİ.
  - **Java çökme kayıtları (`hs_err_pid*.log`):** Çökme anında oyunda yüklü olan ajanlar ve DLL'ler okunur; hâlâ duranların içeriği taranır, silinmiş olanlar listelenir.
  - **Adı değiştirilmiş Java:** Minecraft `java.exe` / `javaw.exe` olmayan bir süreçte ya da adı değiştirilmiş bir Java motoruyla çalışıyorsa yakalanır. Java motoru **adından değil** `JNI_CreateJavaVM` dışa aktarımından tanınır; Minecraft da LWJGL yerel kodundan. İmzasız program ŞÜPHELİ, imzalı başlatıcı BİLGİ. DLL / String Scanner da bu süreçleri artık hedef alır.
  - **Minecraft'a bağlı programlar (harici hile / enjektör):** Oyun açıkken, Minecraft'ın belleğine **okuma, yazma ya da iş parçacığı oluşturma (enjeksiyon)** hakkıyla bağlanmış diğer programlar Windows'un tutamaç tablosundan bulunur (adı değiştirilmiş Java dahil). Programın **içeriği** hile ise KESİN, yasaklı işlevse YASAKLI; program çalışırken **kendi dosyasını silmişse** ŞÜPHELİ; imzasız ama içeriği temizse BİLGİ. İmzalı programlar (Discord, OBS, Medal, antivirüs ...), Windows'un imzalı sistem süreçleri ve Minecraft'ı başlatan başlatıcı satır açmaz, yalnızca sayılır. Aynı bulgular DLL / Yerel Modül taramasında da gösterilir.
  - **Çekirdek sürücüleri:** Hiç imzası olmayan yüklü sürücü, test imzası modu / sürücü imza denetiminin kapatılması ve kullanıcı klasöründen imzasız sürücü kurulumu ŞÜPHELİ. Kötüye kullanılabilen bilinen sürücüler (dosyanın **içindeki** özgün addan tanınır) ve CPU-Z / HWiNFO gibi araçların geçici sürücüleri yalnızca BİLGİ.
  - **Derin analiz (yönetici gerekir):**
    - **Silinmiş dosya kurtarma:** Disk doğrudan okunur ($MFT). Silinmiş jar / DLL / EXE / arşivin diskteki alanı hâlâ boşsa (üzerine yazılmamışsa) dosya birebir kurtarılıp içeriği taranır; hileyse KESİN. Üzerine yazılmışsa kurtarılmaz (yanlış içerik riski yok). Silinme zamanı USN günlüğünden yazılır.
    - **Dosya içine gizlenmiş akış (ADS):** NTFS'te bir dosyanın (ya da klasörün) içine görünmez ek akış (`not.txt:hile.jar` gibi) eklenebilir; Gezgin'de görünmez, dosya boyutunu da değiştirmez. Disk doğrudan okunup (MFT) bu akışlar bulunur, içinde program / arşiv olanların içeriği taranır: hile ise KESİN; içeriğinde Windows programı, Java sınıfı ya da sınıf taşıyan jar varsa (meşru programlar kodu böyle saklamaz) ŞÜPHELİ. İndirme kaynağı (`Zone.Identifier`) gibi metin akışları ve Windows'un sıkıştırma akışı (yalnızca dosya gerçekten sıkıştırılmışsa) atlanır.
    - **Gizlenmiş dosya:** Diskte (MFT'de) olup Windows'un göstermediği ya da normal yolla açılamayan adla ("hile.jar." gibi) saklanan dosyalar ŞÜPHELİ, içeriği hileyse KESİN.
    - **AmCache:** Windows'un kilitli tuttuğu Amcache.hve diskten okunur. Çalışmış her programın SHA1'i ve sürüm bilgisi (yayıncı, ürün) dosya silinse bile burada kalır. Duran dosyaların içeriği taranır, son 30 günde çalışıp silinenler listelenir, SHA1'i bilinen hile örneğiyle aynı olan KESİN.
    - **ExLoader:** Dosyanın İÇİNDEKİ sürüm bilgisinden (SwiftSoft LLC + ExLoader) tanınır; adı değiştirilse de yakalanır. Bilgisayarda duruyorsa KESİN; AmCache / kurulum kaydına göre **son 5 gün içinde bulunup silinmişse** KESİN (silinme zamanıyla); daha eskiyse ŞÜPHELİ. Silinmiş exe kurtarılabilirse ya da gölge kopyada duruyorsa içerikten de doğrulanır.
    - **Gölge kopyalar:** Son 30 günün geri yükleme noktalarında profil klasörlerinin (Masaüstü, İndirilenler, .minecraft, AppData, Temp) eski hali taranır; bugün silinmiş / değişmiş dosyanın eski hali hileyse yakalanır.
    - **Minecraft'ı başlatan program:** javaw'ı başlatan programın içeriği taranır (hile yükleyicileri oyunu kendileri başlatır).
    - **Açılışta çalışanlar:** Run anahtarları, Başlangıç klasörü, zamanlanmış görevler, hizmetler ve WMI tüketicilerinin hedef dosyalarının içeriği taranır.
    - **PowerShell geçmişi:** Elle yazılmış iz silme komutları (USN silme, olay günlüğü temizleme, gölge kopya silme, Prefetch silme) ŞÜPHELİ; jar / DLL indirme komutları BİLGİ (indirilen dosya duruyorsa içeriği taranır).
    - **USB / harici disk geçmişi:** Takılmış diskler (seri numarası, zaman) BİLGİ; takılı çıkarılabilir diskler taranır.
    - **Zaman damgası:** Hileli bulunan dosyanın görünen zamanı NTFS'in gerçek kaydından eski ve kesirsizse "zaman damgası oynanmış" notu eklenir (karar değiştirmez).
  - **Bilinen hile özeti (SHA1):** Doğrulanmış örneklerin özetleri programda kayıtlı; birebir kopya her taramada (silinmiş olup AmCache'te kalanlar dahil) KESİN olur. Yeni doğrulanmış örnekler geldikçe eklenir.
- **Log Taraması:** Minecraft'ın son günlerdeki kayıt dosyalarına bakar. Hangi modlarla oynandığını oradan çıkarır. Logdaki her mod kimliği için jar'ın nerede olduğunu bulur; oyunun klasöründe yoksa (silinmiş / taşınmış) cihazın geri kalanında (Masaüstü, İndirilenler, Belgeler, geçici klasör, başlatıcı klasörleri) **aynı kimlikli kopyaları** arar ve onların kodunu da tarar. Kopya hile / yasaklı / şüpheli çıkarsa log satırı da işaretlenir ("Nereden" ve "Cihazdaki aynı kimlikli kopyalar" satırları).
  - Arama **tüm sürücülerde** yapılır (Geri Dönüşüm Kutusu dahil) ve jar'ın **içeriğine** bakar: uzantısı değiştirilmiş jar'lar (`notes.png` gibi) ve zip / modpack / başka bir jar'ın **içine saklanmış** jar'lar da bulunur.
  - Oyunun klasöründeki jar **log tarihinden sonra değiştirilmişse** (oynadıktan sonra temiz sürümle değiştirilmiş olabilir) aynı arama yine yapılır; klasördeki dosya temiz ama birebir aynı kimlikli kopya hileyse log işaretlenir.
  - Bulunan her kopya Mod Taraması ile aynı tam güçle taranır. Arama dizini ve tarama sonuçları program açık kaldığı sürece hatırlanır (dizin 15 dk); sonraki taramalar beklemez. İlk arama en fazla ~45 sn sürer; en olası klasörler önce taranır. Örnek: logda `appleskin` görünüyor ama cihazdaki `appleskin` kimlikli jar'ın içi TriggerBot ise log da işaretlenir.
- **Aktif Client:** Şu an çalışan Minecraft'ı inceler: hangi sürüm, hangi başlatıcı, hangi dosyaları kullanıyor, içine bir şey enjekte edilmiş mi.
- **Bluetooth / USB:** Bilgisayara takılmış cihazların listesi (bilgi amaçlı).
- **Prefetch:** Windows, çalıştırılan programların kaydını tutar. Yakın zamanda çalıştırılıp sonra silinmiş hile programlarını buradan yakalar.
  - Java'nın (adı değiştirilmiş olsa da) açılışta yüklediği **DLL'ler de** içerikten taranır (glfw / OpenAL vekili gibi yerel hileler). Prefetch kaydı olan her programın kendisi de taranır (ExLoader gibi yükleyiciler).
  - Java'nın yükleyip artık diskte olmayan jar / DLL'ler ve Minecraft'ın java/javaw dışında adlı bir programda çalışması BİLGİ olarak listelenir.
- **Olay Görüntüleyicisi:** Windows kayıtlarında, izleri silmek için yapılan işlemleri arar.
- **DLL / Yerel Modül:** Oyunun içine sonradan yüklenmiş hile dosyalarını (DLL) arar. DLL'ler **adına değil işlevine** göre değerlendirilir:
  - **Dosyasız (bellekten yüklenen) Java kodu:** javaw belleğindeki üçüncü taraf sınıflar, diskteki tüm Minecraft jar'larıyla karşılaştırılır. Hiçbir jar'da olmayanlar (VDS / webhook'tan çekilip doğrudan belleğe yüklenenler) paketlerine göre gruplanıp Mod Taraması motoruyla (şifre çözme dahil) taranır; yalnızca kodu YASAKLI / KESİN çıkanlar yazılır.
  - Bellek taraması, adı değiştirilmiş Java süreçlerini de Java motorunun dışa aktarımından tanıyıp tarar.
  - **Kütüphane taklidi:** Minecraft'ın kendi kütüphanesi (`glfw.dll`, `OpenAL.dll`, `lwjgl.dll`) gibi davranıp gerçeğini içinde taşıyan / ona yönlendiren sahte DLL. Gerçek kütüphane Java'ya bağlanmaz, menü çizmez, sahte tıklama göndermez.
  - **Oyun içi hile iskeleti:** Java'ya bağlanma + oyun üstü menü (ImGui) + sahte tıklama / tuş dinleme.
  - **Ayar yazılarının anlattığı işlev:** Modül adı "Drift Lock" ya da "Pulse Gate" olsa bile ayar yazıları ("Reaction (ms)", "Skip teammates", "Sword / Axe only", "Hit Window") işlevi ele verir.
  - **Uzaktan sınıf yükleyici:** İçinde Java sınıfı olmayan, internetten aldığı sınıfları oyuna tanımlayan DLL / EXE (VDS / webhook'tan çekilen sınıflar).
  - **Şifreli stringler:** Hile stringlerini (Java'ya bağlanma adı, Minecraft sınıf / metot adları, menü yazıları) şifreleyip çalışırken çözüyorsa, tarayıcı o çözme kodunu **sanal olarak** yürütür (dosya asla çalıştırılmaz) ve düz metni okur. Şifreleme şekli ne olursa olsun anahtar kodun içindeyse çözülür. Minecraft'ın iç adlarını şifreleyip saklayan ve Java'ya bağlanan DLL **KESİN HİLE** sayılır. Kod incelemede "ŞİFRESİ ÇÖZÜLEN STRINGLER" bölümünde her ad gerçek karşılığıyla (ör. `class_746` = ClientPlayerEntity) gösterilir.
  - Aynı kontrol Genel Tarama, Journal ve Tarayıcı indirmeleri ile mod jar'larının içindeki DLL'ler için de yapılır.
- **String Scanner:** Oyunun belleğinde kalan hile izlerini arar. Sohbette yazılan hile isimleri sayılmaz, sadece hilenin kendisinden kalan izler sayılır. Ayrıca:
  - Bellekte bulunan **Java sınıf baytlarını** adına değil **davranışına** göre inceler. Diske hiç yazılmadan internetten / VDS'den çekilip yüklenen sınıflar da böyle yakalanır ("BELLEKTE HİLE SINIFI"). Sınıf Java dışından (bir DLL'den) tanımlanmışsa KESİN, Java yığınındaysa ŞÜPHELİ yazar; Mod Taraması o sınıfı içeren bir dosya bulmadıysa sınıf dosyasız yüklenmiştir.
  - Dosyasız bellekte çalışan thread'leri (unbacked thread) ve stringlerin geldiği, javaw'a yüklü DLL'leri de listeler; her DLL'in dosyası tam analizden geçer.
- **Tarayıcı Geçmişi:** İnternetten indirilen dosyaları kontrol eder. **Şifrelerinize ve çerezlerinize dokunmaz.** Listede önce işaretli satırlar (hile / yasaklı / şüpheli içerikli indirme, hile sitesi, hile indirilen site), sonra **tüm indirmeler** ve **ziyaret edilen tüm siteler** (site başına bir satır, son ziyarete göre) gösterilir. İşaretsiz satırlar yalnızca ekranda görünür; kaydedilen rapora yazılmaz.
  - **Önbellekteki hile dosyaları:** İndirilenler'den silinen dosyanın önbellekteki kopyası taranır: Chrome / Edge / Brave / Opera ve **Discord** önbelleği, Firefox önbelleği ve WinINet önbelleği (hile yükleyicileri yükünü buraya indirir). Yük önbellek girdisinden ayıklanıp içeriği taranır; kaynak adresi bulunursa yazılır.
  - **İndirme kaynağı:** İndirilen dosyanın içeriği hile / şüpheli çıkarsa Windows'un eklediği Zone.Identifier kaydından **nereden indirildiği** (Discord / Telegram / site adresi ve yönlendiren sayfa) yazılır. Tarayıcı indirme satırlarına da kaynak eklenir.
- **Journal Geçmişi:** Windows'un dosya değişiklik kaydına bakar. Yakın zamanda silinen ya da adı değiştirilen hile dosyalarını yakalar. Ayrıca:
  - **Çalıştırma geçmişi:** BAM (tüm hesaplar), UserAssist, MUICache, Uyumluluk Yardımcısı, PCA (Windows 11), atlama listeleri ve ShellBags okunur. Bu kayıtlardaki dosya hâlâ duruyorsa **içeriği** taranır (hileyse kararı içerik verir). Son 30 günde çalıştırılıp silinmiş dosyalar ve açılıp silinmiş klasörler BİLGİ olarak listelenir (adlar karar vermez).
  - **İz silme:** Sistem sürücüsünün USN günlüğünün silinip yeniden oluşturulması ya da kapatılması, olay günlüğünün temizlenmesi (Sistem 104 / Güvenlik 1102), Prefetch klasörünün temizlenmesi ve kısa sürede **toplu** silinen Prefetch / Son kullanılanlar / Minecraft log kayıtları ŞÜPHELİ. Prefetch'in kapalı olması ve az sayıda silme BİLGİ (optimizasyon araçları ve Windows da yapar). Minecraft'ın kendi log sıkıştırması sayılmaz.
  - AmCache ve SRUM veritabanları Windows tarafından kilitli tutulduğu için okunmaz.
- **Diğer Hesaplar / VM (yeni):** Hilenin bu hesap yerine başka bir yerde tutulmasını yakalar:
  - **Başka Windows hesapları:** Her hesabın klasörü Genel Tarama motoruyla taranır, Minecraft logları (son 30 gün) Log Taraması motoruyla incelenir; o hesapta kullanılan Minecraft adları ve girilen sunucular yazılır. Ortak `Public` klasörü de taranır.
  - **WSL:** Kurulu Linux dağıtımları; WSL1 dosyaları ve çalışan WSL2 dağıtımının ev klasörleri taranır.
  - **Sanal makineler:** VirtualBox, VMware, Hyper-V makineleri ve **paylaşılan klasörleri** (içerik taranır).
  - **Sandbox:** Sandboxie kutuları ve Windows Sandbox (`.wsb`) eşlenen klasörleri taranır.
  - Bu ortamların varlığı yalnızca BİLGİ'dir; karar içerikten ve loglardan gelir. Sanal disklerin (vdi / vmdk / vhdx) içi okunmaz. Başka hesapların klasörleri için programı **yönetici olarak** çalıştırın.

---

## 8. Sonuçları incelemek

- **Bir satıra tıklayın:** Alt panelde ayrıntısı çıkar. "Kopyala" ile metni kopyalayabilirsiniz.
- **Çift tıklayın:** Dosyanın bulunduğu klasör açılır.
- **Arama kutusu:** Listede ad, karar ya da yol ile arama yapar.
- **Renkli düğmeler (Kesin, Yasaklı, Şüpheli, Temiz):** Kapattığınız renk listeden gizlenir. Örneğin sadece kırmızıları görmek için diğerlerini kapatın.

Alt paneldeki her bulgunun altında şunlar yazar:

- **Kısaca:** Bulgunun herkesin anlayacağı açıklaması.
- **Kod yeri:** Kanıtın bulunduğu sınıf dosyası ve metot (örneğin `com/ornek/Mod.class -> onTick() metodu`). Sınıf bir mixin ise Minecraft'ın hangi sınıfını değiştirdiği de yazar.
- **Kanıt satırları ve ↳ açıklamaları:** Koddaki her kanıt (çağrı, başvuru, mixin) ve altında bu kodun ne işe yaradığı.

### Kodu incele (Java decompiler)

Mod Tarama, Genel Tarama, Diğer Hesaplar / VM ve DLL / String Scanner sayfalarında alt panelin üstündeki **Kodu incele** düğmesi, seçili dosyayı JD-GUI / Recaf benzeri bir pencerede açar:

- **Sol liste, iki görünüm:**
  - **Önem sırası:** Dosyanın içindeki tüm sınıflar, gömülü jar'lar, DLL'ler ve dosyalar önem sırasına göre gruplanır: önce **Kesin hile** (kırmızı), sonra **Yasaklı** (turuncu), **Şüpheli** (sarı), **Bilgi** (mavi), sonra **Bağlantılı sınıflar** (mor), en altta işaretsizler. Her öğenin altında onu işaretleten bulgunun adı, yanında paketi yazar. İşaretsizler türe göre ayrılır: Dosyanın kendisi, Java sınıfları, İç jar'lar, DLL / EXE, Yapılandırma (JSON, manifest), Resim ve ses, Diğer dosyalar. Başlığa tıklayınca grup açılır / kapanır. (Bu ayrım yalnızca görünüm içindir; tarama kararı her zaman içeriğe bakar.)
  - **Bağlantılı sınıflar (mor):** Kendisinde kanıt olmayan ama işaretli bir sınıfla birlikte çalışan sınıflar. İki türü var: işaretli sınıfı kullanan sınıf ("X sınıfını kullanıyor") ve işaretli sınıfın hile kodunun kullandığı sınıf ("X sınıfının hile kodu bunu kullanıyor"; örneğin `aimAssistRange` ayarını tutan ayar sınıfı). Kodda ilgili satırlar mor **Bağlantı** notuyla işaretlenir. Bağlantı tek başına kanıt değildir; kararı değiştirmez, yalnızca hile kodunun nereye uzandığını gösterir.
  - **Klasör ağacı:** JD-GUI gibi paket / klasör yapısı. Gömülü jar'lar klasör gibi açılır. İşaretli öğelere giden klasörler kendiliğinden açık gelir; klasörün yanındaki sayı "işaretli / toplam" öğedir. Simgeler: `C` sınıf, `J` jar, `D` DLL/EXE, `{}` JSON.
- **Öğe kartı:** Seçili sınıfın ne olduğu (mod giriş noktası, Minecraft'ı değiştiren mixin, kodu DLL'e gizlenmiş native sınıf ...).
- **Neden işaretlendi:** Bulgular, sade özetleri ve her kanıt; kanıtın hangi metotta olduğu ve o kodun ne işe yaradığı. Bir kanıta tıklayınca kod görünümü o satıra gider. Öğe kartında bağlantılar da yazar ("X aç →" ile o sınıfa geçilir).
- **Seçili satırın açıklaması:** Koddaki renkli bir satıra tıklayınca bu kart satırın açıklamasına döner: **Bu satır ne yapıyor**, **Bulgu ne demek**, **Kanıtın yeri**, aynı satırdaki diğer kanıtlar ve aynı bulgunun diğer satırları (tıklanabilir satır numaraları). **← Tüm kanıtlar** ile listeye dönülür.
- **Kod görünümü:** Sınıfın çözülmüş hali (sınıf bildirimi, `@Mixin` / `@Inject` annotation'ları, alanlar, metotlar ve bayt kodu; Minecraft'ın kod adları okunur adlarla). Kanıt satırları renkli boyanır ve yanında açıklaması yazar. **Önceki / Sonraki** işaretli satırlar arasında gezer, **Kodda ara** metin arar, sağ kenardaki şerit tüm işaretlerin haritasıdır.
- **Renklendirme:** Kod sözdizimine göre boyanır: çağrılar mavi, alanlar turkuaz, metinler yeşil, sayılar turuncu, dallanma ve anahtar kelimeler mor. Kanıt satırlarının arka planı kanıtın önem rengindedir.
- **Karartılmış (obfuscated) kod çözülür:** Hile modları metinlerini şifreleyip çalışırken açar (`gj.decode("x9#…", 1234)` gibi). İnceleme penceresi bu çözücü kodu **güvenli bir sanal makinede** çalıştırır ve gerçek metni satırın yanına sarı renkle `→ "KillAura"` biçiminde yazar. Static alanlara atanan şifreli metinler de, alanın okunduğu her satırda gösterilir. **Yalnız çözülen metinler** kutusu yalnızca bu satırları listeler.
  - Sanal makine yalnızca jar'ın kendi bayt kodunu yorumlar. Dosya, ağ, işlem başlatma, yansıma (reflection) yoktur. Hile dosyası hiçbir zaman gerçekten çalıştırılmaz.
  - Adım, bellek, derinlik ve sınıf sayısı sınırlıdır: sonsuz döngü veya bellek şişirme pencereyi kilitleyemez.
  - Emin olunamayan sonuç gösterilmez: hesap yarıda kalan bir sınıfın değerine dayanan veya okunamayan (ikili) çıktı elenir. Yani gösterilen metin, oyunun çalışırken göreceği metnin aynısıdır.
  - Çözülen metinler yalnızca incelemeyi kolaylaştırır; tarama kararını değiştirmez.
- **Okunamayan adlar:** Görünmez, yön değiştiren veya aşırı uzun sınıf/metot adları `obf_…` takma adıyla gösterilir.
- **JSON ve diğer dosyalar:** JSON dosyaları girintili ve renkli gösterilir. Dosyanın ne olduğu içeriğine bakılarak yazılır: `fabric.mod.json` (mod tanımı), mixin yapılandırması, `pack.mcmeta`, `MANIFEST.MF` (jar bildirimi; `Premain-Class` / `Agent-Class` gibi Java ajanı anahtarları mavi işaretlenir), access widener, Forge `mods.toml`. İkili dosyalar onaltılık (hex) gösterilir.
- **DLL / EXE dosyaları:** En üstte **ÖZET: BU DOSYA NE YAPABİLİR** bölümü, içe aktardığı fonksiyonlara göre dosyanın yeteneklerini sade Türkçe yazar (Java'ya bağlanma, başka programın belleğini okuma, kod enjeksiyonu, sahte tuş / fare girdisi, ekran çizimine kancalanma, internet ...). Sonra: **Sürüm bilgisi** (ürün adı, şirket, asıl dosya adı; dosya yeniden adlandırılmışsa bu not edilir), **Bölümler** (karmaşıklık değeriyle; çok yüksekse sıkıştırılmış / şifreli olabilir, VMProtect / Themida gibi koruyucular adıyla yazılır), **Gömülü içerik**, **Java / Minecraft bağlantıları** (`Java_…` fonksiyon adları çözülerek hangi Java sınıfının hangi metoduna bağlandığı yazılır; Minecraft sınıf / metot adları okunur hale getirilir), DLL'lere göre gruplanmış içe aktarılanlar, dışa aktarılanlar, **dikkat çeken metinler** (adresler, webhook'lar, Minecraft / başlatıcı yolları) ve diğer metinler. Üst kartta tür, mimari, derleme zamanı ve dijital imza bulunur. Bunların hepsi bilgidir, tek başına karar değildir.
- **DLL içine gömülü içerik:** DLL / EXE'nin içine saklanmış jar arşivleri, düz Java sınıfları ve başka Windows programları dosya yapısından (imza ve uzunluk bilgisi) bulunur. Her biri soldaki listede ayrı öğe olarak açılır: gömülü jar'ın tüm sınıfları ve dosyaları, gömülü sınıfların kodu (gerekirse şifreli metinleri çözülmüş olarak). Öğe kartında dosyanın içindeki konumu (`0x30e3e0` gibi) yazar. Jar içindeki DLL'ler de aynı şekilde açılır.

Not: Bu pencere tam bir Java kaynak kodu üretmez (JD-GUI gibi `if/for` yazmaz). Bayt kodunu okunur biçimde gösterir; hangi satırın neden işaretlendiğini görmek için bu yeterlidir.

---

## 9. Raporu kaydetmek

Sol alttaki **"Raporu kaydet"** düğmesine basın ve kaydedeceğiniz yeri seçin. Dosya türünü de seçebilirsiniz:

- **HTML (varsayılan):** Tarayıcıda açılan, renkli ve düzenli bir rapor. Birine göndermek için en uygunu. Rapor tek dosyadır, internet gerekmez; alan kişi programı açmadan her şeyi görür:
  - **Bulgu dizini:** her işaretli dosya ve içindeki hile işlevleri; ada tıklayınca ayrıntısına iner.
  - **Ayrıntılı bulgular:** her bulgu için Kısaca, Ne yapıyor, Kod yeri (sınıf ve metot) ve her kanıtın koddaki karşılığı ile ne işe yaradığı. "koda git" o metodun koduna atlar.
  - **Kod incelemesi:** kanıt bulunan sınıfların ve hile koduyla birlikte çalışan sınıfların kodu. Bulguya neden olan satırlar renklidir (kırmızı kesin hile, turuncu yasaklı işlev, sarı şüpheli) ve altında o satırın ne yaptığı yazar. Kanıt tablosundaki satır numarasına tıklayınca o satır açılır.
  - Raporun tamamında arama, tüm kodları aç / kapat, açık ve koyu tema, yazdırma. Çok büyük dosyalarda yalnızca bulgu satırlarının çevresi yazılır; rapor Discord'a gönderilebilecek boyutta kalır (sığmayan sınıflar listelenir, programdaki "Kodu incele" ile görülebilir).
- **CSV:** Excel'de tablo olarak açılır.
- **JSON:** Başka programlar için.
- **TXT:** Düz metin.

**"Kanıt özetini kopyala"** düğmesi (Raporu kaydet'in altında) Minecraft adını, sonuç sayılarını ve KESİN / YASAKLI bulguları kısa kanıtlarıyla tek mesajlık metin olarak panoya kopyalar. Ban kanıt kanalına oyuncu adı ve ekran görüntüleriyle birlikte tek mesajda yapıştırın; ayrıntı kaydedilen rapordadır.

---

## 10. Sık sorulan sorular

**Antivirüsüm uyarı veriyor, virüs mü?**
Hayır. Program, hilelerin yaptığına benzer şeyler yapar: diğer programların belleğine bakar, diski tarar. Bazı antivirüsler bu yüzden "şüpheli" diyebilir. Release sayfasındaki VirusTotal bağlantısından sonucu kendiniz görebilirsiniz.

**Dosyalarımı siler mi, değiştirir mi?**
Hayır. Program sadece okur.

**Bilgilerimi bir yere gönderiyor mu?**
Hayır. İnternet bağlantısı kullanmaz. Rapor yalnızca siz kaydederseniz oluşur.

**Tarama ne kadar sürer?**
Genel Tarama ve Diğer Hesaplar / VM hariç her şey genelde bir iki dakikada biter. Bu ikisi dosya sayısına bağlıdır; ekranda tahmini süre yazar. Aynı dosya bir taramada birden çok yerden (Prefetch, AmCache, açılış kayıtları, çalıştırma geçmişi) bulunursa içeriği yalnızca bir kez okunur; dosya değişmişse (boyut / tarih) yeniden taranır. Bu dosyalar birkaç çekirdekte aynı anda taranır.

**Program kapandı ya da dondu, ne yapmalıyım?**
Programın yanında (ya da `%TEMP%` klasöründe) **`JournalScanner_hata_raporu.txt`** adında bir dosya oluşur. Bu dosyayı geliştiriciye gönderin. İçinde kişisel bilgi yoktur, sadece hatanın nerede olduğu yazar.
