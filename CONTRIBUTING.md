# Katkı

Bu projeyi Minecraft sunucularında hile açanları yakalamak için yapıyoruz. PR'lara açığız. Kod yazmıyorsanız gözden kaçan bir hileyi ya da yanlış alarmı issue açıp bildirmeniz de yeter.

## Nasıl katkı yaparım?

1. Projeyi forklayın ve yeni bir dal açın.
2. Değişikliğinizi yapın. Bir PR tek bir işi çözsün.
3. Aşağıdaki kontrolleri çalıştırın, hepsi temiz geçsin:

   ```bat
   cargo fmt --all --check
   cargo clippy --workspace --locked -- -D warnings
   cargo test --workspace --locked
   ```

4. Programı açıp değişikliğinizi gerçekten deneyin.
5. `main` dalına PR açın.

Derlemek için gerekenler [README](README.md#derleme)'de yazıyor.

## PR'da ne yazmalı?

- **Ne yaptınız:** Neyi, neden değiştirdiniz?
- **Nasıl test ettiniz:** Hangi Windows sürümünde, neyi denediniz, sonuç ne oldu?
- **Neyi test etmediniz:** Denemediğiniz bir şey varsa açıkça yazın, sorun değil.

Arayüzü değiştirdiyseniz ekran görüntüsü ekleyin.

## Kurallar

- Program kodu tamamen Rust olacak. Başka dilde kod, betik ya da yardımcı program eklemeyin. HTML raporunun CSS/JS'i ve arayüzün gölgelendiricisi bunun dışında.
- Gereksiz kütüphane eklemeyin. Gerekiyorsa nedenini PR'da yazın.
- Taramayı yavaşlatmayın. Tarama koduna dokunduysanız hız ölçümünü de ekleyin.
- Yapay zekâ kullanmak serbest. Ama çıkan işi olduğu gibi atmayın: test edin, sorun çıkarmadığından emin olun, PR açmadan önce bir insan kontrolünden geçirin.
- Yeni hile eklerken yalnızca dosya adına bakmayın, adı değiştiren kurtulur. Hilenin içinden bir iz kullanın.
- Eklediğiniz iz temiz modlarda alarm vermesin, birkaç temiz modla da deneyin.
- PR'a hile dosyası koymayın. Adını ve SHA-256 değerini yazmanız yeterli.
- Katkınız da GPL-3.0 ile yayınlanır.

## Hız ölçümü

Aynı klasörü önce `main` ile, sonra kendi değişikliğinizle üçer kez tarayın:

```bat
cargo build --release -p js-cli
target\release\jscli.exe disk --derin "C:\ornek\mods"
```

Süre, en sondaki satırın sonunda yazar. Ortadaki süreyi alın ve PR'a şöyle ekleyin (sayılar örnek):

| | Önce | Sonra |
|---|---|---|
| Süre | 12,4 sn | 10,8 sn |
| Bulgu (`flagged`) | 6 | 6 |

Süre %15'ten fazla uzadıysa nedenini yazın. Hızlanırken bulgu sayısı düştüyse bu iyileştirme sayılmaz.

## Yapay zekâ ile çalışacaksanız

En kolayı: forkladığınız projeyi Claude Code'da (ya da kullandığınız başka bir araçta) açın, aşağıdaki promptu atın, sonuna yapmak istediğiniz işi yazın. İş bitince deneyin, sorun yoksa "buna PR aç" deyin.

PR'ı sizin yerinize açabilmesi için bilgisayarınızda [GitHub CLI](https://cli.github.com) kurulu ve hesabınıza giriş yapılmış olmalı. Yoksa PR'ı GitHub'dan kendiniz açın.

```text
Bu proje JournalScanner: Windows için, Rust ile yazılmış bir Minecraft hile tarayıcısı. Amacı sunucularda hile açanları yakalamak. Dosyaların içini okuduğu için adı değiştirilmiş hileyi de bulur. Yalnızca okur, taradığı hiçbir dosyayı silmez ya da değiştirmez.

Yapı:
- crates/js-core: asıl tarama. Mod analizi, disk, tarayıcı, günlük ve iz kontrolleri, raporlar.
- crates/js-native: DLL, EXE ve bellek analizi.
- crates/js-gui: arayüz (egui).
- crates/js-cli: komut satırı sürümü.

Önemli dosyalar (crates/js-core/src):
- jar.rs: mod (.jar) analizi ve karar
- data.rs: hile imzaları ve bilinen hile listesi
- verify.rs: bulguyu bytecode okuyarak doğrular, yanlış alarmı azaltır
- trusted.rs: bilinen temiz modlar
- listing.rs: Genel Tarama'da hangi dosyanın açılacağı ve arama modları
- load.rs: bellek ve işlemci yükü sınırı

Kurallar:
- Koda başlamadan önce ilgili dosyaları oku, tahmin yürütme.
- Kodun tamamını Rust ile yaz, gereksiz kütüphane ekleme.
- Taramayı yavaşlatma. Hız için tespit kalitesini düşürme.
- Yalnızca dosya adına bakarak hile kararı verme, içerikten kanıt kullan.
- Yanlış alarm da kaçan hile kadar önemli. Yeni bir kural eklersen testini de yaz.
- Taranan dosyaları silen, değiştiren ya da çalıştıran kod ekleme.
- Yalnızca istenen işi yap, ilgisiz yerleri değiştirme.
- Kullanıcıya görünen metinler sade Türkçe olsun.

Bitince çalıştır:
cargo fmt --all --check
cargo clippy --workspace --locked -- -D warnings
cargo test --workspace --locked

Sonunda PR için kısaca yaz: ne değişti, nasıl test edildi, ne test edilmedi. Çalıştırmadığın testi geçti diye yazma.
Ben "buna PR aç" demeden PR açma. Deyince değişikliği yeni bir dala koy, forkuma gönder ve duvosh/JournalScanner deposunun main dalına PR aç.

Yapmak istediğim iş:
```
