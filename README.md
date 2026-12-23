# JournalScanner

> [!IMPORTANT]
> **Kopyalayıp adını değiştirmek yerine geliştirmenizi PR ile bize iletin, bu sistemi beraber geliştirelim.**
>
> Arkadaşlar, bu projeyi Minecraft sunucularında hile açanları yakalamak için yapıyoruz. Zeki insanlar olarak güçlerimizi birleştirelim: eklediğiniz her şey herkesin işine yarasın.
>
> Kendi sürümünüzü çıkarmak isterseniz forklayın, forkta adını da değiştirebilirsiniz. Değiştirip paylaşırsanız kaynak kodunu aynı lisansla ([GPL-3.0](LICENSE)) açık tutmanız ve lisans ile telif bilgilerini silmemeniz gerekir.

Windows için Minecraft hile tarayıcısı. Dosyaların içini okur, bu yüzden adı değiştirilmiş hileyi de bulur. Hiçbir dosyayı silmez ya da değiştirmez.

[İndir](../../releases) · [Kullanım kılavuzu](KULLANIM.md) · [Katkı](CONTRIBUTING.md)

![Açılış ekranı](docs/acilis.png)

| | |
|:---:|:---:|
| ![Tarama sürerken](docs/tarama.png) | ![Tarama sonucu](docs/sonuc.png) |
| ![Bulgu listesi](docs/bulgular.png) | ![Bulgu ayrıntısı](docs/ayrinti.png) |

## Kullanım

`JournalScanner.exe` dosyasını yönetici olarak açıp **Taramayı başlat** düğmesine basın. Tek bir kategoriyi taramak isterseniz menüden seçebilirsiniz. Oyun açıkken tararsanız çalışan Minecraft da kontrol edilir.

Sonucu HTML, CSV, JSON ya da metin olarak kaydedebilirsiniz.

## 2.1'de ne değişti?

Tarama hızlandı: aynı sürede 2,3 kat fazla dosya tarıyor ve %27 daha az RAM harcıyor. Tarama sırasındaki takılmalar da azaldı. Arayüzü ve HTML raporu yeniden yapıldı.

## Derleme

[Rust](https://rustup.rs) ve Visual Studio Build Tools ("C++ ile masaüstü geliştirme") gerekir.

```bat
cargo build --release -p js-gui
```

Program `target\release\JournalScanner.exe` olarak çıkar.

## Katkı

PR'lara açığız. Nasıl katkı yapacağınız ve kurallar [CONTRIBUTING.md](CONTRIBUTING.md) dosyasında.

Uğraşmak istemiyorsanız [hazır promptu](CONTRIBUTING.md#yapay-zekâ-ile-çalışacaksanız) direkt Claude'a atın, ne istediğinizi yazıp "buna PR aç" deyin.

## Emeği geçenler

- [Jestron](https://github.com/jesthub25): ana geliştirici, fikir
- [duvo](https://github.com/duvosh): Rust portu, arayüz

## Lisans

Bu proje [GPL-3.0](LICENSE) lisanslıdır.
