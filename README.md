# JournalScanner

Windows için Minecraft hile tarayıcısı. Dosyaların içini okur, bu yüzden adı değiştirilmiş hileyi de bulur. Hiçbir dosyayı silmez ya da değiştirmez.

[İndir](../../releases) · [Kullanım kılavuzu](KULLANIM.md)

![Açılış ekranı](docs/acilis.png)

| | |
|:---:|:---:|
| ![Tarama sürerken](docs/tarama.png) | ![Tarama sonucu](docs/sonuc.png) |
| ![Bulgu listesi](docs/bulgular.png) | ![Bulgu ayrıntısı](docs/ayrinti.png) |

## Kullanım

`JournalScanner.exe` dosyasını yönetici olarak açıp **Taramayı başlat** düğmesine basın. Tek bir kategoriyi taramak isterseniz menüden seçebilirsiniz. Oyun açıkken tararsanız çalışan Minecraft da kontrol edilir.

Sonucu HTML, CSV, JSON ya da metin olarak kaydedebilirsiniz.

## 2.1'de ne değişti?

Tarama hızlandı: aynı sürede 2,3 kat fazla dosya tarıyor ve %27 daha az RAM harcıyor. Tarama sırasındaki takılmalar da azaldı. Arayüzü ve HTML raporu yeniden yaptık.

## Derleme

[Rust](https://rustup.rs) ve Visual Studio Build Tools ("C++ ile masaüstü geliştirme") gerekir.

```bat
cargo build --release -p js-gui
```

Program `target\release\JournalScanner.exe` olarak çıkar.

## Emeği geçenler

- [Jestron](https://github.com/jesthub25): ana geliştirici, fikir
- [duvo](https://github.com/duvosh): Rust portu, arayüz

## Lisans

[GPL-3.0](LICENSE)
