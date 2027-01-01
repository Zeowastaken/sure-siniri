<p align="center"><img src="docs/kapak.png" alt="Süre Sınırı: Windows için günlük bilgisayar kullanım sınırı" width="100%"></p>

<p align="center">
  <img src="https://img.shields.io/badge/Windows-7%20ve%20üstü%20(64%20bit)-2f7f86" alt="Windows 7 ve üstü, 64 bit">
  <img src="https://img.shields.io/badge/boyut-60%20KB-2f7f86" alt="60 KB">
  <img src="https://img.shields.io/badge/internet-kullanmaz-2f7f86" alt="İnternet kullanmaz">
  <img src="https://img.shields.io/badge/dil-C-2f7f86" alt="C">
</p>

<p align="center"><b><a href="SureSiniri.exe?raw=true">SureSiniri.exe dosyasını indir</a></b></p>

Süre Sınırı, bilgisayarın her gün ne kadar açık kalabileceğini belirler: **hafta içi 3, hafta sonu 5 saat**. Süre dolunca bilgisayarı kapatır. Sınırı durdurmak için kurulumda belirlenen kod gerekir.

## Özellikler

- **Kendiliğinden başlar.** Windows servisi olarak bilgisayarla birlikte açılır.
- **Yeniden başlatmak sayacı sıfırlamaz.** Kullanılan süre gün gün kaydedilir, gece yarısı yenilenir.
- **Kalan süre hep görünür.** Sol üstte küçük bir yazı olarak durur, tıklamaları engellemez.
- **Önceden uyarır.** 15 ve 5 dakika kala haber verir, son 3 dakikada geri sayar.
- **Çevrimdışıdır.** Kodda ağ bağlantısı yoktur, ek program gerekmez.

## Kurulum

1. [SureSiniri.exe](SureSiniri.exe?raw=true) dosyasını indirip çift tıkla.
2. Uygulama imzasız olduğu için Windows uyarı verebilir: **Ek bilgi → Yine de çalıştır**.
3. Yönetici iznini onayla ve en az 4 karakterlik bir kod belirle.

> [!WARNING]
> Süre dolunca bilgisayar zorla kapanır ve **kaydedilmemiş işler kaybolur**.

| 1. Dosyaya çift tıkla | 2. Uyarı çıkarsa geç | 3. Kodunu belirle |
|:---:|:---:|:---:|
| ![SureSiniri.exe dosyasına çift tıklama](docs/1-cift-tikla.png) | ![Yine de çalıştır düğmesi](docs/2-uyari.png) | ![Kod belirleme ekranı](docs/3-kod.png) |

### Güncelleme

Yeni `SureSiniri.exe` dosyasına çift tıkla ve yönetici iznini onayla. Kod ve sayaç korunur, yeniden sorulmaz.

## Kullanım

Kalan süre sol üst köşede yazar:

![Sol üstteki sayaç, yakınlaştırılmış](docs/4-sayac.png)

| Her güne ayrı süre | Kapanmadan önce geri sayım |
|:---:|:---:|
| ![Hafta içi 3, hafta sonu 5 saat](docs/5-gunler.png) | ![Son 3 dakikadaki geri sayım](docs/6-geri-sayim.png) |

<sub>Görseller temsilidir, sayaç gerçekte daha küçüktür.</sub>

## Komutlar

Kurulumdan sonra yeni bir `cmd` penceresinde:

| Komut | Ne yapar |
|---|---|
| `sure durum` | Kalan süreyi gösterir |
| `sure kapat KOD` | Sınırı durdurur, `sure ac` yazılana kadar kapalı kalır |
| `sure ac` | Sınırı yeniden başlatır |
| `sure sifre ESKI YENI` | Kodu değiştirir |
| `sure kaldir KOD` | Uygulamayı kaldırır |

| Sınırı durdurma | Yeniden başlatma |
|:---:|:---:|
| ![sure kapat komutu](docs/7-durdur.png) | ![sure ac komutu](docs/8-baslat.png) |

Süre bitmişken bilgisayar açılırsa kod girmek için 3 dakika tanınır.

## Nasıl çalışır

```mermaid
flowchart LR
    A[cmd: sure komutları] -->|yerel kanal| B[Servis: süreyi sayar]
    B -->|kaydeder| C[(Kayıt defteri)]
    B -->|başlatır| D[Sol üstteki sayaç]
    B -->|süre bitince| E[Bilgisayarı kapatır]
```

Üç parça da aynı exe'nin içindedir. Kodun kendisi saklanmaz; tuzlanmış PBKDF2-SHA256 özeti saklanır. Uykuda geçen süre sayılmaz.

## Süreleri değiştirme ve derleme

[sure.c](sure.c) dosyasında her satırın yanında Türkçe açıklama var. Süreler en üstte:

```c
#define HAFTA_ICI   (3 * 3600)   // 3 saat
#define HAFTA_SONU  (5 * 3600)   // 5 saat
```

`kur` bölümündeki "3 saat" ve "5 saat" metinlerini de güncelle. Derlemek için [mingw-w64](https://www.mingw-w64.org/) gerekir: Windows'ta `build.bat`, Linux'ta `./build.sh`.

## Sınırlar

- Uygulama Wine üzerinde test edildi, gerçek Windows'ta henüz kapsamlı denenmedi.
- Yönetici yetkisi olan biri uygulamayı aşabilir. Başkası için sınır koyuyorsan ona standart kullanıcı hesabı aç.
- Bazı tam ekran oyunlarda sayaç görünmeyebilir.
- Kod unutulursa: yönetici olarak açılan cmd'de `sc delete SureSiniri` ve ardından `reg delete HKLM\SOFTWARE\SureSiniri /f` yaz, bilgisayarı yeniden başlat.

<details><summary>İndirilen dosyayı doğrulama (SHA-256)</summary>

```
a344f34e51a5f40b3780e5710ae6f2af32e964c883af9dcc210f2fee2b09ad84
```

</details>
