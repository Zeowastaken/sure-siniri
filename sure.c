/* SÜRE SINIRI - günlük bilgisayar kullanım sınırı (Windows 7 ve üstü, 64 bit)
 *
 *   Servis  : süreyi sayar, süre bitince bilgisayarı kapatır.
 *   Gösterge: sol üstte kalan süreyi gösterir, servis tarafından açılır.
 *   Komut   : cmd'den yazılan "sure ..." komutları, servisle bilgisayar içinden konuşur.
 *   İnternet veya ağ kodu yoktur.
 */
#define _WIN32_WINNT 0x0601                                     // Windows 7 ve üstünün özelliklerini kullanacağımızı bildirir
#define WIN32_LEAN_AND_MEAN                                     // Gereksiz Windows başlıklarını dışarıda bırakır, derleme hafif olur
#include <windows.h>                                            // Temel Windows fonksiyonları
#include <winsvc.h>                                             // Servis kurma ve yönetme fonksiyonları
#include <wtsapi32.h>                                           // Hangi kullanıcının oturum açtığını öğrenmek için
#include <userenv.h>                                            // Kullanıcının ortam değişkenlerini hazırlamak için
#include <sddl.h>                                               // Erişim izinlerini metin olarak yazabilmek için
#include <bcrypt.h>                                             // Kodu şifreleyerek saklamak için
#include <shellapi.h>                                           // Yönetici izni penceresini açmak için
#include <tlhelp32.h>                                           // Çalışan programları listelemek için
#include <shlobj.h>                                             // "Program Files" klasörünün yerini bulmak için
#include <stdio.h>                                              // Metin biçimlendirme (swprintf)
#include <wchar.h>                                              // Türkçe karakter destekli geniş metin fonksiyonları

#define AD          L"SureSiniri"                               // Servisin adı
#define ANAHTAR     L"SOFTWARE\\SureSiniri"                     // Kod ve sayacın saklandığı kayıt defteri yeri (sadece sistem ve yönetici erişir)
#define CANLI       L"SOFTWARE\\SureSiniriCanli"                // Anlık kalan süre; sadece bellekte durur, herkes okuyabilir
#define BORU        L"\\\\.\\pipe\\SureSiniri"                  // cmd komutları ile servisin konuştuğu yerel kanalın adı
#define ENVKEY      L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"  // Sistem PATH ayarının kayıt defterindeki yeri

#define HAFTA_ICI   (3 * 3600)                                  // Hafta içi sınırı: 3 saat (saniye olarak). DEĞİŞTİRMEK İÇİN 3'ü değiştir
#define HAFTA_SONU  (5 * 3600)                                  // Hafta sonu sınırı: 5 saat (saniye olarak). DEĞİŞTİRMEK İÇİN 5'i değiştir
#define ACILIS_PAYI 180                                         // Süre bitmişken açılırsa kod girmek için verilen süre: 180 saniye
#define TUR         20000                                       // Kodun kaç tur şifreleneceği; yüksek olması tahmin etmeyi zorlaştırır
#ifndef HIZ                                                     // HIZ dışarıdan verilmediyse
#define HIZ 1                                                   // Zaman normal hızda aksın (sadece testte artırılır)
#endif                                                          // #ifndef bloğunun sonu

/* ===== YARDIMCI BÖLÜMLER ===== */

static void yaz(const wchar_t *s)                               // EKRANA YAZ: cmd penceresine metin yazar
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);                 // Çıktının gideceği yeri alır
    DWORD m, n;                                                 // m: konsol modu, n: yazılan miktar
    if (GetConsoleMode(h, &m)) { WriteConsoleW(h, s, lstrlenW(s), &n, NULL); return; }  // Gerçek cmd penceresiyse Türkçe karakterlerle doğrudan yazar
    char b[4096];                                               // Çıktı dosyaya yönlendirildiyse kullanılacak alan
    int k = WideCharToMultiByte(CP_UTF8, 0, s, -1, b, sizeof b, NULL, NULL);  // Metni UTF-8 biçimine çevirir
    if (k > 1) WriteFile(h, b, k - 1, &n, NULL);                // Çevrilen metni dosyaya yazar
}

static LONG reg_ac(const wchar_t *yol, const wchar_t *sddl, DWORD ops, HKEY *k)  // KAYIT DEFTERİ AÇ: anahtarı açar, yoksa verilen izinlerle oluşturur
{
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, FALSE };        // Güvenlik ayarlarını tutan yapı
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1,  // Metin halindeki izinleri Windows'un anladığı biçime çevirir
            &sa.lpSecurityDescriptor, NULL)) return GetLastError();  // Çevrilemezse hata kodunu döndürür
    LONG r = RegCreateKeyExW(HKEY_LOCAL_MACHINE, yol, 0, NULL, ops, KEY_ALL_ACCESS, &sa, k, NULL);  // Anahtarı oluşturur ya da var olanı açar
    LocalFree(sa.lpSecurityDescriptor);                         // İzinler için ayrılan belleği geri verir
    return r;                                                   // Sonucu döndürür (0 = başarılı)
}

static DWORD dw_oku(HKEY k, const wchar_t *ad, DWORD vars)      // SAYI OKU: kayıt defterinden sayı okur
{
    DWORD v, n = sizeof v, t;                                   // v: değer, n: boyut, t: tür
    if (RegQueryValueExW(k, ad, NULL, &t, (BYTE *)&v, &n) || t != REG_DWORD) return vars;  // Okunamazsa ya da sayı değilse varsayılan değeri döndürür
    return v;                                                   // Okunan sayıyı döndürür
}

static LONG dw_yaz(HKEY k, const wchar_t *ad, DWORD v)          // SAYI YAZ: kayıt defterine sayı yazar
{
    return RegSetValueExW(k, ad, 0, REG_DWORD, (BYTE *)&v, sizeof v);  // Değeri kaydeder, 0 dönerse başarılıdır
}

static BOOL ozet(const wchar_t *kod, const BYTE *tuz, BYTE *cikti)  // ÖZET: kodu geri çevrilemez bir özete dönüştürür
{
    BCRYPT_ALG_HANDLE a;                                        // Şifreleme yönteminin tutamacı
    if (BCryptOpenAlgorithmProvider(&a, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG))  // SHA-256 yöntemini açar
        return FALSE;                                           // Açılamazsa başarısız döner
    NTSTATUS s = BCryptDeriveKeyPBKDF2(a, (PUCHAR)kod, lstrlenW(kod) * sizeof(wchar_t),  // Kodu, rastgele "tuz" ile karıştırıp
                                       (PUCHAR)tuz, 16, TUR, cikti, 32, 0);  // 20000 tur işler ve 32 baytlık özet üretir
    BCryptCloseAlgorithmProvider(a, 0);                         // Şifreleme yöntemini kapatır
    return s == 0;                                              // Sorun yoksa başarılı döner
}

static BOOL kod_kaydet(HKEY k, const wchar_t *kod)              // KODU KAYDET: kodun kendisini değil özetini saklar
{
    BYTE b[48];                                                 // İlk 16 bayt tuz, sonraki 32 bayt özet
    if (BCryptGenRandom(NULL, b, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG)) return FALSE;  // Rastgele tuz üretir
    if (!ozet(kod, b, b + 16)) return FALSE;                    // Kodun özetini hesaplar
    return RegSetValueExW(k, L"Kod", 0, REG_BINARY, b, sizeof b) == 0;  // İkisini birlikte kayıt defterine yazar
}

static BOOL kod_dogru(HKEY k, const wchar_t *kod)               // KOD DOĞRU MU: girilen kodu kayıtlı olanla karşılaştırır
{
    BYTE b[48], o[32], fark = 0;                                // b: kayıtlı değer, o: girilen kodun özeti, fark: farklılık
    DWORD n = sizeof b, t;                                      // Beklenen boyut ve tür
    if (RegQueryValueExW(k, L"Kod", NULL, &t, b, &n) || n != sizeof b) return FALSE;  // Kayıtlı özeti okur, yoksa ya da bozuksa reddeder
    if (!ozet(kod, b, o)) return FALSE;                         // Girilen kodun özetini aynı tuzla hesaplar
    for (int i = 0; i < 32; i++) fark |= o[i] ^ b[16 + i];      // 32 baytın hepsini karşılaştırır, farkları biriktirir
    return fark == 0;                                           // Hiç fark yoksa kod doğrudur
}

static BOOL kod_gecerli(const wchar_t *k)                       // KOD UYGUN MU: yeni kodun kurallara uyup uymadığına bakar
{
    int n = lstrlenW(k);                                        // Kodun uzunluğu
    if (n < 4 || n > 64) return FALSE;                          // 4 karakterden kısa, 64'ten uzun olamaz
    for (; *k; k++) if (*k <= L' ' || *k == L'"') return FALSE;  // Boşluk ve çift tırnak içeremez
    return TRUE;                                                // Kurallara uygun
}

static void sure_metni(wchar_t *b, int s)                       // SÜREYİ YAZIYA ÇEVİR: saniyeyi okunur metin yapar
{
    int d = (s + 59) / 60;                                      // Dakikaya çevirir ve yukarı yuvarlar
    if (d >= 60)       swprintf(b, 40, L"%d sa %02d dk", d / 60, d % 60);  // 1 saat ve üstü: "2 sa 15 dk"
    else if (s >= 600) swprintf(b, 40, L"%d dk", d);            // 10 dakika ve üstü: "45 dk"
    else               swprintf(b, 40, L"%d:%02d", s / 60, s % 60);  // 10 dakikadan az: "9:59"
}

/* Sistem PATH'ine klasör ekler ya da çıkarır. */
static BOOL path_guncelle(const wchar_t *kl, BOOL ekle)         // PATH GÜNCELLE: "sure" komutu her klasörden çalışsın diye PATH'i düzenler
{
    HKEY k;                                                     // Kayıt defteri tutamacı
    DWORD n = 0, t = REG_EXPAND_SZ;                             // n: metnin boyutu, t: türü
    BOOL ok = FALSE;                                            // Sonuç, başta başarısız kabul edilir
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, ENVKEY, 0, KEY_READ | KEY_WRITE, &k)) return FALSE;  // Sistem ortam değişkenlerini açar
    if (RegQueryValueExW(k, L"Path", NULL, &t, NULL, &n) || (t != REG_SZ && t != REG_EXPAND_SZ)) {  // PATH'in boyutunu ve türünü öğrenir
        RegCloseKey(k);                                         // Okunamadıysa kapatır
        return FALSE;                                           // ve PATH'i bozmamak için hiç dokunmadan çıkar
    }
    size_t kn = lstrlenW(kl);                                   // Eklenecek klasör adının uzunluğu
    wchar_t *e = calloc(n / 2 + 2, 2), *y = calloc(n / 2 + kn + 4, 2);  // e: eski PATH, y: yeni PATH için bellek ayırır
    if (e && y && !RegQueryValueExW(k, L"Path", NULL, NULL, (BYTE *)e, &n)) {  // Eski PATH'i okur
        BOOL var = FALSE, ilk = TRUE;                           // var: klasör zaten var mı, ilk: ilk parça mı
        wchar_t *p = e;                                         // PATH'in başından taramaya başlar
        for (;;) {                                              // Bütün parçaları sırayla dolaşır
            size_t u = wcscspn(p, L";");                        // Bir sonraki noktalı virgüle kadar olan uzunluk
            BOOL bu = u == kn && !_wcsnicmp(p, kl, kn);         // Bu parça bizim klasörümüz mü?
            if (bu) var = TRUE;                                 // Bizimse "zaten var" diye işaretler
            if (!bu || ekle) {                                  // Kaldırma sırasında bizim klasörü atlar, diğerlerini korur
                if (!ilk) wcscat(y, L";");                      // Parçaların arasına noktalı virgül koyar
                wcsncat(y, p, u);                               // Parçayı yeni PATH'e ekler
                ilk = FALSE;                                    // Artık ilk parça değil
            }
            if (!p[u]) break;                                   // PATH'in sonuna geldiyse durur
            p += u + 1;                                         // Sonraki parçaya geçer
        }
        if (ekle && !var) {                                     // Ekleme isteniyorsa ve klasör yoksa
            size_t yn = wcslen(y);                              // Yeni PATH'in uzunluğu
            if (yn && y[yn - 1] != L';') wcscat(y, L";");       // Sonunda noktalı virgül yoksa ekler
            wcscat(y, kl);                                      // Klasörümüzü en sona ekler
        }
        ok = var == ekle ||                                     // Değişiklik gerekmiyorsa zaten tamamdır
             !RegSetValueExW(k, L"Path", 0, t, (BYTE *)y, (DWORD)(wcslen(y) + 1) * 2);  // Gerekiyorsa yeni PATH'i kaydeder
    }
    free(e); free(y);                                           // Ayrılan belleği geri verir
    RegCloseKey(k);                                             // Kayıt defterini kapatır
    DWORD_PTR r;                                                // Bildirimin sonucu için değişken
    SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)L"Environment",  // Açık programlara "ortam değişti" haberi gönderir
                        SMTO_ABORTIFHUNG, 1000, &r);            // Yanıt vermeyen programı en fazla 1 saniye bekler
    return ok;                                                  // Sonucu döndürür
}

/* ===== SERVİS: SÜREYİ SAYAN KISIM ===== */

static SERVICE_STATUS_HANDLE g_ssh;                             // Servisin Windows'taki tutamacı
static HANDLE g_dur;                                            // "Dur" işareti; verilince ana döngü biter
static CRITICAL_SECTION g_cs;                                   // İki iş parçacığının aynı anda sayacı değiştirmesini önleyen kilit
static HKEY g_k, g_canli;                                       // Kalıcı kayıt ve canlı kayıt tutamaçları
static wchar_t g_gun[16];                                       // Bugünün kayıt adı, örneğin G20261226
static int g_kul, g_sinir, g_pay, g_kapali, g_kaldir;           // kul: kullanılan sn, sinir: günlük sınır, pay: 3 dk'lık pay, kapali: devre dışı mı, kaldir: kaldırılıyor mu
static wchar_t g_exe[MAX_PATH];                                 // Programın kendi dosya yolu

static void kaydet(BOOL diske)                                  // KAYDET: kullanılan süreyi saklar (kapanınca sıfırlanmamasını sağlar)
{
    if (g_gun[0] && !g_kaldir) dw_yaz(g_k, g_gun, g_kul);       // Bugünün kullanımını kayıt defterine yazar
    if (diske && !g_kaldir) RegFlushKey(g_k);                   // İstenirse hemen diske işler
}

/* Her günün süresi ayrı saklanır; tarih geri alınsa da sayaç kaybolmaz. */
static void gun_kontrol(void)                                   // GÜN KONTROLÜ: gün değiştiyse sayacı yeniler, hafta içi/sonu sınırını seçer
{
    SYSTEMTIME t;                                               // Tarih ve saat
    wchar_t g[16];                                              // Bugünün kayıt adı
    GetLocalTime(&t);                                           // Bilgisayarın saatini alır
    swprintf(g, 16, L"G%04d%02d%02d", t.wYear, t.wMonth, t.wDay);  // Tarihten G + yıl ay gün biçiminde ad üretir
    if (lstrcmpW(g, g_gun)) {                                   // Gün değişmiş mi (ya da ilk çalışma mı)?
        kaydet(FALSE);                                          // Önceki günün süresini kaydeder
        lstrcpyW(g_gun, g);                                     // Yeni günün adını aklında tutar
        g_kul = dw_oku(g_k, g, 0);                              // O güne ait kayıtlı süreyi okur, yoksa 0'dan başlar
    }
    g_sinir = (t.wDayOfWeek == 0 || t.wDayOfWeek == 6) ? HAFTA_SONU : HAFTA_ICI;  // Pazar (0) veya cumartesi (6) ise 5 saat, değilse 3 saat
}

static int kalan(void)                                          // KALAN SÜRE: kaç saniye kaldığını hesaplar
{
    int r = g_sinir - g_kul;                                    // Sınırdan kullanılanı çıkarır
    if (r < g_pay) r = g_pay;                                   // 3 dakikalık açılış payı daha büyükse onu kullanır
    return r < 0 ? 0 : r;                                       // Eksiye düşerse 0 döndürür
}

static void canli_yaz(void)                                     // CANLI YAZ: göstergenin okuyacağı bilgiyi günceller
{
    dw_yaz(g_canli, L"Kalan", kalan());                         // Kalan süre
    dw_yaz(g_canli, L"Kapali", g_kapali);                       // Sınır devre dışı mı bilgisi
}

/* Servis kapanış haberini bilerek istemez: haberi alıp dursaydı, Hızlı Başlatma açık
   olan bilgisayarlarda sonraki açılışta yeniden başlamazdı. Süre zaten 10 sn'de bir kaydedilir. */
static void durum_bildir(DWORD d)                               // DURUM BİLDİR: Windows'a servisin çalıştığını/durduğunu söyler
{
    SERVICE_STATUS s = { SERVICE_WIN32_OWN_PROCESS, d, 0, 0, 0, 0, 0 };  // Servis türü ve yeni durumu; hiçbir "dur" isteğini kabul etmez
    SetServiceStatus(g_ssh, &s);                                // Durumu Windows'a iletir
}

static DWORD WINAPI denetim(DWORD c, DWORD t, void *d, void *x)  // DENETİM: Windows'tan servise gelen haberleri karşılar
{
    (void)t; (void)d; (void)x;                                  // Kullanılmayan değerler (derleyici uyarısını önler)
    return c == SERVICE_CONTROL_INTERROGATE ? NO_ERROR : ERROR_CALL_NOT_IMPLEMENTED;  // Durum sorusuna olumlu yanıt verir, diğerlerini desteklemez
}
static BOOL kapat_bilgisayari(void)                             // BİLGİSAYARI KAPAT: süre bitince çağrılır
{
    HANDLE t;                                                   // Yetki tutamacı
    TOKEN_PRIVILEGES p = { 1 };                                 // Açılacak yetki listesi (1 tane)
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &t)) {  // Servisin kendi yetkilerini açar
        LookupPrivilegeValueW(NULL, SE_SHUTDOWN_NAME, &p.Privileges[0].Luid);  // "Bilgisayarı kapatma" yetkisini bulur
        p.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;      // Yetkiyi etkin olarak işaretler
        AdjustTokenPrivileges(t, FALSE, &p, 0, NULL, NULL);     // Yetkiyi uygular
        CloseHandle(t);                                         // Tutamacı kapatır
    }
    return InitiateSystemShutdownExW(NULL, NULL, 0, TRUE, FALSE,  // Beklemeden, programları zorla kapatarak, yeniden başlatmadan kapatır
        SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_OTHER | SHTDN_REASON_FLAG_PLANNED);  // Windows günlüğüne "planlı kapatma" nedenini yazar
}

static HANDLE gosterge_baslat(DWORD oturum)                     // GÖSTERGEYİ BAŞLAT: sol üstteki sayacı kullanıcının ekranında açar
{
    HANDLE tok;                                                 // Kullanıcının kimlik tutamacı
    void *env = NULL;                                           // Kullanıcının ortam değişkenleri
    wchar_t cmd[MAX_PATH + 16];                                 // Çalıştırılacak komut
    STARTUPINFOW si = { sizeof si };                            // Başlatma ayarları
    PROCESS_INFORMATION pi = { 0 };                             // Başlatılan programın bilgileri
    if (!WTSQueryUserToken(oturum, &tok)) return NULL;          // Oturum açan kullanıcıyı alır; henüz kimse yoksa çıkar
    si.lpDesktop = L"winsta0\\default";                         // Kullanıcının gördüğü masaüstünü seçer
    swprintf(cmd, MAX_PATH + 16, L"\"%ls\" --gosterge", g_exe);  // "sure.exe --gosterge" komutunu hazırlar
    CreateEnvironmentBlock(&env, tok, FALSE);                   // Kullanıcının ortam değişkenlerini yükler
    CreateProcessAsUserW(tok, g_exe, cmd, NULL, NULL, FALSE,    // Göstergeyi kullanıcının kendi yetkisiyle başlatır
                         DETACHED_PROCESS | CREATE_UNICODE_ENVIRONMENT, env, NULL, &si, &pi);  // Siyah cmd penceresi açılmadan çalışır
    if (env) DestroyEnvironmentBlock(env);                      // Ortam değişkenlerinin belleğini geri verir
    CloseHandle(tok);                                           // Kimlik tutamacını kapatır
    if (pi.hThread) CloseHandle(pi.hThread);                    // Gereksiz tutamacı kapatır
    return pi.hProcess;                                         // Göstergenin tutamacını döndürür, böylece kapanırsa fark edilir
}

static void komut_isle(wchar_t *m, wchar_t *y, int yn)          // KOMUT İŞLE: cmd'den gelen komutu yürütür (m: gelen, y: yanıt)
{
    wchar_t *k = wcstok(m, L" ");                               // İlk kelime: komut adı
    wchar_t *a = wcstok(NULL, L" "), *b = wcstok(NULL, L" ");   // a: kod, b: varsa yeni kod
    if (!k) k = L"";                                            // Komut boşsa boş metin sayar
    if (!lstrcmpW(k, L"durum")) {                               // "sure durum"
        wchar_t r[40];                                          // Kalan sürenin metni
        EnterCriticalSection(&g_cs);                            // Kilidi alır
        sure_metni(r, kalan());                                 // Kalan süreyi metne çevirir
        int kul = g_kul, sin = g_sinir, kap = g_kapali;         // Değerlerin kopyasını alır
        LeaveCriticalSection(&g_cs);                            // Kilidi bırakır
        swprintf(y, yn, L"Durum         : %ls\r\nBugünkü sınır : %d saat\r\n"  // Yanıtın ilk iki satırını hazırlar
                        L"Kullanılan    : %d sa %02d dk\r\nKalan         : %ls\r\n",  // Yanıtın son iki satırını hazırlar
                 kap ? L"DEVRE DIŞI" : L"etkin", sin / 3600, kul / 3600, kul / 60 % 60,  // Durum, sınır, kullanılan saat ve dakika
                 kap ? L"sınırsız" : r);                        // Devre dışıysa "sınırsız", değilse kalan süre
        return;                                                 // Bu komut bitti
    }
    if (!lstrcmpW(k, L"ac")) {                                  // "sure ac" (kod istemez)
        EnterCriticalSection(&g_cs);                            // Kilidi alır
        if (g_kapali) { g_kapali = 0; g_pay = ACILIS_PAYI; dw_yaz(g_k, L"Kapali", 0); canli_yaz(); }  // Kapalıysa sınırı açar, 3 dakika pay verir ve kaydeder
        LeaveCriticalSection(&g_cs);                            // Kilidi bırakır
        lstrcpyW(y, L"Süre sınırı etkin.\r\n");                 // Yanıtı yazar
        return;                                                 // Bu komut bitti
    }
    /* Buradan sonraki komutlar kod ister. */
    if (!a || !kod_dogru(g_k, a)) {                             // Buradan sonraki komutlar kod ister; kod yoksa ya da yanlışsa
        Sleep(2000);                                            // 2 saniye bekletir, art arda deneme yavaşlar
        lstrcpyW(y, L"Kod yanlış.\r\n");                        // Yanıtı yazar
        return;                                                 // Komutu yapmadan çıkar
    }
    if (!lstrcmpW(k, L"kapat")) {                               // "sure kapat KOD"
        EnterCriticalSection(&g_cs);                            // Kilidi alır
        g_kapali = 1;                                           // Sınırı devre dışı bırakır
        LONG h = dw_yaz(g_k, L"Kapali", 1);                     // Kalıcı olması için kaydeder
        canli_yaz();                                            // Göstergeye haber verir, sayaç gizlenir
        LeaveCriticalSection(&g_cs);                            // Kilidi bırakır
        lstrcpyW(y, h ? L"Devre dışı, ama kaydedilemedi; yeniden başlatınca açılır.\r\n"  // Kaydedilemediyse uyarır
                      : L"Süre sınırı devre dışı. Yeniden açmak için: sure ac\r\n");  // Kaydedildiyse nasıl açılacağını söyler
    } else if (!lstrcmpW(k, L"sifre")) {                        // "sure sifre ESKI YENI"
        if (!b || !kod_gecerli(b)) lstrcpyW(y, L"Yeni kod 4-64 karakter olmalı, boşluk içermemeli.\r\n");  // Yeni kod kurallara uymuyorsa reddeder
        else lstrcpyW(y, kod_kaydet(g_k, b) ? L"Kod değiştirildi.\r\n" : L"Kod kaydedilemedi.\r\n");  // Uyuyorsa yeni kodu kaydeder
    } else if (!lstrcmpW(k, L"kaldir")) {                       // "sure kaldir KOD"
        EnterCriticalSection(&g_cs);                            // Kilidi alır
        g_kaldir = 1;                                           // Kaldırma işaretini koyar
        LeaveCriticalSection(&g_cs);                            // Kilidi bırakır
        lstrcpyW(y, L"Uygulama kaldırıldı.\r\n");               // Yanıtı yazar
    } else lstrcpyW(y, L"Bilinmeyen komut.\r\n");               // Tanınmayan komut
}

static DWORD WINAPI boru_is(void *x)                            // KANAL İŞİ: cmd komutlarını sürekli dinler
{
    (void)x;                                                    // Kullanılmayan değer
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, FALSE };        // Kanalın güvenlik ayarları
    ConvertStringSecurityDescriptorToSecurityDescriptorW(       // Kanala kimlerin bağlanabileceğini belirler:
        L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)", SDDL_REVISION_1, &sa.lpSecurityDescriptor, NULL);  // sistem, yöneticiler ve bu bilgisayarda oturum açan kullanıcı
    HANDLE p = CreateNamedPipeW(BORU, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,  // Yerel kanalı oluşturur
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,  // Mesaj mesaj çalışır, ağdaki başka bilgisayarları reddeder
        1, 2048, 2048, 0, &sa);                                 // Aynı anda 1 bağlantı, 2048 baytlık alan
    if (p == INVALID_HANDLE_VALUE) return 1;                    // Oluşturulamazsa çıkar
    for (;;) {                                                  // Sürekli dinler
        if (ConnectNamedPipe(p, NULL) || GetLastError() == ERROR_PIPE_CONNECTED) {  // Bir komut bağlanana kadar bekler
            wchar_t m[512], y[512] = L"";                       // m: gelen komut, y: yanıt
            DWORD n;                                            // Okunan/yazılan bayt sayısı
            if (ReadFile(p, m, sizeof m - 2, &n, NULL)) {       // Komutu okur
                m[n / 2] = 0;                                   // Metnin sonunu işaretler
                komut_isle(m, y, 512);                          // Komutu yürütür
                SecureZeroMemory(m, sizeof m);                  // İçinde kod olduğu için belleği siler
                WriteFile(p, y, lstrlenW(y) * 2, &n, NULL);     // Yanıtı cmd'ye gönderir
                FlushFileBuffers(p);                            // Yanıtın okunmasını bekler
            }
            if (g_kaldir) { SetEvent(g_dur); return 0; }        // Kaldırma istendiyse servisi durdurur
        } else Sleep(200);                                      // Bağlantı hatası olursa kısa bekler
        DisconnectNamedPipe(p);                                 // Bağlantıyı kapatır, sıradakini bekler
    }
}

static void kendini_kaldir(void)                                // KENDİNİ KALDIR: uygulamayı bilgisayardan temizler
{
    wchar_t kl[MAX_PATH], eski[MAX_PATH + 32];                  // kl: kurulum klasörü, eski: exe'nin geçici adı
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);  // Servis yöneticisini açar
    if (m) {                                                    // Açıldıysa
        SC_HANDLE s = OpenServiceW(m, AD, DELETE);              // Kendi servis kaydını bulur
        if (s) { DeleteService(s); CloseServiceHandle(s); }     // Servisi siler
        CloseServiceHandle(m);                                  // Servis yöneticisini kapatır
    }
    RegCloseKey(g_k); RegCloseKey(g_canli);                     // Kayıt defteri tutamaçlarını kapatır
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, ANAHTAR);                 // Kod ve süre kayıtlarını siler
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, CANLI);                   // Canlı kaydı siler
    lstrcpyW(kl, g_exe);                                        // Program yolunu kopyalar
    *wcsrchr(kl, L'\\') = 0;                                    // Sondaki dosya adını atar, klasör kalır
    path_guncelle(kl, FALSE);                                   // Klasörü PATH'ten çıkarır
    /* Çalışan exe silinemez: adı değiştirilir, sonraki açılışta silinir.
       Böylece hemen yeniden kurulursa yeni dosya silinmez. */
    swprintf(eski, MAX_PATH + 32, L"%ls\\eski_%lu.exe", kl, GetTickCount());  // Çalışan exe silinemediği için yeni bir ad hazırlar
    if (MoveFileW(g_exe, eski)) MoveFileExW(eski, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);  // Adını değiştirir, sonraki açılışta silinmesini ister
    MoveFileExW(kl, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);         // Boş kalan klasörün de silinmesini ister
}

static void WINAPI servis_main(DWORD c, wchar_t **v)            // SERVİSİN ANA BÖLÜMÜ: bilgisayar açılınca çalışır ve süreyi sayar
{
    (void)c; (void)v;                                           // Kullanılmayan değerler
    HANDLE gos = NULL;                                          // Göstergenin tutamacı (henüz yok)
    DWORD gos_ot = 0xFFFFFFFF, sayac = 0;                       // Göstergenin oturumu ve tur sayacı
    ULONGLONG once, simdi, artik = 0;                           // Önceki zaman, şimdiki zaman, saniyeden artan kısım

    InitializeCriticalSection(&g_cs);                           // Kilidi hazırlar
    g_dur = CreateEventW(NULL, TRUE, FALSE, NULL);              // "Dur" işaretini hazırlar
    g_ssh = RegisterServiceCtrlHandlerExW(AD, denetim, NULL);   // Windows haberlerinin "denetim" bölümüne gelmesini sağlar
    if (!g_ssh) return;                                         // Kaydolamazsa çıkar
    GetModuleFileNameW(NULL, g_exe, MAX_PATH);                  // Kendi dosya yolunu öğrenir
    if (reg_ac(ANAHTAR, L"D:P(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)", 0, &g_k) ||  // Kalıcı kaydı açar
        reg_ac(CANLI, L"D:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)", REG_OPTION_VOLATILE, &g_canli)) {  // Bellekteki canlı kaydı açar (kullanıcılar sadece okur)
        ExitProcess(1);                                         // Açılamazsa hata ile çıkar, Windows servisi yeniden başlatır
    }
    g_kapali = dw_oku(g_k, L"Kapali", 0) != 0;                  // Sınırın devre dışı bırakılıp bırakılmadığını okur
    g_pay = ACILIS_PAYI;                                        // 3 dakikalık açılış payını verir
    gun_kontrol();                                              // Bugünün kayıtlı süresini yükler
    canli_yaz();                                                // Göstergeye ilk bilgiyi yazar
    CreateThread(NULL, 64 * 1024, boru_is, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);  // Komut dinleyen kanalı ayrı iş parçacığında başlatır
    durum_bildir(SERVICE_RUNNING);                              // Windows'a "çalışıyorum" der

    QueryUnbiasedInterruptTime(&once);                          // Başlangıç zamanını alır; uykuda geçen süre sayılmaz
    while (WaitForSingleObject(g_dur, 1000) == WAIT_TIMEOUT) {  // "Dur" gelene kadar saniyede bir döner, arada işlemciyi kullanmaz
        QueryUnbiasedInterruptTime(&simdi);                     // Şimdiki zamanı alır
        artik += (simdi - once) * HIZ;                          // Geçen süreyi ekler
        once = simdi;                                           // Sonraki tur için zamanı saklar
        int gecen = (int)(artik / 10000000);                    // Tam saniyeye çevirir
        artik %= 10000000;                                      // Artan kısmı kaybetmez

        EnterCriticalSection(&g_cs);                            // Kilidi alır
        gun_kontrol();                                          // Gece yarısı geçtiyse sayacı yeniler
        if (!g_kapali) {                                        // Sınır etkinse
            g_kul += gecen;                                     // Kullanılan süreyi artırır
            g_pay = g_pay > gecen ? g_pay - gecen : 0;          // Açılış payını azaltır
        }
        canli_yaz();                                            // Göstergenin bilgisini günceller
        BOOL bitti = !g_kapali && kalan() == 0;                 // Süre bitti mi?
        if (bitti || ++sayac % 10 == 0) kaydet(bitti || sayac % 60 == 0);  // 10 saniyede bir kaydeder, 60 saniyede bir diske işler
        LeaveCriticalSection(&g_cs);                            // Kilidi bırakır

        if (bitti) {                                            // Süre bittiyse
            kapat_bilgisayari();                                // Bilgisayarı kapatır
            if (WaitForSingleObject(g_dur, 10000) != WAIT_TIMEOUT) break;  // 10 saniye bekler, kapanış başladıysa çıkar
            continue;                                           // Kapanmadıysa yeniden dener
        }
        if (sayac % 2 == 0) {                                   // 2 saniyede bir göstergeyi kontrol eder
            DWORD ot = WTSGetActiveConsoleSessionId();          // Ekrandaki aktif oturumu öğrenir
            if (gos && (ot != gos_ot || WaitForSingleObject(gos, 0) != WAIT_TIMEOUT)) {  // Kullanıcı değiştiyse ya da gösterge kapandıysa
                TerminateProcess(gos, 0);                       // Eski göstergeyi sonlandırır
                CloseHandle(gos);                               // Tutamacını kapatır
                gos = NULL;                                     // "Gösterge yok" olarak işaretler
            }
            if (!gos && ot != 0xFFFFFFFF) { gos = gosterge_baslat(ot); gos_ot = ot; }  // Gösterge yoksa yeniden başlatır
        }
    }
    if (gos) TerminateProcess(gos, 0);                          // Servis biterken göstergeyi de kapatır
    if (g_kaldir) kendini_kaldir();                             // Kaldırma istendiyse temizliği yapar
    durum_bildir(SERVICE_STOPPED);                              // Windows'a "durdum" der
}

/* ===== GÖSTERGE: SOL ÜSTTEKİ SAYAÇ ===== */

static wchar_t g_metin[96];                                     // Ekranda yazan metin
static HFONT g_kucuk, g_buyuk;                                  // Normal ve uyarı yazı tipleri
static BOOL g_uyari;                                            // Şu an büyük uyarı mı gösteriliyor?
static COLORREF g_renk;                                         // Yazı rengi
static int g_dpi = 96;                                          // Ekran ölçeği (96 = %100)

static void goster(HWND w)                                      // GÖSTER: sol üstteki yazıyı saniyede bir günceller
{
    static HKEY k;                                              // Canlı kaydın tutamacı
    static BOOL gorunur;                                        // Yazı şu an görünüyor mu?
    static int tik;                                             // Tur sayacı
    wchar_t m[96], s[40];                                       // m: gösterilecek metin, s: süre metni
    if (!k && RegOpenKeyExW(HKEY_LOCAL_MACHINE, CANLI, 0, KEY_READ, &k)) { DestroyWindow(w); return; }  // Canlı kaydı açar, yoksa kapanır
    DWORD r = dw_oku(k, L"Kalan", 0xFFFFFFFF);                  // Kalan süreyi okur
    if (r == 0xFFFFFFFF) { DestroyWindow(w); return; }          // Kayıt silinmişse uygulama kaldırılmıştır, kapanır
    if (dw_oku(k, L"Kapali", 0)) {                              // Sınır devre dışıysa
        if (gorunur) { ShowWindow(w, SW_HIDE); gorunur = FALSE; }  // Yazıyı gizler
        return;                                                 // Başka işlem yapmaz
    }
    sure_metni(s, r);                                           // Kalan süreyi metne çevirir
    g_uyari = r <= 180 || (r > 285 && r <= 300) || (r > 885 && r <= 900);  // 15 ve 5 dk kala 15 saniye, son 3 dk'da sürekli uyarı gösterir
    if (g_uyari) swprintf(m, 96, L"Bilgisayar %ls sonra kapanacak - çalışmanızı kaydedin", s);  // Uyarı metnini hazırlar
    else lstrcpyW(m, s);                                        // Uyarı yoksa sadece süreyi yazar
    g_renk = r <= 300 ? RGB(255, 110, 100) : r <= 900 ? RGB(255, 200, 90) : RGB(235, 235, 235);  // Son 5 dk kırmızı, son 15 dk sarı, diğer zamanlarda açık gri

    if (!gorunur || lstrcmpW(m, g_metin)) {                     // Sadece yazı değiştiyse yeniden çizer (bilgisayarı yormaz)
        lstrcpyW(g_metin, m);                                   // Yeni metni saklar
        HDC dc = GetDC(w);                                      // Çizim alanını alır
        SIZE b;                                                 // Metnin ekrandaki boyutu
        SelectObject(dc, g_uyari ? g_buyuk : g_kucuk);          // Uyarıda büyük, normalde küçük yazı tipi seçer
        GetTextExtentPoint32W(dc, m, lstrlenW(m), &b);          // Metnin kaplayacağı alanı ölçer
        ReleaseDC(w, dc);                                       // Çizim alanını bırakır
        int px = MulDiv(g_uyari ? 10 : 4, g_dpi, 96), py = MulDiv(g_uyari ? 6 : 1, g_dpi, 96);  // Kenar boşluklarını ekran ölçeğine göre hesaplar
        SetWindowPos(w, HWND_TOPMOST, 0, 0, b.cx + 2 * px, b.cy + 2 * py,  // Pencereyi sol üst köşeye (0,0) koyar ve yazıya göre boyutlar
                     SWP_NOACTIVATE | SWP_SHOWWINDOW);          // Kullandığın pencerenin odağını bozmadan gösterir
        InvalidateRect(w, NULL, TRUE);                          // Yeniden çizilmesini ister
        gorunur = TRUE;                                         // Artık görünüyor
    } else if (++tik % 5 == 0)                                  // Yazı değişmediyse 5 saniyede bir
        SetWindowPos(w, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE);  // Pencereyi diğerlerinin üstünde tutar
}

static LRESULT CALLBACK pencere(HWND w, UINT m, WPARAM a, LPARAM b)  // PENCERE: göstergeye gelen olayları karşılar
{
    switch (m) {                                                // Olayın türüne bakar
    case WM_TIMER: goster(w); return 0;                         // Saniyelik zamanlayıcı: yazıyı günceller
    case WM_PAINT: {                                            // Çizim isteği geldiğinde
        PAINTSTRUCT ps;                                         // Çizim bilgileri
        RECT r;                                                 // Pencerenin alanı
        HDC dc = BeginPaint(w, &ps);                            // Çizime başlar
        GetClientRect(w, &r);                                   // Pencerenin boyutunu alır
        FillRect(dc, &r, GetStockObject(BLACK_BRUSH));          // Arka planı siyaha boyar
        SelectObject(dc, g_uyari ? g_buyuk : g_kucuk);          // Yazı tipini seçer
        SetBkMode(dc, TRANSPARENT);                             // Yazının arkasını saydam yapar
        SetTextColor(dc, g_renk);                               // Yazı rengini ayarlar
        DrawTextW(dc, g_metin, -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE);  // Süreyi ortalayarak yazar
        EndPaint(w, &ps);                                       // Çizimi bitirir
        return 0; }                                             // Çizim tamam
    case WM_APP: DestroyWindow(w); return 0;                    // Yeni gösterge açıldıysa yerini ona bırakır
    case WM_CLOSE: return 0;                                    // Kapatma isteğini yok sayar
    case WM_DESTROY: PostQuitMessage(0); return 0;              // Pencere yok edildiyse program biter
    }
    return DefWindowProcW(w, m, a, b);                          // Diğer olayları Windows'a bırakır
}

static int gosterge(void)                                       // GÖSTERGE: sol üstteki küçük pencereyi oluşturur
{
    HINSTANCE h = GetModuleHandleW(NULL);                       // Programın tutamacı
    HANDLE mx = CreateMutexW(NULL, TRUE, L"Local\\SureSiniriGosterge");  // Aynı anda tek gösterge olması için işaret koyar
    if (GetLastError() == ERROR_ALREADY_EXISTS) {               // Eski bir gösterge hâlâ açıksa
        HWND e = FindWindowW(L"SureSiniriGosterge", NULL);      // Onun penceresini bulur
        if (e) PostMessageW(e, WM_APP, 0, 0);                   // Yerini bırakmasını ister
        if (WaitForSingleObject(mx, 3000) == WAIT_TIMEOUT) return 0;  // 3 saniyede bırakmazsa bu kopya çıkar
    }
    SetProcessDPIAware();                                       // Yüksek çözünürlüklü ekranda yazının bulanık olmasını önler
    HDC dc = GetDC(NULL);                                       // Ekranın çizim alanını alır
    g_dpi = GetDeviceCaps(dc, LOGPIXELSY);                      // Ekran ölçeğini öğrenir
    ReleaseDC(NULL, dc);                                        // Çizim alanını bırakır
    g_kucuk = CreateFontW(-MulDiv(11, g_dpi, 96), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,  // Küçük yazı tipi: 11 piksel (sayaç büyüklüğü buradan değişir)
                          0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");  // Segoe UI, yumuşatılmış kenarlar
    g_buyuk = CreateFontW(-MulDiv(16, g_dpi, 96), 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET,  // Uyarı yazı tipi: 16 piksel, yarı kalın
                          0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");  // Segoe UI, yumuşatılmış kenarlar
    WNDCLASSW wc = { 0 };                                       // Pencere türünün ayarları
    wc.lpfnWndProc = pencere; wc.hInstance = h; wc.lpszClassName = L"SureSiniriGosterge";  // Olayları "pencere" bölümüne bağlar ve ad verir
    RegisterClassW(&wc);                                        // Pencere türünü kaydeder
    HWND w = CreateWindowExW(WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW |  // Yarı saydam, tıklamayı geçiren, hep üstte duran
                             WS_EX_NOACTIVATE, wc.lpszClassName, L"Süre Sınırı", WS_POPUP,  // ve görev çubuğunda görünmeyen pencere açar
                             0, 0, 1, 1, NULL, NULL, h, NULL);  // Konum ve boyut (sonra yazıya göre ayarlanır)
    SetLayeredWindowAttributes(w, 0, 190, LWA_ALPHA);           // Saydamlık: 0 görünmez, 255 tam görünür
    SetTimer(w, 1, 1000, NULL);                                 // Her 1000 milisaniyede (1 saniye) bir haber verir
    goster(w);                                                  // İlk gösterimi hemen yapar
    MSG m;                                                      // Gelen olay
    while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);  // Program kapanana kadar olayları işler
    return 0;                                                   // Normal çıkış
}

/* ===== KOMUTLAR VE KURULUM ===== */

static BOOL yonetici(void)                                      // YÖNETİCİ Mİ: programın yönetici izniyle açılıp açılmadığına bakar
{
    HANDLE t;                                                   // Yetki tutamacı
    TOKEN_ELEVATION e = { 0 };                                  // Yetki yükseltme bilgisi
    DWORD n;                                                    // Okunan boyut
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) {  // Kendi yetki bilgisini açar
        GetTokenInformation(t, TokenElevation, &e, sizeof e, &n);  // Yönetici izni var mı okur
        CloseHandle(t);                                         // Tutamacı kapatır
    }
    return e.TokenIsElevated != 0;                              // Yönetici ise doğru döner
}

static BOOL kurulu(void)                                        // KURULU MU: uygulama daha önce kurulmuş mu bakar
{
    BOOL v = FALSE;                                             // Başta "kurulu değil" kabul eder
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);  // Servis yöneticisini açar
    if (m) {                                                    // Açıldıysa
        SC_HANDLE s = OpenServiceW(m, AD, SERVICE_QUERY_STATUS);  // SureSiniri servisini arar
        v = s != NULL || GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST;  // Bulunduysa kuruludur
        if (s) CloseServiceHandle(s);                           // Servis tutamacını kapatır
        CloseServiceHandle(m);                                  // Servis yöneticisini kapatır
    }
    return v;                                                   // Sonucu döndürür
}

static int gonder(const wchar_t *m)                             // GÖNDER: komutu servise iletir ve yanıtı ekrana yazar
{
    wchar_t y[513];                                             // Yanıt için alan
    DWORD n;                                                    // Gelen bayt sayısı
    for (int i = 0; i < 20; i++) {                              // En fazla 20 kez dener
        if (CallNamedPipeW(BORU, (void *)m, lstrlenW(m) * 2, y, sizeof y - 2, &n, 15000)) {  // Komutu kanaldan gönderir, yanıtı alır
            y[n / 2] = 0;                                       // Yanıtın sonunu işaretler
            yaz(y);                                             // Yanıtı ekrana yazar
            return wcsstr(y, L"yanlış") != NULL;                // Kod yanlışsa 1, değilse 0 döndürür
        }
        Sleep(250);                                             // Servis meşgulse çeyrek saniye bekleyip tekrar dener
    }
    yaz(L"Servise ulaşılamadı. Uygulama kurulu olmayabilir.\r\n");  // Servis hiç yanıt vermediyse bildirir
    return 2;                                                   // Hata kodu 2
}

static BOOL satir_oku(const wchar_t *soru, wchar_t *b, int n)   // SATIR OKU: kullanıcının yazdığını okur
{
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);                  // Klavye girişini alır
    DWORD m = 0, k = 0;                                         // m: konsol modu, k: okunan karakter sayısı
    BOOL ok, kon = GetConsoleMode(h, &m);                       // Gerçek konsol mu diye bakar
    yaz(soru);                                                  // Soruyu ekrana yazar
    if (kon) {                                                  // Gerçek konsolsa
        SetConsoleMode(h, (m | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT) & ~ENABLE_ECHO_INPUT);  // Yazılanın ekranda görünmesini kapatır (kod gizli kalsın)
        ok = ReadConsoleW(h, b, n - 1, &k, NULL);               // Enter'a kadar yazılanı okur
        SetConsoleMode(h, m);                                   // Konsolu eski haline getirir
    } else {                                                    // Giriş bir dosyadan geliyorsa
        char c;                                                 // Tek karakter
        DWORD o;                                                // Okunan bayt sayısı
        while ((int)k < n - 1 && ReadFile(h, &c, 1, &o, NULL) && o && c != '\n') b[k++] = (BYTE)c;  // Satır sonuna kadar karakter karakter okur
        ok = k > 0;                                             // Bir şey okunduysa başarılı
    }
    b[k] = 0;                                                   // Metnin sonunu işaretler
    b[wcscspn(b, L"\r\n")] = 0;                                 // Sondaki Enter karakterini siler
    yaz(L"\r\n");                                               // Alt satıra geçer
    return ok;                                                  // Sonucu döndürür
}

static int hata(const wchar_t *ne)                              // HATA: hata mesajını Windows hata koduyla yazar
{
    wchar_t b[256];                                             // Mesaj için alan
    swprintf(b, 256, L"HATA: %ls (kod %lu)\r\n", ne, GetLastError());  // Mesajı hazırlar
    yaz(b);                                                     // Ekrana yazar
    return 1;                                                   // Başarısız sonucu döndürür
}

static BOOL kurulum_yolu(wchar_t *kl, wchar_t *hedef)           // KURULUM YOLU: uygulamanın kurulduğu klasörü ve dosyayı bulur
{
    if (FAILED(SHGetFolderPathW(NULL, CSIDL_PROGRAM_FILES, NULL, 0, kl))) return FALSE;  // "Program Files" klasörünü bulur
    lstrcatW(kl, L"\\SureSiniri");                              // Sonuna SureSiniri ekler
    swprintf(hedef, MAX_PATH, L"%ls\\sure.exe", kl);            // Hedef dosya: SureSiniri klasöründe sure.exe
    return TRUE;                                                // Bulundu
}

static BOOL ayni_dosya(const wchar_t *a, const wchar_t *b)      // AYNI DOSYA MI: iki exe'nin içeriğini karşılaştırır
{
    HANDLE x = CreateFileW(a, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);  // İlk dosyayı açar
    HANDLE z = CreateFileW(b, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);  // İkinci dosyayı açar
    BOOL ayni = x != INVALID_HANDLE_VALUE && z != INVALID_HANDLE_VALUE;  // İkisi de açılabildiyse karşılaştırmaya geçer
    while (ayni) {                                              // Fark bulunana kadar okur
        BYTE p[4096], q[4096];                                  // Okunan parçalar
        DWORD n = 0, m = 0;                                     // Okunan bayt sayıları
        ayni = ReadFile(x, p, sizeof p, &n, NULL) && ReadFile(z, q, sizeof q, &m, NULL) && n == m && !memcmp(p, q, n);  // Parçalar aynı mı?
        if (!n) break;                                          // Dosya bittiyse durur
    }
    if (x != INVALID_HANDLE_VALUE) CloseHandle(x);              // İlk dosyayı kapatır
    if (z != INVALID_HANDLE_VALUE) CloseHandle(z);              // İkinci dosyayı kapatır
    return ayni;                                                // Sonucu döndürür
}

static BOOL guncel(void)                                        // GÜNCEL Mİ: kurulu sürüm bu dosyayla aynı ve çalışıyor mu bakar
{
    wchar_t ben[MAX_PATH], kl[MAX_PATH], hedef[MAX_PATH];       // Dosya yolları
    SERVICE_STATUS d = { 0 };                                   // Servisin durumu
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);  // Servis yöneticisini açar
    SC_HANDLE s = m ? OpenServiceW(m, AD, SERVICE_QUERY_STATUS) : NULL;  // Servisi bulur
    if (s) { QueryServiceStatus(s, &d); CloseServiceHandle(s); }  // Durumunu öğrenir
    if (m) CloseServiceHandle(m);                               // Servis yöneticisini kapatır
    GetModuleFileNameW(NULL, ben, MAX_PATH);                    // Bu dosyanın yerini öğrenir
    return d.dwCurrentState == SERVICE_RUNNING && kurulum_yolu(kl, hedef) && ayni_dosya(ben, hedef);  // Çalışıyor ve aynıysa günceldir
}

static void servis_ayarla(SC_HANDLE s)                          // SERVİS AYARLA: açılışta başlama ve kapanırsa yeniden başlama kuralları
{
    ChangeServiceConfigW(s, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL);  // OTOMATİK BAŞLATMA: bilgisayar her açıldığında çalışır
    SERVICE_DESCRIPTIONW ac = { L"Günlük bilgisayar kullanım süresini sınırlar. Kaldırmak için: sure kaldir KOD" };  // Servisin açıklama yazısı
    ChangeServiceConfig2W(s, SERVICE_CONFIG_DESCRIPTION, &ac);  // Açıklamayı servise ekler
    SC_ACTION e[3] = { { SC_ACTION_RESTART, 1000 }, { SC_ACTION_RESTART, 1000 }, { SC_ACTION_RESTART, 1000 } };  // Servis kapanırsa 1 saniye sonra yeniden başlatılacak (3 kural)
    SERVICE_FAILURE_ACTIONSW f = { 86400, NULL, NULL, 3, e };   // Hata sayacı günde bir sıfırlanır (86400 saniye)
    ChangeServiceConfig2W(s, SERVICE_CONFIG_FAILURE_ACTIONS, &f);  // Yeniden başlatma kurallarını servise ekler
}

static int guncelle(void)                                       // GÜNCELLE: kod ve sayaç kalır, sadece program yenilenir
{
    wchar_t ben[MAX_PATH], kl[MAX_PATH], hedef[MAX_PATH], eski[MAX_PATH + 32];  // Dosya yolları
    HANDLE p[16], t;                                            // Kapatılacak eski kopyalar ve yetki tutamacı
    int n = 0;                                                  // Bulunan eski kopya sayısı
    yaz(L"\r\n  Uygulama güncelleniyor. Kodunuz ve sayacınız korunur.\r\n\r\n");  // Ne yapıldığını yazar
    if (!kurulum_yolu(kl, hedef)) return hata(L"Klasör bulunamadı");  // Kurulum yerini bulur
    GetModuleFileNameW(NULL, ben, MAX_PATH);                    // Bu dosyanın yerini öğrenir
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);  // Servis yöneticisini açar
    SC_HANDLE s = m ? OpenServiceW(m, AD, SERVICE_ALL_ACCESS) : NULL;  // Servisi tam yetkiyle açar
    if (!s) return hata(L"Servis açılamadı");                   // Açılamazsa hata verir
    servis_ayarla(s);                                           // Açılışta başlama kurallarını yeniler

    TOKEN_PRIVILEGES y = { 1 };                                 // Açılacak yetki listesi (1 tane)
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &t)) {  // Kendi yetkilerini açar
        LookupPrivilegeValueW(NULL, SE_DEBUG_NAME, &y.Privileges[0].Luid);  // Sistem programını kapatabilme yetkisini bulur
        y.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;      // Yetkiyi etkin olarak işaretler
        AdjustTokenPrivileges(t, FALSE, &y, 0, NULL, NULL);     // Yetkiyi uygular
        CloseHandle(t);                                         // Tutamacı kapatır
    }
    HANDLE l = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);  // Çalışan programların listesini alır
    PROCESSENTRY32W e = { sizeof e };                           // Listedeki bir program
    for (BOOL v = Process32FirstW(l, &e); v && n < 16; v = Process32NextW(l, &e)) {  // Listeyi dolaşır
        wchar_t yol[MAX_PATH];                                  // Programın yolu
        DWORD u = MAX_PATH;                                     // Yolun uzunluğu
        if (e.th32ProcessID == GetCurrentProcessId() || lstrcmpiW(e.szExeFile, L"sure.exe")) continue;  // Kendini ve başka programları atlar
        HANDLE h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, e.th32ProcessID);  // Eski kopyayı açar
        if (!h) continue;                                       // Açılamazsa atlar
        if (QueryFullProcessImageNameW(h, 0, yol, &u) && !lstrcmpiW(yol, hedef)) p[n++] = h;  // Gerçekten bizim programsa listeye alır
        else CloseHandle(h);                                    // Değilse dokunmaz
    }
    CloseHandle(l);                                             // Listeyi kapatır

    if (lstrcmpiW(ben, hedef)) {                                // Kurulu kopyadan çalıştırılmadıysa dosyayı yeniler
        CreateDirectoryW(kl, NULL);                             // Klasör silinmişse yeniden oluşturur
        swprintf(eski, MAX_PATH + 32, L"%ls\\eski_%lu.exe", kl, GetTickCount());  // Eski dosya için geçici ad hazırlar
        BOOL tasindi = MoveFileW(hedef, eski);                  // Çalışan eski dosyanın adını değiştirir
        if (!CopyFileW(ben, hedef, FALSE)) {                    // Yeni dosyayı yerine kopyalar
            DWORD h = GetLastError();                           // Hata kodunu saklar
            if (tasindi) MoveFileW(eski, hedef);                // Kopyalanamadıysa eskisini geri koyar
            SetLastError(h);                                    // Hata kodunu geri yükler
            return hata(L"Dosya kopyalanamadı");                // Hata verip çıkar
        }
        if (tasindi) MoveFileExW(eski, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);  // Eskisini sonraki açılışta sildirir
    }
    for (int i = 0; i < n; i++) {                               // Eski kopyaları sırayla kapatır
        TerminateProcess(p[i], 1);                              // Programı sonlandırır
        WaitForSingleObject(p[i], 3000);                        // Kapanmasını bekler
        CloseHandle(p[i]);                                      // Tutamacını kapatır
    }
    path_guncelle(kl, TRUE);                                    // "sure" komutunun PATH'te olduğundan emin olur
    Sleep(2000);                                                // Windows'un servisi kendiliğinden başlatmasını bekler
    if (!StartServiceW(s, 0, NULL) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)  // Başlamadıysa kendisi başlatır
        return hata(L"Servis başlatılamadı, bilgisayarı yeniden başlatın");  // O da olmazsa bildirir
    CloseServiceHandle(s); CloseServiceHandle(m);               // Tutamaçları kapatır
    yaz(L"  Güncelleme tamam. Bilgisayar her açıldığında kendiliğinden başlar.\r\n\r\n");  // Bittiğini yazar
    return gonder(L"durum");                                    // Güncel durumu gösterir
}

static int kur(void)                                            // KUR: uygulamayı bilgisayara kurar
{
    wchar_t ben[MAX_PATH], kl[MAX_PATH], hedef[MAX_PATH], yol[MAX_PATH + 32], k1[80], k2[80];  // Dosya yolları ve iki kez girilen kod için alanlar
    HKEY k;                                                     // Kayıt defteri tutamacı
    if (kurulu()) return guncelle();                            // Zaten kuruluysa kodu sormadan sadece günceller

    LONG r = reg_ac(ANAHTAR, L"D:P(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)", 0, &k);  // Sadece sistem ve yöneticinin açabildiği kaydı oluşturur ya da açar
    if (r) { SetLastError(r); return hata(L"Ayarlar açılamadı"); }  // Açılamazsa hata verir
    BOOL kodlu = RegQueryValueExW(k, L"Kod", NULL, NULL, NULL, NULL) == 0;  // Daha önce kod belirlenmiş mi bakar
    yaz(L"\r\n  SÜRE SINIRI KURULUMU\r\n\r\n"                   // Kurulum başlığı
        L"  Hafta içi günde 3 saat, hafta sonu günde 5 saat.\r\n"  // Sınırları anlatır
        L"  Süre bitince bilgisayar kapanır.\r\n\r\n");           // Süre bitince ne olacağını anlatır
    if (kodlu) yaz(L"  Önceki kodunuz korunuyor, yeniden girmeniz gerekmez.\r\n");  // Kod varsa bir daha sormaz
    else {                                                      // Kod yoksa bir kez belirletir
        yaz(L"  Sınırı kapatmak için kullanılacak bir kod belirleyin\r\n"  // Kod belirlenmesini ister
            L"  (en az 4 karakter, boşluksuz; yazarken görünmez).\r\n\r\n");  // Kod kuralını anlatır
        for (;;) {                                              // Geçerli kod girilene kadar tekrarlar
            if (!satir_oku(L"  Kod        : ", k1, 80)) return 1;  // Kodu sorar
            if (!kod_gecerli(k1)) { yaz(L"  Kod 4-64 karakter olmalı, boşluk içermemeli.\r\n"); continue; }  // Kurala uymuyorsa tekrar sorar
            if (!satir_oku(L"  Kod tekrar : ", k2, 80)) return 1;  // Kodu ikinci kez sorar
            if (!lstrcmpW(k1, k2)) break;                       // İkisi aynıysa devam eder
            yaz(L"  Kodlar aynı değil, tekrar deneyin.\r\n");   // Farklıysa uyarır ve tekrar sorar
        }
        BOOL ok = kod_kaydet(k, k1);                            // Kodun özetini kaydeder
        SecureZeroMemory(k1, sizeof k1); SecureZeroMemory(k2, sizeof k2);  // Kodu bellekten siler
        if (!ok) return hata(L"Kod kaydedilemedi");             // Kaydedilemediyse hata verir
    }
    RegCloseKey(k);                                             // Kaydı kapatır

    if (!kurulum_yolu(kl, hedef)) return hata(L"Klasör bulunamadı");  // Kurulum yerini bulur
    CreateDirectoryW(kl, NULL);                                 // Klasörü oluşturur
    GetModuleFileNameW(NULL, ben, MAX_PATH);                    // Çalışan exe'nin yerini öğrenir
    if (lstrcmpiW(ben, hedef) && !CopyFileW(ben, hedef, FALSE)) return hata(L"Dosya kopyalanamadı");  // Exe'yi hedef klasöre kopyalar
    SC_HANDLE m = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);  // Servis yöneticisini servis kurma izniyle açar
    if (!m) return hata(L"Servis yöneticisi açılamadı");        // Açılamazsa hata verir
    swprintf(yol, MAX_PATH + 32, L"\"%ls\" --servis", hedef);   // Servisin çalıştıracağı komut: sure.exe --servis
    SC_HANDLE s = CreateServiceW(m, AD, L"Süre Sınırı", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,  // Servisi oluşturur
        SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, yol, NULL, NULL, NULL, NULL, NULL);  // OTOMATİK BAŞLATMA: bilgisayar her açıldığında çalışmasını sağlar
    if (!s) {                                                   // Oluşturulamadıysa
        if (GetLastError() == ERROR_SERVICE_MARKED_FOR_DELETE)  // Eski kurulum hâlâ siliniyorsa
            yaz(L"Önceki kurulum tam silinmemiş. Bilgisayarı yeniden başlatıp tekrar kurun.\r\n");  // Yeniden başlatmayı önerir
        return hata(L"Servis kurulamadı");                      // Hata verip çıkar
    }
    servis_ayarla(s);                                           // Açılışta ve kapanırsa yeniden başlama kurallarını ekler
    BOOL y = path_guncelle(kl, TRUE);                           // "sure" komutunu PATH'e ekler
    if (!StartServiceW(s, 0, NULL)) return hata(L"Servis başlatılamadı");  // Servisi hemen başlatır
    CloseServiceHandle(s); CloseServiceHandle(m);               // Tutamaçları kapatır

    yaz(L"\r\n  Kurulum tamam. Sayaç çalışıyor.\r\n\r\n");      // Kurulumun bittiğini yazar
    gonder(L"durum");                                           // Güncel durumu gösterir
    yaz(L"\r\n  Kapatmak için yeni bir cmd penceresinde:  sure kapat KODUNUZ\r\n");  // Kapatma komutunu hatırlatır
    if (!y) yaz(L"  (\"sure\" bulunamazsa: \"C:\\Program Files\\SureSiniri\\sure.exe\" kapat KODUNUZ)\r\n");  // PATH eklenemediyse tam dosya yolunu gösterir
    return 0;                                                   // Başarılı
}

static void yardim(void)                                        // YARDIM: komut listesini yazar
{
    yaz(L"\r\nKomutlar:\r\n"                                    // Başlık
        L"  sure durum               kalan süreyi gösterir\r\n"  // durum komutu
        L"  sure kapat KOD           sınırı devre dışı bırakır\r\n"  // kapat komutu
        L"  sure ac                  sınırı yeniden etkinleştirir\r\n"  // ac komutu
        L"  sure sifre ESKI YENI     kodu değiştirir\r\n"       // sifre komutu
        L"  sure kaldir KOD          uygulamayı bilgisayardan kaldırır\r\n");  // kaldir komutu
}

static void bekle(void)                                         // BEKLE: çift tıklamayla açılınca pencerenin hemen kapanmasını önler
{
    DWORD p[2];                                                 // Bu pencereyi kullanan programlar
    if (GetConsoleProcessList(p, 2) == 1) {                     // Pencerede sadece biz varsak çift tıklamayla açılmıştır
        wchar_t b[8];                                           // Enter için küçük alan
        satir_oku(L"\r\nKapatmak için Enter'a basın.", b, 8);   // Enter'a basılmasını bekler
    }
}

int wmain(int c, wchar_t **v)                                   // BAŞLANGIÇ: program buradan başlar (c: kelime sayısı, v: kelimeler)
{
    const wchar_t *k = c > 1 ? v[1] : L"";                      // "sure"den sonraki ilk kelimeyi alır
    int r;                                                      // Sonuç kodu
    if (!lstrcmpW(k, L"--servis")) {                            // Windows servis olarak başlattıysa
        SERVICE_TABLE_ENTRYW t[] = { { AD, servis_main }, { NULL, NULL } };  // Servisin adını ve ana bölümünü tanıtır
        return !StartServiceCtrlDispatcherW(t);                 // Servisi çalıştırır
    }
    if (!lstrcmpW(k, L"--gosterge")) return gosterge();         // Servis gösterge olarak başlattıysa sayacı açar

    if (!lstrcmpiW(k, L"kur") || (!*k && (!kurulu() || !guncel()))) {  // "kur" yazıldıysa ya da çift tıklanan dosya kurulu ve güncel değilse
        if (!yonetici()) {                                      // Yönetici izni yoksa
            wchar_t ben[MAX_PATH];                              // Kendi dosya yolu için alan
            GetModuleFileNameW(NULL, ben, MAX_PATH);            // Dosya yolunu öğrenir
            if ((INT_PTR)ShellExecuteW(NULL, L"runas", ben, L"kur", NULL, SW_SHOWNORMAL) > 32) return 0;  // Yönetici izni isteyerek kendini yeniden açar
            yaz(L"Kurulum için yönetici izni gerekiyor.\r\n");  // İzin verilmediyse bildirir
            r = 1;                                              // Başarısız sonuç
        } else r = kur();                                       // İzin varsa kurulumu yapar
    } else if (!*k) {                                           // Kuruluyken komutsuz çalıştırıldıysa
        r = gonder(L"durum");                                   // Durumu gösterir
        yardim();                                               // Komut listesini gösterir
    } else if ((!lstrcmpiW(k, L"durum") || !lstrcmpiW(k, L"ac")) && c == 2) {  // "sure durum" veya "sure ac"
        r = gonder(!lstrcmpiW(k, L"ac") ? L"ac" : L"durum");    // Komutu servise gönderir
    } else {                                                    // Kod isteyen komutlar
        static const wchar_t *ad[] = { L"kapat", L"kaldir", L"sifre" };  // Komut adları
        static const int say[] = { 3, 3, 4 };                   // Her komutta olması gereken kelime sayısı
        r = -1;                                                 // Başta "komut bulunamadı" kabul eder
        for (int i = 0; i < 3; i++)                             // Üç komutu sırayla dener
            if (!lstrcmpiW(k, ad[i]) && c == say[i]) {          // Ad ve kelime sayısı uyuyorsa
                wchar_t m[256];                                 // Servise gidecek mesaj
                if (lstrlenW(v[2]) > 64 || (c == 4 && lstrlenW(v[3]) > 64)) break;  // 64 karakterden uzun kodu kabul etmez
                swprintf(m, 256, c == 4 ? L"%ls %ls %ls" : L"%ls %ls", ad[i], v[2], c == 4 ? v[3] : L"");  // Komutu ve kodu tek mesajda birleştirir
                r = gonder(m);                                  // Servise gönderir
            }
        if (r < 0) { yardim(); r = 1; }                         // Komut anlaşılmadıysa yardımı gösterir
    }
    bekle();                                                    // Çift tıklamayla açıldıysa Enter bekler
    return r;                                                   // Sonuç kodunu döndürerek biter
}
