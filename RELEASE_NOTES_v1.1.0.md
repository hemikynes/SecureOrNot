# SecureOrNot? Windows Native v1.1.0 — Release Notes

- **Sürüm / Release:** `1.1.0-win-native` (dosya sürümü `1.1.0.0`, yayın kimliği `1.1.0-win-native`)
- **Paket / Asset:** `SecureOrNot-Setup.exe` (Inno Setup 7.1.1 x64, tek dosya)
- **Ürün / Product:** SecureOrNot? Windows Native — 21 çevrimdışı güvenlik motoru, Windows native masaüstü ve loopback web arayüzü, TR/EN HTML + PDF raporlama
- **Dağıtım politikası / Distribution policy:** Ücretsiz ve **ticari olmayan (non-commercial)** açık kaynak dağıtım. Bu paket Inno Setup 7.1.1'in **"Non-commercial use only"** modunda derlenmiştir; ticari dağıtım için Inno Setup ticari lisansı veya alternatif bir kurulum aracı gerekir.

## 1. Foxguard 0.15.0 — 21. Native Motor

- **Sürüm:** Foxguard `0.15.0` (`foxguard-v0.15.0`, kararlı sürüm), resmî Windows x64 varlığı `foxguard-windows-x64.exe` (67.852.800 bayt), SHA-256 `c2266c2bffef463bdd436db825db9efedb8c07b79307089ffdc1b7921cb8b2dc`; resmî `checksums.txt` ile doğrulandı.
- **Kurulum düzeni:** `engines\managed\foxguard\0.15.0-c2266c2bff\foxguard.exe`, `manifest.json` ve atomik `active.json` işaretçisi; `seed/engines` ve installer staging kapsamına dâhil.
- **Çalışma modu (kesin çevrimdışı):** Yalnızca üst düzey `scan` çevrimdışı SAST (`--format json`, boş yerel `--config`), cross-file taint dâhil. **`sca` / `--sca` / `--sca-offline` / `--sca-db` / `--sca-cache` ASLA çağrılmaz**; `secrets`, `pqc`, `diff`, `tui`, `graph`, `lsp`, `init`, `--rules`, `--codeql-db`, `--github-pr`, `--fix`, `--baseline`, `--write-baseline` ve `--pr-*` yolları kod düzeyinde yasaklanmıştır. Dış OSV isteği, güncelleme kontrolü veya telemetri yoktur.
- **Secrets / PQC:** Gitleaks ile çakışmaması için `secrets` modu kapalıdır; `pqc` alt komutu v1.1 kapsamında çağrılmaz (yalnız `scan`).
- **Süreç yönetimi:** Windows Job Object (`KILL_ON_JOB_CLOSE`) altında çalışır; timeout ve kullanıcı iptalinde 0 yetim PID. Boşluklu, Türkçe karakterli ve >260 karakter hedef yollarda genişletilmiş uzun yol (`\\?\`) ile çalışır; bulgu yolları raporda normalize edilir.
- **Güncelleme:** `updates.py` kapsamında Windows PE `.exe` (ve ZIP/TAR) SHA-256 doğrulaması, yol geçişi/Windows ayrılmış ad koruması, atomik `active.json` geçişi ve rollback desteklenir.
- **Entegrasyon:** `/api/tools` 21/21, `/api/engines` 21/21, Motor Yönetimi 21 satır / 21 seçilebilir. Bulgular severity, confidence, CWE, dosya/satır, source/sink veri akışı, snippet maskeleme, dedup, özet/detay HTML + PDF ve TR/EN arayüz ile tam uyumludur.
- **Sınırlar:** Yalnız statik SAST; SCA/lockfile ve secrets kapsamı yoktur. Gitleaks ile çakışma bu nedenle 0'dır; SCA kapsamı OSV motorundadır. `MAX_PATH` ötesindeki hedeflerde genişletilmiş yol kullanılır; üçüncü parti diğer bazı motorlar `PARTIAL` döndürebilir ve gerekçe raporda gösterilir.

## 2. 21 Çevrimdışı Motor Kapsamı

| Motor | Sürüm | Lisans | Kapsam / Not |
|---|---|---|---|
| Gitleaks | 8.30.1 | MIT | Gizli bilgi / anahtar taraması |
| Trivy | 0.77.0 | Apache-2.0 | Güvenlik açığı ve yapılandırma taraması (çevrimdışı DB) |
| Bandit | 1.9.4 | Apache-2.0 | Python statik analizi |
| Semgrep CE | 1.190.0 | LGPL-2.1-or-later | Yerleşik 13 iç kural paketiyle statik analiz |
| Wapiti | 3.3.8 | GPL-2.0-only | Dinamik web taraması (yerel/loopback hedef) |
| OWASP ZAP | 2.17.1 | Apache-2.0 | Pasif loopback web taraması |
| pip-audit | 2.10.1 | Apache-2.0 | Doğrulanmış çevrimdışı PyPI anlık görüntüsü |
| Nuclei | 3.11.1 | MIT | İncelenmiş güvenli şablon alt kümesi |
| OSV-Scanner | 2.8.0 | Apache-2.0 | Çevrimdışı OSV (PyPI ağırlıklı) taraması |
| Syft | 1.58.0 | Apache-2.0 | SBOM / bileşen envanteri |
| Zizmor | 1.33.1 | MIT | GitHub Actions iş akışı denetimi (çevrimdışı) |
| Hadolint | 2.17.0 | GPL-3.0-only | Dockerfile lint |
| ShellCheck | 0.12.0 | GPL-3.0-or-later | Kabuk betiği analizi |
| Retire.js | 6.1.3 | Apache-2.0 | JavaScript bileşen zafiyet verisi |
| Checkov | 3.4.15 | Apache-2.0 | IaC politikaları |
| actionlint | 1.7.12 | MIT | GitHub Actions sözdizimi/ifade denetimi |
| Cppcheck | 2.23.0 | GPL-3.0-or-later | C/C++ statik analizi |
| SSLyze | 7.0.1 | AGPL-3.0-only | Ayrı alt süreçte, yalnız yerel/loopback TLS denetimi |
| Flawfinder | 2.0.20 | GPL-2.0-or-later | C/C++ sözcüksel güvenlik ipuçları |
| gosec | 2.30.0 | Apache-2.0 | Go güvenlik analizi |
| Foxguard | 0.15.0 | Apache-2.0 | Native çevrimdışı SAST; `--sca`/secrets/PQC kapalı |

## 3. Tam Lisans ve Uygunluk Paketi

- **MIT kapsamı:** `LICENSE` yalnızca SecureOrNot? özgün kodunu kapsar; kapsam açıklaması `NOTICE.txt` içindedir.
- **Tam lisans arşivi (`licenses/`):** 21 motorun, tüm gömülü runtime'ların (`python314`, `python313`, `node`, `jre`, `pdf`, `go1.27.5`), `pywebview` / `pythonnet` / `PyInstaller`, `WeasyPrint`, 37 MSYS2 UCRT64 paketi, DejaVu yazı tipleri ve gömülü kural/veri setlerinin tam, kısaltılmamış lisans/NOTICE metinlerini içerir. `licenses/INDEX.json` her dosyanın SHA-256 değerini ve kaynağını kaydeder.
- **`THIRD_PARTY_NOTICES.txt` ve `LICENSE_INVENTORY.md`:** 21 motor + tüm runtime ve veri setlerini kapsar; her satır `licenses/` altındaki gerçek bir dosyaya işaret eder.
- **`SOURCE_MANIFEST.json`:** 49 bileşen (30 copyleft); her biri için sürüm, SPDX tanımlayıcısı, yukarı akış deposu/etiketi ve tam kaynak arşivi URL'si.
- **`CORRESPONDING_SOURCE_OFFER.txt`:** GPLv2/GPLv3/LGPLv2.1/AGPLv3 ikili dağıtım yükümlülükleri için TR + EN yazılı kaynak kodu teklifi.
- **Ticari dağıtım ön koşulları:** Inno Setup 7.1.1 "Non-commercial use only" lisansı; Authenticode kod imzalama sertifikası; Microsoft Edge WebView2 Evergreen Runtime dış ön koşulu; copyleft kaynak/bildirim yükümlülüklerinin korunması.

## 4. Kurulum, Doğrulama ve Windows Notları

- **Hızlı indirme:** https://github.com/hemikynes/secureornot/releases/tag/v1.1.0
- **SHA-256 doğrulama (PowerShell):**
  ```powershell
  Get-FileHash .\SecureOrNot-Setup.exe -Algorithm SHA256
  ```
  Beklenen özet: `02b341539fc02abdead6e9dbd5df70b994124f444287473e8192e8ac70b8dbcf`
- **Sessiz kurulum:** `SecureOrNot-Setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /DIR="..."`; sessiz kaldırma: `unins000.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART`.
- **Authenticode imzası:** `SecureOrNot.exe` ve `SecureOrNot-Setup.exe` Authenticode ile imzasızdır. Windows SmartScreen uyarısı görürseniz dosyanın SHA-256 değerini yukarıdaki komutla doğruladıktan sonra **Ek bilgi → Yine de çalıştır** seçeneğiyle devam edebilirsiniz. Üretim veya ticari dağıtım öncesi güvenilir bir kod imzalama sertifikasıyla imzalama önerilir.
- **WebView2 ön koşulu:** Masaüstü arayüzü Microsoft Edge WebView2 Evergreen Runtime gerektirir. Runtime pakete dâhil değildir; Microsoft lisansına tabidir ve hedef makinede kurulu olmalıdır.
- **Uzun yol (`MAX_PATH`) notu:** Uygulama ve Foxguard genişletilmiş (`\\?\`) yolları destekler. Windows'ta 260 karakteri aşan proje yollarında bazı üçüncü parti motorlar dosyaları atlayabilir; bu durum raporda `PARTIAL` ve açık gerekçeyle belirtilir. Uzun yolları destekleyen bir sistem yapılandırması ve yerel sürücüdeki proje klasörü önerilir.
- **Veri konumu:** Kullanıcı verisi `%LOCALAPPDATA%\SecureOrNot` veya `SECUREORNOT_DATA_DIR` altında tutulur; kaldırma işlemi kullanıcı verisini silmez.

## 5. Test, Paketleme ve Sürüm

- Foxguard kayıt/keşif, JSON ayrıştırma, `--sca`/ağ çağrısı yasağı, Job Object iptal/timeout, `updates.py` rollback/ret; lisans bütünlüğü; TR/EN i18n tam parite; sürüm metadata testleri eklendi.
- LocalCI Quick ve Release kapıları 21/21 motor beklentisi ve yeni pytest eşiğiyle güncellendi; Release smoke Türkçe/boşluklu sessiz kurulum, uzun yol canlı tarama + PDF, temiz kapanış ve kaldırmayı doğrular.
- `SecureOrNot.exe` ve `SecureOrNot-Setup.exe` sürümü `1.1.0-win-native` / `FileVersion 1.1.0.0`; PDF üst başlığı ve API sürümü güncellendi.
