# SecureOrNot? 1.1.0-win-native — Lisans Envanteri / License Inventory

- **Ürün / Product:** SecureOrNot? 1.1.0-win-native (Windows x64, onedir PyInstaller + Inno Setup)
- **Kapsam / Scope:** 5 izole runtime (`python314`, `python313`, `node`, `jre`, `pdf`) + yardımcı Go runtime (`go1.27.5`), 21 güvenlik motoru, masaüstü kabuğu (`pywebview` / `pythonnet`), PDF motoru (`WeasyPrint`), gömülü kural/veri setleri ve MSYS2 UCRT64 yerel kütüphaneleri.
- **Tam lisans arşivi / Verbatim license archive:** `licenses/` (406 dosya; makine okunabilir dizin `licenses/INDEX.json`, SHA-256 ve bayt boyutlarıyla).
- **Tam metinler / Verbatim texts:** Her bileşenin tam, kısaltılmamış lisans metni `licenses/` altındadır; bu belge yalnızca envanter ve yönlendirmedir.
- **Hukuki not:** Bu belge teknik bir envanterdir; hukuki görüş değildir. GPL/LGPL/AGPL/MPL yükümlülükleri dağıtım öncesi hukuk/uyum ekibiyle doğrulanmalıdır.
- **Kaynak erişimi / Source offer:** `CORRESPONDING_SOURCE_OFFER.txt` (TR + EN) ve `SOURCE_MANIFEST.json`.

## 1. İzole Runtime'lar / Private Runtimes

| Bileşen | Sürüm | SPDX / Lisans | Lisans dosyası (`licenses/...`) | Kaynak / Not |
|---|---|---|---|---|
| CPython (uygulama/sunucu/masaüstü) | 3.14.11 | PSF-2.0 | `licenses/runtimes/python314/LICENSE.txt` | https://www.python.org/ ; 3.14 paket lisansları `licenses/runtimes/python314/site-packages/` altında |
| CPython (motor venv'leri) | 3.13.17 | PSF-2.0 | `licenses/runtimes/python313/LICENSE.txt` | İzole Python motor venv'leri; pip lisansları `licenses/runtimes/python313/site-packages/` altında |
| Node.js | 26.15.1 LTS | MIT + gömülü lisanslar | `licenses/runtimes/node/LICENSE` | https://nodejs.org/dist/v26.15.1/ |
| Eclipse Temurin JRE | 21.0.13.1+2 | GPL-2.0-only WITH Classpath-exception-2.0 | `licenses/runtimes/jre/NOTICE`, `licenses/runtimes/jre/legal/java.base/LICENSE` | OpenJDK 21u `jdk-21.0.13.1-ga`; 180 JRE legal dosyası `licenses/runtimes/jre/legal/` altında |
| Go (gosec runtime) | 1.27.5 | BSD-3-Clause | `licenses/runtimes/go1.27.5/LICENSE`, `licenses/runtimes/go1.27.5/PATENTS` | https://go.dev/dl/go1.27.5.windows-amd64.zip |
| PDF runtime (venv) | WeasyPrint 70.0 + bağımlılıklar | Karışık (BSD/MIT/Apache/GPL/LGPL/MPL) | `licenses/runtimes/pdf/python/weasyprint-70.0/LICENSE` | Aşağıdaki PDF matrisi; `runtime\pdf` içinde lisanslar korunur |

## 2. Masaüstü Kabuğu ve Uygulama Bağımlılıkları (desktop-shell)

| Bileşen | Sürüm | SPDX / Lisans | Lisans dosyası (`licenses/...`) | Not |
|---|---|---|---|---|
| pywebview | 6.2.1 | BSD-3-Clause | `licenses/desktop/pywebview/LICENSE` | Edge WebView2 Runtime'a bağlanır; WebView2 gömülü değildir |
| pythonnet | 3.2.1 | MIT | `licenses/desktop/pythonnet/LICENSE` | CLR köprüsü |
| clr_loader | 0.3.1 | MIT | `licenses/desktop/clr_loader/LICENSE` | .NET/CLR yükleyici |
| PyInstaller | 6.22.3 | GPL-2.0-or-later WITH Bootloader-exception | `licenses/desktop/pyinstaller/COPYING.txt` | Bootloader istisnası paketlenmiş uygulamayı GPL'e zorlamaz; kaynak yükümlülüğü `SOURCE_MANIFEST.json` içindedir |
| Inno Setup | 7.1.1 x64 | Inno Setup License (freeware) | — (derleyici; kurulum çıktısında yeniden dağıtım Inno lisansına tabidir) | 'Non-commercial use only' modu; ticari dağıtım için ayrı lisans gerekir |
| bottle | 0.13.5 | MIT | `licenses/runtimes/python314/site-packages/bottle-0.13.5/LICENSE` | pywebview iç bağımlılığı |
| proxy_tools | 0.1.0 | MIT | (paket meta verisi; gömülü lisans dosyası yayınlanmamıştır) | pywebview bağımlılığı |
| annotated_doc | 0.0.7 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/annotated_doc-0.0.7/LICENSE` | 3.14 site-packages lisansı |
| annotated_types | 0.8.0 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/annotated_types-0.8.0/LICENSE` | 3.14 site-packages lisansı |
| anyio | 4.16.0 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/anyio-4.16.0/LICENSE` | 3.14 site-packages lisansı |
| certifi | 2026.11.20 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/certifi-2026.11.20/LICENSE` | 3.14 site-packages lisansı |
| cffi | 2.1.1 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/cffi-2.1.1/LICENSE` | 3.14 site-packages lisansı |
| click | 8.5.1 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/click-8.5.1/LICENSE.txt` | 3.14 site-packages lisansı |
| colorama | 0.4.6 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/colorama-0.4.6/LICENSE.txt` | 3.14 site-packages lisansı |
| fastapi | 0.168.3 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/fastapi-0.168.3/LICENSE` | 3.14 site-packages lisansı |
| h11 | 0.16.0 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/h11-0.16.0/LICENSE.txt` | 3.14 site-packages lisansı |
| httpcore | 1.0.9 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/httpcore-1.0.9/LICENSE.md` | 3.14 site-packages lisansı |
| httpx | 0.29.0 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/httpx-0.29.0/LICENSE.md` | 3.14 site-packages lisansı |
| idna | 3.22 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/idna-3.22/LICENSE.md` | 3.14 site-packages lisansı |
| jinja2 | 3.1.6 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/jinja2-3.1.6/LICENSE.txt` | 3.14 site-packages lisansı |
| markupsafe | 3.0.4 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/markupsafe-3.0.4/LICENSE.txt` | 3.14 site-packages lisansı |
| opentelemetry_api | 1.46.2 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/opentelemetry_api-1.46.2/LICENSE` | 3.14 site-packages lisansı |
| packaging | 26.4 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/packaging-26.4/LICENSE` | 3.14 site-packages lisansı |
| pycparser | 3.12 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/pycparser-3.12/LICENSE` | 3.14 site-packages lisansı |
| pydantic | 2.14.4 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/pydantic-2.14.4/LICENSE` | 3.14 site-packages lisansı |
| pydantic_core | 2.50.5 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/pydantic_core-2.50.5/LICENSE` | 3.14 site-packages lisansı |
| pygments | 2.21.1 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/pygments-2.21.1/LICENSE` | 3.14 site-packages lisansı |
| pyinstaller_hooks_contrib | 2026.11 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/pyinstaller_hooks_contrib-2026.11/LICENSE` | 3.14 site-packages lisansı |
| python_multipart | 0.0.37 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/python_multipart-0.0.37/LICENSE.txt` | 3.14 site-packages lisansı |
| starlette | 1.11.0 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/starlette-1.11.0/LICENSE.md` | 3.14 site-packages lisansı |
| typing_extensions | 4.16.0 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/typing_extensions-4.16.0/LICENSE` | 3.14 site-packages lisansı |
| typing_inspection | 0.4.5 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/typing_inspection-0.4.5/LICENSE` | 3.14 site-packages lisansı |
| tzdata | 2026.6 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/tzdata-2026.6/LICENSE` | 3.14 site-packages lisansı |
| uvicorn | 0.58.0 | paket meta verisi (MIT/BSD/Apache/MPL) | `licenses/runtimes/python314/site-packages/uvicorn-0.58.0/LICENSE.md` | 3.14 site-packages lisansı |
| SQLite | Python stdlib | Public Domain | (Python LICENSE.txt kapsar) | Uygulama veritabanı |

## 3. PDF Runtime (`runtime\pdf`) Python Paketleri (pdf-runtime)

| Paket | Sürüm | Lisans dosyası (`licenses/...`) |
|---|---|---|
| brotli | 1.2.1 | `licenses/runtimes/pdf/python/brotli-1.2.1/LICENSE` |
| cffi | 2.1.1 | `licenses/runtimes/pdf/python/cffi-2.1.1/LICENSE` |
| cssselect2 | 0.10.1 | `licenses/runtimes/pdf/python/cssselect2-0.10.1/LICENSE` |
| fonttools | 4.69.1 | `licenses/runtimes/pdf/python/fonttools-4.69.1/LICENSE` |
| pillow | 13.0.0 | `licenses/runtimes/pdf/python/pillow-13.0.0/LICENSE` |
| pip | 26.3 | `licenses/runtimes/pdf/python/pip-26.3/LICENSE.txt` |
| pycparser | 3.12 | `licenses/runtimes/pdf/python/pycparser-3.12/LICENSE` |
| pydyf | 0.13.0 | `licenses/runtimes/pdf/python/pydyf-0.13.0/LICENSE` |
| pyphen | 0.19.0 | `licenses/runtimes/pdf/python/pyphen-0.19.0/LICENSE` |
| tinycss2 | 1.5.1 | `licenses/runtimes/pdf/python/tinycss2-1.5.1/LICENSE` |
| tinyhtml5 | 2.1.0 | `licenses/runtimes/pdf/python/tinyhtml5-2.1.0/LICENSE` |
| weasyprint | 70.0 | `licenses/runtimes/pdf/python/weasyprint-70.0/LICENSE` |
| webencodings | 0.6.1 | `licenses/runtimes/pdf/python/webencodings-0.6.1/LICENSE` |
| zopfli | 0.4.3 | `licenses/runtimes/pdf/python/zopfli-0.4.3/COPYING` |

### DejaVu fonts

- DejaVu fonts 2.37 — Bitstream Vera Fonts License + Arev Fonts License — `licenses/runtimes/pdf/fonts/DejaVu-LICENSE.txt`

### MSYS2 UCRT64 yerel DLL paketleri (37 paket)

| Paket | Sürüm | SPDX | Lisans dosyası (`licenses/...`) | Kaynak arşivi (tam sürüm) |
|---|---|---|---|---|
| mingw-w64-ucrt-x86_64-brotli | 1.2.1-2 | MIT | `licenses/runtimes/pdf/msys2/brotli/brotli/LICENSE` | https://repo.msys2.org/mingw/sources/mingw-w64-brotli-1.2.1-2.src.tar.zst |
| mingw-w64-ucrt-x86_64-bzip2 | 1.0.8-4 | bzip2-1.0.6 | `licenses/runtimes/pdf/msys2/bzip2/bzip2/LICENSE` | https://repo.msys2.org/mingw/sources/mingw-w64-bzip2-1.0.8-4.src.tar.zst |
| mingw-w64-ucrt-x86_64-cairo | 1.18.6-2 | LGPL-2.1-or-later OR MPL-1.1 | `licenses/runtimes/pdf/msys2/cairo/cairo/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-cairo-1.18.6-2.src.tar.zst |
| mingw-w64-ucrt-x86_64-cc-libs | 16.2.0-7 | GPL-3.0-or-later WITH GCC-exception-3.1 AND GFDL-1.3-or-later | `licenses/runtimes/pdf/msys2/cc-libs/cc-libs/COPYING3` | https://repo.msys2.org/mingw/sources/mingw-w64-gcc-16.2.0-7.src.tar.zst |
| mingw-w64-ucrt-x86_64-expat | 2.11.0-1 | MIT | `licenses/runtimes/pdf/msys2/expat/expat/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-expat-2.11.0-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-fontconfig | 2.18.4-1 | MIT | `licenses/runtimes/pdf/msys2/fontconfig/fontconfig/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-fontconfig-2.18.4-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-freetype | 2.15.0-1 | GPL-2.0-or-later OR FTL | `licenses/runtimes/pdf/msys2/freetype/freetype/FTL.TXT` | https://repo.msys2.org/mingw/sources/mingw-w64-freetype-2.15.0-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-fribidi | 1.0.18-1 | LGPL-2.1-or-later | `licenses/runtimes/pdf/msys2/fribidi/fribidi/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-fribidi-1.0.18-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-gdk-pixbuf2 | 2.44.8-1 | LGPL-2.1-or-later | `licenses/runtimes/pdf/msys2/gdk-pixbuf2/gdk-pixbuf2/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-gdk-pixbuf2-2.44.8-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-gettext-runtime | 1.0-1 | GPL-3.0-or-later AND LGPL-2.1-or-later | `licenses/runtimes/pdf/msys2/gettext-runtime/gettext-runtime/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-gettext-1.0-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-giflib | 6.1.3-2 | MIT | `licenses/runtimes/pdf/msys2/giflib/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-giflib-6.1.3-2.src.tar.zst |
| mingw-w64-ucrt-x86_64-glib2 | 2.90.3-1 | LGPL-2.1-or-later | `licenses/runtimes/pdf/msys2/glib2/glib2/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-glib2-2.90.3-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-graphite2 | 1.3.15-1 | LGPL-2.1-or-later | `licenses/runtimes/pdf/msys2/graphite2/graphite2/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-graphite2-1.3.15-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-harfbuzz | 15.2.0-2 | MIT | `licenses/runtimes/pdf/msys2/harfbuzz/harfbuzz/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-harfbuzz-15.2.0-2.src.tar.zst |
| mingw-w64-ucrt-x86_64-jbigkit | 2.2-1 | GPL-2.0-only | `licenses/runtimes/pdf/msys2/jbigkit/jbigkit/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-jbigkit-2.2-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-lerc | 4.3.1-1 | Apache-2.0 | `licenses/runtimes/pdf/msys2/lerc/lerc/LICENSE` | https://repo.msys2.org/mingw/sources/mingw-w64-lerc-4.3.1-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-libdatrie | 0.2.14-1 | LGPL-2.1-or-later | `licenses/runtimes/pdf/msys2/libdatrie/libdatrie/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-libdatrie-0.2.14-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-libdeflate | 1.27-1 | MIT | `licenses/runtimes/pdf/msys2/libdeflate/libdeflate/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-libdeflate-1.27-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-libffi | 3.8.3-1 | MIT | `licenses/runtimes/pdf/msys2/libffi/libffi/LICENSE` | https://repo.msys2.org/mingw/sources/mingw-w64-libffi-3.8.3-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-libgcc | 16.2.0-7 | GPL-3.0-or-later WITH GCC-exception-3.1 AND GFDL-1.3-or-later | `licenses/runtimes/pdf/msys2/libgcc/libgcc/COPYING.RUNTIME` | https://repo.msys2.org/mingw/sources/mingw-w64-gcc-16.2.0-7.src.tar.zst |
| mingw-w64-ucrt-x86_64-libiconv | 1.19.1-1 | LGPL-2.1-or-later | `licenses/runtimes/pdf/msys2/libiconv/libiconv/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-libiconv-1.19.1-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-libjpeg-turbo | 3.2.2-1 | BSD-3-Clause | `licenses/runtimes/pdf/msys2/libjpeg-turbo/libjpeg-turbo/LICENSE.md` | https://repo.msys2.org/mingw/sources/mingw-w64-libjpeg-turbo-3.2.2-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-libpng | 1.6.59-2 | libpng-2.0 | `licenses/runtimes/pdf/msys2/libpng/libpng/LICENSE` | https://repo.msys2.org/mingw/sources/mingw-w64-libpng-1.6.59-2.src.tar.zst |
| mingw-w64-ucrt-x86_64-libstdc++ | 16.2.0-7 | GPL-3.0-or-later WITH GCC-exception-3.1 AND GFDL-1.3-or-later | `licenses/runtimes/pdf/msys2/libstdc++/libstdc++/COPYING.RUNTIME` | https://repo.msys2.org/mingw/sources/mingw-w64-gcc-16.2.0-7.src.tar.zst |
| mingw-w64-ucrt-x86_64-libthai | 0.1.30-1 | LGPL-2.1-or-later | `licenses/runtimes/pdf/msys2/libthai/libthai/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-libthai-0.1.30-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-libtiff | 4.7.2-2 | MIT | `licenses/runtimes/pdf/msys2/libtiff/libtiff/LICENSE.md` | https://repo.msys2.org/mingw/sources/mingw-w64-libtiff-4.7.2-2.src.tar.zst |
| mingw-w64-ucrt-x86_64-libwebp | 1.6.0-1 | BSD-3-Clause | `licenses/runtimes/pdf/msys2/libwebp/libwebp/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-libwebp-1.6.0-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-libwinpthread | 14.0.0.r777.g38da246f8-2 | MIT AND BSD-3-Clause | `licenses/runtimes/pdf/msys2/libwinpthread/libwinpthread/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-winpthreads-14.0.0.r777.g38da246f8-2.src.tar.zst |
| mingw-w64-ucrt-x86_64-lzo2 | 2.10-3 | GPL-2.0-or-later | `licenses/runtimes/pdf/msys2/lzo2/lzo2/LICENSE` | https://repo.msys2.org/mingw/sources/mingw-w64-lzo2-2.10-3.src.tar.zst |
| mingw-w64-ucrt-x86_64-pango | 1.59.0-1 | LGPL-2.1-or-later | `licenses/runtimes/pdf/msys2/pango/pango/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-pango-1.59.0-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-pcre2 | 10.50-2 | BSD-3-Clause | `licenses/runtimes/pdf/msys2/pcre2/pcre2/LICENSE.md` | https://repo.msys2.org/mingw/sources/mingw-w64-pcre2-10.50-2.src.tar.zst |
| mingw-w64-ucrt-x86_64-pixman | 0.46.4-3 | MIT | `licenses/runtimes/pdf/msys2/pixman/pixman/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-pixman-0.46.4-3.src.tar.zst |
| mingw-w64-ucrt-x86_64-tzdata | 2026f-1 | LicenseRef-Public-Domain | `licenses/runtimes/pdf/msys2/tzdata/tzdata/LICENSE` | https://repo.msys2.org/mingw/sources/mingw-w64-tzdata-2026f-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-wineditline | 2.208-1 | BSD-3-Clause | `licenses/runtimes/pdf/msys2/wineditline/wineditline/LICENSE` | https://repo.msys2.org/mingw/sources/mingw-w64-wineditline-2.208-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-xz | 5.8.5-1 | 0BSD AND LGPL-2.1-or-later AND GPL-2.0-or-later | `licenses/runtimes/pdf/msys2/xz/xz/COPYING` | https://repo.msys2.org/mingw/sources/mingw-w64-xz-5.8.5-1.src.tar.zst |
| mingw-w64-ucrt-x86_64-zlib | 1.4-3 | Zlib | `licenses/runtimes/pdf/msys2/zlib/zlib/LICENSE` | https://repo.msys2.org/mingw/sources/mingw-w64-zlib-1.4-3.src.tar.zst |
| mingw-w64-ucrt-x86_64-zstd | 1.6.0-1 | BSD-3-Clause OR GPL-2.0-or-later | `licenses/runtimes/pdf/msys2/zstd/zstd/LICENSE` | https://repo.msys2.org/mingw/sources/mingw-w64-zstd-1.6.0-1.src.tar.zst |

## 4. Güvenlik Motorları (21/21)

| # | Motor | Sürüm | SPDX / Lisans | Tam lisans dosyaları (`licenses/...`) | Kaynak etiketi |
|---|---|---|---|---|---|
| 1 | Gitleaks (`gitleaks`) | 8.30.1 | MIT | `licenses/engines/gitleaks/LICENSE` | https://github.com/gitleaks/gitleaks @ v8.30.1 |
| 2 | Trivy (`trivy`) | 0.77.0 | Apache-2.0 | `licenses/engines/trivy/LICENSE`, `licenses/engines/trivy/NOTICE` | https://github.com/aquasecurity/trivy @ v0.77.0 |
| 3 | Bandit (`bandit`) | 1.9.4 | Apache-2.0 | `licenses/engines/bandit/LICENSE` | https://github.com/PyCQA/bandit @ 1.9.4 |
| 4 | Semgrep CE (`semgrep`) | 1.190.0 | LGPL-2.1-or-later | `licenses/engines/semgrep/LICENSE` | https://github.com/semgrep/semgrep @ v1.190.0 |
| 5 | Wapiti (`wapiti`) | 3.3.8 | GPL-2.0-only | `licenses/engines/wapiti/LICENSE` | https://github.com/wapiti-scanner/wapiti @ 3.3.8 |
| 6 | OWASP ZAP (`zap`) | 2.17.1 | Apache-2.0 | `licenses/engines/zap/ApacheLicense-2.0.txt`, `licenses/engines/zap/RSyntaxTextArea.License.txt`, `licenses/engines/zap/TheClarifiedArtisticLicense.htm`, `licenses/engines/zap/TheClarifiedArtisticLicense.rtf` | https://github.com/zaproxy/zaproxy @ v2.17.1 |
| 7 | pip-audit (`pip_audit`) | 2.10.1 | Apache-2.0 | `licenses/engines/pip_audit/LICENSE` | https://github.com/pypa/pip-audit @ v2.10.1 |
| 8 | Nuclei (`nuclei`) | 3.11.1 | MIT | `licenses/engines/nuclei/LICENSE.md` | https://github.com/projectdiscovery/nuclei @ v3.11.1 |
| 9 | OSV-Scanner (`osv`) | 2.8.0 | Apache-2.0 | `licenses/engines/osv/LICENSE` | https://github.com/google/osv-scanner @ v2.8.0 |
| 10 | Syft (`syft`) | 1.58.0 | Apache-2.0 | `licenses/engines/syft/LICENSE` | https://github.com/anchore/syft @ v1.58.0 |
| 11 | Zizmor (`zizmor`) | 1.33.1 | MIT | `licenses/engines/zizmor/LICENSE` | https://github.com/zizmorcore/zizmor @ v1.33.1 |
| 12 | Hadolint (`hadolint`) | 2.17.0 | GPL-3.0-only | `licenses/engines/hadolint/LICENSE` | https://github.com/hadolint/hadolint @ v2.17.0 |
| 13 | ShellCheck (`shellcheck`) | 0.12.0 | GPL-3.0-or-later | `licenses/engines/shellcheck/LICENSE` | https://github.com/koalaman/shellcheck @ v0.12.0 |
| 14 | Retire.js (`retire`) | 6.1.3 | Apache-2.0 | `licenses/engines/retire/LICENSE.md`, `licenses/engines/retire/NOTICE.md` | https://github.com/RetireJS/retire.js @ 6.1.3 |
| 15 | Checkov (`checkov`) | 3.4.15 | Apache-2.0 | `licenses/engines/checkov/LICENSE` | https://github.com/bridgecrewio/checkov @ 3.4.15 |
| 16 | actionlint (`actionlint`) | 1.7.12 | MIT | `licenses/engines/actionlint/LICENSE.txt` | https://github.com/rhysd/actionlint @ v1.7.12 |
| 17 | Cppcheck (`cppcheck`) | 2.23.0 | GPL-3.0-or-later | `licenses/engines/cppcheck/GPLv3.txt`, `licenses/engines/cppcheck/authors.txt`, `licenses/engines/cppcheck/picojson-license.txt`, `licenses/engines/cppcheck/simplecpp-license.txt`, `licenses/engines/cppcheck/tinyxml2-license.txt` | https://github.com/danmar/cppcheck @ 2.23.0 |
| 18 | SSLyze (`sslyze`) | 7.0.1 | AGPL-3.0-only | `licenses/engines/sslyze/LICENSE.txt` | https://github.com/nabla-c0d3/sslyze @ 7.0.1 |
| 19 | Flawfinder (`flawfinder`) | 2.0.20 | GPL-2.0-or-later | `licenses/engines/flawfinder/COPYING` | https://github.com/david-a-wheeler/flawfinder @ 2.0.20 |
| 20 | gosec (`gosec`) | 2.30.0 | Apache-2.0 | `licenses/engines/gosec/LICENSE.txt` | https://github.com/securego/gosec @ v2.30.0 |
| 21 | Foxguard (`foxguard`) | 0.15.0 | Apache-2.0 | `licenses/engines/foxguard/LICENSE`, `licenses/engines/foxguard/THIRD-PARTY-LICENSES.md` | https://github.com/0sec-labs/foxguard @ foxguard-v0.15.0 |

## 5. Gömülü Kural ve Veri Setleri

| Bileşen | Sürüm | SPDX | Lisans / NOTICE dosyaları (`licenses/...`) |
|---|---|---|---|
| Trivy vulnerability database (schema 2) (`trivy-db`) | rolling snapshot 2026-12-22 | Apache-2.0 | `licenses/data/trivy-db/LICENSE` |
| OSV offline PyPI advisory snapshot (`osv-data`) | 2026-12-22 snapshot | Apache-2.0 | `licenses/data/osv/LICENSE` |
| Retire.js jsrepository.json (`retire-db`) | 6.1.3 | Apache-2.0 | `licenses/data/retire-db/LICENSE.md`, `licenses/data/retire-db/NOTICE.md` |
| pip-audit offline PyPI snapshot (`pip-audit-pypi-snapshot`) | 2 pinned records | Apache-2.0 | `licenses/data/pip-audit-pypi/LICENSE`, `licenses/data/pip-audit-pypi/NOTICE.txt` |
| Internal Semgrep rule packs (13 files) (`semgrep-rules`) | v1.1.0 | MIT | `licenses/data/semgrep-rules/LICENSE`, `licenses/data/semgrep-rules/NOTICE.txt` |
| Reviewed safe Nuclei template subset (`nuclei-templates`) | v1.1.0 | MIT | `licenses/data/nuclei-templates/LICENSE`, `licenses/data/nuclei-templates/NOTICE.txt`, `licenses/data/nuclei-templates/LICENSE.upstream.md` |

## 6. Copyleft ve Kaynak Kodu Uyumu

- `SOURCE_MANIFEST.json`: **49** bileşen; **30** tanesi copyleft olarak işaretli.
- `CORRESPONDING_SOURCE_OFFER.txt`: GPLv2/GPLv3/LGPLv2.1/AGPLv3 ikili dağıtım yükümlülükleri için TR + EN yazılı kaynak teklifi.
- Kapsanan başlıca copyleft bileşenler: GPL-3.0 ShellCheck/Hadolint/Cppcheck; GPL-2.0 Flawfinder/Wapiti; GPL-2.0+CPE Temurin JRE; AGPL-3.0 SSLyze; LGPL-2.1+ Semgrep CE; MSYS2 copyleft paketleri (Cairo, Fribidi, Gdk-Pixbuf, GLib, Graphite2, libdatrie, libiconv, libthai, Pango, gettext-runtime, jbigkit, lzo2, xz, zstd, freetype, cc-libs/libgcc/libstdc++); PyInstaller; PyInstaller Community Hooks; pyphen; certifi (MPL-2.0).
- SSLyze AGPL-3.0-only ayrı subprocess/venv olarak izole çalışır; Semgrep CE LGPL-2.1-or-later ayrı venv'dedir; MSYS2/GCC runtime istisnası uygulama kodunu GPL kapsamına sokmaz.

## 7. Kurulum Dizini Lisans Dosyaları

- `LICENSE` — SecureOrNot? MIT lisansı (yalnızca özgün kod; kaynak `SOURCE/LICENSE`).
- `NOTICE.txt` — MIT kapsamı ve üçüncü parti lisans erişimi açıklaması.
- `THIRD_PARTY_NOTICES.txt` — bileşen özeti ve `licenses/` yolları.
- `LICENSE_INVENTORY.md` — bu envanter.
- `CORRESPONDING_SOURCE_OFFER.txt` — yazılı kaynak kodu teklifi (TR + EN).
- `SOURCE_MANIFEST.json` — copyleft/tüm bileşenler için sürüm, SPDX, depo, etiket, arşiv URL'leri.
- `licenses/` — 406 dosya; tam lisans/NOTICE metinleri ve `licenses/INDEX.json`.
- WebView2 Evergreen Runtime pakete dâhil değildir; Microsoft lisansına tabidir ve makinede kurulu olmalıdır.

## 8. Açık Uyum Notları

1. Inno Setup 7.1.1 kurulum derleyicisi 'Non-commercial use only' modunda kullanıldı; ticari dağıtım için Inno Setup ticari lisansı veya alternatif installer gerekir.
2. Üretim çıktıları (`SecureOrNot.exe`, `SecureOrNot-Setup.exe`) Authenticode imzasızdır; kurumsal/ticari dağıtımda kod imzalama sertifikası gerekir.
3. GPL/AGPL/LGPL/MPL bileşenleri için kaynak kodu erişimi ve tam lisans metinleri kurulum paketiyle birlikte sunulur (`CORRESPONDING_SOURCE_OFFER.txt`, `SOURCE_MANIFEST.json`, `licenses/`); bu envanter teknik envanterdir, hukuki onay yerine geçmez.
4. Foxguard 0.15.0 (Apache-2.0) yalnızca çevrimdışı SAST taramasıyla entegredir; `--sca`/OSV, secrets, pqc, harici kural ve PR akışları çağrılmaz.

> Not: Her `licenses/...` yolu `licenses/INDEX.json` içindeki SHA-256 ile doğrulanır; otomatik test (SOURCE/tests/test_windows_licenses.py) tüm yolların mevcut ve boş olmadığını denetler.
