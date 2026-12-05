# Elyra Windows Durum Dosyası

**Durum:** Geliştirme donduruldu. AI katmanına geçiş için referans noktası.
**Son güncelleme:** 2026-12-05

## Tamamlananlar

- Windows statik analiz pipeline temeli.
- ReadDirectoryChangesW tabanlı dosya olayları.
- Ortak analiz motoruyla Windows olaylarının işlenmesi.
- Neon/cyberpunk masaüstü arayüzü.
- Ortak Elyra uygulama simgesi.
- PyInstaller ve Inno Setup tabanlı Windows installer.
- `ELYRA-AI-Setup-1.1.1-x64.exe` GitHub Releases üzerinde yayımlandı.
- GitHub Releases tabanlı sürüm kontrolü ve güncelleme indirme akışı.

## Doğrulama durumu

- Windows statik ve kullanıcı alanı testleri mevcut.
- Windows native entegrasyon testleri Linux CI üzerinde skip edilir.
- Installer release dosyası yayımlanmış ve public indirme bağlantısı doğrulanmıştır.

## Dondurulan işler

- ETW tabanlı gerçek zamanlı izleme.
- Minifilter/kernel seviyesinde koruma.
- Windows performans ve servis kurulumu iyileştirmeleri.

## Geri dönüldüğünde yapılacaklar

1. ETW veya Minifilter sağlayıcısını seç ve prototiple.
2. Native Windows olay testlerini gerçek Windows makinede çalıştır.
3. Windows olaylarını ortak AI olay şemasına dönüştür.
4. Güncelleme akışını eski sürümden yeni installer’a uçtan uca test et.
5. İmzalı üretim installer sürecini ekle.

## Ana kod konumları

- `src/elyra/platform/windows/`
- `src/elyra/ai/assistant_gui.py`
- `scripts/build_windows_ai_release.py`
- `packaging/windows/`
- `tests/integration/test_windows_static_pipeline_native.py`
- `.github/workflows/linux-release.yml`
